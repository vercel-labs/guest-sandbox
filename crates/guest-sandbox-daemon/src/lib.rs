//! Standalone HTTP daemon serving the `/v2/sandboxes` API.

#[cfg(target_os = "linux")]
mod linux_runtime;
mod pty_ws;
mod runtime_prep;
mod sandbox_sdk;
mod scb;
mod startup;
#[cfg(target_os = "macos")]
mod vz_runtime;
#[cfg(target_os = "windows")]
mod windows_runtime;

pub use guest_sandbox_core::runtime::{ENV_INITRD, ENV_KERNEL, ENV_VMM_BINARY, ENV_VZ_RUNNER};
pub use guest_sandbox_core::{network_policy_to_dial_policy, redacted_policy_to_dial_policy};
#[cfg(target_os = "linux")]
pub use linux_runtime::{prepare_linux_runtime, LinuxRuntimeArtifacts};
#[cfg(target_os = "macos")]
pub use vz_runtime::{prepare_vz_runtime, VzRuntimeArtifacts};
#[cfg(target_os = "windows")]
pub use windows_runtime::{prepare_windows_runtime, WindowsRuntimeArtifacts};

use anyhow::Context;
use axum::{
    extract::{Request, State},
    http::{header, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use guest_sandbox_core::runtime::{canonicalize_normalized, rename_atomic};
#[cfg(target_os = "macos")]
use guest_sandbox_core::SandboxArchitecture;
use guest_sandbox_core::{
    normalize_sandbox_identity, CommandId, CommandInfo, CommandStatus, CommandWait,
    CreateSandboxRequest, ListSnapshotsRequest, ResolvedSession, SandboxError, SandboxErrorCode,
    SandboxFeature, SandboxId, SandboxInfo, SandboxProvider, SandboxResult, SandboxStatus,
    SessionId, SnapshotId, SANDBOX_SERVICE_GUEST_PORT,
};
#[cfg(target_os = "linux")]
use guest_sandbox_linux::{LinuxConfig, LinuxProvider};
#[cfg(target_os = "macos")]
use guest_sandbox_vz::{VzConfig, VzProvider};
#[cfg(target_os = "windows")]
use guest_sandbox_windows::{WindowsConfig, WindowsProvider};
use serde::Serialize;
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    future::Future,
    path::{Path as FsPath, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex, Weak,
    },
    time::Duration,
};
use tokio::{
    net::TcpListener,
    sync::{
        watch, Mutex as AsyncMutex, OwnedMutexGuard, OwnedRwLockReadGuard, OwnedRwLockWriteGuard,
        RwLock, Semaphore,
    },
};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

use startup::{Startup, StartupCancelled};

const DAEMON_LISTENER_DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum concurrent accepted TCP connections on the daemon HTTP management listener
/// before applying accept-side backpressure (VULN-23342).
const DAEMON_MAX_CONCURRENT_CONNECTIONS: usize = 256;
/// Maximum duration allowed for an accepted daemon connection to deliver HTTP/1.x
/// request headers before the connection is dropped (VULN-23342).
const DAEMON_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const DAEMON_SHUTTING_DOWN_MESSAGE: &str = "daemon is shutting down";
pub(crate) const COMMAND_READBACK_DEFAULT_TIMEOUT: Duration = Duration::from_mins(10);
const COMMAND_READBACK_SLICE: Duration = Duration::from_millis(250);
const COMMAND_READBACK_POLL_INTERVAL: Duration = Duration::from_millis(50);
/// Wire version advertised in `/capabilities` under `credentialBroker.protocolVersion`.
const CREDENTIAL_BROKER_PROTOCOL_VERSION: u16 = 4;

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

/// Maximum number of concurrent interactive PTY WebSocket sessions served by a daemon.
const MAX_CONCURRENT_PTY_SESSIONS: usize = 16;

/// Shared daemon application state.
#[derive(Clone)]
pub struct DaemonState {
    pub(crate) provider: Arc<dyn SandboxProvider>,
    pub(crate) metadata: DaemonMetadata,
    pub(crate) sandbox_lifecycle: SandboxLifecycleLocks,
    pub(crate) mutation_admission: MutationAdmission,
    pub(crate) scb: scb::ScbRegistry,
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

    fn close_mutation_admission(&self) {
        self.mutation_admission.close();
    }

    async fn quiesce_mutations(&self) -> OwnedRwLockWriteGuard<()> {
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
            state.scb.teardown_sandbox(sandbox_id).await;
            let sandbox = provider.resume_sandbox(sandbox_id).await?;
            schedule_expiry(state.clone(), sandbox.id, sandbox.expires_at_unix_ms);
            Ok((sandbox, true))
        })
        .await
    }

    async fn shutdown_sandboxes_after_quiescence(&self) -> Result<Vec<SandboxInfo>, SandboxError> {
        self.scb.teardown_all().await;
        self.provider.shutdown_sandboxes().await
    }
}

/// Run a standalone VM-backed daemon (`VzProvider` on macOS, `LinuxProvider` on Linux,
/// `WindowsProvider` on Windows) until `shutdown` completes and all owned sandboxes
/// have been stopped cleanly.
pub async fn run<F>(config: DaemonConfig, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let explicit_image = config
        .image
        .map(|path| canonicalize_normalized(&path).context("resolve base disk image"))
        .transpose()?;
    let vz_runner = config
        .vz_runner
        .map(|path| canonicalize_normalized(&path).context("resolve guest-sandbox-vz runner"))
        .transpose()?;
    let vmm_binary = config
        .vmm_binary
        .map(|path| canonicalize_normalized(&path).context("resolve VMM binary"))
        .transpose()?;
    let kernel = config
        .kernel
        .map(|path| canonicalize_normalized(&path).context("resolve guest kernel"))
        .transpose()?;
    let initrd = config
        .initrd
        .map(|path| canonicalize_normalized(&path).context("resolve guest initrd"))
        .transpose()?;
    let instance = prepare_instance_dir(&config.instance_dir)?;
    let _owner_lock = lock_instance(&instance)?;

    write_owner(&instance, "starting", None)?;
    let startup = Startup::new();
    let cancel = startup.cancellation();
    let shutdown_task = tokio::spawn(async move {
        shutdown.await;
        cancel.cancel();
    });

    let result = run_owned(
        explicit_image,
        vz_runner,
        vmm_binary,
        kernel,
        initrd,
        config.offline,
        instance.clone(),
        startup.clone(),
    )
    .await;
    shutdown_task.abort();

    // A startup cancellation has no admitted guests. Join all setup work first,
    // then remove connection information while retaining instance identity and disk.
    let result = if result
        .as_ref()
        .is_err_and(anyhow::Error::is::<StartupCancelled>)
    {
        remove_cancelled_startup(&instance).map(|()| startup.cancelled())
    } else {
        result
    };
    write_owner(
        &instance,
        if result.is_ok() { "stopped" } else { "failed" },
        None,
    )?;
    result
}

/// Run an in-memory daemon serving `/v2/sandboxes` without booting VMs.
///
/// Intended for cross-platform SDK compatibility tests and local API verification.
pub async fn run_in_memory<F>(instance_dir: PathBuf, shutdown: F) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let instance = prepare_instance_dir(&instance_dir)?;
    let _owner_lock = lock_instance(&instance)?;
    write_owner(&instance, "starting", None)?;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind daemon HTTP listener")?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let token = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let state = DaemonState::new(guest_sandbox_core::InMemorySandboxProvider::default());
    let config_path = instance.join("runtime.json");
    replace_private(
        &config_path,
        &json!({
            "endpoint": endpoint,
            "token": token,
            "instanceDir": instance,
        }),
    )?;
    write_owner(&instance, "running", Some(&endpoint))?;
    println!(
        "{}",
        json!({
            "event": "guest-sandbox-daemon-ready",
            "endpoint": endpoint,
            "config": config_path,
            "pid": std::process::id(),
        })
    );
    let result = serve_owned(listener, state, token, Some(instance.clone()), shutdown).await;
    write_owner(
        &instance,
        if result.is_ok() { "stopped" } else { "failed" },
        None,
    )?;
    result
}

fn prepare_instance_dir(path: &FsPath) -> anyhow::Result<PathBuf> {
    #[cfg(windows)]
    let create_res = guest_sandbox_win32::create_dir_owner_only(path);
    #[cfg(not(windows))]
    let create_res = {
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        builder.mode(0o700);
        builder.create(path)
    };
    match create_res {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            #[cfg(windows)]
            {
                guest_sandbox_win32::verify_dir_owner_only(path)
                    .context("verify daemon instance directory")?;
            }
            #[cfg(not(windows))]
            {
                let metadata = fs::symlink_metadata(path)?;
                anyhow::ensure!(
                    !metadata.file_type().is_symlink(),
                    "daemon instance directory must not be a symlink"
                );
                anyhow::ensure!(
                    metadata.is_dir(),
                    "daemon instance path must be a directory"
                );
                #[cfg(unix)]
                validate_instance_dir_ownership_and_mode(
                    &metadata,
                    rustix::process::geteuid().as_raw(),
                )?;
            }
            anyhow::ensure!(
                path.join("instance.json").is_file() || path.join("owner.lock").is_file(),
                "existing directory is not a recorded daemon instance"
            );
        }
        Err(error) => return Err(error).context("create private instance directory"),
    }
    canonicalize_normalized(path).context("resolve private instance directory")
}

#[cfg(unix)]
#[allow(clippy::verbose_bit_mask)]
fn validate_instance_dir_ownership_and_mode(
    metadata: &fs::Metadata,
    expected_uid: u32,
) -> anyhow::Result<()> {
    use std::os::unix::fs::MetadataExt;
    anyhow::ensure!(
        metadata.uid() == expected_uid,
        "daemon instance directory must be owned by the current user"
    );
    anyhow::ensure!(
        metadata.mode() & 0o077 == 0,
        "daemon instance directory must not be accessible to group or other users"
    );
    Ok(())
}

fn lock_instance(instance: &FsPath) -> anyhow::Result<fs::File> {
    let lock_path = instance.join("owner.lock");
    #[cfg(windows)]
    let owner_lock = guest_sandbox_win32::open_or_create_lock_file_owner_only(&lock_path)
        .context("open daemon instance lock")?;
    #[cfg(not(windows))]
    let owner_lock = {
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(false);
        #[cfg(unix)]
        options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        options
            .open(&lock_path)
            .context("open daemon instance lock")?
    };
    owner_lock.try_lock().map_err(|error| match error {
        fs::TryLockError::WouldBlock => anyhow::anyhow!("lock daemon instance: already locked"),
        fs::TryLockError::Error(io_err) => {
            anyhow::Error::new(io_err).context("lock daemon instance")
        }
    })?;
    Ok(owner_lock)
}

fn remove_cancelled_startup(instance: &FsPath) -> anyhow::Result<()> {
    let path = instance.join("runtime.json");
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).context("remove cancelled startup artifact"),
    }
}

#[cfg(target_os = "macos")]
async fn ensure_runtime_and_image_with_cancel(
    explicit_image: Option<&FsPath>,
    vz_runner: Option<&FsPath>,
    kernel: Option<&FsPath>,
    initrd: Option<&FsPath>,
    offline: bool,
    startup: &Startup,
) -> anyhow::Result<runtime_prep::DaemonRuntimePrep> {
    let runtime_pull_phase = startup.phase("ensure_runtime_artifacts")?;
    let cancel_token = startup.cancellation();
    let ensure_future = vz_runtime::ensure_vz_daemon_runtime_and_image(
        explicit_image,
        vz_runner,
        kernel,
        initrd,
        offline,
    );
    let prep = tokio::select! {
        () = cancel_token.cancelled() => return Err(StartupCancelled.into()),
        res = ensure_future => res?,
    };
    runtime_pull_phase.complete()?;
    Ok(prep)
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
async fn check_vz_and_network(
    instance: &FsPath,
    pinned_image: PathBuf,
    vz_runner: Option<PathBuf>,
    cached_vz_runner: Option<PathBuf>,
    kernel: Option<PathBuf>,
    cached_kernel: Option<PathBuf>,
    initrd: Option<PathBuf>,
    cached_initrd: Option<PathBuf>,
    offline: bool,
    startup: &Startup,
) -> anyhow::Result<(VzConfig, vz_runtime::VzRuntimeArtifacts, Value)> {
    let runtime_phase = startup.phase("check_vz_runtime")?;
    let runtime_artifacts = tokio::task::spawn_blocking(move || {
        vz_runtime::prepare_vz_runtime_with_cached_paths(
            vz_runner,
            cached_vz_runner,
            kernel,
            cached_kernel,
            initrd,
            cached_initrd,
        )
    })
    .await??;
    startup.check_cancelled()?;
    runtime_phase.complete()?;

    let supported_architectures = if runtime_artifacts.rosetta_available {
        vec![SandboxArchitecture::Arm64, SandboxArchitecture::X86_64]
    } else {
        vec![SandboxArchitecture::Arm64]
    };

    let vz = VzConfig {
        root_dir: instance.join("guests"),
        base_image_path: pinned_image,
        vz_runner_binary: runtime_artifacts.vz_runner.clone(),
        kernel_path: runtime_artifacts.kernel.clone(),
        initrd_path: runtime_artifacts.initrd.clone(),
        supported_architectures,
        offline,
        rosetta: true,
        save_restore_supported: runtime_artifacts.save_restore_supported,
        save_restore_with_rosetta_supported: runtime_artifacts.save_restore_with_rosetta_supported,
        initial_deny_all: true,
        credential_broker: true,
        command_deadlines: true,
        host_service_tcp_ports: Vec::new(),
        ..VzConfig::default()
    };

    let network_phase = startup.phase("check_networking")?;
    startup.check_cancelled()?;
    let network_helper_json = json!({ "source": "in_process_smoltcp" });
    network_phase.complete()?;

    Ok((vz, runtime_artifacts, network_helper_json))
}

#[cfg(target_os = "linux")]
async fn ensure_linux_runtime_and_image_with_cancel(
    explicit_image: Option<&FsPath>,
    vmm_binary: Option<&FsPath>,
    kernel: Option<&FsPath>,
    initrd: Option<&FsPath>,
    offline: bool,
    startup: &Startup,
) -> anyhow::Result<runtime_prep::DaemonRuntimePrep> {
    let runtime_pull_phase = startup.phase("ensure_runtime_artifacts")?;
    let cancel_token = startup.cancellation();
    let ensure_future = linux_runtime::ensure_linux_daemon_runtime_and_image(
        explicit_image,
        vmm_binary,
        kernel,
        initrd,
        offline,
    );
    let prep = tokio::select! {
        () = cancel_token.cancelled() => return Err(StartupCancelled.into()),
        res = ensure_future => res?,
    };
    runtime_pull_phase.complete()?;
    Ok(prep)
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn check_linux_and_network(
    instance: &FsPath,
    pinned_image: PathBuf,
    vmm_binary: Option<PathBuf>,
    cached_vmm_binary: Option<PathBuf>,
    kernel: Option<PathBuf>,
    cached_kernel: Option<PathBuf>,
    initrd: Option<PathBuf>,
    cached_initrd: Option<PathBuf>,
    offline: bool,
    startup: &Startup,
) -> anyhow::Result<(LinuxConfig, linux_runtime::LinuxRuntimeArtifacts, Value)> {
    let runtime_phase = startup.phase("check_linux_runtime")?;
    let guests_dir = instance.join("guests");
    let check_dir = guests_dir.clone();
    let runtime_artifacts = tokio::task::spawn_blocking(move || {
        linux_runtime::prepare_linux_runtime_with_cached_paths(
            vmm_binary,
            cached_vmm_binary,
            kernel,
            cached_kernel,
            initrd,
            cached_initrd,
            &check_dir,
        )
    })
    .await??;
    startup.check_cancelled()?;
    runtime_phase.complete()?;

    let linux = LinuxConfig {
        root_dir: guests_dir,
        base_image_path: pinned_image,
        vmm_binary: runtime_artifacts.vmm_binary.clone(),
        kernel_path: runtime_artifacts.kernel.clone(),
        initrd_path: runtime_artifacts.initrd.clone(),
        offline,
        initial_deny_all: true,
        credential_broker: true,
        command_deadlines: true,
        host_service_tcp_ports: Vec::new(),
        ..LinuxConfig::default()
    };

    let network_phase = startup.phase("check_networking")?;
    startup.check_cancelled()?;
    let network_helper_json = json!({
        "source": "in_process_smoltcp",
        "transport": "vsock_frames",
    });
    network_phase.complete()?;

    Ok((linux, runtime_artifacts, network_helper_json))
}

#[cfg(target_os = "windows")]
async fn ensure_windows_runtime_and_image_with_cancel(
    explicit_image: Option<&FsPath>,
    vmm_binary: Option<&FsPath>,
    kernel: Option<&FsPath>,
    initrd: Option<&FsPath>,
    offline: bool,
    startup: &Startup,
) -> anyhow::Result<runtime_prep::DaemonRuntimePrep> {
    let runtime_pull_phase = startup.phase("ensure_runtime_artifacts")?;
    let cancel_token = startup.cancellation();
    let ensure_future = windows_runtime::ensure_windows_daemon_runtime_and_image(
        explicit_image,
        vmm_binary,
        kernel,
        initrd,
        offline,
    );
    let prep = tokio::select! {
        () = cancel_token.cancelled() => return Err(StartupCancelled.into()),
        res = ensure_future => res?,
    };
    runtime_pull_phase.complete()?;
    Ok(prep)
}

#[cfg(target_os = "windows")]
#[allow(clippy::too_many_arguments)]
async fn check_windows_and_network(
    instance: &FsPath,
    pinned_image: PathBuf,
    vmm_binary: Option<PathBuf>,
    cached_vmm_binary: Option<PathBuf>,
    kernel: Option<PathBuf>,
    cached_kernel: Option<PathBuf>,
    initrd: Option<PathBuf>,
    cached_initrd: Option<PathBuf>,
    offline: bool,
    startup: &Startup,
) -> anyhow::Result<(
    WindowsConfig,
    windows_runtime::WindowsRuntimeArtifacts,
    Value,
)> {
    let runtime_phase = startup.phase("check_windows_runtime")?;
    let guests_dir = instance.join("guests");
    let check_dir = guests_dir.clone();
    let runtime_artifacts = tokio::task::spawn_blocking(move || {
        windows_runtime::prepare_windows_runtime_with_cached_paths(
            vmm_binary,
            cached_vmm_binary,
            kernel,
            cached_kernel,
            initrd,
            cached_initrd,
            &check_dir,
        )
    })
    .await??;
    startup.check_cancelled()?;
    runtime_phase.complete()?;

    let windows = WindowsConfig {
        root_dir: guests_dir,
        base_image_path: pinned_image,
        vmm_binary: runtime_artifacts.vmm_binary.clone(),
        kernel_path: runtime_artifacts.kernel.clone(),
        initrd_path: runtime_artifacts.initrd.clone(),
        offline,
        initial_deny_all: true,
        credential_broker: true,
        command_deadlines: true,
        host_service_tcp_ports: Vec::new(),
        ..WindowsConfig::default()
    };

    let network_phase = startup.phase("check_networking")?;
    startup.check_cancelled()?;
    let network_helper_json = json!({
        "source": "in_process_smoltcp",
        "transport": "vsock_frames",
    });
    network_phase.complete()?;

    Ok((windows, runtime_artifacts, network_helper_json))
}

#[allow(clippy::too_many_arguments)]
#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", target_os = "windows")),
    allow(clippy::unused_async)
)]
async fn run_owned(
    explicit_image: Option<PathBuf>,
    vz_runner: Option<PathBuf>,
    vmm_binary: Option<PathBuf>,
    kernel: Option<PathBuf>,
    initrd: Option<PathBuf>,
    offline: bool,
    instance: PathBuf,
    startup: Startup,
) -> anyhow::Result<()> {
    #[cfg(target_os = "macos")]
    {
        let _ = vmm_binary;
        run_owned_macos(
            explicit_image,
            vz_runner,
            kernel,
            initrd,
            offline,
            instance,
            startup,
        )
        .await
    }
    #[cfg(target_os = "linux")]
    {
        let _ = vz_runner;
        run_owned_linux(
            explicit_image,
            vmm_binary,
            kernel,
            initrd,
            offline,
            instance,
            startup,
        )
        .await
    }
    #[cfg(target_os = "windows")]
    {
        let _ = vz_runner;
        run_owned_windows(
            explicit_image,
            vmm_binary,
            kernel,
            initrd,
            offline,
            instance,
            startup,
        )
        .await
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = (
            explicit_image,
            vz_runner,
            vmm_binary,
            kernel,
            initrd,
            offline,
            instance,
            startup,
        );
        anyhow::bail!(
            "VM-backed guest-sandbox daemon is only supported on macOS, Linux, and Windows (current OS: {}); \
             use `--in-memory` for API testing",
            std::env::consts::OS
        )
    }
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
async fn run_owned_macos(
    explicit_image: Option<PathBuf>,
    vz_runner: Option<PathBuf>,
    kernel: Option<PathBuf>,
    initrd: Option<PathBuf>,
    offline: bool,
    instance: PathBuf,
    startup: Startup,
) -> anyhow::Result<()> {
    let prep = ensure_runtime_and_image_with_cancel(
        explicit_image.as_deref(),
        vz_runner.as_deref(),
        kernel.as_deref(),
        initrd.as_deref(),
        offline,
        &startup,
    )
    .await?;
    let image = prep.image_path;
    let expected_image_sha256 = prep.expected_image_sha256;

    let image_startup = startup.clone();
    let image_instance = instance.clone();
    // Never drop or abort the blocking worker on cancellation. Its owner waits
    // for the chunk-boundary exit before releasing ownership of the pinned disk.
    let (pinned_image, image_digest) = tokio::task::spawn_blocking(move || {
        startup::prepare_image_with_expected(
            &image,
            &image_instance,
            expected_image_sha256.as_deref(),
            &image_startup,
        )
    })
    .await??;
    verify_instance_identity(&instance, &image_digest)?;

    let (vz, runtime_artifacts, network_helper_json) = check_vz_and_network(
        &instance,
        pinned_image,
        vz_runner,
        prep.cached_vmm_binary,
        kernel,
        prep.cached_kernel,
        initrd,
        prep.cached_initrd,
        offline,
        &startup,
    )
    .await?;

    let listener_phase = startup.phase("start_listener")?;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind daemon HTTP listener")?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let token = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let state = DaemonState::new(VzProvider::open(vz).context("open vz provider")?).with_metadata(
        DaemonMetadata {
            image_digest: Some(image_digest.clone()),
        },
    );
    let config_path = instance.join("runtime.json");
    replace_private(
        &config_path,
        &json!({
            "endpoint": endpoint,
            "token": token,
            "instanceDir": instance,
            "imageDigest": image_digest,
            "networkHelper": network_helper_json,
            "vzRunner": {
                "source": runtime_artifacts.vz_runner_source,
                "build": runtime_artifacts.vz_runner_build,
            },
        }),
    )?;
    listener_phase.complete()?;
    write_owner(&instance, "running", Some(&endpoint))?;
    println!(
        "{}",
        json!({
            "event": "guest-sandbox-daemon-ready",
            "endpoint": endpoint,
            "config": config_path,
            "imageDigest": image_digest,
            "pid": std::process::id(),
        })
    );
    serve_owned(
        listener,
        state,
        token,
        Some(instance),
        startup.cancellation().cancelled_owned(),
    )
    .await
}

#[cfg(target_os = "linux")]
#[allow(clippy::too_many_arguments)]
async fn run_owned_linux(
    explicit_image: Option<PathBuf>,
    vmm_binary: Option<PathBuf>,
    kernel: Option<PathBuf>,
    initrd: Option<PathBuf>,
    offline: bool,
    instance: PathBuf,
    startup: Startup,
) -> anyhow::Result<()> {
    let prep = ensure_linux_runtime_and_image_with_cancel(
        explicit_image.as_deref(),
        vmm_binary.as_deref(),
        kernel.as_deref(),
        initrd.as_deref(),
        offline,
        &startup,
    )
    .await?;
    let image = prep.image_path;
    let expected_image_sha256 = prep.expected_image_sha256;

    let image_startup = startup.clone();
    let image_instance = instance.clone();
    let (pinned_image, image_digest) = tokio::task::spawn_blocking(move || {
        startup::prepare_image_with_expected(
            &image,
            &image_instance,
            expected_image_sha256.as_deref(),
            &image_startup,
        )
    })
    .await??;
    verify_instance_identity(&instance, &image_digest)?;

    let (linux, runtime_artifacts, network_helper_json) = check_linux_and_network(
        &instance,
        pinned_image,
        vmm_binary,
        prep.cached_vmm_binary,
        kernel,
        prep.cached_kernel,
        initrd,
        prep.cached_initrd,
        offline,
        &startup,
    )
    .await?;

    let listener_phase = startup.phase("start_listener")?;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind daemon HTTP listener")?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let token = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let state = DaemonState::new(LinuxProvider::open(linux).context("open linux kvm provider")?)
        .with_metadata(DaemonMetadata {
            image_digest: Some(image_digest.clone()),
        });
    let config_path = instance.join("runtime.json");
    replace_private(
        &config_path,
        &json!({
            "endpoint": endpoint,
            "token": token,
            "instanceDir": instance,
            "imageDigest": image_digest,
            "networkHelper": network_helper_json,
            "firecracker": {
                "source": runtime_artifacts.vmm_binary_source,
                "version": runtime_artifacts.firecracker_version,
            },
            "reflink": runtime_artifacts.doctor_report.reflink_status,
        }),
    )?;
    listener_phase.complete()?;
    write_owner(&instance, "running", Some(&endpoint))?;
    println!(
        "{}",
        json!({
            "event": "guest-sandbox-daemon-ready",
            "endpoint": endpoint,
            "config": config_path,
            "imageDigest": image_digest,
            "pid": std::process::id(),
        })
    );
    serve_owned(
        listener,
        state,
        token,
        Some(instance),
        startup.cancellation().cancelled_owned(),
    )
    .await
}

#[cfg(target_os = "windows")]
#[allow(clippy::too_many_arguments)]
async fn run_owned_windows(
    explicit_image: Option<PathBuf>,
    vmm_binary: Option<PathBuf>,
    kernel: Option<PathBuf>,
    initrd: Option<PathBuf>,
    offline: bool,
    instance: PathBuf,
    startup: Startup,
) -> anyhow::Result<()> {
    let prep = ensure_windows_runtime_and_image_with_cancel(
        explicit_image.as_deref(),
        vmm_binary.as_deref(),
        kernel.as_deref(),
        initrd.as_deref(),
        offline,
        &startup,
    )
    .await?;
    let image = prep.image_path;
    let expected_image_sha256 = prep.expected_image_sha256;

    let image_startup = startup.clone();
    let image_instance = instance.clone();
    let (pinned_image, image_digest) = tokio::task::spawn_blocking(move || {
        startup::prepare_image_with_expected(
            &image,
            &image_instance,
            expected_image_sha256.as_deref(),
            &image_startup,
        )
    })
    .await??;
    verify_instance_identity(&instance, &image_digest)?;

    let (windows, runtime_artifacts, network_helper_json) = check_windows_and_network(
        &instance,
        pinned_image,
        vmm_binary,
        prep.cached_vmm_binary,
        kernel,
        prep.cached_kernel,
        initrd,
        prep.cached_initrd,
        offline,
        &startup,
    )
    .await?;

    let listener_phase = startup.phase("start_listener")?;
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .context("bind daemon HTTP listener")?;
    let endpoint = format!("http://{}", listener.local_addr()?);
    let token = format!(
        "{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    );
    let state =
        DaemonState::new(WindowsProvider::open(windows).context("open windows whp provider")?)
            .with_metadata(DaemonMetadata {
                image_digest: Some(image_digest.clone()),
            });
    let config_path = instance.join("runtime.json");
    replace_private(
        &config_path,
        &json!({
            "endpoint": endpoint,
            "token": token,
            "instanceDir": instance,
            "imageDigest": image_digest,
            "networkHelper": network_helper_json,
            "openvmm": {
                "source": runtime_artifacts.vmm_binary_source,
                "version": runtime_artifacts.openvmm_version,
            },
            "storage": runtime_artifacts.doctor_report.storage_status,
        }),
    )?;
    listener_phase.complete()?;
    write_owner(&instance, "running", Some(&endpoint))?;
    println!(
        "{}",
        json!({
            "event": "guest-sandbox-daemon-ready",
            "endpoint": endpoint,
            "config": config_path,
            "imageDigest": image_digest,
            "pid": std::process::id(),
        })
    );
    serve_owned(
        listener,
        state,
        token,
        Some(instance),
        startup.cancellation().cancelled_owned(),
    )
    .await
}

#[cfg_attr(
    not(any(target_os = "macos", target_os = "linux", target_os = "windows", test)),
    allow(dead_code)
)]
fn verify_instance_identity(instance: &FsPath, image_digest: &str) -> anyhow::Result<()> {
    let path = instance.join("instance.json");
    let expected = json!({
        "schemaVersion": 1,
        "imageDigest": image_digest,
    });
    if path.exists() {
        let actual: Value = serde_json::from_slice(&fs::read(&path)?)?;
        anyhow::ensure!(
            actual["schemaVersion"] == 1 && actual["imageDigest"].as_str() == Some(image_digest),
            "saved workspace requires its original image; instance preserved"
        );
        Ok(())
    } else {
        write_private(&path, &expected)
    }
}

fn replace_private(path: &FsPath, value: &Value) -> anyhow::Result<()> {
    let temporary = path.with_extension(format!("{}.tmp", uuid::Uuid::new_v4()));
    write_private(&temporary, value)?;
    let result = rename_atomic(&temporary, path);
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result.map_err(Into::into)
}

fn write_private(path: &FsPath, value: &Value) -> anyhow::Result<()> {
    use std::io::Write;
    #[cfg(windows)]
    let mut file = guest_sandbox_win32::create_file_owner_only(path)?;
    #[cfg(not(windows))]
    let mut file = {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o600);
        options.open(path)?
    };
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

fn write_owner(instance: &FsPath, status: &str, endpoint: Option<&str>) -> anyhow::Result<()> {
    let temp = instance.join(format!("owner.{}.tmp", uuid::Uuid::new_v4()));
    let result = write_private(
        &temp,
        &json!({
            "pid": std::process::id(),
            "state": status,
            "endpoint": endpoint,
        }),
    )
    .and_then(|()| {
        rename_atomic(&temp, &instance.join("owner.json"))?;
        Ok(())
    });
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

/// Build the bearer-authenticated daemon router.
pub fn router(state: DaemonState, token: String) -> Router {
    api_router(state).layer(middleware::from_fn_with_state(token, authorize))
}

/// Build the unauthenticated daemon API router for in-process tests.
pub fn api_router(state: DaemonState) -> Router {
    pty_ws::add_routes(scb::add_routes(sandbox_sdk::add_routes(
        Router::new()
            .route("/health", get(health))
            .route("/capabilities", get(capabilities))
            .route("/v1/local/shutdown", post(local_shutdown)),
    )))
    .with_state(state)
}

async fn authorize(State(token): State<String>, request: Request, next: Next) -> Response {
    let expected = format!("Bearer {token}");
    let authorized = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|actual| constant_time_eq(actual.as_bytes(), expected.as_bytes()));
    if !authorized {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(request).await
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&a, &b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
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

async fn serve_bounded_http(
    listener: TcpListener,
    app: Router,
    shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    serve_bounded_http_with_limits(
        listener,
        app,
        shutdown_rx,
        DAEMON_MAX_CONCURRENT_CONNECTIONS,
        DAEMON_HEADER_READ_TIMEOUT,
    )
    .await
}

async fn serve_bounded_http_with_limits(
    listener: TcpListener,
    app: Router,
    shutdown_rx: watch::Receiver<bool>,
    max_connections: usize,
    header_read_timeout: Duration,
) -> anyhow::Result<()> {
    use hyper::server::conn::http1::Builder as Http1Builder;
    use hyper_util::{
        rt::{TokioIo, TokioTimer},
        service::TowerToHyperService,
    };

    let conn_limiter = Arc::new(Semaphore::new(max_connections));
    let mut active_tasks = tokio::task::JoinSet::new();

    loop {
        if *shutdown_rx.borrow() {
            break;
        }
        // Reap finished connection tasks so the JoinSet never grows unbounded.
        while active_tasks.try_join_next().is_some() {}

        let permit = tokio::select! {
            () = shutdown_requested(shutdown_rx.clone()) => break,
            permit = Arc::clone(&conn_limiter).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };

        let stream = tokio::select! {
            () = shutdown_requested(shutdown_rx.clone()) => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _addr)) => stream,
                Err(error) => {
                    tracing::warn!(%error, "daemon listener accept error");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            },
        };

        let _ = stream.set_nodelay(true);
        let svc = TowerToHyperService::new(app.clone());
        let conn_shutdown = shutdown_rx.clone();
        active_tasks.spawn(async move {
            let _permit = permit;
            // Serve HTTP/1.1 directly (with TokioTimer + header_read_timeout) rather than
            // hyper-util's auto-detector so an incomplete HTTP/2 preface (`PRI * HTTP/2.0`)
            // cannot bypass the header read deadline and pin connection slots indefinitely.
            let io = TokioIo::new(stream);
            let mut builder = Http1Builder::new();
            builder
                .timer(TokioTimer::new())
                .header_read_timeout(header_read_timeout);
            let conn = builder.serve_connection(io, svc).with_upgrades();
            tokio::pin!(conn);
            tokio::select! {
                _ = conn.as_mut() => {}
                () = shutdown_requested(conn_shutdown) => {
                    conn.as_mut().graceful_shutdown();
                    let _ = tokio::time::timeout(DAEMON_LISTENER_DRAIN_TIMEOUT, conn.as_mut()).await;
                }
            }
        });
    }

    while active_tasks.join_next().await.is_some() {}
    Ok(())
}

async fn serve_owned<F>(
    listener: TcpListener,
    state: DaemonState,
    token: String,
    instance: Option<PathBuf>,
    shutdown: F,
) -> anyhow::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    guest_sandbox_oci::reset_inflight_oci_pull_cancellation();
    schedule_recovered_snapshot_expiries(&state).await;
    let (tx, rx) = watch::channel(false);
    let server = serve_bounded_http(listener, router(state.clone(), token), rx);
    tokio::pin!(server);
    tokio::pin!(shutdown);
    let shutdown_token = state.shutdown_token.clone();
    let completed = tokio::select! {
        result = &mut server => Some(result),
        () = &mut shutdown => None,
        () = shutdown_token.cancelled() => None,
    };

    state.close_mutation_admission();
    state.shutdown_token.cancel();
    guest_sandbox_oci::cancel_inflight_oci_pulls();
    let _ = tx.send(true);
    let _guard = state.quiesce_mutations().await;

    // Do not exit and drop the only handles when cleanup fails. Admission is
    // closed; retry cleanup of these same owned resources until it succeeds.
    loop {
        match state.shutdown_sandboxes_after_quiescence().await {
            Ok(_) => break,
            Err(error) => {
                tracing::error!(
                    %error,
                    "shutdown cleanup failed; owner remains alive for cleanup retry"
                );
                if let Some(instance) = instance.as_deref() {
                    if let Err(owner_error) = write_owner(instance, "cleanup-failed", None) {
                        tracing::error!(error = %owner_error, "could not record cleanup failure");
                    }
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        }
    }

    if let Some(result) = completed {
        result?;
    } else if let Ok(result) =
        tokio::time::timeout(DAEMON_LISTENER_DRAIN_TIMEOUT, &mut server).await
    {
        result?;
    } else {
        tracing::warn!("listener drain timed out after owned resources stopped");
    }
    Ok(())
}

async fn shutdown_requested(mut shutdown: watch::Receiver<bool>) {
    while !*shutdown.borrow() {
        if shutdown.changed().await.is_err() {
            break;
        }
    }
}

/// Scheduled within admitted create/resume operations so disconnecting a caller
/// after acceptance cannot abandon the sandbox deadline.
fn schedule_expiry(state: DaemonState, id: SandboxId, expires: Option<u64>) {
    if expires.is_none() {
        return;
    }
    tokio::spawn(async move {
        loop {
            if state.mutation_admission.closed.load(Ordering::SeqCst) {
                break;
            }
            let Ok(guest) = state.provider.get_sandbox(id).await else {
                break;
            };
            if guest.status == SandboxStatus::Failed {
                state.scb.teardown_sandbox(id).await;
                break;
            }
            if guest.status == SandboxStatus::Stopped {
                break;
            }
            let Some(expires) = guest.expires_at_unix_ms else {
                break;
            };
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| {
                    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
                });
            if expires > now {
                tokio::select! {
                    () = state.shutdown_token.cancelled() => break,
                    () = tokio::time::sleep(Duration::from_millis(expires - now)) => continue,
                }
            }
            match state.stop_sandbox(id).await {
                Ok(_)
                | Err(SandboxError::SandboxNotFound { .. } | SandboxError::Unsupported { .. }) => {
                    break
                }
                Err(SandboxError::Conflict { .. })
                    if state.mutation_admission.closed.load(Ordering::SeqCst) =>
                {
                    break;
                }
                Err(error) => {
                    tracing::error!(
                        %id,
                        %error,
                        "deadline stop failed; retaining cleanup ownership"
                    );
                    tokio::select! {
                        () = state.shutdown_token.cancelled() => break,
                        () = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                }
            }
        }
    });
}

async fn delete_sandbox_snapshots_with_provider(
    provider: &dyn SandboxProvider,
    sandbox_id: SandboxId,
) -> Result<(), SandboxError> {
    let mut cursor = None;
    let mut ids = Vec::new();
    loop {
        let page = match provider
            .list_snapshots(ListSnapshotsRequest {
                sandbox_id: Some(sandbox_id),
                cursor: cursor.clone(),
                ..ListSnapshotsRequest::default()
            })
            .await
        {
            Ok(page) => page,
            Err(SandboxError::Unsupported { .. }) => return Ok(()),
            Err(error) => return Err(error),
        };
        ids.extend(page.snapshots.into_iter().map(|snapshot| snapshot.id));
        match page.next_cursor {
            Some(next) if cursor.as_deref() != Some(next.as_str()) => {
                cursor = Some(next);
            }
            _ => break,
        }
    }
    for snapshot_id in ids {
        match provider.delete_snapshot(snapshot_id).await {
            Ok(())
            | Err(SandboxError::SnapshotNotFound { .. } | SandboxError::Unsupported { .. }) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Scheduled within admitted snapshot creation and daemon recovery so expired
/// snapshots are reclaimed on disk even when no subsequent API calls arrive.
pub(crate) fn schedule_snapshot_expiry(
    state: DaemonState,
    snapshot_id: SnapshotId,
    expires: Option<u64>,
) {
    let Some(expires) = expires else {
        return;
    };
    tokio::spawn(async move {
        loop {
            if state.mutation_admission.closed.load(Ordering::SeqCst) {
                break;
            }
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |duration| {
                    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
                });
            if expires > now {
                tokio::select! {
                    () = state.shutdown_token.cancelled() => break,
                    () = tokio::time::sleep(Duration::from_millis(expires - now)) => continue,
                }
            }
            match state
                .run_admitted_provider_operation("expire snapshot", move |provider| async move {
                    // Defer to the provider's own clock so reaping happens consistently
                    // across both production wall clocks and deterministic test clocks.
                    let _ = provider.get_snapshot(snapshot_id).await?;
                    Ok(())
                })
                .await
            {
                Ok(())
                | Err(SandboxError::SnapshotNotFound { .. } | SandboxError::Unsupported { .. }) => {
                    break
                }
                Err(SandboxError::Conflict { .. })
                    if state.mutation_admission.closed.load(Ordering::SeqCst) =>
                {
                    break;
                }
                Err(error) => {
                    tracing::error!(
                        %snapshot_id,
                        %error,
                        "snapshot expiry cleanup failed; retrying"
                    );
                    tokio::select! {
                        () = state.shutdown_token.cancelled() => break,
                        () = tokio::time::sleep(Duration::from_secs(1)) => {}
                    }
                }
            }
        }
    });
}

async fn schedule_recovered_snapshot_expiries(state: &DaemonState) {
    let mut cursor = None;
    loop {
        let Ok(page) = state
            .provider
            .list_snapshots(ListSnapshotsRequest {
                cursor: cursor.clone(),
                ..ListSnapshotsRequest::default()
            })
            .await
        else {
            break;
        };
        for snapshot in page.snapshots {
            schedule_snapshot_expiry(state.clone(), snapshot.id, snapshot.expires_at_unix_ms);
        }
        match page.next_cursor {
            Some(next) if cursor.as_deref() != Some(next.as_str()) => cursor = Some(next),
            _ => break,
        }
    }
}

/// Poll a command until it is terminal or the deadline expires.
pub(crate) async fn poll_command_until_terminal<Poll, PollFuture>(
    sandbox_id: SandboxId,
    command_id: CommandId,
    deadline: tokio::time::Instant,
    mut poll: Poll,
) -> Result<CommandInfo, SandboxError>
where
    Poll: FnMut(CommandWait) -> PollFuture,
    PollFuture: Future<Output = Result<CommandInfo, SandboxError>>,
{
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(command_wait_timeout(sandbox_id, command_id));
        }
        let provider_wait = remaining.min(COMMAND_READBACK_SLICE);
        let command_wait = CommandWait {
            wait: true,
            timeout_ms: Some(u64::try_from(provider_wait.as_millis()).unwrap_or(u64::MAX)),
        };
        let command = match tokio::time::timeout_at(deadline, poll(command_wait)).await {
            Ok(result) => result?,
            Err(_elapsed) => return Err(command_wait_timeout(sandbox_id, command_id)),
        };
        if !matches!(
            command.status,
            CommandStatus::Queued | CommandStatus::Running
        ) {
            return Ok(command);
        }
        tokio::time::sleep(COMMAND_READBACK_POLL_INTERVAL.min(remaining)).await;
    }
}

fn command_wait_timeout(sandbox_id: SandboxId, command_id: CommandId) -> SandboxError {
    SandboxError::timeout(format!(
        "command_wait_timeout: command {command_id} in sandbox {sandbox_id}"
    ))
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox_sdk::{
        sdk_create_command_request, SdkCreateCommandRequest, SDK_DEFAULT_CWD,
        SDK_DEFAULT_MEMORY_MIB, SDK_DEFAULT_VCPUS, SDK_FILE_WRITE_UNCOMPRESSED_LIMIT_BYTES,
    };
    use axum::body::Body;
    use base64::{engine::general_purpose::STANDARD as BASE64_STANDARD, Engine as _};
    use guest_sandbox_core::{
        CreateCommandRequest, CreateSandboxRouteRequest, CreateSnapshotRequest,
        ExtendSandboxTimeoutRequest, InMemorySandboxProvider, ProviderFuture, SandboxCapabilities,
        SandboxRouteProtocol, SandboxTimeoutInfo, SetNetworkPolicyRequest, SnapshotInfo,
        WriteFilesRequest, WriteFilesResponse,
    };
    use serde::de::DeserializeOwned;
    use std::io::Read as _;
    use tokio::{io::AsyncWriteExt, net::TcpStream};
    use tower::ServiceExt;

    fn poll_once<F: Future + Unpin>(future: &mut F) -> std::task::Poll<F::Output> {
        let waker = std::task::Waker::noop();
        let mut context = std::task::Context::from_waker(waker);
        std::pin::Pin::new(future).poll(&mut context)
    }

    fn test_router() -> Router {
        api_router(DaemonState::new(InMemorySandboxProvider::new()))
    }

    fn request(method: &str, uri: &str, body: Option<Value>) -> Request<Body> {
        let mut builder = Request::builder().method(method).uri(uri);
        if body.is_some() {
            builder = builder.header("content-type", "application/json");
        }
        builder
            .body(match body {
                Some(value) => Body::from(value.to_string()),
                None => Body::empty(),
            })
            .unwrap()
    }

    fn raw_request(method: &str, uri: &str, content_type: &str, body: Vec<u8>) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", content_type)
            .body(Body::from(body))
            .unwrap()
    }

    async fn json_body<T: DeserializeOwned>(response: Response) -> T {
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    async fn response_text(response: Response) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), 1024 * 1024)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    async fn create_sdk_sandbox(app: &Router) -> String {
        create_sdk_sandbox_ids(app).await.1
    }

    async fn create_sdk_sandbox_ids(app: &Router) -> (String, String) {
        let response = app
            .clone()
            .oneshot(request("POST", "/v2/sandboxes", Some(json!({}))))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = json_body::<Value>(response).await;
        (
            body["sandbox"]["name"].as_str().unwrap().to_string(),
            body["session"]["id"].as_str().unwrap().to_string(),
        )
    }

    async fn shutdown_after_quiescence(state: &DaemonState) {
        let _quiescence = state.quiesce_mutations().await;
        state.shutdown_sandboxes_after_quiescence().await.unwrap();
    }

    #[test]
    fn cancelled_first_start_retains_identity_for_a_same_environment_restart() {
        let root = tempfile::tempdir().unwrap();
        verify_instance_identity(root.path(), "sha256:original").unwrap();
        fs::write(root.path().join("base.img"), b"pinned disk").unwrap();
        fs::write(root.path().join("runtime.json"), b"unpublished connection").unwrap();
        remove_cancelled_startup(root.path()).unwrap();
        assert!(!root.path().join("runtime.json").exists());
        assert_eq!(
            fs::read(root.path().join("base.img")).unwrap(),
            b"pinned disk"
        );
        verify_instance_identity(root.path(), "sha256:original").unwrap();
        assert!(verify_instance_identity(root.path(), "sha256:replacement").is_err());
    }

    #[tokio::test]
    async fn expiry_stops_a_guest_without_a_connected_caller() {
        let state = DaemonState::new(InMemorySandboxProvider::new());
        let guest = state
            .create_sandbox(CreateSandboxRequest {
                persistent: true,
                timeout_ms: Some(1),
                ..CreateSandboxRequest::default()
            })
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if state
                    .provider
                    .get_sandbox(guest.id)
                    .await
                    .is_ok_and(|sandbox| sandbox.status == SandboxStatus::Stopped)
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn daemon_authenticates_and_exposes_only_sandbox_surface() {
        let state =
            DaemonState::new(InMemorySandboxProvider::new()).with_metadata(DaemonMetadata {
                image_digest: Some("sha256:test".to_string()),
            });
        let app = router(state, "test-token".to_string());

        let send_auth = |method: &str, path: &str, token: bool, body: Option<Value>| {
            let mut builder = Request::builder().method(method).uri(path);
            if body.is_some() {
                builder = builder.header("content-type", "application/json");
            }
            if token {
                builder = builder.header("authorization", "Bearer test-token");
            }
            let req = builder
                .body(match body {
                    Some(value) => Body::from(value.to_string()),
                    None => Body::empty(),
                })
                .unwrap();
            app.clone().oneshot(req)
        };

        assert_eq!(
            send_auth("GET", "/health", false, None)
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            send_auth("GET", "/capabilities", false, None)
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );

        let health = send_auth("GET", "/health", true, None).await.unwrap();
        assert_eq!(health.status(), StatusCode::OK);
        assert_eq!(json_body::<Value>(health).await, json!({ "ok": true }));

        for path in [
            "/profile",
            "/services/database/start",
            "/v0/blob",
            "/sandboxes",
        ] {
            assert_eq!(
                send_auth("POST", path, true, Some(json!({})))
                    .await
                    .unwrap()
                    .status(),
                StatusCode::NOT_FOUND,
                "{path}"
            );
        }

        let response = send_auth("GET", "/capabilities", true, None).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let data = json_body::<Value>(response).await;
        assert_eq!(data["version"], json!(env!("CARGO_PKG_VERSION")));
        assert_eq!(data["imageDigest"], json!("sha256:test"));
        assert!(data["provider"]["features"]
            .as_array()
            .unwrap()
            .contains(&json!("commands")));
        assert_eq!(
            data["defaultResources"],
            json!({ "vcpus": SDK_DEFAULT_VCPUS, "memoryMiB": SDK_DEFAULT_MEMORY_MIB })
        );
        assert_eq!(
            data["credentialBroker"],
            json!({
                "protocolVersion": CREDENTIAL_BROKER_PROTOCOL_VERSION,
                "authorizationHeader": true,
                "boundedLeases": true,
                "leaseExpiryHeader": "X-Guest-Sandbox-Lease-Expires-At",
                "serviceRegistration": {
                    "version": 1,
                    "sessionEndpoint": "/v2/sandboxes/sessions/{sessionId}/services",
                    "protocols": ["http"],
                    "guestPort": SANDBOX_SERVICE_GUEST_PORT,
                },
                "scb": {
                    "specVersion": guest_sandbox_scb::SPEC_VERSION,
                    "endpoint": "/v1/local/sandboxes/{id}/grants",
                    "sessionEndpoint": "/v1/local/sessions/{sessionId}/grants",
                    "capabilities": guest_sandbox_scb::SUPPORTED_CAPABILITIES,
                }
            })
        );
        assert!(data.get("taskProfiles").is_none());
        assert!(data.get("mode").is_none());
        assert!(data.get("guestServices").is_none());
    }

    #[tokio::test]
    async fn daemon_validates_create_time_environment_and_rejects_sudo() {
        let app = test_router();
        let valid_env = app
            .clone()
            .oneshot(request(
                "POST",
                "/v2/sandboxes",
                Some(json!({
                    "name": "fixture-env",
                    "persistent": true,
                    "env": { "APP_MODE": "test" },
                })),
            ))
            .await
            .unwrap();
        assert_eq!(valid_env.status(), StatusCode::CREATED);
        let created_body = json_body::<Value>(valid_env).await;
        assert!(created_body["sandbox"].get("env").is_none());

        let bad_env = app
            .clone()
            .oneshot(request(
                "POST",
                "/v2/sandboxes",
                Some(json!({
                    "name": "fixture-bad-env",
                    "env": { "BAD=KEY": "value" },
                })),
            ))
            .await
            .unwrap();
        assert_eq!(bad_env.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            json_body::<Value>(bad_env).await["code"],
            json!("invalid_request")
        );

        let sandbox_name = create_sdk_sandbox(&app).await;
        let sudo = app
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
                Some(json!({
                    "command": "id",
                    "sudo": true,
                })),
            ))
            .await
            .unwrap();
        assert_eq!(sudo.status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(json_body::<Value>(sudo).await["code"], json!("unsupported"));
    }

    #[tokio::test]
    async fn shutdown_quiesces_admitted_mutations_before_final_shutdown() {
        let provider = InMemorySandboxProvider::new();
        let state = DaemonState::new(provider.clone());
        let existing = state
            .create_sandbox(CreateSandboxRequest::default())
            .await
            .unwrap();
        let late_id = SandboxId::new();
        let late_request = CreateSandboxRequest {
            id: Some(late_id),
            ..CreateSandboxRequest::default()
        };
        let admitted = state.admit_mutation().await.unwrap();
        state.close_mutation_admission();
        let shutdown = shutdown_after_quiescence(&state);
        tokio::pin!(shutdown);

        assert!(poll_once(&mut shutdown).is_pending());
        assert!(provider.get_sandbox(existing.id).await.is_ok());
        let rejected = state.create_sandbox(late_request.clone()).await;
        assert!(matches!(
            rejected,
            Err(SandboxError::Conflict { message }) if message == DAEMON_SHUTTING_DOWN_MESSAGE
        ));

        drop(admitted);
        shutdown.await;
        assert!(matches!(
            provider.get_sandbox(existing.id).await,
            Err(SandboxError::SandboxNotFound { sandbox_id }) if sandbox_id == existing.id
        ));
        assert!(matches!(
            state.create_sandbox(late_request).await,
            Err(SandboxError::Conflict { message }) if message == DAEMON_SHUTTING_DOWN_MESSAGE
        ));
        assert!(matches!(
            provider.get_sandbox(late_id).await,
            Err(SandboxError::SandboxNotFound { sandbox_id }) if sandbox_id == late_id
        ));
    }

    #[tokio::test]
    async fn queued_mutation_rechecks_admission_after_shutdown_closes() {
        let state = DaemonState::new(InMemorySandboxProvider::new());
        let exclusive = Arc::clone(&state.mutation_admission.barrier)
            .write_owned()
            .await;
        let queued = state.admit_mutation();
        tokio::pin!(queued);
        assert!(poll_once(&mut queued).is_pending());

        state.close_mutation_admission();
        let quiescence = state.quiesce_mutations();
        tokio::pin!(quiescence);
        assert!(poll_once(&mut quiescence).is_pending());
        drop(exclusive);

        let Err(error) = queued.await else {
            panic!("queued mutation was admitted after shutdown closed");
        };
        assert!(matches!(
            error,
            SandboxError::Conflict { message } if message == DAEMON_SHUTTING_DOWN_MESSAGE
        ));
        let _quiescence = quiescence.await;
    }

    #[tokio::test]
    async fn aborted_create_finishes_before_shutdown_without_leaving_sandbox() {
        let provider = ControlledShutdownProvider::controlling_create();
        let state = DaemonState::new(provider.clone());
        let app = api_router(state.clone());
        let sandbox_id = SandboxId::new();
        let request_task = tokio::spawn(app.oneshot(request(
            "POST",
            "/v2/sandboxes",
            Some(json!({
                "name": sandbox_id.to_string(),
                "ports": [3000],
            })),
        )));

        let started =
            tokio::time::timeout(Duration::from_secs(1), provider.create_started.acquire())
                .await
                .expect("sandbox create did not reach the provider")
                .expect("sandbox create start semaphore closed");
        started.forget();
        request_task.abort();
        assert!(request_task.await.unwrap_err().is_cancelled());

        state.close_mutation_admission();
        let shutdown = shutdown_after_quiescence(&state);
        tokio::pin!(shutdown);
        assert!(poll_once(&mut shutdown).is_pending());
        assert_eq!(provider.events(), vec!["create-started"]);

        provider.release_create.add_permits(1);
        shutdown.await;
        assert_eq!(
            provider.events(),
            vec!["create-started", "create-finished", "shutdown"]
        );
        assert!(matches!(
            provider.get_sandbox(sandbox_id).await,
            Err(SandboxError::SandboxNotFound { sandbox_id: missing_id })
                if missing_id == sandbox_id
        ));
    }

    #[tokio::test]
    async fn dropped_command_readback_still_finishes_before_shutdown() {
        let provider = ControlledShutdownProvider::controlling_readback();
        let sandbox = provider
            .create_sandbox(CreateSandboxRequest::default())
            .await
            .unwrap();
        let command = provider
            .create_command(
                sandbox.id,
                CreateCommandRequest {
                    argv: vec!["sleep".to_string(), "1".to_string()],
                    detached: true,
                    ..CreateCommandRequest::default()
                },
            )
            .await
            .unwrap();
        let state = DaemonState::new(provider.clone());
        let app = api_router(state.clone());
        let request_task = tokio::spawn(app.oneshot(request(
            "GET",
            &format!(
                "/v2/sandboxes/sessions/{}/cmd/{}?wait=true",
                sandbox.current_session_id, command.id
            ),
            None,
        )));

        let started = tokio::time::timeout(Duration::from_secs(1), provider.read_started.acquire())
            .await
            .expect("command readback did not reach the provider")
            .expect("command readback start semaphore closed");
        started.forget();
        request_task.abort();
        assert!(request_task.await.unwrap_err().is_cancelled());

        state.close_mutation_admission();
        let shutdown = shutdown_after_quiescence(&state);
        tokio::pin!(shutdown);
        assert!(poll_once(&mut shutdown).is_pending());
        assert_eq!(provider.events(), vec!["read-started"]);

        provider.release_read.add_permits(1);
        shutdown.await;
        assert_eq!(
            provider.events(),
            vec!["read-started", "read-finished", "shutdown"]
        );
    }

    #[tokio::test]
    async fn dropped_sdk_mutation_response_read_still_finishes_before_shutdown() {
        let provider = ControlledShutdownProvider::controlling_sdk_response_read();
        let sandbox = provider
            .create_sandbox(CreateSandboxRequest::default())
            .await
            .unwrap();
        let state = DaemonState::new(provider.clone());
        let app = api_router(state.clone());
        let request_task = tokio::spawn(app.oneshot(request(
            "POST",
            &format!(
                "/v2/sandboxes/sessions/{}/extend-timeout",
                sandbox.current_session_id
            ),
            Some(json!({ "duration": 1000 })),
        )));

        let started = tokio::time::timeout(Duration::from_secs(1), provider.read_started.acquire())
            .await
            .expect("SDK response read did not reach the provider")
            .expect("SDK response read start semaphore closed");
        started.forget();
        request_task.abort();
        assert!(request_task.await.unwrap_err().is_cancelled());

        state.close_mutation_admission();
        let shutdown = shutdown_after_quiescence(&state);
        tokio::pin!(shutdown);
        assert!(poll_once(&mut shutdown).is_pending());
        assert_eq!(provider.events(), vec!["response-read-started"]);

        provider.release_read.add_permits(1);
        shutdown.await;
        assert_eq!(
            provider.events(),
            vec![
                "response-read-started",
                "response-read-finished",
                "shutdown"
            ]
        );
        assert!(matches!(
            provider.inner.get_sandbox(sandbox.id).await,
            Err(SandboxError::SandboxNotFound { sandbox_id }) if sandbox_id == sandbox.id
        ));
    }

    #[tokio::test]
    async fn shutdown_stops_owned_resources_before_held_request_drain() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let provider = InMemorySandboxProvider::new();
        let sandbox = provider
            .create_sandbox(CreateSandboxRequest::default())
            .await
            .unwrap();
        let state = DaemonState::new(provider.clone());
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(async move {
            serve_owned(
                listener,
                state,
                "test-token".to_string(),
                None,
                async move {
                    let _ = shutdown_rx.await;
                },
            )
            .await
        });

        let mut held_request = TcpStream::connect(addr).await.unwrap();
        held_request
            .write_all(
                b"POST /v2/sandboxes HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer test-token\r\nContent-Type: application/json\r\nContent-Length: 128\r\n\r\n{",
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        shutdown_tx.send(()).unwrap();

        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                if matches!(
                    provider.get_sandbox(sandbox.id).await,
                    Err(SandboxError::SandboxNotFound { sandbox_id }) if sandbox_id == sandbox.id
                ) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("owned resources were not stopped while the request drain was held");

        drop(held_request);
        tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .expect("daemon did not finish after the held request closed")
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn closed_mutation_admission_rejects_writes_and_command_reads_but_keeps_sandbox_reads() {
        let state = DaemonState::new(InMemorySandboxProvider::new());
        let existing = state
            .create_sandbox(CreateSandboxRequest::default())
            .await
            .unwrap();
        let app = api_router(state.clone());
        let created_cmd = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{}/cmd", existing.current_session_id),
                Some(json!({ "command": "echo", "args": ["ready"] })),
            ))
            .await
            .unwrap();
        assert_eq!(created_cmd.status(), StatusCode::CREATED);
        let command_id = json_body::<Value>(created_cmd).await["command"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        state.close_mutation_admission();

        let health = app
            .clone()
            .oneshot(request("GET", "/health", None))
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        let sdk_get = app
            .clone()
            .oneshot(request(
                "GET",
                &format!("/v2/sandboxes/{}", existing.id),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(sdk_get.status(), StatusCode::OK);

        let sdk_create = app
            .clone()
            .oneshot(request(
                "POST",
                "/v2/sandboxes",
                Some(json!({ "ports": [3000] })),
            ))
            .await
            .unwrap();
        assert_eq!(sdk_create.status(), StatusCode::CONFLICT);
        assert_eq!(json_body::<Value>(sdk_create).await["code"], "conflict");

        let sdk_cmd_read = app
            .oneshot(request(
                "GET",
                &format!(
                    "/v2/sandboxes/sessions/{}/cmd/{command_id}?wait=false",
                    existing.current_session_id
                ),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(sdk_cmd_read.status(), StatusCode::CONFLICT);
        assert_eq!(json_body::<Value>(sdk_cmd_read).await["code"], "conflict");
    }

    #[tokio::test]
    async fn create_sandbox_rejects_duplicate_route_names_in_one_sandbox() {
        let state = DaemonState::new(InMemorySandboxProvider::new());
        let error = state
            .create_sandbox(CreateSandboxRequest {
                routes: vec![
                    CreateSandboxRouteRequest {
                        name: "web".to_string(),
                        protocol: SandboxRouteProtocol::Http,
                        target_port: 3000,
                    },
                    CreateSandboxRouteRequest {
                        name: "web".to_string(),
                        protocol: SandboxRouteProtocol::Http,
                        target_port: 3001,
                    },
                ],
                ..CreateSandboxRequest::default()
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), SandboxErrorCode::InvalidRequest);
    }

    #[tokio::test]
    async fn sdk_facade_create_get_update_and_ignores_sdk_auth_metadata() {
        let app = test_router();

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                "/v2/sandboxes",
                Some(json!({
                    "ports": [3000, 7682],
                    "timeout": 120_000,
                    "runtime": "node24",
                    "resources": { "vcpus": 2 },
                    "tags": { "owner": "contract-test" }
                })),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = json_body::<Value>(response).await;
        let sandbox_name = body["sandbox"]["name"].as_str().unwrap();
        let session_id = body["session"]["id"].as_str().unwrap();
        assert!(session_id.starts_with(guest_sandbox_core::SESSION_ID_PREFIX));
        assert_eq!(body["sandbox"]["currentSessionId"], json!(session_id));
        assert_ne!(session_id, sandbox_name);
        assert_eq!(body["sandbox"]["status"], json!("running"));
        assert_eq!(body["sandbox"]["vcpus"], json!(SDK_DEFAULT_VCPUS));
        assert_eq!(body["sandbox"]["memory"], json!(SDK_DEFAULT_MEMORY_MIB));
        assert_eq!(body["routes"].as_array().unwrap().len(), 2);
        assert_eq!(body["routes"][0]["url"], json!("http://127.0.0.1:3000"));
        assert_eq!(body["routes"][0]["subdomain"], json!("127.0.0.1:3000"));
        assert_eq!(body["routes"][0]["port"], json!(3000));
        assert_eq!(
            body["routes"][0]["webSocketUrl"],
            json!("ws://127.0.0.1:3000")
        );

        let response = app
            .clone()
            .oneshot(request(
                "GET",
                &format!("/v2/sandboxes/{sandbox_name}?teamId=team_ignored"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body::<Value>(response).await;
        assert_eq!(body["sandbox"]["name"], json!(sandbox_name));
        assert_eq!(body["session"]["cwd"], json!(SDK_DEFAULT_CWD));

        let response = app
            .clone()
            .oneshot(request(
                "GET",
                &format!("/v2/sandboxes/sessions/{session_id}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body::<Value>(response).await;
        assert_eq!(body["session"]["id"], json!(session_id));
        assert_eq!(body["routes"].as_array().unwrap().len(), 2);

        let response = app
            .clone()
            .oneshot(request(
                "PATCH",
                &format!("/v2/sandboxes/{sandbox_name}"),
                Some(json!({ "ports": [3000, 8080] })),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body::<Value>(response).await;
        assert_eq!(body["routes"].as_array().unwrap().len(), 2);
        assert_eq!(body["routes"][0]["port"], json!(3000));
        assert_eq!(body["routes"][1]["port"], json!(8080));
    }

    #[tokio::test]
    async fn sdk_facade_snapshot_expiration_contract() {
        let provider = Arc::new(InMemorySandboxProvider::new());
        let app = api_router(DaemonState::from_arc(provider.clone()));
        let sandbox_name = create_sdk_sandbox(&app).await;

        let omitted = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/snapshot"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(omitted.status(), StatusCode::CREATED);
        let omitted_id = json_body::<Value>(omitted).await["snapshot"]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(provider.get_snapshot(omitted_id).await.unwrap().label, None);

        let zero_exp = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/snapshot"),
                Some(json!({ "expiration": 0 })),
            ))
            .await
            .unwrap();
        assert_eq!(zero_exp.status(), StatusCode::CREATED);
        let zero_exp_id = json_body::<Value>(zero_exp).await["snapshot"]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(
            provider.get_snapshot(zero_exp_id).await.unwrap().label,
            None
        );

        let nonzero_exp = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/snapshot"),
                Some(json!({ "expiration": 60_000 })),
            ))
            .await
            .unwrap();
        assert_eq!(nonzero_exp.status(), StatusCode::CREATED);
        let nonzero_body = json_body::<Value>(nonzero_exp).await;
        let created_at = nonzero_body["snapshot"]["createdAt"].as_u64().unwrap();
        assert_eq!(
            nonzero_body["snapshot"]["expiresAt"],
            json!(created_at + 60_000)
        );
        let nonzero_id = nonzero_body["snapshot"]["id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(
            provider
                .get_snapshot(nonzero_id)
                .await
                .unwrap()
                .expires_at_unix_ms,
            Some(created_at + 60_000)
        );
        assert_eq!(
            provider
                .list_snapshots(guest_sandbox_core::ListSnapshotsRequest::default())
                .await
                .unwrap()
                .snapshots
                .len(),
            3
        );
    }

    #[tokio::test]
    async fn sdk_facade_timeout_snapshot_network_policy_and_stop() {
        let app = test_router();
        let sandbox_name = create_sdk_sandbox(&app).await;

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/extend-timeout"),
                Some(json!({ "duration": 1000 })),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body::<Value>(response).await;
        assert_eq!(body["session"]["id"], json!(sandbox_name));

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/snapshot"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = json_body::<Value>(response).await;
        assert_eq!(body["snapshot"]["sourceSessionId"], json!(sandbox_name));
        assert_eq!(body["snapshot"]["status"], json!("created"));
        assert_eq!(body["session"]["id"], json!(sandbox_name));

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/network-policy"),
                Some(json!({ "mode": "allow-all" })),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body::<Value>(response).await;
        assert_eq!(body["session"]["id"], json!(sandbox_name));

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/network-policy"),
                Some(json!({ "allow": { "*": [], "bucket.s3.aws": [] } })),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/network-policy"),
                Some(json!({ "mode": "deny-all" })),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(
            json_body::<Value>(response).await["code"],
            json!("unsupported")
        );

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/stop"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body::<Value>(response).await;
        assert_eq!(body["session"]["status"], json!("stopped"));
        assert_eq!(body["sandbox"]["status"], json!("stopped"));
    }

    #[tokio::test]
    async fn sdk_facade_waited_command_stream_includes_logs_when_requested() {
        let app = api_router(DaemonState::new(WaitOnceProvider::new()));
        let sandbox_name = create_sdk_sandbox(&app).await;

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
                Some(json!({
                    "command": "echo",
                    "args": ["hello"],
                    "cwd": "/vercel/sandbox/app",
                    "wait": true,
                    "logs": true
                })),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/x-ndjson"
        );
        let lines = response_text(response)
            .await
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["command"]["exitCode"], Value::Null);
        assert_eq!(lines[1], json!({ "stream": "stdout", "data": "hello\n" }));
        assert_eq!(lines[2]["command"]["exitCode"], json!(0));
        let command_id = lines[2]["command"]["id"].as_str().unwrap();

        let response = app
            .clone()
            .oneshot(request(
                "GET",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd/{command_id}?wait=true"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            json_body::<Value>(response).await["command"]["exitCode"],
            json!(0)
        );

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd/{command_id}/kill"),
                Some(json!({ "signal": 15 })),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body::<Value>(response).await;
        assert_eq!(body["command"]["id"], json!(command_id));
        assert_eq!(body["command"]["exitCode"], Value::Null);

        let response = app
            .clone()
            .oneshot(request(
                "GET",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd/{command_id}/logs"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/x-ndjson"
        );
        assert_eq!(
            response_text(response).await,
            "{\"data\":\"hello\\n\",\"stream\":\"stdout\"}\n"
        );
    }

    #[tokio::test]
    async fn sdk_facade_waited_command_stream_omits_logs_when_false() {
        let app = api_router(DaemonState::new(WaitOnceProvider::new()));
        let sandbox_name = create_sdk_sandbox(&app).await;

        let response = app
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
                Some(json!({
                    "command": "echo",
                    "args": ["hello"],
                    "wait": true,
                    "logs": false
                })),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let lines = response_text(response)
            .await
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["command"]["exitCode"], Value::Null);
        assert_eq!(lines[1]["command"]["exitCode"], json!(0));
    }

    #[tokio::test]
    async fn sdk_facade_waits_for_get_command_until_finished() {
        let provider = WaitOnceProvider::new();
        let wait_calls = provider.wait_calls();
        let app = api_router(DaemonState::new(provider));
        let sandbox_name = create_sdk_sandbox(&app).await;

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
                Some(json!({
                    "command": "echo",
                    "args": ["hello"],
                    "cwd": "/vercel/sandbox/app"
                })),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::CREATED);
        let command_id = json_body::<Value>(response).await["command"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        let response = app
            .oneshot(request(
                "GET",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd/{command_id}?wait=true"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            json_body::<Value>(response).await["command"]["exitCode"],
            json!(0)
        );
        assert_eq!(*wait_calls.lock().unwrap(), 2);
    }

    #[tokio::test]
    async fn sdk_facade_waited_command_stream_defaults_logs_to_false() {
        let provider = WaitOnceProvider::new();
        let wait_calls = provider.wait_calls();
        let app = api_router(DaemonState::new(provider));
        let sandbox_name = create_sdk_sandbox(&app).await;

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
                Some(json!({
                    "command": "echo",
                    "args": ["hello"],
                    "wait": true
                })),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/x-ndjson"
        );
        let lines = response_text(response)
            .await
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["command"]["exitCode"], Value::Null);
        assert_eq!(lines[1]["command"]["exitCode"], json!(0));
        let command_id = lines[1]["command"]["id"].as_str().unwrap();

        let response = app
            .oneshot(request(
                "GET",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd/{command_id}/logs"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let lines = response_text(response)
            .await
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            lines,
            vec![json!({ "stream": "stdout", "data": "hello\n" })]
        );
        assert_eq!(*wait_calls.lock().unwrap(), 3);
    }

    #[test]
    fn sdk_facade_starts_commands_detached_even_when_waiting() {
        let command = sdk_create_command_request(SdkCreateCommandRequest {
            command: "python".to_string(),
            args: vec!["-m".to_string(), "venv".to_string(), ".venv".to_string()],
            cwd: Some("/vercel/sandbox/app".to_string()),
            env: BTreeMap::new(),
            wait: Some(true),
            logs: false,
            timeout: Some(120_000),
            sudo: false,
            attach_stdin: false,
        });

        assert!(command.detached);
        assert_eq!(
            command.argv,
            vec![
                "python".to_string(),
                "-m".to_string(),
                "venv".to_string(),
                ".venv".to_string(),
            ]
        );
        assert_eq!(command.cwd.as_deref(), Some("/vercel/sandbox/app"));
        assert_eq!(command.timeout_ms, None);
    }

    #[tokio::test]
    async fn sdk_facade_rejects_invalid_command_timeout() {
        let app = api_router(DaemonState::new(InMemorySandboxProvider::new()));
        let sandbox_name = create_sdk_sandbox(&app).await;

        for invalid in [0, guest_sandbox_core::MAX_SANDBOX_TIMEOUT_MS + 1] {
            let response = app
                .clone()
                .oneshot(request(
                    "POST",
                    &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
                    Some(json!({
                        "command": "echo",
                        "args": ["hi"],
                        "wait": true,
                        "timeout": invalid
                    })),
                ))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn sdk_facade_waited_command_timeout_signals_term_then_kill_and_returns_124() {
        let provider = TimeoutSignalProvider::new(9);
        let signals = provider.signals();
        let app = api_router(DaemonState::new(provider));
        let sandbox_name = create_sdk_sandbox(&app).await;

        let response = app
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
                Some(json!({
                    "command": "sleep",
                    "args": ["30"],
                    "wait": true,
                    "logs": true,
                    "timeout": 40
                })),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let lines = response_text(response)
            .await
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(lines.last().unwrap()["command"]["exitCode"], json!(124));
        assert_eq!(*signals.lock().unwrap(), vec![15, 9]);
    }

    #[tokio::test]
    async fn sdk_facade_waited_command_sigterm_handler_exiting_zero_reports_124() {
        let provider = TimeoutSignalProvider::new(15).with_exit_code(0);
        let signals = provider.signals();
        let app = api_router(DaemonState::new(provider));
        let sandbox_name = create_sdk_sandbox(&app).await;

        let response = app
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
                Some(json!({
                    "command": "sh",
                    "args": ["-c", "trap 'exit 0' TERM; sleep 30"],
                    "wait": true,
                    "logs": true,
                    "timeout": 40
                })),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let lines = response_text(response)
            .await
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(lines.last().unwrap()["command"]["exitCode"], json!(124));
        assert_eq!(*signals.lock().unwrap(), vec![15]);
    }

    #[tokio::test]
    async fn sdk_facade_waited_command_timeout_does_not_double_wait_after_slow_sigterm() {
        let provider = TimeoutSignalProvider::new(9).with_signal_delay(Duration::from_millis(520));
        let signals = provider.signals();
        let app = api_router(DaemonState::new(provider));
        let sandbox_name = create_sdk_sandbox(&app).await;

        let started = tokio::time::Instant::now();
        let response = app
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
                Some(json!({
                    "command": "sleep",
                    "args": ["30"],
                    "wait": true,
                    "timeout": 40
                })),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            started.elapsed() < Duration::from_millis(900),
            "timeout escalated too slowly after SIGTERM already spent the grace window: {:?}",
            started.elapsed()
        );
        let lines = response_text(response)
            .await
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(lines.last().unwrap()["command"]["exitCode"], json!(124));
        assert_eq!(*signals.lock().unwrap(), vec![15, 9]);
    }

    #[tokio::test]
    async fn sdk_facade_detached_command_timeout_reports_124_on_readback() {
        let provider = TimeoutSignalProvider::new(15);
        let signals = provider.signals();
        let app = api_router(DaemonState::new(provider));
        let sandbox_name = create_sdk_sandbox(&app).await;

        let response = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
                Some(json!({
                    "command": "sleep",
                    "args": ["30"],
                    "wait": false,
                    "timeout": 40
                })),
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);
        let command_id = json_body::<Value>(response).await["command"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(*signals.lock().unwrap(), vec![15]);

        let readback = app
            .oneshot(request(
                "GET",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd/{command_id}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(readback.status(), StatusCode::OK);
        assert_eq!(
            json_body::<Value>(readback).await["command"]["exitCode"],
            json!(124)
        );
    }

    #[tokio::test]
    async fn sdk_facade_cancelled_waited_request_still_enforces_timeout() {
        let provider = TimeoutSignalProvider::new(15);
        let signals = provider.signals();
        let created_commands = provider.created_commands();
        let created_notify = provider.created_notify();
        let app = api_router(DaemonState::new(provider));
        let sandbox_name = create_sdk_sandbox(&app).await;

        // Drive the request until create_command completes, then drop the HTTP
        // future to simulate a client disconnect before the timeout expires.
        {
            let request_future = app.clone().oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd"),
                Some(json!({
                    "command": "sleep",
                    "args": ["30"],
                    "wait": true,
                    "timeout": 60
                })),
            ));
            tokio::pin!(request_future);

            tokio::select! {
                _ = &mut request_future => panic!("waited command should not finish before cancellation"),
                () = created_notify.notified() => {}
            }
        }

        let command_id = *created_commands
            .lock()
            .unwrap()
            .first()
            .expect("command created before cancellation");

        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(*signals.lock().unwrap(), vec![15]);

        let readback = app
            .oneshot(request(
                "GET",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/cmd/{command_id}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(readback.status(), StatusCode::OK);
        assert_eq!(
            json_body::<Value>(readback).await["command"]["exitCode"],
            json!(124)
        );
    }

    #[tokio::test]
    async fn sdk_facade_concurrent_timeouts_do_not_delay_other_sandboxes() {
        let provider = TimeoutSignalProvider::new(15);
        let app = api_router(DaemonState::new(provider));
        let sandbox_a = create_sdk_sandbox(&app).await;
        let sandbox_b = create_sdk_sandbox(&app).await;

        // Sandbox A ignores SIGTERM and must wait out the 500ms grace period before SIGKILL.
        let slow_response = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_a}/cmd"),
                Some(json!({
                    "command": "ignore-term",
                    "args": [],
                    "wait": false,
                    "timeout": 20
                })),
            ))
            .await
            .unwrap();
        assert_eq!(slow_response.status(), StatusCode::CREATED);
        let slow_command_id = json_body::<Value>(slow_response).await["command"]["id"]
            .as_str()
            .unwrap()
            .to_string();

        // Sandbox B terminates promptly on SIGTERM and must not be delayed by Sandbox A's 500ms grace window.
        let started = tokio::time::Instant::now();
        let fast_response = app
            .clone()
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_b}/cmd"),
                Some(json!({
                    "command": "sleep",
                    "args": ["30"],
                    "wait": true,
                    "timeout": 40
                })),
            ))
            .await
            .unwrap();
        let elapsed = started.elapsed();

        assert_eq!(fast_response.status(), StatusCode::OK);
        assert!(
            elapsed < Duration::from_millis(300),
            "unrelated sandbox timeout was delayed by another sandbox's SIGTERM grace window: {elapsed:?}"
        );
        let lines = response_text(fast_response)
            .await
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(lines.last().unwrap()["command"]["exitCode"], json!(124));

        // Verify Sandbox A's command still escalates to SIGKILL and reports 124.
        tokio::time::sleep(Duration::from_millis(650)).await;
        let slow_readback = app
            .oneshot(request(
                "GET",
                &format!("/v2/sandboxes/sessions/{sandbox_a}/cmd/{slow_command_id}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(slow_readback.status(), StatusCode::OK);
        assert_eq!(
            json_body::<Value>(slow_readback).await["command"]["exitCode"],
            json!(124)
        );
    }

    #[tokio::test]
    async fn sdk_facade_decodes_gzip_tar_file_writes() {
        let provider = RecordingWriteProvider::new();
        let writes = provider.writes();
        let app = api_router(DaemonState::new(provider));
        let sandbox_name = create_sdk_sandbox(&app).await;
        let body = sdk_file_write_archive(&[
            (
                "app/page.tsx",
                "export default function Page() {}",
                Some(0o644),
            ),
            ("nested/file.txt", "hello", None),
        ]);

        let response = app
            .clone()
            .oneshot(raw_request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/fs/write"),
                "application/gzip",
                body,
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(json_body::<Value>(response).await, json!({}));
        let writes = writes.lock().unwrap();
        assert_eq!(writes.len(), 1);
        assert_eq!(writes[0].files.len(), 2);
        assert_eq!(writes[0].files[0].path, "/app/page.tsx");
        assert_eq!(writes[0].files[0].mode, Some(0o644));
        assert_eq!(
            BASE64_STANDARD
                .decode(&writes[0].files[0].contents_base64)
                .unwrap(),
            b"export default function Page() {}"
        );
        assert_eq!(writes[0].files[1].path, "/nested/file.txt");
        assert_eq!(
            BASE64_STANDARD
                .decode(&writes[0].files[1].contents_base64)
                .unwrap(),
            b"hello"
        );
    }

    #[tokio::test]
    async fn sdk_facade_rejects_backslash_parent_segments_in_file_writes() {
        let app = test_router();
        let sandbox_name = create_sdk_sandbox(&app).await;
        let body = sdk_file_write_raw_archive(&[("..\\evil.txt", "nope", None)]);

        let response = app
            .clone()
            .oneshot(raw_request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/fs/write"),
                "application/gzip",
                body,
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = json_body::<Value>(response).await;
        assert_eq!(body["code"], json!("invalid_request"));
        assert_eq!(
            body["message"],
            json!("invalid request: file write path may not contain parent directory segments: ../evil.txt")
        );
    }

    #[tokio::test]
    async fn sdk_facade_rejects_oversized_uncompressed_file_writes() {
        let app = test_router();
        let sandbox_name = create_sdk_sandbox(&app).await;
        let body = sdk_file_write_archive_with_repeated_file(
            "large.bin",
            SDK_FILE_WRITE_UNCOMPRESSED_LIMIT_BYTES + 1,
        );

        let response = app
            .clone()
            .oneshot(raw_request(
                "POST",
                &format!("/v2/sandboxes/sessions/{sandbox_name}/fs/write"),
                "application/gzip",
                body,
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = json_body::<Value>(response).await;
        assert_eq!(body["code"], json!("invalid_request"));
        assert_eq!(
            body["message"],
            json!(format!(
                "invalid request: file write archive exceeds uncompressed size limit of {SDK_FILE_WRITE_UNCOMPRESSED_LIMIT_BYTES} bytes"
            ))
        );
    }

    #[tokio::test]
    async fn concurrent_resumes_call_provider_resume_once() {
        let gate = RaceGate::new();
        let provider = GatedResumeProvider::new(gate.clone());
        let state = DaemonState::new(provider.clone());
        let sandbox = state
            .create_sandbox(CreateSandboxRequest {
                persistent: true,
                ..CreateSandboxRequest::default()
            })
            .await
            .unwrap();
        state.stop_sandbox(sandbox.id).await.unwrap();

        let first = tokio::spawn({
            let state = state.clone();
            async move { state.resume_sandbox(sandbox.id).await }
        });
        gate.wait_started().await;
        let second = tokio::spawn({
            let state = state.clone();
            async move { state.resume_sandbox(sandbox.id).await }
        });
        tokio::time::sleep(Duration::from_millis(50)).await;
        gate.open();

        let (first, first_resumed) = first.await.unwrap().unwrap();
        let (second, second_resumed) = second.await.unwrap().unwrap();
        assert_eq!(first.status, SandboxStatus::Running);
        assert_eq!(second.status, SandboxStatus::Running);
        assert_eq!(usize::from(first_resumed) + usize::from(second_resumed), 1);
        assert_eq!(provider.resume_calls(), 1);
    }

    #[tokio::test]
    async fn daemon_maps_provider_errors_to_http_status_codes() {
        let app = test_router();
        let missing_sandbox = SandboxId::new();

        let response = app
            .clone()
            .oneshot(request(
                "GET",
                &format!("/v2/sandboxes/{missing_sandbox}"),
                None,
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(
            json_body::<Value>(response).await["code"],
            json!("sandbox_not_found")
        );

        let (sandbox_name, session_id) = create_sdk_sandbox_ids(&app).await;

        let response = app
            .clone()
            .oneshot(request(
                "PATCH",
                &format!("/v2/sandboxes/{sandbox_name}"),
                Some(json!({ "timeout": 0 })),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            json_body::<Value>(response).await["code"],
            json!("invalid_request")
        );

        let response = app
            .oneshot(request(
                "POST",
                &format!("/v2/sandboxes/sessions/{session_id}/network-policy"),
                Some(json!({ "mode": "deny-all" })),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED);
        assert_eq!(
            json_body::<Value>(response).await["code"],
            json!("unsupported")
        );

        let cases = [
            (
                SandboxError::FileTooLarge {
                    path: "/big".to_string(),
                    max_bytes: 1,
                },
                StatusCode::PAYLOAD_TOO_LARGE,
                "file_too_large",
            ),
            (
                SandboxError::conflict("busy"),
                StatusCode::CONFLICT,
                "conflict",
            ),
            (
                SandboxError::timeout("deadline"),
                StatusCode::GATEWAY_TIMEOUT,
                "timeout",
            ),
            (
                SandboxError::provider("internal secret detail"),
                StatusCode::INTERNAL_SERVER_ERROR,
                "provider",
            ),
        ];
        for (error, expected_status, expected_code) in cases {
            let response = DaemonError::from(error).into_response();
            assert_eq!(response.status(), expected_status);
            let body = json_body::<Value>(response).await;
            assert_eq!(body["code"], json!(expected_code));
            assert!(!body["message"].as_str().unwrap().contains("secret"));
        }
    }

    fn sdk_file_write_raw_archive(files: &[(&str, &str, Option<u32>)]) -> Vec<u8> {
        let mut archive = Vec::new();
        {
            let encoder =
                flate2::write::GzEncoder::new(&mut archive, flate2::Compression::default());
            let mut builder = tar::Builder::new(encoder);
            for (path, contents, mode) in files {
                let mut header = tar::Header::new_gnu();
                let name_bytes = path.as_bytes();
                let gnu = header.as_gnu_mut().unwrap();
                assert!(
                    name_bytes.len() < gnu.name.len(),
                    "raw tar test path too long: {path}"
                );
                gnu.name[..name_bytes.len()].copy_from_slice(name_bytes);
                header.set_entry_type(tar::EntryType::Regular);
                header.set_size(contents.len() as u64);
                header.set_mode(mode.unwrap_or(0o644));
                header.set_cksum();
                builder.append(&header, contents.as_bytes()).unwrap();
            }
            builder.finish().unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        archive
    }

    fn sdk_file_write_archive(files: &[(&str, &str, Option<u32>)]) -> Vec<u8> {
        let mut archive = Vec::new();
        {
            let encoder =
                flate2::write::GzEncoder::new(&mut archive, flate2::Compression::default());
            let mut builder = tar::Builder::new(encoder);
            for (path, contents, mode) in files {
                let mut header = tar::Header::new_gnu();
                header.set_size(contents.len() as u64);
                if let Some(mode) = mode {
                    header.set_mode(*mode);
                }
                header.set_cksum();
                builder
                    .append_data(&mut header, path, contents.as_bytes())
                    .unwrap();
            }
            builder.finish().unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        archive
    }

    fn sdk_file_write_archive_with_repeated_file(path: &str, size: u64) -> Vec<u8> {
        let mut archive = Vec::new();
        {
            let encoder =
                flate2::write::GzEncoder::new(&mut archive, flate2::Compression::default());
            let mut builder = tar::Builder::new(encoder);
            let mut header = tar::Header::new_gnu();
            header.set_size(size);
            header.set_cksum();
            builder
                .append_data(&mut header, path, std::io::repeat(0).take(size))
                .unwrap();
            builder.finish().unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        archive
    }

    macro_rules! forward_to_inner {
        ($($method:ident($($arg:ident: $ty:ty),*) -> $ret:ty;)*) => {
            $(
                fn $method(&self, $($arg: $ty),*) -> ProviderFuture<'_, $ret> {
                    self.inner.$method($($arg),*)
                }
            )*
        };
    }

    #[derive(Clone)]
    struct RaceGate {
        started: Arc<tokio::sync::Semaphore>,
        release: Arc<tokio::sync::Semaphore>,
    }

    impl RaceGate {
        fn new() -> Self {
            Self {
                started: Arc::new(tokio::sync::Semaphore::new(0)),
                release: Arc::new(tokio::sync::Semaphore::new(0)),
            }
        }

        async fn wait_started(&self) {
            self.started.acquire().await.unwrap().forget();
        }

        async fn pass(&self) {
            self.started.add_permits(1);
            self.release.acquire().await.unwrap().forget();
        }

        fn open(&self) {
            self.release.add_permits(1);
        }
    }

    #[derive(Clone)]
    struct GatedResumeProvider {
        inner: InMemorySandboxProvider,
        resume_calls: Arc<std::sync::atomic::AtomicUsize>,
        gate: RaceGate,
    }

    impl GatedResumeProvider {
        fn new(gate: RaceGate) -> Self {
            Self {
                inner: InMemorySandboxProvider::new(),
                resume_calls: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                gate,
            }
        }

        fn resume_calls(&self) -> usize {
            self.resume_calls.load(Ordering::SeqCst)
        }
    }

    impl SandboxProvider for GatedResumeProvider {
        forward_to_inner! {
            capabilities() -> SandboxCapabilities;
            create_sandbox(request: CreateSandboxRequest) -> SandboxInfo;
            get_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
            resolve_session(session_id: SessionId) -> ResolvedSession;
            delete_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
            stop_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
            create_command(sandbox_id: SandboxId, request: CreateCommandRequest) -> CommandInfo;
            get_command(sandbox_id: SandboxId, command_id: CommandId, wait: CommandWait) -> CommandInfo;
            signal_command(sandbox_id: SandboxId, command_id: CommandId, signal: i32) -> CommandInfo;
            write_files(sandbox_id: SandboxId, request: WriteFilesRequest) -> WriteFilesResponse;
            extend_timeout(sandbox_id: SandboxId, request: ExtendSandboxTimeoutRequest) -> SandboxTimeoutInfo;
            set_network_policy(sandbox_id: SandboxId, request: SetNetworkPolicyRequest) -> ();
            create_snapshot(sandbox_id: SandboxId, request: CreateSnapshotRequest) -> SnapshotInfo;
        }

        fn resume_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
            let this = self.clone();
            Box::pin(async move {
                this.resume_calls.fetch_add(1, Ordering::SeqCst);
                this.gate.pass().await;
                this.inner.resume_sandbox(sandbox_id).await
            })
        }
    }

    #[derive(Clone)]
    struct RecordingWriteProvider {
        inner: InMemorySandboxProvider,
        writes: Arc<Mutex<Vec<WriteFilesRequest>>>,
    }

    impl RecordingWriteProvider {
        fn new() -> Self {
            Self {
                inner: InMemorySandboxProvider::new(),
                writes: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn writes(&self) -> Arc<Mutex<Vec<WriteFilesRequest>>> {
            Arc::clone(&self.writes)
        }
    }

    impl SandboxProvider for RecordingWriteProvider {
        forward_to_inner! {
            capabilities() -> SandboxCapabilities;
            create_sandbox(request: CreateSandboxRequest) -> SandboxInfo;
            get_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
            resolve_session(session_id: SessionId) -> ResolvedSession;
            delete_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
            create_command(sandbox_id: SandboxId, request: CreateCommandRequest) -> CommandInfo;
            get_command(sandbox_id: SandboxId, command_id: CommandId, wait: CommandWait) -> CommandInfo;
            signal_command(sandbox_id: SandboxId, command_id: CommandId, signal: i32) -> CommandInfo;
            extend_timeout(sandbox_id: SandboxId, request: ExtendSandboxTimeoutRequest) -> SandboxTimeoutInfo;
            set_network_policy(sandbox_id: SandboxId, request: SetNetworkPolicyRequest) -> ();
            create_snapshot(sandbox_id: SandboxId, request: CreateSnapshotRequest) -> SnapshotInfo;
        }

        fn write_files(
            &self,
            sandbox_id: SandboxId,
            request: WriteFilesRequest,
        ) -> ProviderFuture<'_, WriteFilesResponse> {
            self.writes.lock().unwrap().push(request.clone());
            self.inner.write_files(sandbox_id, request)
        }
    }

    #[derive(Clone)]
    struct TimeoutSignalProvider {
        inner: InMemorySandboxProvider,
        signals: Arc<Mutex<Vec<i32>>>,
        terminate_on_signal: i32,
        exit_code_override: Option<i32>,
        signal_delay: Duration,
        terminated: Arc<Mutex<std::collections::HashMap<CommandId, i32>>>,
        command_terminate_signals: Arc<Mutex<std::collections::HashMap<CommandId, i32>>>,
        created_commands: Arc<Mutex<Vec<CommandId>>>,
        created_notify: Arc<tokio::sync::Notify>,
    }

    impl TimeoutSignalProvider {
        fn new(terminate_on_signal: i32) -> Self {
            Self {
                inner: InMemorySandboxProvider::new(),
                signals: Arc::new(Mutex::new(Vec::new())),
                terminate_on_signal,
                exit_code_override: None,
                signal_delay: Duration::ZERO,
                terminated: Arc::new(Mutex::new(std::collections::HashMap::new())),
                command_terminate_signals: Arc::new(Mutex::new(std::collections::HashMap::new())),
                created_commands: Arc::new(Mutex::new(Vec::new())),
                created_notify: Arc::new(tokio::sync::Notify::new()),
            }
        }

        fn with_exit_code(mut self, exit_code: i32) -> Self {
            self.exit_code_override = Some(exit_code);
            self
        }

        fn with_signal_delay(mut self, delay: Duration) -> Self {
            self.signal_delay = delay;
            self
        }

        fn signals(&self) -> Arc<Mutex<Vec<i32>>> {
            Arc::clone(&self.signals)
        }

        fn created_commands(&self) -> Arc<Mutex<Vec<CommandId>>> {
            Arc::clone(&self.created_commands)
        }

        fn created_notify(&self) -> Arc<tokio::sync::Notify> {
            Arc::clone(&self.created_notify)
        }
    }

    impl SandboxProvider for TimeoutSignalProvider {
        forward_to_inner! {
            capabilities() -> SandboxCapabilities;
            create_sandbox(request: CreateSandboxRequest) -> SandboxInfo;
            get_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
            resolve_session(session_id: SessionId) -> ResolvedSession;
            delete_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
            write_files(sandbox_id: SandboxId, request: WriteFilesRequest) -> WriteFilesResponse;
            extend_timeout(sandbox_id: SandboxId, request: ExtendSandboxTimeoutRequest) -> SandboxTimeoutInfo;
            set_network_policy(sandbox_id: SandboxId, request: SetNetworkPolicyRequest) -> ();
            create_snapshot(sandbox_id: SandboxId, request: CreateSnapshotRequest) -> SnapshotInfo;
        }

        fn create_command(
            &self,
            sandbox_id: SandboxId,
            request: CreateCommandRequest,
        ) -> ProviderFuture<'_, CommandInfo> {
            let inner = self.inner.clone();
            let command_terminate_signals = Arc::clone(&self.command_terminate_signals);
            let created_commands = Arc::clone(&self.created_commands);
            let created_notify = Arc::clone(&self.created_notify);
            let default_terminate_on_signal = self.terminate_on_signal;
            let ignores_term = request.argv.first().is_some_and(|arg| arg == "ignore-term");
            Box::pin(async move {
                let mut command = inner.create_command(sandbox_id, request).await?;
                command.status = CommandStatus::Running;
                command.finished_at_unix_ms = None;
                command.exit_code = None;
                let terminate_signal = if ignores_term {
                    9
                } else {
                    default_terminate_on_signal
                };
                command_terminate_signals
                    .lock()
                    .unwrap()
                    .insert(command.id, terminate_signal);
                created_commands.lock().unwrap().push(command.id);
                created_notify.notify_waiters();
                Ok(command)
            })
        }

        fn get_command(
            &self,
            sandbox_id: SandboxId,
            command_id: CommandId,
            wait: CommandWait,
        ) -> ProviderFuture<'_, CommandInfo> {
            let inner = self.inner.clone();
            let terminated = Arc::clone(&self.terminated);
            Box::pin(async move {
                let mut command = inner.get_command(sandbox_id, command_id, wait).await?;
                let exit_code = terminated.lock().unwrap().get(&command_id).copied();
                if let Some(exit_code) = exit_code {
                    command.status = CommandStatus::Exited;
                    command.finished_at_unix_ms = command
                        .finished_at_unix_ms
                        .or(command.started_at_unix_ms)
                        .or(Some(0));
                    command.exit_code = Some(exit_code);
                } else {
                    if wait.wait {
                        let delay = wait
                            .timeout_ms
                            .map_or(Duration::from_millis(20), Duration::from_millis)
                            .min(Duration::from_millis(20));
                        tokio::time::sleep(delay).await;
                    }
                    command.status = CommandStatus::Running;
                    command.finished_at_unix_ms = None;
                    command.exit_code = None;
                }
                Ok(command)
            })
        }

        fn signal_command(
            &self,
            sandbox_id: SandboxId,
            command_id: CommandId,
            signal: i32,
        ) -> ProviderFuture<'_, CommandInfo> {
            let inner = self.inner.clone();
            let signals = Arc::clone(&self.signals);
            let terminated = Arc::clone(&self.terminated);
            let terminate_on_signal = self
                .command_terminate_signals
                .lock()
                .unwrap()
                .get(&command_id)
                .copied()
                .unwrap_or(self.terminate_on_signal);
            let exit_code_override = self.exit_code_override;
            let signal_delay = self.signal_delay;
            Box::pin(async move {
                signals.lock().unwrap().push(signal);
                if signal != terminate_on_signal && !signal_delay.is_zero() {
                    tokio::time::sleep(signal_delay).await;
                }
                let mut command = inner
                    .get_command(sandbox_id, command_id, CommandWait::default())
                    .await?;
                if signal == terminate_on_signal {
                    let exit_code = exit_code_override.unwrap_or(128 + signal);
                    terminated.lock().unwrap().insert(command_id, exit_code);
                    command.status = CommandStatus::Exited;
                    command.finished_at_unix_ms = command
                        .finished_at_unix_ms
                        .or(command.started_at_unix_ms)
                        .or(Some(0));
                    command.exit_code = Some(exit_code);
                } else {
                    command.status = CommandStatus::Running;
                    command.finished_at_unix_ms = None;
                    command.exit_code = None;
                }
                Ok(command)
            })
        }
    }

    struct WaitOnceProvider {
        inner: InMemorySandboxProvider,
        wait_calls: Arc<Mutex<usize>>,
    }

    impl WaitOnceProvider {
        fn new() -> Self {
            Self {
                inner: InMemorySandboxProvider::new(),
                wait_calls: Arc::new(Mutex::new(0)),
            }
        }

        fn wait_calls(&self) -> Arc<Mutex<usize>> {
            Arc::clone(&self.wait_calls)
        }
    }

    impl SandboxProvider for WaitOnceProvider {
        forward_to_inner! {
            capabilities() -> SandboxCapabilities;
            create_sandbox(request: CreateSandboxRequest) -> SandboxInfo;
            get_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
            resolve_session(session_id: SessionId) -> ResolvedSession;
            delete_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
            signal_command(sandbox_id: SandboxId, command_id: CommandId, signal: i32) -> CommandInfo;
            write_files(sandbox_id: SandboxId, request: WriteFilesRequest) -> WriteFilesResponse;
            extend_timeout(sandbox_id: SandboxId, request: ExtendSandboxTimeoutRequest) -> SandboxTimeoutInfo;
            set_network_policy(sandbox_id: SandboxId, request: SetNetworkPolicyRequest) -> ();
            create_snapshot(sandbox_id: SandboxId, request: CreateSnapshotRequest) -> SnapshotInfo;
        }

        fn create_command(
            &self,
            sandbox_id: SandboxId,
            request: CreateCommandRequest,
        ) -> ProviderFuture<'_, CommandInfo> {
            let inner = self.inner.clone();
            Box::pin(async move {
                let detached = request.detached;
                let mut command = inner.create_command(sandbox_id, request).await?;
                if !detached {
                    command.status = CommandStatus::Running;
                    command.finished_at_unix_ms = None;
                    command.exit_code = None;
                }
                Ok(command)
            })
        }

        fn get_command(
            &self,
            sandbox_id: SandboxId,
            command_id: CommandId,
            wait: CommandWait,
        ) -> ProviderFuture<'_, CommandInfo> {
            let inner = self.inner.clone();
            let wait_calls = Arc::clone(&self.wait_calls);
            Box::pin(async move {
                let wait_call = if wait.wait {
                    let mut calls = wait_calls.lock().unwrap();
                    *calls += 1;
                    *calls
                } else {
                    0
                };
                let mut command = inner.get_command(sandbox_id, command_id, wait).await?;
                if wait_call == 1 {
                    command.status = CommandStatus::Running;
                    command.finished_at_unix_ms = None;
                    command.exit_code = None;
                } else if wait_call > 1 {
                    command.status = CommandStatus::Exited;
                    command.finished_at_unix_ms = command
                        .finished_at_unix_ms
                        .or(command.started_at_unix_ms)
                        .or(Some(0));
                    command.exit_code = Some(0);
                    command.output.stdout_base64 = BASE64_STANDARD.encode("hello\n");
                }
                Ok(command)
            })
        }
    }

    #[derive(Clone)]
    struct ControlledShutdownProvider {
        inner: InMemorySandboxProvider,
        control_create: bool,
        control_sandbox_read: bool,
        create_started: Arc<tokio::sync::Semaphore>,
        release_create: Arc<tokio::sync::Semaphore>,
        read_started: Arc<tokio::sync::Semaphore>,
        release_read: Arc<tokio::sync::Semaphore>,
        events: Arc<Mutex<Vec<&'static str>>>,
    }

    impl ControlledShutdownProvider {
        fn controlling_create() -> Self {
            Self::new(true, false)
        }

        fn controlling_readback() -> Self {
            Self::new(false, false)
        }

        fn controlling_sdk_response_read() -> Self {
            Self::new(false, true)
        }

        fn new(control_create: bool, control_sandbox_read: bool) -> Self {
            Self {
                inner: InMemorySandboxProvider::new(),
                control_create,
                control_sandbox_read,
                create_started: Arc::new(tokio::sync::Semaphore::new(0)),
                release_create: Arc::new(tokio::sync::Semaphore::new(0)),
                read_started: Arc::new(tokio::sync::Semaphore::new(0)),
                release_read: Arc::new(tokio::sync::Semaphore::new(0)),
                events: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn events(&self) -> Vec<&'static str> {
            self.events.lock().unwrap().clone()
        }
    }

    impl SandboxProvider for ControlledShutdownProvider {
        forward_to_inner! {
            capabilities() -> SandboxCapabilities;
            resolve_session(session_id: SessionId) -> ResolvedSession;
            delete_sandbox(sandbox_id: SandboxId) -> SandboxInfo;
            create_command(sandbox_id: SandboxId, request: CreateCommandRequest) -> CommandInfo;
            signal_command(sandbox_id: SandboxId, command_id: CommandId, signal: i32) -> CommandInfo;
            write_files(sandbox_id: SandboxId, request: WriteFilesRequest) -> WriteFilesResponse;
            extend_timeout(sandbox_id: SandboxId, request: ExtendSandboxTimeoutRequest) -> SandboxTimeoutInfo;
            set_network_policy(sandbox_id: SandboxId, request: SetNetworkPolicyRequest) -> ();
            create_snapshot(sandbox_id: SandboxId, request: CreateSnapshotRequest) -> SnapshotInfo;
        }

        fn create_sandbox(&self, request: CreateSandboxRequest) -> ProviderFuture<'_, SandboxInfo> {
            if !self.control_create {
                return self.inner.create_sandbox(request);
            }
            let inner = self.inner.clone();
            let create_started = Arc::clone(&self.create_started);
            let release_create = Arc::clone(&self.release_create);
            let events = Arc::clone(&self.events);
            Box::pin(async move {
                events.lock().unwrap().push("create-started");
                create_started.add_permits(1);
                let release = release_create.acquire().await.map_err(|_| {
                    SandboxError::provider("controlled sandbox create release closed")
                })?;
                release.forget();
                let result = inner.create_sandbox(request).await;
                events.lock().unwrap().push("create-finished");
                result
            })
        }

        fn get_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
            if !self.control_sandbox_read {
                return self.inner.get_sandbox(sandbox_id);
            }
            let inner = self.inner.clone();
            let read_started = Arc::clone(&self.read_started);
            let release_read = Arc::clone(&self.release_read);
            let events = Arc::clone(&self.events);
            Box::pin(async move {
                events.lock().unwrap().push("response-read-started");
                read_started.add_permits(1);
                let release = release_read.acquire().await.map_err(|_| {
                    SandboxError::provider("controlled SDK response read release closed")
                })?;
                release.forget();
                let result = inner.get_sandbox(sandbox_id).await;
                events.lock().unwrap().push("response-read-finished");
                result
            })
        }

        fn shutdown_sandboxes(&self) -> ProviderFuture<'_, Vec<SandboxInfo>> {
            self.events.lock().unwrap().push("shutdown");
            self.inner.shutdown_sandboxes()
        }

        fn get_command(
            &self,
            sandbox_id: SandboxId,
            command_id: CommandId,
            wait: CommandWait,
        ) -> ProviderFuture<'_, CommandInfo> {
            let inner = self.inner.clone();
            let read_started = Arc::clone(&self.read_started);
            let release_read = Arc::clone(&self.release_read);
            let events = Arc::clone(&self.events);
            Box::pin(async move {
                events.lock().unwrap().push("read-started");
                read_started.add_permits(1);
                let release = release_read.acquire().await.map_err(|_| {
                    SandboxError::provider("controlled command readback release closed")
                })?;
                release.forget();
                let result = inner.get_command(sandbox_id, command_id, wait).await;
                events.lock().unwrap().push("read-finished");
                result
            })
        }
    }

    #[cfg(unix)]
    #[test]
    fn prepare_instance_dir_enforces_owner_and_private_permissions() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("instance");
        prepare_instance_dir(&dir).unwrap();
        fs::write(dir.join("owner.lock"), b"").unwrap();
        // Re-opening a private (0700) directory owned by the current user succeeds.
        prepare_instance_dir(&dir).unwrap();

        // Any group/other permission bits must be rejected.
        for mode in [0o755, 0o720, 0o777] {
            fs::set_permissions(&dir, fs::Permissions::from_mode(mode)).unwrap();
            let error = prepare_instance_dir(&dir).unwrap_err().to_string();
            assert!(
                error.contains("not be accessible to group or other users"),
                "mode {mode:o} should be rejected, got: {error}"
            );
        }

        // Restoring 0700 passes, while a mismatched UID is rejected.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
        let metadata = fs::symlink_metadata(&dir).unwrap();
        let current_uid = rustix::process::geteuid().as_raw();
        validate_instance_dir_ownership_and_mode(&metadata, current_uid).unwrap();
        let error =
            validate_instance_dir_ownership_and_mode(&metadata, current_uid.wrapping_add(1))
                .unwrap_err()
                .to_string();
        assert!(error.contains("owned by the current user"), "{error}");
    }

    #[tokio::test]
    async fn local_shutdown_endpoint_requires_auth_and_triggers_graceful_shutdown() {
        use axum::body::Body;
        use tower::ServiceExt as _;

        let state = DaemonState::new(guest_sandbox_core::InMemorySandboxProvider::default());
        let app = router(state.clone(), "secret-token".to_string());

        // Missing auth -> 401 Unauthorized, shutdown token not cancelled.
        let unauth_req = Request::builder()
            .method("POST")
            .uri("/v1/local/shutdown")
            .body(Body::empty())
            .unwrap();
        let unauth_resp = app.clone().oneshot(unauth_req).await.unwrap();
        assert_eq!(unauth_resp.status(), StatusCode::UNAUTHORIZED);
        assert!(!state.shutdown_token.is_cancelled());

        // Authenticated -> 202 Accepted, shutdown token cancelled.
        let auth_req = Request::builder()
            .method("POST")
            .uri("/v1/local/shutdown")
            .header(header::AUTHORIZATION, "Bearer secret-token")
            .body(Body::empty())
            .unwrap();
        let auth_resp = app.oneshot(auth_req).await.unwrap();
        assert_eq!(auth_resp.status(), StatusCode::ACCEPTED);
        assert!(state.shutdown_token.is_cancelled());
    }

    #[tokio::test]
    async fn bounded_http_server_drops_idle_partial_header_connections_and_reclaims_slots() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let state = DaemonState::new(guest_sandbox_core::InMemorySandboxProvider::default());
        let app = router(state, "tok".to_string());
        let (tx, rx) = watch::channel(false);
        let server = tokio::spawn(serve_bounded_http_with_limits(
            listener,
            app,
            rx,
            4,
            Duration::from_millis(120),
        ));

        // Open 4 unauthenticated connections: a zero-byte idle socket, an incomplete
        // HTTP/1.1 header, a partial HTTP/2 preface without CRLF (`PRI * HTTP/`), and
        // an HTTP/2 preface line (`PRI * HTTP/2.0\r\n`).
        let mut idle1 = TcpStream::connect(addr).await.unwrap();
        let mut idle2 = TcpStream::connect(addr).await.unwrap();
        idle2.write_all(b"GET /health HTTP/1.1\r\n").await.unwrap();
        let mut idle3 = TcpStream::connect(addr).await.unwrap();
        idle3.write_all(b"PRI * HTTP/").await.unwrap();
        let mut idle4 = TcpStream::connect(addr).await.unwrap();
        idle4.write_all(b"PRI * HTTP/2.0\r\n").await.unwrap();

        // All 4 connections must reach EOF promptly (either via header_read_timeout or
        // immediate HTTP/1 error response + close) and release their connection slots.
        for (label, conn) in [
            ("zero-byte idle", &mut idle1),
            ("incomplete http1 header", &mut idle2),
            ("partial h2 preface", &mut idle3),
            ("h2 preface line", &mut idle4),
        ] {
            let mut resp = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), conn.read_to_end(&mut resp))
                .await
                .unwrap_or_else(|_| panic!("{label} connection must close promptly"))
                .unwrap();
        }

        // Subsequent authenticated request succeeds cleanly on reclaimed slot.
        let mut ok_conn = TcpStream::connect(addr).await.unwrap();
        ok_conn
            .write_all(b"GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer tok\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), ok_conn.read_to_end(&mut resp))
            .await
            .expect("health request must succeed")
            .unwrap();
        let resp_text = String::from_utf8_lossy(&resp);
        assert!(resp_text.starts_with("HTTP/1.1 200"), "{resp_text}");

        let _ = tx.send(true);
        server.await.unwrap().unwrap();
    }
}
