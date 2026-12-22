//! Provider trait and in-memory implementation.

use crate::{
    effective_snapshot_expiration, excess_snapshot_ids, list_sandboxes_page, list_snapshots_page,
    normalize_sandbox_identity, resolve_sandbox_reference, snapshot_expires_at,
    snapshot_is_expired, validate_default_env, validate_file_path, validate_host_mount_specs,
    validate_service_registration_specs, CommandId, CommandInfo, CommandOutput, CommandStatus,
    CommandWait, CreateCommandRequest, CreateSandboxRequest, CreateSandboxRouteRequest,
    CreateSnapshotRequest, ExtendSandboxTimeoutRequest, FileWrite, ForkSandboxRequest,
    GuestSandboxNetworkDiagnostics, HostMountSpec, KeepLastSnapshots, KeepLastSnapshotsUpdate,
    ListSandboxesRequest, ListSandboxesResponse, ListSnapshotsRequest, ListSnapshotsResponse,
    NetworkPolicy, NetworkPolicyMode, PersistenceMode, ReadFileRequest, ReadFileResponse,
    RedactedNetworkPolicy, RedactedNetworkPolicyMode, SandboxArchitecture, SandboxCapabilities,
    SandboxError, SandboxFeature, SandboxId, SandboxInfo, SandboxResult, SandboxRoute,
    SandboxRouteProtocol, SandboxServiceBinding, SandboxStatus, SandboxTimeoutInfo,
    SetNetworkPolicyRequest, SetSandboxServicesRequest, SnapshotId, SnapshotInfo, SnapshotStatus,
    StartPtyRequest, UpdateSandboxRequest, WriteFilesRequest, WriteFilesResponse,
    MAX_FILE_READ_BYTES, MAX_SANDBOX_TIMEOUT_MS, SANDBOX_SERVICE_GUEST_PORT,
};
use guest_sandbox_scb::{
    CertAuthority, DialPolicy, ErrorCode, GrantStore, IpCidr, PolicyAwareDialer, ScbError,
    ScbProxy, UpstreamDialer,
};
use rustls::RootCertStore;
use std::{
    collections::{BTreeMap, BTreeSet},
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{SystemTime, UNIX_EPOCH},
};

/// Future returned by sandbox provider operations.
pub type ProviderFuture<'a, T> = Pin<Box<dyn Future<Output = SandboxResult<T>> + Send + 'a>>;

/// Async bidirectional byte stream speaking 4-byte length-prefixed binary
/// [`guest_sandbox_protocol::PtyFrame`]s between the daemon and a live PTY session.
pub trait PtyIo: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}

impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> PtyIo for T {}

/// Upgraded interactive PTY session stream returned by [`SandboxProvider::open_pty_stream`].
///
/// Holds an optional admission guard (such as a proxy-pipe permit) for the lifetime
/// of the PTY session so dropping the stream releases host resources automatically.
pub struct PtySessionStream {
    stream: Box<dyn PtyIo>,
    _guard: Option<Box<dyn std::any::Any + Send + Sync>>,
}

impl PtySessionStream {
    /// Wrap a raw async read/write stream without an extra guard.
    #[must_use]
    pub fn new<S>(stream: S) -> Self
    where
        S: PtyIo + 'static,
    {
        Self {
            stream: Box::new(stream),
            _guard: None,
        }
    }

    /// Wrap an async read/write stream together with an opaque RAII guard held
    /// until the stream is dropped.
    #[must_use]
    pub fn with_guard<S, G>(stream: S, guard: G) -> Self
    where
        S: PtyIo + 'static,
        G: std::any::Any + Send + Sync + 'static,
    {
        Self {
            stream: Box::new(stream),
            _guard: Some(Box::new(guard)),
        }
    }
}

impl tokio::io::AsyncRead for PtySessionStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut *self.stream).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PtySessionStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        Pin::new(&mut *self.stream).poll_write(cx, buf)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut *self.stream).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        Pin::new(&mut *self.stream).poll_shutdown(cx)
    }
}

/// Optional test hook invoked by [`InMemorySandboxProvider::open_pty_stream`].
pub type InMemoryPtyHandler =
    Arc<dyn Fn(SandboxId, StartPtyRequest) -> SandboxResult<PtySessionStream> + Send + Sync>;

const MAX_FILES_PER_WRITE: usize = 4096;

/// Delegate all [`SandboxProvider`] trait methods on `$ty` to `self.$field`.
#[macro_export]
macro_rules! delegate_sandbox_provider {
    ($ty:ty => $field:ident) => {
        impl $crate::SandboxProvider for $ty {
            fn capabilities(&self) -> $crate::ProviderFuture<'_, $crate::SandboxCapabilities> {
                self.$field.capabilities()
            }

            fn network_diagnostics(
                &self,
            ) -> $crate::ProviderFuture<'_, Option<$crate::GuestSandboxNetworkDiagnostics>> {
                self.$field.network_diagnostics()
            }

            fn create_sandbox(
                &self,
                request: $crate::CreateSandboxRequest,
            ) -> $crate::ProviderFuture<'_, $crate::SandboxInfo> {
                self.$field.create_sandbox(request)
            }

            fn fork_sandbox(
                &self,
                source_id: $crate::SandboxId,
                request: $crate::ForkSandboxRequest,
            ) -> $crate::ProviderFuture<'_, $crate::SandboxInfo> {
                self.$field.fork_sandbox(source_id, request)
            }

            fn get_sandbox(
                &self,
                sandbox_id: $crate::SandboxId,
            ) -> $crate::ProviderFuture<'_, $crate::SandboxInfo> {
                self.$field.get_sandbox(sandbox_id)
            }

            fn delete_sandbox(
                &self,
                sandbox_id: $crate::SandboxId,
            ) -> $crate::ProviderFuture<'_, $crate::SandboxInfo> {
                self.$field.delete_sandbox(sandbox_id)
            }

            fn create_command(
                &self,
                sandbox_id: $crate::SandboxId,
                request: $crate::CreateCommandRequest,
            ) -> $crate::ProviderFuture<'_, $crate::CommandInfo> {
                self.$field.create_command(sandbox_id, request)
            }

            fn get_command(
                &self,
                sandbox_id: $crate::SandboxId,
                command_id: $crate::CommandId,
                wait: $crate::CommandWait,
            ) -> $crate::ProviderFuture<'_, $crate::CommandInfo> {
                self.$field.get_command(sandbox_id, command_id, wait)
            }

            fn signal_command(
                &self,
                sandbox_id: $crate::SandboxId,
                command_id: $crate::CommandId,
                signal: i32,
            ) -> $crate::ProviderFuture<'_, $crate::CommandInfo> {
                self.$field.signal_command(sandbox_id, command_id, signal)
            }

            fn write_files(
                &self,
                sandbox_id: $crate::SandboxId,
                request: $crate::WriteFilesRequest,
            ) -> $crate::ProviderFuture<'_, $crate::WriteFilesResponse> {
                self.$field.write_files(sandbox_id, request)
            }

            fn read_file(
                &self,
                sandbox_id: $crate::SandboxId,
                request: $crate::ReadFileRequest,
            ) -> $crate::ProviderFuture<'_, $crate::ReadFileResponse> {
                self.$field.read_file(sandbox_id, request)
            }

            fn update_sandbox(
                &self,
                sandbox_id: $crate::SandboxId,
                request: $crate::UpdateSandboxRequest,
            ) -> $crate::ProviderFuture<'_, $crate::SandboxInfo> {
                self.$field.update_sandbox(sandbox_id, request)
            }

            fn extend_timeout(
                &self,
                sandbox_id: $crate::SandboxId,
                request: $crate::ExtendSandboxTimeoutRequest,
            ) -> $crate::ProviderFuture<'_, $crate::SandboxTimeoutInfo> {
                self.$field.extend_timeout(sandbox_id, request)
            }

            fn set_network_policy(
                &self,
                sandbox_id: $crate::SandboxId,
                request: $crate::SetNetworkPolicyRequest,
            ) -> $crate::ProviderFuture<'_, ()> {
                self.$field.set_network_policy(sandbox_id, request)
            }

            fn set_sandbox_services(
                &self,
                sandbox_id: $crate::SandboxId,
                request: $crate::SetSandboxServicesRequest,
            ) -> $crate::ProviderFuture<'_, Vec<$crate::SandboxServiceBinding>> {
                self.$field.set_sandbox_services(sandbox_id, request)
            }

            fn get_sandbox_services(
                &self,
                sandbox_id: $crate::SandboxId,
            ) -> $crate::ProviderFuture<'_, Vec<$crate::SandboxServiceBinding>> {
                self.$field.get_sandbox_services(sandbox_id)
            }

            fn embedded_scb_proxy(
                &self,
                sandbox_id: $crate::SandboxId,
            ) -> $crate::ProviderFuture<'_, Option<$crate::ScbProxy>> {
                self.$field.embedded_scb_proxy(sandbox_id)
            }

            fn embedded_scb_session(
                &self,
                sandbox_id: $crate::SandboxId,
            ) -> $crate::ProviderFuture<'_, Option<$crate::EmbeddedScbSession>> {
                self.$field.embedded_scb_session(sandbox_id)
            }

            fn create_snapshot(
                &self,
                sandbox_id: $crate::SandboxId,
                request: $crate::CreateSnapshotRequest,
            ) -> $crate::ProviderFuture<'_, $crate::SnapshotInfo> {
                self.$field.create_snapshot(sandbox_id, request)
            }

            fn resolve_sandbox_id(
                &self,
                name_or_id: &str,
            ) -> $crate::ProviderFuture<'_, $crate::SandboxId> {
                self.$field.resolve_sandbox_id(name_or_id)
            }

            fn resolve_session(
                &self,
                session_id: $crate::SessionId,
            ) -> $crate::ProviderFuture<'_, $crate::ResolvedSession> {
                self.$field.resolve_session(session_id)
            }

            fn list_sandboxes(
                &self,
                request: $crate::ListSandboxesRequest,
            ) -> $crate::ProviderFuture<'_, $crate::ListSandboxesResponse> {
                self.$field.list_sandboxes(request)
            }

            fn stop_sandbox(
                &self,
                sandbox_id: $crate::SandboxId,
            ) -> $crate::ProviderFuture<'_, $crate::SandboxInfo> {
                self.$field.stop_sandbox(sandbox_id)
            }

            fn resume_sandbox(
                &self,
                sandbox_id: $crate::SandboxId,
            ) -> $crate::ProviderFuture<'_, $crate::SandboxInfo> {
                self.$field.resume_sandbox(sandbox_id)
            }

            fn get_snapshot(
                &self,
                snapshot_id: $crate::SnapshotId,
            ) -> $crate::ProviderFuture<'_, $crate::SnapshotInfo> {
                self.$field.get_snapshot(snapshot_id)
            }

            fn list_snapshots(
                &self,
                request: $crate::ListSnapshotsRequest,
            ) -> $crate::ProviderFuture<'_, $crate::ListSnapshotsResponse> {
                self.$field.list_snapshots(request)
            }

            fn delete_snapshot(
                &self,
                snapshot_id: $crate::SnapshotId,
            ) -> $crate::ProviderFuture<'_, ()> {
                self.$field.delete_snapshot(snapshot_id)
            }

            fn shutdown_sandboxes(&self) -> $crate::ProviderFuture<'_, Vec<$crate::SandboxInfo>> {
                self.$field.shutdown_sandboxes()
            }

            fn check_pty_ready(
                &self,
                sandbox_id: $crate::SandboxId,
            ) -> $crate::ProviderFuture<'_, ()> {
                self.$field.check_pty_ready(sandbox_id)
            }

            fn open_pty_stream(
                &self,
                sandbox_id: $crate::SandboxId,
                request: $crate::StartPtyRequest,
            ) -> $crate::ProviderFuture<'_, $crate::PtySessionStream> {
                self.$field.open_pty_stream(sandbox_id, request)
            }
        }
    };
}

/// Product-neutral sandbox provider boundary.
pub trait SandboxProvider: Send + Sync + 'static {
    /// Return provider capabilities.
    fn capabilities(&self) -> ProviderFuture<'_, SandboxCapabilities>;

    /// Return non-secret host-network diagnostics when the provider exposes
    /// them.
    fn network_diagnostics(&self) -> ProviderFuture<'_, Option<GuestSandboxNetworkDiagnostics>> {
        provider_future(Ok(None))
    }

    /// Create a new sandbox.
    fn create_sandbox(&self, request: CreateSandboxRequest) -> ProviderFuture<'_, SandboxInfo>;

    /// Fork an existing sandbox (`Running` or `Stopped`) into a new independent sandbox.
    fn fork_sandbox(
        &self,
        _source_id: SandboxId,
        _request: ForkSandboxRequest,
    ) -> ProviderFuture<'_, SandboxInfo> {
        provider_future(Err(SandboxError::unsupported("sandbox_fork")))
    }

    /// Get current sandbox information.
    fn get_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo>;

    /// Delete a sandbox.
    fn delete_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo>;

    /// Start a command in a sandbox.
    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
    ) -> ProviderFuture<'_, CommandInfo>;

    /// Get command status and output.
    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
    ) -> ProviderFuture<'_, CommandInfo>;

    /// Signal a command. Providers must reject signals they cannot honor.
    fn signal_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        signal: i32,
    ) -> ProviderFuture<'_, CommandInfo>;

    /// Write files into a sandbox.
    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> ProviderFuture<'_, WriteFilesResponse>;

    /// Read one file from a sandbox.
    fn read_file(
        &self,
        _sandbox_id: SandboxId,
        _request: ReadFileRequest,
    ) -> ProviderFuture<'_, ReadFileResponse> {
        provider_future(Err(SandboxError::unsupported("file_read")))
    }

    /// Apply routes, timeout, and network policy together, or change nothing if any part fails.
    fn update_sandbox(
        &self,
        _sandbox_id: SandboxId,
        _request: UpdateSandboxRequest,
    ) -> ProviderFuture<'_, SandboxInfo> {
        provider_future(Err(SandboxError::unsupported("update_sandbox")))
    }

    /// Extend sandbox timeout.
    fn extend_timeout(
        &self,
        sandbox_id: SandboxId,
        request: ExtendSandboxTimeoutRequest,
    ) -> ProviderFuture<'_, SandboxTimeoutInfo>;

    /// Apply sandbox network policy.
    fn set_network_policy(
        &self,
        sandbox_id: SandboxId,
        request: SetNetworkPolicyRequest,
    ) -> ProviderFuture<'_, ()>;

    /// Atomically replace the registered internal services reachable by a sandbox.
    fn set_sandbox_services(
        &self,
        _sandbox_id: SandboxId,
        _request: SetSandboxServicesRequest,
    ) -> ProviderFuture<'_, Vec<SandboxServiceBinding>> {
        provider_future(Err(SandboxError::unsupported("service_registration")))
    }

    /// Return the currently registered internal services for a sandbox.
    fn get_sandbox_services(
        &self,
        _sandbox_id: SandboxId,
    ) -> ProviderFuture<'_, Vec<SandboxServiceBinding>> {
        provider_future(Err(SandboxError::unsupported("service_registration")))
    }

    /// Return the embedded in-process [`guest_sandbox_scb::ScbProxy`] for `sandbox_id`,
    /// when the provider runs an in-process network stack (`SmoltcpNetworkManager`).
    fn embedded_scb_proxy(
        &self,
        _sandbox_id: SandboxId,
    ) -> ProviderFuture<'_, Option<guest_sandbox_scb::ScbProxy>> {
        provider_future(Ok(None))
    }

    /// Return the embedded in-process [`guest_sandbox_scb::ScbProxy`] paired with its
    /// [`crate::SessionId`] and teardown watcher, when the provider supports embedded SCB.
    fn embedded_scb_session(
        &self,
        _sandbox_id: SandboxId,
    ) -> ProviderFuture<'_, Option<EmbeddedScbSession>> {
        provider_future(Ok(None))
    }

    /// Create a sandbox snapshot.
    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
    ) -> ProviderFuture<'_, SnapshotInfo>;

    /// Resolve a sandbox identifier or live sandbox name to its identifier.
    fn resolve_sandbox_id(&self, _name_or_id: &str) -> ProviderFuture<'_, SandboxId> {
        provider_future(Err(SandboxError::unsupported("resolve_sandbox_id")))
    }

    /// Resolve a [`crate::SessionId`] to either the sandbox's active/current session
    /// or a retired historical session.
    fn resolve_session(
        &self,
        session_id: crate::SessionId,
    ) -> ProviderFuture<'_, crate::ResolvedSession> {
        provider_future(Err(SandboxError::session_not_found(session_id.to_string())))
    }

    /// List sandboxes with filtering, sorting, and cursor pagination.
    fn list_sandboxes(
        &self,
        _request: ListSandboxesRequest,
    ) -> ProviderFuture<'_, ListSandboxesResponse> {
        provider_future(Err(SandboxError::unsupported("list_sandboxes")))
    }

    /// Stop a running sandbox. Persistent sandboxes keep their record; ephemeral ones are removed.
    fn stop_sandbox(&self, _sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        provider_future(Err(SandboxError::unsupported("stop_sandbox")))
    }

    /// Resume a stopped persistent sandbox.
    fn resume_sandbox(&self, _sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        provider_future(Err(SandboxError::unsupported("resume_sandbox")))
    }

    /// Get a snapshot by identifier.
    fn get_snapshot(&self, _snapshot_id: SnapshotId) -> ProviderFuture<'_, SnapshotInfo> {
        provider_future(Err(SandboxError::unsupported("get_snapshot")))
    }

    /// List snapshots by sandbox identifier or sandbox name or UUID.
    fn list_snapshots(
        &self,
        _request: ListSnapshotsRequest,
    ) -> ProviderFuture<'_, ListSnapshotsResponse> {
        provider_future(Err(SandboxError::unsupported("list_snapshots")))
    }

    /// Delete a snapshot.
    fn delete_snapshot(&self, _snapshot_id: SnapshotId) -> ProviderFuture<'_, ()> {
        provider_future(Err(SandboxError::unsupported("delete_snapshot")))
    }

    /// Stop every sandbox and return the stopped records. Ephemeral sandboxes are removed.
    fn shutdown_sandboxes(&self) -> ProviderFuture<'_, Vec<SandboxInfo>> {
        provider_future(Err(SandboxError::unsupported("shutdown_sandboxes")))
    }

    /// Verify that a sandbox is ready to accept an interactive PTY session before
    /// upgrading an HTTP connection to WebSocket.
    ///
    /// Providers that talk to an in-guest agent should check running state and
    /// guest-agent protocol version (`v5+`) here so callers receive a full HTTP
    /// JSON error instead of a 123-byte truncated RFC 6455 WebSocket close reason.
    fn check_pty_ready(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, ()> {
        let _ = sandbox_id;
        provider_future(Ok(()))
    }

    /// Open an interactive PTY session stream inside a running sandbox.
    ///
    /// After returning `Ok(stream)`, the stream speaks 4-byte big-endian
    /// length-prefixed binary [`guest_sandbox_protocol::PtyFrame`]s.
    fn open_pty_stream(
        &self,
        _sandbox_id: SandboxId,
        _request: StartPtyRequest,
    ) -> ProviderFuture<'_, PtySessionStream> {
        provider_future(Err(SandboxError::unsupported("interactive_pty")))
    }
}

/// Embedded in-process SCB proxy bound to a single live [`crate::SessionId`].
#[derive(Clone, Debug)]
pub struct EmbeddedScbSession {
    /// Session identifier that owns this proxy instance.
    pub session_id: crate::SessionId,
    /// In-process SCB egress proxy for this session.
    pub proxy: ScbProxy,
    /// Watch receiver that flips to `true` (or closes) as soon as the session's network stops.
    pub shutdown: tokio::sync::watch::Receiver<bool>,
}

/// In-memory provider for daemon wiring and contract tests.
#[derive(Clone, Default)]
pub struct InMemorySandboxProvider {
    state: Arc<Mutex<InMemoryState>>,
    clock: Option<Arc<dyn crate::runtime::Clock>>,
    scb_ca: Option<Arc<CertAuthority>>,
    scb_upstream_dialer: Option<Arc<dyn UpstreamDialer>>,
    scb_upstream_roots: Option<RootCertStore>,
    pty_handler: Option<InMemoryPtyHandler>,
}

#[derive(Default)]
struct InMemoryState {
    sandboxes: BTreeMap<SandboxId, SandboxRecord>,
    name_index: BTreeMap<String, SandboxId>,
    session_index: BTreeMap<crate::SessionId, SandboxId>,
    snapshots: BTreeMap<SnapshotId, SnapshotInfo>,
    services: BTreeMap<SandboxId, Vec<SandboxServiceBinding>>,
}

struct SandboxRecord {
    info: SandboxInfo,
    retired_sessions: Vec<crate::RetiredSessionInfo>,
    default_env: BTreeMap<String, String>,
    commands: BTreeMap<CommandId, CommandInfo>,
    command_envs: BTreeMap<CommandId, BTreeMap<String, String>>,
    files: BTreeMap<String, FileWrite>,
    #[allow(dead_code)]
    local_mounts: Vec<HostMountSpec>,
    scb_proxy: Option<ScbProxy>,
    scb_dialer: Option<PolicyAwareDialer>,
    scb_shutdown: Option<tokio::sync::watch::Sender<bool>>,
}

impl InMemorySandboxProvider {
    /// Create an empty in-memory provider.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Override the clock used for timestamps and snapshot expiration checks (for tests).
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn crate::runtime::Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    fn current_unix_ms(&self) -> u64 {
        self.clock
            .as_ref()
            .map_or_else(now_unix_ms, |clock| clock.now_unix_ms())
    }

    /// Override the CA used when creating embedded [`ScbProxy`] instances for sandboxes (for tests).
    #[must_use]
    pub fn with_scb_ca(mut self, ca: Arc<CertAuthority>) -> Self {
        self.scb_ca = Some(ca);
        self
    }

    /// Override the upstream dialer used by embedded [`ScbProxy`] instances for sandboxes (for tests).
    #[must_use]
    pub fn with_scb_upstream_dialer(mut self, dialer: Arc<dyn UpstreamDialer>) -> Self {
        self.scb_upstream_dialer = Some(dialer);
        self
    }

    /// Override the upstream TLS trust store used by [`PolicyAwareDialer`] (for tests).
    #[must_use]
    pub fn with_scb_upstream_roots(mut self, roots: RootCertStore) -> Self {
        self.scb_upstream_roots = Some(roots);
        self
    }

    /// Attach an interactive PTY test handler so daemon WebSocket tests can
    /// exercise full interactive PTY sessions without booting a VM.
    #[must_use]
    pub fn with_pty_handler(mut self, handler: InMemoryPtyHandler) -> Self {
        self.pty_handler = Some(handler);
        self
    }

    /// Return the merged environment recorded for a dispatched command in tests.
    #[must_use]
    pub fn recorded_command_env(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
    ) -> Option<BTreeMap<String, String>> {
        self.state
            .lock()
            .ok()?
            .sandboxes
            .get(&sandbox_id)?
            .command_envs
            .get(&command_id)
            .cloned()
    }

    fn build_scb_proxy(
        &self,
        dial_policy: DialPolicy,
    ) -> SandboxResult<(ScbProxy, PolicyAwareDialer)> {
        let roots = self
            .scb_upstream_roots
            .clone()
            .unwrap_or_else(RootCertStore::empty);
        let dialer = PolicyAwareDialer::new(dial_policy, roots).map_err(scb_error_to_sandbox)?;
        let upstream_dialer: Arc<dyn UpstreamDialer> = match &self.scb_upstream_dialer {
            Some(override_dialer) => Arc::clone(override_dialer),
            None => Arc::new(dialer.clone()),
        };
        let ca = match &self.scb_ca {
            Some(ca) => Arc::clone(ca),
            None => Arc::new(CertAuthority::generate().map_err(scb_error_to_sandbox)?),
        };
        Ok((
            ScbProxy::new(GrantStore::new(), ca, upstream_dialer),
            dialer,
        ))
    }

    fn with_state<T>(
        &self,
        operation: impl FnOnce(&mut InMemoryState) -> SandboxResult<T>,
    ) -> SandboxResult<T> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| SandboxError::provider("in-memory provider lock poisoned"))?;
        operation(&mut state)
    }
}

fn validate_in_memory_create_request(
    request: &CreateSandboxRequest,
) -> SandboxResult<Vec<crate::HostMountSpec>> {
    if request.image.is_some() {
        return Err(SandboxError::unsupported("image"));
    }
    if request.persist_processes {
        if !request.local_mounts.is_empty() {
            return Err(SandboxError::unsupported(
                "persistent_processes_with_mounts",
            ));
        }
        return Err(SandboxError::unsupported("persistent_processes"));
    }
    let local_mounts = validate_host_mount_specs(&request.local_mounts)?;
    check_create_network_policy(request.network_policy.as_ref())?;
    validate_default_env(&request.env)?;
    if let Some(rule) = request.keep_last_snapshots {
        rule.validate()?;
    }
    Ok(local_mounts)
}

impl SandboxProvider for InMemorySandboxProvider {
    fn capabilities(&self) -> ProviderFuture<'_, SandboxCapabilities> {
        let mut caps = in_memory_capabilities();
        if self.pty_handler.is_some() {
            caps.features.push(SandboxFeature::InteractivePty);
        }
        provider_future(Ok(caps))
    }

    fn create_sandbox(&self, request: CreateSandboxRequest) -> ProviderFuture<'_, SandboxInfo> {
        let local_mounts = match validate_in_memory_create_request(&request) {
            Ok(mounts) => mounts,
            Err(error) => return provider_future(Err(error)),
        };
        let result = self.with_state(|state| {
            let now = self.current_unix_ms();
            purge_expired_snapshots(&mut state.snapshots, now);
            if let Some(snapshot_id) = request.snapshot_id {
                if !state.snapshots.contains_key(&snapshot_id) {
                    return Err(SandboxError::snapshot_not_found(snapshot_id));
                }
            }
            let (requested_id, name) =
                normalize_sandbox_identity(request.id, request.name.as_deref())?;
            let sandbox_id = requested_id.unwrap_or_default();
            if state.sandboxes.contains_key(&sandbox_id) {
                return Err(SandboxError::conflict(format!(
                    "sandbox already exists: {sandbox_id}"
                )));
            }
            if let Some(name) = name.as_deref() {
                if state.name_index.contains_key(name) {
                    return Err(SandboxError::conflict(format!(
                        "sandbox name already exists: {name}"
                    )));
                }
            }

            let session_id = crate::SessionId::new();
            let mut info = SandboxInfo {
                id: sandbox_id,
                current_session_id: session_id,
                current_session_created_at_unix_ms: now,
                name: name.clone(),
                persistent: request.persistent,
                persist_processes: false,
                labels: request.labels,
                resources: request.resources.unwrap_or_default(),
                status: SandboxStatus::Created,
                status_updated_at_unix_ms: now,
                architecture: request.architecture.unwrap_or(SandboxArchitecture::Arm64),
                image: None,
                default_cwd: None,
                routes: request
                    .routes
                    .into_iter()
                    .map(route_from_create_request)
                    .collect(),
                created_at_unix_ms: now,
                expires_at_unix_ms: request
                    .timeout_ms
                    .map(|timeout| now.saturating_add(timeout)),
                timeout_ms: request.timeout_ms,
                snapshot_expiration_ms: request.snapshot_expiration_ms,
                keep_last_snapshots: request.keep_last_snapshots,
                network_policy: request.network_policy.as_ref().map(NetworkPolicy::redacted),
            };
            let dial_policy = match request.network_policy.as_ref() {
                Some(policy) => network_policy_to_dial_policy(policy)?,
                None => DialPolicy::deny_all(),
            };
            let (scb_proxy, scb_dialer) = self.build_scb_proxy(dial_policy)?;
            let (scb_shutdown, _rx) = tokio::sync::watch::channel(false);
            transition_status(&mut info, SandboxStatus::Starting, now)?;
            transition_status(&mut info, SandboxStatus::Running, now)?;
            if let Some(name) = name {
                state.name_index.insert(name, sandbox_id);
            }
            state.session_index.insert(session_id, sandbox_id);
            state.sandboxes.insert(
                sandbox_id,
                SandboxRecord {
                    info: info.clone(),
                    retired_sessions: Vec::new(),
                    default_env: request.env,
                    commands: BTreeMap::new(),
                    command_envs: BTreeMap::new(),
                    files: BTreeMap::new(),
                    local_mounts,
                    scb_proxy: Some(scb_proxy),
                    scb_dialer: Some(scb_dialer),
                    scb_shutdown: Some(scb_shutdown),
                },
            );
            Ok(info)
        });
        provider_future(result)
    }

    #[allow(clippy::too_many_lines)]
    fn fork_sandbox(
        &self,
        source_id: SandboxId,
        request: ForkSandboxRequest,
    ) -> ProviderFuture<'_, SandboxInfo> {
        if matches!(request.persistence, Some(PersistenceMode::Processes)) {
            return provider_future(Err(SandboxError::unsupported("persistent_processes")));
        }
        if let Err(error) = check_create_network_policy(request.network_policy.as_ref()) {
            return provider_future(Err(error));
        }
        if let Err(error) = validate_default_env(&request.env) {
            return provider_future(Err(error));
        }
        if let Some(rule) = request.keep_last_snapshots {
            if let Err(error) = rule.validate() {
                return provider_future(Err(error));
            }
        }
        let result = self.with_state(|state| {
            let source = state
                .sandboxes
                .get(&source_id)
                .ok_or(SandboxError::SandboxNotFound {
                    sandbox_id: source_id,
                })?;
            if !matches!(
                source.info.status,
                SandboxStatus::Running | SandboxStatus::Stopped
            ) {
                return Err(SandboxError::invalid_request(format!(
                    "cannot fork sandbox {source_id} in status {:?}",
                    source.info.status
                )));
            }
            let (persistent, persist_processes) = match request.persistence {
                Some(mode) => mode.to_flags(),
                None => (source.info.persistent, source.info.persist_processes),
            };
            if persist_processes {
                return Err(SandboxError::unsupported("persistent_processes"));
            }
            let (requested_id, name) =
                normalize_sandbox_identity(request.id, request.name.as_deref())?;
            let fork_id = requested_id.unwrap_or_default();
            if state.sandboxes.contains_key(&fork_id) {
                return Err(SandboxError::conflict(format!(
                    "sandbox already exists: {fork_id}"
                )));
            }
            if let Some(name) = name.as_deref() {
                if state.name_index.contains_key(name) {
                    return Err(SandboxError::conflict(format!(
                        "sandbox name already exists: {name}"
                    )));
                }
            }

            let timeout_ms = request.timeout_ms.or(source.info.timeout_ms);
            let snapshot_expiration_ms = request
                .snapshot_expiration_ms
                .or(source.info.snapshot_expiration_ms);
            let keep_last_snapshots = request
                .keep_last_snapshots
                .or(source.info.keep_last_snapshots);
            let now = self.current_unix_ms();
            let routes = match request.routes {
                Some(routes) => routes.into_iter().map(route_from_create_request).collect(),
                None => source.info.routes.clone(),
            };
            let cloned_files = source.files.clone();
            let mut default_env = source.default_env.clone();
            for (key, value) in request.env {
                default_env.insert(key, value);
            }
            validate_default_env(&default_env)?;
            let effective_policy = request
                .network_policy
                .unwrap_or_else(NetworkPolicy::deny_all);
            let dial_policy = network_policy_to_dial_policy(&effective_policy)?;
            let fork_session_id = crate::SessionId::new();
            let mut info = SandboxInfo {
                id: fork_id,
                current_session_id: fork_session_id,
                current_session_created_at_unix_ms: now,
                name: name.clone(),
                persistent,
                persist_processes: false,
                labels: request.labels.unwrap_or_else(|| source.info.labels.clone()),
                resources: source.info.resources.merge_override(request.resources),
                status: SandboxStatus::Created,
                status_updated_at_unix_ms: now,
                architecture: source.info.architecture,
                image: source.info.image.clone(),
                default_cwd: source.info.default_cwd.clone(),
                routes,
                created_at_unix_ms: now,
                expires_at_unix_ms: timeout_ms.map(|timeout| now.saturating_add(timeout)),
                timeout_ms,
                snapshot_expiration_ms,
                keep_last_snapshots,
                network_policy: Some(effective_policy.redacted()),
            };
            let (scb_proxy, scb_dialer) = self.build_scb_proxy(dial_policy)?;
            let (scb_shutdown, _rx) = tokio::sync::watch::channel(false);
            transition_status(&mut info, SandboxStatus::Starting, now)?;
            transition_status(&mut info, SandboxStatus::Running, now)?;
            if let Some(name) = name {
                state.name_index.insert(name, fork_id);
            }
            state.session_index.insert(fork_session_id, fork_id);
            state.sandboxes.insert(
                fork_id,
                SandboxRecord {
                    info: info.clone(),
                    retired_sessions: Vec::new(),
                    default_env,
                    commands: BTreeMap::new(),
                    command_envs: BTreeMap::new(),
                    files: cloned_files,
                    local_mounts: Vec::new(),
                    scb_proxy: Some(scb_proxy),
                    scb_dialer: Some(scb_dialer),
                    scb_shutdown: Some(scb_shutdown),
                },
            );
            Ok(info)
        });
        provider_future(result)
    }

    fn get_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        let result = self.with_state(|state| {
            state
                .sandboxes
                .get(&sandbox_id)
                .map(|record| record.info.clone())
                .ok_or(SandboxError::SandboxNotFound { sandbox_id })
        });
        provider_future(result)
    }

    fn delete_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        let result = self.with_state(|state| {
            let record = state
                .sandboxes
                .get_mut(&sandbox_id)
                .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
            stop_record(&mut record.info, now_unix_ms())?;
            remove_sandbox(state, sandbox_id).ok_or(SandboxError::SandboxNotFound { sandbox_id })
        });
        provider_future(result)
    }

    fn create_command(
        &self,
        sandbox_id: SandboxId,
        mut request: CreateCommandRequest,
    ) -> ProviderFuture<'_, CommandInfo> {
        let result = self.with_state(|state| {
            let record = state
                .sandboxes
                .get_mut(&sandbox_id)
                .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
            ensure_running(record, sandbox_id)?;
            if request.argv.is_empty() {
                return Err(SandboxError::invalid_request(
                    "command argv must not be empty",
                ));
            }
            for (key, value) in &record.default_env {
                request
                    .env
                    .entry(key.clone())
                    .or_insert_with(|| value.clone());
            }

            let now = now_unix_ms();
            let command_id = CommandId::new();
            let (status, finished_at_unix_ms, exit_code) = if request.detached {
                (CommandStatus::Running, None, None)
            } else {
                (CommandStatus::Exited, Some(now), Some(0))
            };
            let command = CommandInfo {
                id: command_id,
                sandbox_id,
                status,
                argv: request.argv,
                cwd: request.cwd,
                started_at_unix_ms: Some(now),
                finished_at_unix_ms,
                exit_code,
                output: CommandOutput::default(),
            };
            record.commands.insert(command_id, command.clone());
            record.command_envs.insert(command_id, request.env);
            Ok(command)
        });
        provider_future(result)
    }

    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
    ) -> ProviderFuture<'_, CommandInfo> {
        let result = self.with_state(|state| {
            let record = state
                .sandboxes
                .get_mut(&sandbox_id)
                .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
            ensure_running(record, sandbox_id)?;
            let command =
                record
                    .commands
                    .get_mut(&command_id)
                    .ok_or(SandboxError::CommandNotFound {
                        sandbox_id,
                        command_id,
                    })?;
            if wait.wait && command.status == CommandStatus::Running {
                let now = now_unix_ms();
                command.status = CommandStatus::Exited;
                command.finished_at_unix_ms = Some(now);
                command.exit_code = Some(0);
            }
            Ok(command.clone())
        });
        provider_future(result)
    }

    fn signal_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        signal: i32,
    ) -> ProviderFuture<'_, CommandInfo> {
        if signal != 15 {
            return provider_future(Err(SandboxError::unsupported("command_signal")));
        }
        let result = self.with_state(|state| {
            let record = state
                .sandboxes
                .get_mut(&sandbox_id)
                .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
            ensure_running(record, sandbox_id)?;
            let command =
                record
                    .commands
                    .get_mut(&command_id)
                    .ok_or(SandboxError::CommandNotFound {
                        sandbox_id,
                        command_id,
                    })?;
            command.status = CommandStatus::Cancelled;
            command.finished_at_unix_ms = Some(now_unix_ms());
            command.exit_code = None;
            Ok(command.clone())
        });
        provider_future(result)
    }

    fn read_file(
        &self,
        sandbox_id: SandboxId,
        request: ReadFileRequest,
    ) -> ProviderFuture<'_, ReadFileResponse> {
        let result = self.with_state(|state| {
            validate_file_path(&request.path)?;
            let record = state
                .sandboxes
                .get(&sandbox_id)
                .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
            ensure_running(record, sandbox_id)?;
            let file =
                record
                    .files
                    .get(&request.path)
                    .ok_or_else(|| SandboxError::FileNotFound {
                        path: request.path.clone(),
                    })?;
            let content = decode_base64_capped(&file.contents_base64, MAX_FILE_READ_BYTES)
                .map_err(|error| match error {
                    Base64Error::Invalid => SandboxError::invalid_request(format!(
                        "stored file contents are not valid base64: {}",
                        request.path
                    )),
                    Base64Error::TooLarge => SandboxError::FileTooLarge {
                        path: request.path.clone(),
                        max_bytes: MAX_FILE_READ_BYTES,
                    },
                })?;
            Ok(ReadFileResponse {
                path: request.path.clone(),
                content,
            })
        });
        provider_future(result)
    }

    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> ProviderFuture<'_, WriteFilesResponse> {
        let result = self.with_state(|state| {
            if request.files.len() > MAX_FILES_PER_WRITE {
                return Err(SandboxError::invalid_request(format!(
                    "file write request exceeds {MAX_FILES_PER_WRITE} files"
                )));
            }

            let record = state
                .sandboxes
                .get_mut(&sandbox_id)
                .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
            ensure_running(record, sandbox_id)?;
            let mut paths = Vec::new();
            for file in request.files {
                paths.push(file.path.clone());
                record.files.insert(file.path.clone(), file);
            }
            Ok(WriteFilesResponse { paths })
        });
        provider_future(result)
    }

    fn extend_timeout(
        &self,
        sandbox_id: SandboxId,
        request: ExtendSandboxTimeoutRequest,
    ) -> ProviderFuture<'_, SandboxTimeoutInfo> {
        let result = self.with_state(|state| {
            if request.additional_ms == 0 {
                return Err(SandboxError::invalid_request(
                    "additional_ms must be greater than zero",
                ));
            }

            let record = state
                .sandboxes
                .get_mut(&sandbox_id)
                .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
            let now = now_unix_ms();
            let base = record.info.expires_at_unix_ms.unwrap_or(now).max(now);
            let expires_at_unix_ms = base.saturating_add(request.additional_ms);
            record.info.expires_at_unix_ms = Some(expires_at_unix_ms);
            record.info.timeout_ms = Some(
                record
                    .info
                    .timeout_ms
                    .unwrap_or(0)
                    .saturating_add(request.additional_ms),
            );
            Ok(SandboxTimeoutInfo { expires_at_unix_ms })
        });
        provider_future(result)
    }

    fn update_sandbox(
        &self,
        sandbox_id: SandboxId,
        request: UpdateSandboxRequest,
    ) -> ProviderFuture<'_, SandboxInfo> {
        let result = self.with_state(|state| {
            if let Some(routes) = &request.routes {
                validate_route_requests(routes)?;
            }
            if let Some(timeout_ms) = request.timeout_ms {
                validate_sandbox_timeout(timeout_ms)?;
            }
            if let Some(KeepLastSnapshotsUpdate::Set(rule)) = request.keep_last_snapshots {
                rule.validate()?;
            }
            if let Some(network_policy) = &request.network_policy {
                validate_network_policy_request(network_policy)?;
            }
            let next_dial_policy = match request.network_policy.as_ref() {
                Some(network_policy) => Some(match network_policy.policy.as_ref() {
                    Some(policy) => network_policy_to_dial_policy(policy)?,
                    None => redacted_policy_to_dial_policy(&network_policy.redacted())?,
                }),
                None => None,
            };

            let updated_routes = request.routes.is_some();
            let updated_keep_last = request.keep_last_snapshots;
            let info = {
                let record = state
                    .sandboxes
                    .get_mut(&sandbox_id)
                    .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
                if request.routes.is_some() && record.info.status != SandboxStatus::Running {
                    return Err(SandboxError::invalid_request(format!(
                        "routes can only be updated on running sandboxes: {sandbox_id}"
                    )));
                }
                if request.timeout_ms.is_some() {
                    check_timeout_update(record, sandbox_id)?;
                }
                if (request.snapshot_expiration_ms.is_some()
                    || request.keep_last_snapshots.is_some())
                    && !matches!(
                        record.info.status,
                        SandboxStatus::Running | SandboxStatus::Stopped
                    )
                {
                    return Err(SandboxError::invalid_request(format!(
                        "snapshot retention policy cannot be set while {:?}: {sandbox_id}",
                        record.info.status
                    )));
                }

                if let Some(routes) = request.routes {
                    apply_routes(record, routes);
                }
                if let Some(timeout_ms) = request.timeout_ms {
                    apply_timeout(record, timeout_ms);
                }
                if let Some(snapshot_expiration_ms) = request.snapshot_expiration_ms {
                    record.info.snapshot_expiration_ms = Some(snapshot_expiration_ms);
                }
                if let Some(keep_last_snapshots) = request.keep_last_snapshots {
                    record.info.keep_last_snapshots = keep_last_snapshots.into_policy();
                }
                if let (Some(network_policy), Some(dial_policy)) =
                    (&request.network_policy, next_dial_policy)
                {
                    if let Some(dialer) = &record.scb_dialer {
                        dialer.set_policy(dial_policy);
                    }
                    record.info.network_policy = Some(network_policy.redacted());
                }
                record.info.clone()
            };
            if let Some(KeepLastSnapshotsUpdate::Set(rule)) = updated_keep_last {
                let now = self.current_unix_ms();
                evict_excess_snapshots(
                    &mut state.snapshots,
                    sandbox_id,
                    rule,
                    info.snapshot_expiration_ms,
                    now,
                );
            }
            if updated_routes {
                let retained_http_ports: BTreeSet<u16> = info
                    .routes
                    .iter()
                    .filter(|route| route.protocol == SandboxRouteProtocol::Http)
                    .map(|route| route.target_port)
                    .collect();
                revoke_target_services_in_state(state, sandbox_id, Some(&retained_http_ports));
            }
            Ok(info)
        });
        provider_future(result)
    }

    fn set_network_policy(
        &self,
        sandbox_id: SandboxId,
        request: SetNetworkPolicyRequest,
    ) -> ProviderFuture<'_, ()> {
        let result = self.with_state(|state| {
            let record = state
                .sandboxes
                .get_mut(&sandbox_id)
                .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
            validate_network_policy_request(&request)?;
            let dial_policy = match request.policy.as_ref() {
                Some(policy) => network_policy_to_dial_policy(policy)?,
                None => redacted_policy_to_dial_policy(&request.redacted())?,
            };
            if let Some(dialer) = &record.scb_dialer {
                dialer.set_policy(dial_policy);
            }
            record.info.network_policy = Some(request.redacted());
            Ok(())
        });
        provider_future(result)
    }

    fn embedded_scb_proxy(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, Option<ScbProxy>> {
        let result = self.with_state(|state| {
            let record = state
                .sandboxes
                .get(&sandbox_id)
                .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
            Ok(record.scb_proxy.clone())
        });
        provider_future(result)
    }

    fn embedded_scb_session(
        &self,
        sandbox_id: SandboxId,
    ) -> ProviderFuture<'_, Option<EmbeddedScbSession>> {
        let result = self.with_state(|state| {
            let record = state
                .sandboxes
                .get(&sandbox_id)
                .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
            let (Some(proxy), Some(shutdown)) = (&record.scb_proxy, &record.scb_shutdown) else {
                return Ok(None);
            };
            Ok(Some(EmbeddedScbSession {
                session_id: record.info.current_session_id,
                proxy: proxy.clone(),
                shutdown: shutdown.subscribe(),
            }))
        });
        provider_future(result)
    }

    fn set_sandbox_services(
        &self,
        sandbox_id: SandboxId,
        request: SetSandboxServicesRequest,
    ) -> ProviderFuture<'_, Vec<SandboxServiceBinding>> {
        let result = self.with_state(|state| {
            let specs = validate_service_registration_specs(&request.services)?;
            let client = state
                .sandboxes
                .get(&sandbox_id)
                .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
            if client.info.status != SandboxStatus::Running {
                return Err(SandboxError::conflict(format!(
                    "sandbox is not running: {sandbox_id}"
                )));
            }
            let mut bindings = Vec::with_capacity(specs.len());
            for spec in specs {
                let target_id =
                    resolve_sandbox_reference(&spec.target_sandbox, &state.name_index, |id| {
                        state.sandboxes.contains_key(&id)
                    })?;
                if target_id == sandbox_id {
                    return Err(SandboxError::invalid_request(
                        "sandbox cannot register a service targeting itself",
                    ));
                }
                let target =
                    state
                        .sandboxes
                        .get(&target_id)
                        .ok_or(SandboxError::SandboxNotFound {
                            sandbox_id: target_id,
                        })?;
                if target.info.status != SandboxStatus::Running {
                    return Err(SandboxError::conflict(format!(
                        "target sandbox is not running: {}",
                        spec.target_sandbox
                    )));
                }
                let has_http_route = target.info.routes.iter().any(|route| {
                    route.target_port == spec.target_port
                        && route.protocol == SandboxRouteProtocol::Http
                });
                if !has_http_route {
                    return Err(SandboxError::conflict(format!(
                        "target sandbox {} does not expose http port {}",
                        spec.target_sandbox, spec.target_port
                    )));
                }
                bindings.push(SandboxServiceBinding {
                    host: spec.host,
                    target_sandbox_id: target_id,
                    target_sandbox_name: target.info.name.clone(),
                    target_port: spec.target_port,
                    protocol: spec.protocol,
                    guest_port: SANDBOX_SERVICE_GUEST_PORT,
                });
            }
            if bindings.is_empty() {
                state.services.remove(&sandbox_id);
            } else {
                state.services.insert(sandbox_id, bindings.clone());
            }
            Ok(bindings)
        });
        provider_future(result)
    }

    fn get_sandbox_services(
        &self,
        sandbox_id: SandboxId,
    ) -> ProviderFuture<'_, Vec<SandboxServiceBinding>> {
        let result = self.with_state(|state| {
            if !state.sandboxes.contains_key(&sandbox_id) {
                return Err(SandboxError::SandboxNotFound { sandbox_id });
            }
            Ok(state.services.get(&sandbox_id).cloned().unwrap_or_default())
        });
        provider_future(result)
    }

    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
    ) -> ProviderFuture<'_, SnapshotInfo> {
        let result = self.with_state(|state| {
            let now = self.current_unix_ms();
            purge_expired_snapshots(&mut state.snapshots, now);
            let record = state
                .sandboxes
                .get(&sandbox_id)
                .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
            ensure_running(record, sandbox_id)?;
            let keep_last = record.info.keep_last_snapshots;
            let sandbox_expiration_ms = record.info.snapshot_expiration_ms;
            let effective_expiration = effective_snapshot_expiration(
                request.expiration_ms,
                keep_last,
                sandbox_expiration_ms,
            );
            let snapshot_id = SnapshotId::new();
            let snapshot = SnapshotInfo {
                id: snapshot_id,
                sandbox_id,
                source_session_id: Some(record.info.current_session_id),
                source_sandbox_name: record.info.name.clone(),
                status: SnapshotStatus::Ready,
                created_at_unix_ms: now,
                expires_at_unix_ms: snapshot_expires_at(now, effective_expiration),
                label: request.label,
                architecture: Some(record.info.architecture),
                image: None,
                default_cwd: None,
            };
            state.snapshots.insert(snapshot_id, snapshot.clone());
            if let Some(rule) = keep_last {
                evict_excess_snapshots(
                    &mut state.snapshots,
                    sandbox_id,
                    rule,
                    sandbox_expiration_ms,
                    now,
                );
            }
            Ok(snapshot)
        });
        provider_future(result)
    }

    fn resolve_sandbox_id(&self, name_or_id: &str) -> ProviderFuture<'_, SandboxId> {
        let result = self.with_state(|state| {
            resolve_sandbox_reference(name_or_id, &state.name_index, |sandbox_id| {
                state.sandboxes.contains_key(&sandbox_id)
            })
        });
        provider_future(result)
    }

    fn resolve_session(
        &self,
        session_id: crate::SessionId,
    ) -> ProviderFuture<'_, crate::ResolvedSession> {
        let result = self.with_state(|state| {
            let Some(&sandbox_id) = state.session_index.get(&session_id) else {
                return Err(SandboxError::session_not_found(session_id.to_string()));
            };
            let Some(record) = state.sandboxes.get(&sandbox_id) else {
                return Err(SandboxError::session_not_found(session_id.to_string()));
            };
            if record.info.current_session_id == session_id {
                return Ok(crate::ResolvedSession::Current(record.info.clone()));
            }
            if let Some(retired) = record
                .retired_sessions
                .iter()
                .find(|entry| entry.id == session_id)
            {
                return Ok(crate::ResolvedSession::Retired {
                    sandbox: record.info.clone(),
                    retired: retired.clone(),
                });
            }
            Err(SandboxError::session_not_found(session_id.to_string()))
        });
        provider_future(result)
    }

    fn list_sandboxes(
        &self,
        request: ListSandboxesRequest,
    ) -> ProviderFuture<'_, ListSandboxesResponse> {
        let result = self.with_state(|state| {
            list_sandboxes_page(
                state.sandboxes.values().map(|record| record.info.clone()),
                &request,
            )
        });
        provider_future(result)
    }

    fn stop_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        let result = self.with_state(|state| stop_in_state(state, sandbox_id));
        provider_future(result)
    }

    fn resume_sandbox(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, SandboxInfo> {
        let result = self.with_state(|state| {
            let record = state
                .sandboxes
                .get_mut(&sandbox_id)
                .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
            if record.info.status == SandboxStatus::Running {
                return Ok(record.info.clone());
            }
            if !record.info.persistent || record.info.status != SandboxStatus::Stopped {
                return Err(SandboxError::conflict(format!(
                    "sandbox {sandbox_id} cannot resume: it must be persistent and stopped, found {:?}",
                    record.info.status
                )));
            }
            let dial_policy = match record.info.network_policy.as_ref() {
                Some(redacted) => redacted_policy_to_dial_policy(redacted)?,
                None => DialPolicy::deny_all(),
            };
            let (scb_proxy, scb_dialer) = self.build_scb_proxy(dial_policy)?;
            let (scb_shutdown, _rx) = tokio::sync::watch::channel(false);
            let now = now_unix_ms();
            let old_id = record.info.current_session_id;
            let old_created = if record.info.current_session_created_at_unix_ms > 0 {
                record.info.current_session_created_at_unix_ms
            } else {
                record.info.created_at_unix_ms
            };
            let old_stopped = if record.info.status_updated_at_unix_ms > 0 {
                record.info.status_updated_at_unix_ms
            } else {
                now
            };
            let retired = crate::RetiredSessionInfo {
                id: old_id,
                status: record.info.status,
                created_at_unix_ms: old_created,
                stopped_at_unix_ms: old_stopped,
            };
            let new_session_id = crate::SessionId::new();
            record.info.current_session_id = new_session_id;
            record.info.current_session_created_at_unix_ms = now;
            record.retired_sessions.push(retired);
            let mut evicted = Vec::new();
            if record.retired_sessions.len() > crate::MAX_RETIRED_SESSIONS {
                let excess = record.retired_sessions.len() - crate::MAX_RETIRED_SESSIONS;
                for old in record.retired_sessions.drain(0..excess) {
                    evicted.push(old.id);
                }
            }
            transition_status(&mut record.info, SandboxStatus::Starting, now)?;
            transition_status(&mut record.info, SandboxStatus::Running, now)?;
            record.scb_proxy = Some(scb_proxy);
            record.scb_dialer = Some(scb_dialer);
            record.scb_shutdown = Some(scb_shutdown);
            let info = record.info.clone();
            for id in evicted {
                state.session_index.remove(&id);
            }
            state.session_index.insert(new_session_id, sandbox_id);
            Ok(info)
        });
        provider_future(result)
    }

    fn get_snapshot(&self, snapshot_id: SnapshotId) -> ProviderFuture<'_, SnapshotInfo> {
        let result = self.with_state(|state| {
            purge_expired_snapshots(&mut state.snapshots, self.current_unix_ms());
            state
                .snapshots
                .get(&snapshot_id)
                .cloned()
                .ok_or_else(|| SandboxError::snapshot_not_found(snapshot_id))
        });
        provider_future(result)
    }

    fn list_snapshots(
        &self,
        request: ListSnapshotsRequest,
    ) -> ProviderFuture<'_, ListSnapshotsResponse> {
        let result = self.with_state(|state| {
            purge_expired_snapshots(&mut state.snapshots, self.current_unix_ms());
            list_snapshots_page(
                state.snapshots.values().cloned(),
                &state.name_index,
                |sandbox_id| state.sandboxes.contains_key(&sandbox_id),
                &request,
            )
        });
        provider_future(result)
    }

    fn delete_snapshot(&self, snapshot_id: SnapshotId) -> ProviderFuture<'_, ()> {
        let result = self.with_state(|state| {
            purge_expired_snapshots(&mut state.snapshots, self.current_unix_ms());
            state
                .snapshots
                .remove(&snapshot_id)
                .map(|_| ())
                .ok_or_else(|| SandboxError::snapshot_not_found(snapshot_id))
        });
        provider_future(result)
    }

    fn shutdown_sandboxes(&self) -> ProviderFuture<'_, Vec<SandboxInfo>> {
        let result = self.with_state(|state| {
            let ids: Vec<SandboxId> = state.sandboxes.keys().copied().collect();
            let infos: SandboxResult<Vec<SandboxInfo>> = ids
                .into_iter()
                .map(|sandbox_id| stop_in_state(state, sandbox_id))
                .collect();
            infos
        });
        provider_future(result)
    }

    fn check_pty_ready(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, ()> {
        if self.pty_handler.is_none() {
            return provider_future(Err(SandboxError::unsupported("interactive_pty")));
        }
        let check = self.with_state(|state| {
            let record = state
                .sandboxes
                .get(&sandbox_id)
                .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
            ensure_running(record, sandbox_id)
        });
        provider_future(check)
    }

    fn open_pty_stream(
        &self,
        sandbox_id: SandboxId,
        mut request: StartPtyRequest,
    ) -> ProviderFuture<'_, PtySessionStream> {
        let Some(handler) = self.pty_handler.clone() else {
            return provider_future(Err(SandboxError::unsupported("interactive_pty")));
        };
        let default_env = self.with_state(|state| {
            let record = state
                .sandboxes
                .get(&sandbox_id)
                .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
            ensure_running(record, sandbox_id)?;
            Ok(record.default_env.clone())
        });
        match default_env {
            Ok(default_env) => {
                for (key, value) in default_env {
                    request.env.entry(key).or_insert(value);
                }
                provider_future(handler(sandbox_id, request))
            }
            Err(error) => provider_future(Err(error)),
        }
    }
}

fn stop_in_state(state: &mut InMemoryState, sandbox_id: SandboxId) -> SandboxResult<SandboxInfo> {
    let info = {
        let record = state
            .sandboxes
            .get_mut(&sandbox_id)
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
        stop_record(&mut record.info, now_unix_ms())?;
        if let Some(shutdown) = record.scb_shutdown.take() {
            let _ = shutdown.send(true);
        }
        record.scb_proxy = None;
        record.scb_dialer = None;
        record.info.clone()
    };
    state.services.remove(&sandbox_id);
    revoke_target_services_in_state(state, sandbox_id, None);
    if !info.persistent {
        remove_sandbox(state, sandbox_id);
    }
    Ok(info)
}

fn revoke_target_services_in_state(
    state: &mut InMemoryState,
    target_id: SandboxId,
    retained_http_ports: Option<&BTreeSet<u16>>,
) {
    state.services.retain(|_, bindings| {
        bindings.retain(|binding| {
            if binding.target_sandbox_id != target_id {
                return true;
            }
            retained_http_ports.is_some_and(|ports| ports.contains(&binding.target_port))
        });
        !bindings.is_empty()
    });
}

fn stop_record(info: &mut SandboxInfo, now: u64) -> SandboxResult<()> {
    if info.status == SandboxStatus::Stopped {
        return Ok(());
    }
    if info.status != SandboxStatus::Stopping {
        transition_status(info, SandboxStatus::Stopping, now)?;
    }
    transition_status(info, SandboxStatus::Stopped, now)
}

fn remove_sandbox(state: &mut InMemoryState, sandbox_id: SandboxId) -> Option<SandboxInfo> {
    let mut record = state.sandboxes.remove(&sandbox_id)?;
    if let Some(shutdown) = record.scb_shutdown.take() {
        let _ = shutdown.send(true);
    }
    if let Some(name) = record.info.name.as_deref() {
        state.name_index.remove(name);
    }
    state.session_index.remove(&record.info.current_session_id);
    for retired in &record.retired_sessions {
        state.session_index.remove(&retired.id);
    }
    state.services.remove(&sandbox_id);
    revoke_target_services_in_state(state, sandbox_id, None);
    Some(record.info)
}

fn purge_expired_snapshots(snapshots: &mut BTreeMap<SnapshotId, SnapshotInfo>, now_unix_ms: u64) {
    snapshots.retain(|_, snapshot| !snapshot_is_expired(snapshot, now_unix_ms));
}

fn evict_excess_snapshots(
    snapshots: &mut BTreeMap<SnapshotId, SnapshotInfo>,
    sandbox_id: SandboxId,
    rule: KeepLastSnapshots,
    sandbox_expiration_ms: Option<u64>,
    now_unix_ms: u64,
) {
    let excess = excess_snapshot_ids(snapshots.values(), sandbox_id, rule.count);
    if rule.delete_evicted {
        for id in excess {
            snapshots.remove(&id);
        }
    } else if rule.expiration.is_some() {
        for id in excess {
            let expired = if let Some(snapshot) = snapshots.get_mut(&id) {
                snapshot.expires_at_unix_ms =
                    snapshot_expires_at(snapshot.created_at_unix_ms, sandbox_expiration_ms);
                snapshot_is_expired(snapshot, now_unix_ms)
            } else {
                false
            };
            if expired {
                snapshots.remove(&id);
            }
        }
    }
}

fn ensure_running(record: &SandboxRecord, sandbox_id: SandboxId) -> SandboxResult<()> {
    match record.info.status {
        SandboxStatus::Running => Ok(()),
        SandboxStatus::Stopped => Err(SandboxError::sandbox_stopped(sandbox_id)),
        _ => Err(SandboxError::invalid_request(format!(
            "sandbox is not running: {sandbox_id}"
        ))),
    }
}

enum Base64Error {
    Invalid,
    TooLarge,
}

fn decode_base64_capped(encoded: &str, max_bytes: usize) -> Result<Vec<u8>, Base64Error> {
    let bytes = encoded.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(Base64Error::Invalid);
    }
    let chunk_count = bytes.len() / 4;
    let max_decoded = chunk_count * 3;
    if max_decoded.saturating_sub(2) > max_bytes {
        return Err(Base64Error::TooLarge);
    }
    let mut decoded = Vec::with_capacity(max_decoded.min(max_bytes));
    for (index, chunk) in bytes.chunks_exact(4).enumerate() {
        let padding = chunk.iter().rev().take_while(|byte| **byte == b'=').count();
        let data_len = 4 - padding;
        if padding > 2 || data_len < 2 || (padding > 0 && index + 1 != chunk_count) {
            return Err(Base64Error::Invalid);
        }
        let produced = data_len * 3 / 4;
        if decoded.len() + produced > max_bytes {
            return Err(Base64Error::TooLarge);
        }
        let mut value: u32 = 0;
        for &byte in &chunk[..data_len] {
            let sextet = base64_sextet(byte).ok_or(Base64Error::Invalid)?;
            value = (value << 6) | u32::from(sextet);
        }
        let unused_bits = (data_len * 6) % 8;
        if value & ((1u32 << unused_bits) - 1) != 0 {
            return Err(Base64Error::Invalid);
        }
        for _ in 0..padding {
            value <<= 6;
        }
        decoded.extend_from_slice(&value.to_be_bytes()[1..=produced]);
    }
    Ok(decoded)
}

fn base64_sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn transition_status(info: &mut SandboxInfo, next: SandboxStatus, now: u64) -> SandboxResult<()> {
    if !info.status.can_transition_to(next) {
        return Err(SandboxError::conflict(format!(
            "sandbox {} cannot transition from {:?} to {next:?}",
            info.id, info.status
        )));
    }
    info.status = next;
    info.status_updated_at_unix_ms = now;
    Ok(())
}

/// Validate a full route set: names and target ports must be unique and non-zero.
pub fn validate_route_requests(routes: &[CreateSandboxRouteRequest]) -> SandboxResult<()> {
    let mut names = BTreeSet::new();
    let mut ports = BTreeSet::new();
    for route in routes {
        if route.target_port == 0 {
            return Err(SandboxError::invalid_request(format!(
                "route target port must be non-zero: {}",
                route.name
            )));
        }
        if !names.insert(route.name.as_str()) {
            return Err(SandboxError::invalid_request(format!(
                "duplicate route name: {}",
                route.name
            )));
        }
        if !ports.insert(route.target_port) {
            return Err(SandboxError::invalid_request(format!(
                "duplicate route target port: {}",
                route.target_port
            )));
        }
    }
    Ok(())
}

fn apply_routes(record: &mut SandboxRecord, routes: Vec<CreateSandboxRouteRequest>) {
    record.info.routes = routes.into_iter().map(route_from_create_request).collect();
}

/// Reject timeouts outside `1..=MAX_SANDBOX_TIMEOUT_MS` before any sandbox state is read.
pub fn validate_sandbox_timeout(timeout_ms: u64) -> SandboxResult<()> {
    if timeout_ms == 0 || timeout_ms > MAX_SANDBOX_TIMEOUT_MS {
        return Err(SandboxError::invalid_request(format!(
            "timeout_ms must be between 1 and {MAX_SANDBOX_TIMEOUT_MS}"
        )));
    }
    Ok(())
}

fn check_timeout_update(record: &SandboxRecord, sandbox_id: SandboxId) -> SandboxResult<()> {
    if matches!(
        record.info.status,
        SandboxStatus::Running | SandboxStatus::Stopped
    ) {
        return Ok(());
    }
    Err(SandboxError::invalid_request(format!(
        "sandbox timeout cannot be set while {:?}: {sandbox_id}",
        record.info.status
    )))
}

fn apply_timeout(record: &mut SandboxRecord, timeout_ms: u64) -> SandboxTimeoutInfo {
    let expires_at_unix_ms = now_unix_ms().saturating_add(timeout_ms);
    record.info.expires_at_unix_ms = Some(expires_at_unix_ms);
    record.info.timeout_ms = Some(timeout_ms);
    SandboxTimeoutInfo { expires_at_unix_ms }
}

/// Validate the policy document before checking whether the provider can enforce it.
fn validate_network_policy_request(request: &SetNetworkPolicyRequest) -> SandboxResult<()> {
    if let Some(policy) = &request.policy {
        policy.validate()?;
    }
    ensure_network_policy_supported(request)
}

fn ensure_network_policy_supported(request: &SetNetworkPolicyRequest) -> SandboxResult<()> {
    if request.is_satisfied_by_unrestricted_egress() {
        return Ok(());
    }
    Err(SandboxError::unsupported("network_policy"))
}

fn route_from_create_request(request: CreateSandboxRouteRequest) -> SandboxRoute {
    let scheme = match request.protocol {
        crate::SandboxRouteProtocol::Http => "http",
        crate::SandboxRouteProtocol::Https => "https",
        crate::SandboxRouteProtocol::Tcp => "tcp",
    };

    SandboxRoute {
        name: request.name,
        protocol: request.protocol,
        target_port: request.target_port,
        url: format!("{scheme}://127.0.0.1:{}", request.target_port),
    }
}

/// Convert a [`NetworkPolicy`] (mode + subnets) into an SCB [`DialPolicy`].
///
/// Loopback (`127.0.0.0/8`, `::1`) is always refused for SCB upstream dials.
pub fn network_policy_to_dial_policy(policy: &NetworkPolicy) -> SandboxResult<DialPolicy> {
    let mut dial = DialPolicy::deny_all();
    dial.allow_cidrs = parse_dial_cidrs(&policy.subnets.allow)?;
    dial.deny_cidrs = parse_dial_cidrs(&policy.subnets.deny)?;
    dial.allow_loopback = false;
    match policy.mode {
        NetworkPolicyMode::AllowAll => {
            dial.default_allow = true;
        }
        NetworkPolicyMode::DenyAll => {
            dial.default_allow = false;
        }
        NetworkPolicyMode::AllowList => {
            if !policy.rules.is_empty() {
                dial.default_allow = true;
                dial = dial.with_allowed_hosts(
                    policy.rules.iter().map(|rule| rule.host.clone()).collect(),
                );
            }
        }
    }
    Ok(dial)
}

/// Convert a [`RedactedNetworkPolicy`] fallback into an SCB [`DialPolicy`].
///
/// Loopback (`127.0.0.0/8`, `::1`) is always refused for SCB upstream dials.
pub fn redacted_policy_to_dial_policy(policy: &RedactedNetworkPolicy) -> SandboxResult<DialPolicy> {
    let mut dial = DialPolicy::deny_all();
    dial.allow_cidrs = parse_dial_cidrs(&policy.allowed_cidrs)?;
    dial.deny_cidrs = parse_dial_cidrs(&policy.denied_cidrs)?;
    dial.allow_loopback = false;
    match policy.mode {
        RedactedNetworkPolicyMode::AllowAll => {
            dial.default_allow = true;
        }
        RedactedNetworkPolicyMode::DenyAll => {
            dial.default_allow = false;
        }
        RedactedNetworkPolicyMode::Custom => {
            let mut hosts: Vec<String> = Vec::with_capacity(
                policy.allowed_domains.len()
                    + policy.injection_rules.len()
                    + policy.forward_rules.len(),
            );
            hosts.extend(policy.allowed_domains.iter().cloned());
            hosts.extend(
                policy
                    .injection_rules
                    .iter()
                    .map(|rule| rule.domain.clone()),
            );
            hosts.extend(policy.forward_rules.iter().map(|rule| rule.domain.clone()));
            if hosts.iter().any(|h| h == "*") {
                dial.default_allow = true;
            } else if !hosts.is_empty() {
                dial.default_allow = true;
                dial = dial.with_allowed_hosts(hosts);
            }
        }
    }
    Ok(dial)
}

fn parse_dial_cidrs(raw: &[String]) -> SandboxResult<Vec<IpCidr>> {
    raw.iter()
        .map(|cidr| IpCidr::parse(cidr).map_err(scb_error_to_sandbox))
        .collect()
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

fn provider_future<T: Send + 'static>(result: SandboxResult<T>) -> ProviderFuture<'static, T> {
    Box::pin(async move { result })
}

fn check_create_network_policy(policy: Option<&NetworkPolicy>) -> SandboxResult<()> {
    let Some(policy) = policy else {
        return Ok(());
    };
    policy.validate()?;
    if policy.demands().is_empty() {
        Ok(())
    } else {
        Err(SandboxError::unsupported("network_policy"))
    }
}

fn in_memory_capabilities() -> SandboxCapabilities {
    SandboxCapabilities {
        provider: "in_memory".to_string(),
        architectures: vec![SandboxArchitecture::Arm64, SandboxArchitecture::X86_64],
        features: vec![
            SandboxFeature::Commands,
            SandboxFeature::Files,
            SandboxFeature::Routes,
            SandboxFeature::TimeoutExtension,
            SandboxFeature::Snapshots,
            SandboxFeature::UserlandSpawning,
            SandboxFeature::ServiceRegistration,
            SandboxFeature::CredentialBinding,
        ],
    }
}

fn now_unix_ms() -> u64 {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a create request with the given sandbox name.
    fn named(name: &str) -> CreateSandboxRequest {
        CreateSandboxRequest {
            name: Some(name.to_string()),
            ..CreateSandboxRequest::default()
        }
    }

    /// Builds an HTTP route request for the given name and target port.
    fn http_route(name: &str, target_port: u16) -> CreateSandboxRouteRequest {
        CreateSandboxRouteRequest {
            name: name.to_string(),
            protocol: crate::SandboxRouteProtocol::Http,
            target_port,
        }
    }

    /// Creates a sandbox from the request and panics on error.
    async fn create(
        provider: &InMemorySandboxProvider,
        request: CreateSandboxRequest,
    ) -> SandboxInfo {
        provider.create_sandbox(request).await.unwrap()
    }

    /// Creates a sandbox with default settings and panics on error.
    async fn create_default(provider: &InMemorySandboxProvider) -> SandboxInfo {
        create(provider, CreateSandboxRequest::default()).await
    }

    /// Writes one file with base64 contents and panics on error.
    async fn write_file(
        provider: &InMemorySandboxProvider,
        sandbox_id: SandboxId,
        path: &str,
        contents_base64: &str,
    ) {
        provider
            .write_files(
                sandbox_id,
                WriteFilesRequest {
                    files: vec![FileWrite {
                        path: path.to_string(),
                        contents_base64: contents_base64.to_string(),
                        mode: None,
                    }],
                },
            )
            .await
            .unwrap();
    }

    /// Reads one file from the sandbox.
    async fn read_file(
        provider: &InMemorySandboxProvider,
        sandbox_id: SandboxId,
        path: &str,
    ) -> SandboxResult<ReadFileResponse> {
        provider
            .read_file(
                sandbox_id,
                ReadFileRequest {
                    path: path.to_string(),
                },
            )
            .await
    }

    #[tokio::test]
    async fn in_memory_provider_tracks_sandbox_lifecycle() {
        let provider = InMemorySandboxProvider::new();
        let created = create(
            &provider,
            CreateSandboxRequest {
                routes: vec![http_route("preview", 3000)],
                ..CreateSandboxRequest::default()
            },
        )
        .await;

        assert_eq!(created.status, SandboxStatus::Running);
        assert_eq!(created.routes.len(), 1);
        assert_eq!(created.routes[0].target_port, 3000);
        assert_eq!(created.routes[0].url, "http://127.0.0.1:3000");
        assert_eq!(
            provider.get_sandbox(created.id).await.unwrap().id,
            created.id
        );

        let deleted = provider.delete_sandbox(created.id).await.unwrap();
        assert_eq!(deleted.status, SandboxStatus::Stopped);
        assert!(matches!(
            provider.get_sandbox(created.id).await,
            Err(SandboxError::SandboxNotFound { sandbox_id }) if sandbox_id == created.id
        ));
    }

    #[tokio::test]
    async fn in_memory_provider_uses_route_protocol_in_urls() {
        let provider = InMemorySandboxProvider::new();
        let created = create(
            &provider,
            CreateSandboxRequest {
                routes: vec![
                    CreateSandboxRouteRequest {
                        name: "secure".to_string(),
                        protocol: crate::SandboxRouteProtocol::Https,
                        target_port: 3443,
                    },
                    CreateSandboxRouteRequest {
                        name: "database".to_string(),
                        protocol: crate::SandboxRouteProtocol::Tcp,
                        target_port: 5432,
                    },
                ],
                ..CreateSandboxRequest::default()
            },
        )
        .await;

        assert_eq!(created.routes[0].url, "https://127.0.0.1:3443");
        assert_eq!(created.routes[1].url, "tcp://127.0.0.1:5432");
    }

    #[tokio::test]
    async fn in_memory_provider_tracks_commands() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create_default(&provider).await;

        let command = provider
            .create_command(
                sandbox.id,
                CreateCommandRequest {
                    argv: vec!["echo".to_string(), "hello".to_string()],
                    ..CreateCommandRequest::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(command.status, CommandStatus::Exited);
        assert_eq!(command.exit_code, Some(0));

        let fetched = provider
            .get_command(sandbox.id, command.id, CommandWait::default())
            .await
            .unwrap();
        assert_eq!(fetched.argv, vec!["echo", "hello"]);

        let cancelled = provider
            .signal_command(sandbox.id, command.id, 15)
            .await
            .unwrap();
        assert_eq!(cancelled.status, CommandStatus::Cancelled);
    }

    #[tokio::test]
    async fn in_memory_provider_tracks_detached_commands_as_running() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create_default(&provider).await;

        let command = provider
            .create_command(
                sandbox.id,
                CreateCommandRequest {
                    argv: vec!["pnpm".to_string(), "dev".to_string()],
                    detached: true,
                    ..CreateCommandRequest::default()
                },
            )
            .await
            .unwrap();

        assert_eq!(command.status, CommandStatus::Running);
        assert_eq!(command.exit_code, None);
        assert_eq!(command.finished_at_unix_ms, None);

        let cancelled = provider
            .signal_command(sandbox.id, command.id, 15)
            .await
            .unwrap();
        assert_eq!(cancelled.status, CommandStatus::Cancelled);
        assert!(cancelled.finished_at_unix_ms.is_some());
    }

    #[tokio::test]
    async fn in_memory_provider_finishes_detached_commands_when_waiting() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create_default(&provider).await;

        let command = provider
            .create_command(
                sandbox.id,
                CreateCommandRequest {
                    argv: vec!["echo".to_string(), "hello".to_string()],
                    detached: true,
                    ..CreateCommandRequest::default()
                },
            )
            .await
            .unwrap();

        let running = provider
            .get_command(sandbox.id, command.id, CommandWait::default())
            .await
            .unwrap();
        assert_eq!(running.status, CommandStatus::Running);

        let waited = provider
            .get_command(
                sandbox.id,
                command.id,
                CommandWait {
                    wait: true,
                    timeout_ms: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(waited.status, CommandStatus::Exited);
        assert_eq!(waited.exit_code, Some(0));
    }

    #[tokio::test]
    async fn in_memory_provider_tracks_file_writes() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create_default(&provider).await;

        let response = provider
            .write_files(
                sandbox.id,
                WriteFilesRequest {
                    files: vec![FileWrite {
                        path: "/workspace/README.md".to_string(),
                        contents_base64: "SGVsbG8=".to_string(),
                        mode: None,
                    }],
                },
            )
            .await
            .unwrap();

        assert_eq!(response.paths, vec!["/workspace/README.md"]);
        let stored = provider
            .with_state(|state| {
                Ok(state
                    .sandboxes
                    .get(&sandbox.id)
                    .unwrap()
                    .files
                    .get("/workspace/README.md")
                    .unwrap()
                    .contents_base64
                    .clone())
            })
            .unwrap();
        assert_eq!(stored, "SGVsbG8=");
    }

    #[tokio::test]
    async fn in_memory_provider_rejects_too_many_files() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create_default(&provider).await;

        let result = provider
            .write_files(
                sandbox.id,
                WriteFilesRequest {
                    files: (0..=MAX_FILES_PER_WRITE)
                        .map(|index| FileWrite {
                            path: format!("/workspace/{index}.txt"),
                            contents_base64: String::new(),
                            mode: None,
                        })
                        .collect(),
                },
            )
            .await;

        assert!(matches!(
            result,
            Err(SandboxError::InvalidRequest { message })
                if message.contains("file write request exceeds")
        ));
    }

    #[tokio::test]
    async fn in_memory_extension_keeps_the_configured_duration() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create(
            &provider,
            CreateSandboxRequest {
                timeout_ms: Some(5_000),
                ..CreateSandboxRequest::default()
            },
        )
        .await;
        provider
            .with_state(|state| {
                state
                    .sandboxes
                    .get_mut(&sandbox.id)
                    .unwrap()
                    .info
                    .expires_at_unix_ms = Some(now_unix_ms().saturating_add(100));
                Ok(())
            })
            .unwrap();
        provider
            .extend_timeout(
                sandbox.id,
                ExtendSandboxTimeoutRequest { additional_ms: 250 },
            )
            .await
            .unwrap();
        let info = provider.get_sandbox(sandbox.id).await.unwrap();
        assert_eq!(info.timeout_ms, Some(5_250));
    }

    #[tokio::test]
    async fn in_memory_provider_extends_timeouts_and_creates_snapshots() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create_default(&provider).await;

        let timeout = provider
            .extend_timeout(
                sandbox.id,
                ExtendSandboxTimeoutRequest {
                    additional_ms: 5_000,
                },
            )
            .await
            .unwrap();
        assert!(timeout.expires_at_unix_ms >= sandbox.created_at_unix_ms + 5_000);

        let snapshot = provider
            .create_snapshot(
                sandbox.id,
                CreateSnapshotRequest {
                    label: Some("before-install".to_string()),
                    ..CreateSnapshotRequest::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(snapshot.status, SnapshotStatus::Ready);
        assert_eq!(snapshot.label.as_deref(), Some("before-install"));
    }

    #[tokio::test]
    async fn in_memory_provider_reports_restrictive_network_policy_as_unsupported() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create_default(&provider).await;

        assert!(matches!(
            provider
                .set_network_policy(
                    sandbox.id,
                    SetNetworkPolicyRequest {
                        expires_at_unix_ms: None,
                        policy: None,
                        mode: crate::NetworkPolicyMode::DenyAll,
                        allowed_hosts: Vec::new(),
                        demands: crate::NetworkPolicyDemands::default(),
                    },
                )
                .await,
            Err(SandboxError::Unsupported { operation }) if operation == "network_policy"
        ));
    }

    #[tokio::test]
    async fn in_memory_provider_rejects_create_with_network_policy_demands() {
        let provider = InMemorySandboxProvider::new();
        let demanding = NetworkPolicy::parse_sdk_value(&serde_json::json!({
            "mode": "allow-list",
            "allow": {"api.example.com": [{"transform": [{"headers": {"authorization": "Bearer x"}}]}]}
        }))
        .unwrap();

        assert!(matches!(
            provider
                .create_sandbox(CreateSandboxRequest {
                    network_policy: Some(demanding),
                    ..CreateSandboxRequest::default()
                })
                .await,
            Err(SandboxError::Unsupported { operation }) if operation == "network_policy"
        ));

        let unrestricted =
            NetworkPolicy::parse_sdk_value(&serde_json::json!({"mode": "allow-all"})).unwrap();
        provider
            .create_sandbox(CreateSandboxRequest {
                network_policy: Some(unrestricted),
                ..CreateSandboxRequest::default()
            })
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn in_memory_provider_accepts_network_policy_satisfied_by_unrestricted_egress() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create_default(&provider).await;

        provider
            .set_network_policy(
                sandbox.id,
                SetNetworkPolicyRequest {
                    expires_at_unix_ms: None,
                    policy: None,
                    mode: crate::NetworkPolicyMode::AllowList,
                    allowed_hosts: vec!["*".to_string(), "bucket.s3.aws".to_string()],
                    demands: crate::NetworkPolicyDemands::default(),
                },
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn in_memory_provider_resolves_names_and_keeps_snapshots_after_delete() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create(&provider, named("web-app")).await;
        assert_eq!(
            provider.resolve_sandbox_id("web-app").await.unwrap(),
            sandbox.id
        );

        let snapshot = provider
            .create_snapshot(sandbox.id, CreateSnapshotRequest::default())
            .await
            .unwrap();
        provider.delete_sandbox(sandbox.id).await.unwrap();

        let listed = provider
            .list_snapshots(ListSnapshotsRequest {
                sandbox_id: Some(sandbox.id),
                ..ListSnapshotsRequest::default()
            })
            .await
            .unwrap();
        assert_eq!(listed.snapshots.len(), 1);
        assert_eq!(listed.snapshots[0].id, snapshot.id);

        provider.delete_snapshot(snapshot.id).await.unwrap();
        assert!(matches!(
            provider.delete_snapshot(snapshot.id).await,
            Err(SandboxError::SnapshotNotFound { snapshot_id }) if snapshot_id == snapshot.id
        ));
        create(&provider, named("web-app")).await;
    }

    #[tokio::test]
    async fn in_memory_provider_lists_unnamed_sandboxes_under_their_uuid() {
        let provider = InMemorySandboxProvider::new();
        let unnamed = create_default(&provider).await;
        create(&provider, named("api")).await;

        let by_uuid_prefix = provider
            .list_sandboxes(ListSandboxesRequest {
                name_prefix: Some(unnamed.id.to_string()[..8].to_string()),
                ..ListSandboxesRequest::default()
            })
            .await
            .unwrap();
        assert_eq!(by_uuid_prefix.sandboxes.len(), 1);
        assert_eq!(by_uuid_prefix.sandboxes[0].id, unnamed.id);

        let first_page = provider
            .list_sandboxes(ListSandboxesRequest {
                sort_by: Some("name".to_string()),
                limit: Some(1),
                ..ListSandboxesRequest::default()
            })
            .await
            .unwrap();
        assert_eq!(first_page.sandboxes.len(), 1);
        let second_page = provider
            .list_sandboxes(ListSandboxesRequest {
                sort_by: Some("name".to_string()),
                limit: Some(1),
                cursor: first_page.next_cursor,
                ..ListSandboxesRequest::default()
            })
            .await
            .unwrap();
        assert_eq!(second_page.sandboxes.len(), 1);
        assert!(second_page.next_cursor.is_none());
        assert_ne!(first_page.sandboxes[0].id, second_page.sandboxes[0].id);
    }

    #[tokio::test]
    async fn in_memory_provider_rejects_name_and_uuid_alias_conflicts() {
        let provider = InMemorySandboxProvider::new();
        let existing = create(&provider, named("shared")).await;

        assert!(matches!(
            provider.create_sandbox(named("shared")).await,
            Err(SandboxError::Conflict { .. })
        ));
        assert!(matches!(
            provider
                .create_sandbox(named(&existing.id.to_string()))
                .await,
            Err(SandboxError::Conflict { .. })
        ));

        let aliased = SandboxId::new();
        let created = create(&provider, named(&aliased.to_string())).await;
        assert_eq!(created.id, aliased);
        assert_eq!(created.name, None);
    }

    #[tokio::test]
    async fn in_memory_provider_removes_ephemeral_sandboxes_on_stop_and_rejects_resume() {
        let provider = InMemorySandboxProvider::new();
        let ephemeral = create(&provider, named("scratch")).await;

        let stopped = provider.stop_sandbox(ephemeral.id).await.unwrap();
        assert_eq!(stopped.status, SandboxStatus::Stopped);
        assert!(matches!(
            provider.get_sandbox(ephemeral.id).await,
            Err(SandboxError::SandboxNotFound { .. })
        ));
        assert!(matches!(
            provider.resolve_sandbox_id("scratch").await,
            Err(SandboxError::SandboxNameNotFound { .. })
        ));
        assert!(matches!(
            provider.resume_sandbox(ephemeral.id).await,
            Err(SandboxError::SandboxNotFound { .. })
        ));
    }

    #[tokio::test]
    async fn in_memory_provider_rejects_work_on_stopped_sandboxes() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create(
            &provider,
            CreateSandboxRequest {
                persistent: true,
                ..CreateSandboxRequest::default()
            },
        )
        .await;
        provider.stop_sandbox(sandbox.id).await.unwrap();

        assert!(matches!(
            provider
                .create_command(
                    sandbox.id,
                    CreateCommandRequest {
                        argv: vec!["echo".to_string()],
                        ..CreateCommandRequest::default()
                    },
                )
                .await,
            Err(SandboxError::SandboxStopped { .. })
        ));
        assert!(matches!(
            provider
                .write_files(sandbox.id, WriteFilesRequest { files: Vec::new() })
                .await,
            Err(SandboxError::SandboxStopped { .. })
        ));
        assert!(matches!(
            provider
                .create_snapshot(sandbox.id, CreateSnapshotRequest::default())
                .await,
            Err(SandboxError::SandboxStopped { .. })
        ));
    }

    #[tokio::test]
    async fn in_memory_provider_matches_live_sandbox_name_for_snapshots_without_stored_name() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create(&provider, named("legacy")).await;
        let legacy = SnapshotInfo {
            id: SnapshotId::new(),
            sandbox_id: sandbox.id,
            source_sandbox_name: None,
            source_session_id: None,
            status: SnapshotStatus::Ready,
            created_at_unix_ms: 1,
            expires_at_unix_ms: None,
            label: None,
            architecture: None,
            image: None,
            default_cwd: None,
        };
        provider
            .with_state(|state| {
                state.snapshots.insert(legacy.id, legacy.clone());
                Ok(())
            })
            .unwrap();

        let listed = provider
            .list_snapshots(ListSnapshotsRequest {
                sandbox_name: Some("legacy".to_string()),
                ..ListSnapshotsRequest::default()
            })
            .await
            .unwrap();
        assert_eq!(listed.snapshots, vec![legacy]);
    }

    #[tokio::test]
    async fn in_memory_provider_replaces_routes_and_rejects_stopped_sandboxes() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create(
            &provider,
            CreateSandboxRequest {
                persistent: true,
                routes: vec![http_route("old", 3000)],
                ..CreateSandboxRequest::default()
            },
        )
        .await;

        let updated = provider
            .update_sandbox(
                sandbox.id,
                UpdateSandboxRequest {
                    routes: Some(vec![CreateSandboxRouteRequest {
                        name: "new".to_string(),
                        protocol: crate::SandboxRouteProtocol::Https,
                        target_port: 3443,
                    }]),
                    ..UpdateSandboxRequest::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(updated.routes.len(), 1);
        assert_eq!(updated.routes[0].name, "new");
        assert_eq!(updated.routes[0].url, "https://127.0.0.1:3443");
        assert_eq!(
            provider.get_sandbox(sandbox.id).await.unwrap().routes,
            updated.routes
        );

        provider.stop_sandbox(sandbox.id).await.unwrap();
        assert!(matches!(
            provider
                .update_sandbox(
                    sandbox.id,
                    UpdateSandboxRequest {
                        routes: Some(Vec::new()),
                        ..UpdateSandboxRequest::default()
                    },
                )
                .await,
            Err(SandboxError::InvalidRequest { .. })
        ));
    }

    #[tokio::test]
    async fn in_memory_provider_sets_timeout_from_now_and_allows_stopped_sandboxes() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create(
            &provider,
            CreateSandboxRequest {
                persistent: true,
                ..CreateSandboxRequest::default()
            },
        )
        .await;

        for timeout_ms in [0, MAX_SANDBOX_TIMEOUT_MS + 1] {
            assert!(matches!(
                provider
                    .update_sandbox(
                        sandbox.id,
                        UpdateSandboxRequest {
                            timeout_ms: Some(timeout_ms),
                            ..UpdateSandboxRequest::default()
                        },
                    )
                    .await,
                Err(SandboxError::InvalidRequest { .. })
            ));
        }

        let before = now_unix_ms();
        let first = provider
            .update_sandbox(
                sandbox.id,
                UpdateSandboxRequest {
                    timeout_ms: Some(600_000),
                    ..UpdateSandboxRequest::default()
                },
            )
            .await
            .unwrap();
        let after = now_unix_ms();
        let first_expires = first.expires_at_unix_ms.unwrap();
        assert!(first_expires >= before + 600_000);
        assert!(first_expires <= after + 600_000);

        let second = provider
            .update_sandbox(
                sandbox.id,
                UpdateSandboxRequest {
                    timeout_ms: Some(1_000),
                    ..UpdateSandboxRequest::default()
                },
            )
            .await
            .unwrap();
        let second_expires = second.expires_at_unix_ms.unwrap();
        assert!(second_expires < first_expires);
        assert_eq!(
            provider
                .get_sandbox(sandbox.id)
                .await
                .unwrap()
                .expires_at_unix_ms,
            Some(second_expires)
        );

        assert_eq!(
            provider.get_sandbox(sandbox.id).await.unwrap().timeout_ms,
            Some(1_000)
        );

        provider.stop_sandbox(sandbox.id).await.unwrap();
        let stopped = provider
            .update_sandbox(
                sandbox.id,
                UpdateSandboxRequest {
                    timeout_ms: Some(2_000),
                    ..UpdateSandboxRequest::default()
                },
            )
            .await
            .unwrap();
        assert!(stopped.expires_at_unix_ms.unwrap() >= now_unix_ms());
        assert_eq!(
            provider.get_sandbox(sandbox.id).await.unwrap().timeout_ms,
            Some(2_000)
        );
    }

    #[tokio::test]
    async fn in_memory_provider_reads_stored_file_contents() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create_default(&provider).await;
        write_file(&provider, sandbox.id, "/workspace/README.md", "SGVsbG8=").await;

        let read = read_file(&provider, sandbox.id, "/workspace/README.md")
            .await
            .unwrap();
        assert_eq!(
            read,
            ReadFileResponse {
                path: "/workspace/README.md".to_string(),
                content: b"Hello".to_vec(),
            }
        );

        assert!(matches!(
            read_file(&provider, sandbox.id, "/workspace/missing.txt").await,
            Err(SandboxError::FileNotFound { path }) if path == "/workspace/missing.txt"
        ));
        assert!(matches!(
            read_file(&provider, sandbox.id, "/workspace/../secret").await,
            Err(SandboxError::InvalidRequest { .. })
        ));
    }

    #[tokio::test]
    async fn in_memory_provider_rejects_invalid_stored_base64_on_read() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create_default(&provider).await;
        write_file(&provider, sandbox.id, "/workspace/broken.txt", "SGVsbG8").await;

        assert!(matches!(
            read_file(&provider, sandbox.id, "/workspace/broken.txt").await,
            Err(SandboxError::InvalidRequest { .. })
        ));
    }

    #[tokio::test]
    async fn in_memory_provider_caps_file_reads_at_read_limit() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create_default(&provider).await;

        let at_cap = format!("{}AAA=", "A".repeat(MAX_FILE_READ_BYTES / 3 * 4));
        write_file(&provider, sandbox.id, "/workspace/big.bin", &at_cap).await;
        let content = read_file(&provider, sandbox.id, "/workspace/big.bin")
            .await
            .unwrap()
            .content;
        assert_eq!(content.len(), MAX_FILE_READ_BYTES);

        let just_over = "A".repeat((MAX_FILE_READ_BYTES + 1) / 3 * 4);
        write_file(&provider, sandbox.id, "/workspace/big.bin", &just_over).await;
        assert!(matches!(
            read_file(&provider, sandbox.id, "/workspace/big.bin").await,
            Err(SandboxError::FileTooLarge { path, max_bytes })
                if path == "/workspace/big.bin" && max_bytes == MAX_FILE_READ_BYTES
        ));
    }

    #[tokio::test]
    async fn in_memory_provider_rejects_invalid_route_updates_without_mutation() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create(
            &provider,
            CreateSandboxRequest {
                routes: vec![http_route("web", 3000)],
                ..CreateSandboxRequest::default()
            },
        )
        .await;

        for routes in [
            vec![http_route("a", 4000), http_route("a", 4001)],
            vec![http_route("a", 4000), http_route("b", 4000)],
            vec![http_route("a", 0)],
        ] {
            assert!(matches!(
                provider
                    .update_sandbox(
                        sandbox.id,
                        UpdateSandboxRequest {
                            routes: Some(routes),
                            ..UpdateSandboxRequest::default()
                        },
                    )
                    .await,
                Err(SandboxError::InvalidRequest { .. })
            ));
        }
        assert_eq!(
            provider.get_sandbox(sandbox.id).await.unwrap().routes[0].name,
            "web"
        );
    }

    #[tokio::test]
    async fn in_memory_provider_update_sandbox_applies_routes_timeout_and_policy_together() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create(
            &provider,
            CreateSandboxRequest {
                persistent: true,
                routes: vec![http_route("old", 3000)],
                ..CreateSandboxRequest::default()
            },
        )
        .await;

        let updated = provider
            .update_sandbox(
                sandbox.id,
                UpdateSandboxRequest {
                    routes: Some(vec![CreateSandboxRouteRequest {
                        name: "new".to_string(),
                        protocol: crate::SandboxRouteProtocol::Https,
                        target_port: 3443,
                    }]),
                    timeout_ms: Some(600_000),
                    network_policy: Some(SetNetworkPolicyRequest {
                        expires_at_unix_ms: None,
                        mode: crate::NetworkPolicyMode::AllowList,
                        allowed_hosts: vec!["*".to_string()],
                        demands: crate::NetworkPolicyDemands::default(),
                        policy: None,
                    }),
                    ..UpdateSandboxRequest::default()
                },
            )
            .await
            .unwrap();

        assert_eq!(updated.routes.len(), 1);
        assert_eq!(updated.routes[0].name, "new");
        assert_eq!(updated.routes[0].url, "https://127.0.0.1:3443");
        assert_eq!(updated.timeout_ms, Some(600_000));
        assert_eq!(provider.get_sandbox(sandbox.id).await.unwrap(), updated);
    }

    #[tokio::test]
    async fn in_memory_provider_update_sandbox_changes_nothing_when_any_field_is_rejected() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create(
            &provider,
            CreateSandboxRequest {
                persistent: true,
                routes: vec![http_route("web", 3000)],
                timeout_ms: Some(60_000),
                ..CreateSandboxRequest::default()
            },
        )
        .await;
        let before = provider.get_sandbox(sandbox.id).await.unwrap();

        let deny_all = SetNetworkPolicyRequest {
            expires_at_unix_ms: None,
            mode: crate::NetworkPolicyMode::DenyAll,
            allowed_hosts: Vec::new(),
            demands: crate::NetworkPolicyDemands::default(),
            policy: None,
        };
        let rejected = [
            UpdateSandboxRequest {
                routes: Some(vec![http_route("api", 4000)]),
                timeout_ms: Some(1_000),
                network_policy: Some(deny_all),
                ..UpdateSandboxRequest::default()
            },
            UpdateSandboxRequest {
                routes: Some(vec![http_route("api", 4000)]),
                timeout_ms: Some(0),
                network_policy: None,
                ..UpdateSandboxRequest::default()
            },
            UpdateSandboxRequest {
                routes: Some(vec![http_route("a", 4000), http_route("b", 4000)]),
                timeout_ms: Some(1_000),
                network_policy: None,
                ..UpdateSandboxRequest::default()
            },
        ];
        for request in rejected {
            assert!(provider.update_sandbox(sandbox.id, request).await.is_err());
            assert_eq!(provider.get_sandbox(sandbox.id).await.unwrap(), before);
        }
    }

    #[tokio::test]
    async fn in_memory_provider_update_sandbox_rejects_routes_on_stopped_sandbox() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create(
            &provider,
            CreateSandboxRequest {
                persistent: true,
                timeout_ms: Some(60_000),
                ..CreateSandboxRequest::default()
            },
        )
        .await;
        provider.stop_sandbox(sandbox.id).await.unwrap();
        let before = provider.get_sandbox(sandbox.id).await.unwrap();

        assert!(matches!(
            provider
                .update_sandbox(
                    sandbox.id,
                    UpdateSandboxRequest {
                        routes: Some(vec![http_route("api", 4000)]),
                        timeout_ms: Some(1_000),
                        network_policy: None,
                        ..UpdateSandboxRequest::default()
                    },
                )
                .await,
            Err(SandboxError::InvalidRequest { .. })
        ));
        assert_eq!(provider.get_sandbox(sandbox.id).await.unwrap(), before);
    }

    #[tokio::test]
    async fn in_memory_provider_enforces_canonical_base64_padding_on_read() {
        let provider = InMemorySandboxProvider::new();
        let sandbox = create_default(&provider).await;
        let cases: [(&str, Option<Vec<u8>>); 4] = [
            ("Zg==", Some(b"f".to_vec())),
            ("Zm8=", Some(b"fo".to_vec())),
            ("Zh==", None),
            ("Zm9=", None),
        ];
        for (index, (contents, expected)) in cases.into_iter().enumerate() {
            let path = format!("/workspace/padding-{index}.txt");
            write_file(&provider, sandbox.id, &path, contents).await;
            let result = read_file(&provider, sandbox.id, &path).await;
            match expected {
                Some(content) => assert_eq!(result.unwrap().content, content, "{contents}"),
                None => assert!(
                    matches!(result, Err(SandboxError::InvalidRequest { .. })),
                    "{contents}"
                ),
            }
        }
    }

    #[tokio::test]
    async fn dial_policy_conversion_preserves_allowed_hosts_and_update_atomicity() {
        let policy = NetworkPolicy {
            mode: NetworkPolicyMode::AllowList,
            rules: vec![crate::HostRule {
                host: "api.github.com".to_string(),
                rules: Vec::new(),
            }],
            subnets: crate::SubnetPolicy::default(),
        };
        let dial = network_policy_to_dial_policy(&policy).unwrap();
        assert!(dial.default_allow);
        assert!(dial.check_host("api.github.com").is_ok());
        assert!(dial.check_host("evil.example.com").is_err());

        let redacted = policy.redacted();
        let dial_redacted = redacted_policy_to_dial_policy(&redacted).unwrap();
        assert!(dial_redacted.check_host("api.github.com").is_ok());
        assert!(dial_redacted.check_host("evil.example.com").is_err());

        // `policy: None` derives DialPolicy from `redacted()` rather than denying all.
        let provider = InMemorySandboxProvider::new();
        let created = create(
            &provider,
            CreateSandboxRequest {
                timeout_ms: Some(60_000),
                ..CreateSandboxRequest::default()
            },
        )
        .await;
        let legacy_req = SetNetworkPolicyRequest {
            expires_at_unix_ms: None,
            mode: NetworkPolicyMode::AllowAll,
            allowed_hosts: Vec::new(),
            demands: crate::NetworkPolicyDemands::default(),
            policy: None,
        };
        assert!(
            redacted_policy_to_dial_policy(&legacy_req.redacted())
                .unwrap()
                .default_allow
        );
        provider
            .set_network_policy(created.id, legacy_req)
            .await
            .unwrap();
        assert_eq!(
            provider
                .get_sandbox(created.id)
                .await
                .unwrap()
                .network_policy
                .unwrap()
                .mode,
            crate::RedactedNetworkPolicyMode::AllowAll
        );

        // Invalid network policy must reject update_sandbox BEFORE mutating timeout.
        let before = provider.get_sandbox(created.id).await.unwrap();
        let mut bad_policy = policy.clone();
        bad_policy.subnets.allow = vec!["not-a-cidr".to_string()];
        let bad_req = UpdateSandboxRequest {
            routes: None,
            timeout_ms: Some(1_000),
            network_policy: Some(SetNetworkPolicyRequest::from_policy(bad_policy)),
            ..UpdateSandboxRequest::default()
        };
        assert!(provider.update_sandbox(created.id, bad_req).await.is_err());
        assert_eq!(provider.get_sandbox(created.id).await.unwrap(), before);
    }

    #[tokio::test]
    async fn session_lifecycle_rotates_on_resume_caps_retired_and_signals_scb_shutdown() {
        let provider = InMemorySandboxProvider::new();
        let created = create(
            &provider,
            CreateSandboxRequest {
                name: Some("sess-box".to_string()),
                persistent: true,
                ..CreateSandboxRequest::default()
            },
        )
        .await;
        let first_session = created.current_session_id;
        assert!(first_session
            .to_string()
            .starts_with(crate::SESSION_ID_PREFIX));

        // Embedded SCB session matches current session and fires shutdown watch on stop.
        let embedded = provider
            .embedded_scb_session(created.id)
            .await
            .unwrap()
            .expect("in-memory provider exposes embedded SCB session");
        assert_eq!(embedded.session_id, first_session);
        let mut shutdown_rx = embedded.shutdown;
        assert!(!*shutdown_rx.borrow());

        // Snapshot records the active source_session_id.
        let snap = provider
            .create_snapshot(created.id, CreateSnapshotRequest::default())
            .await
            .unwrap();
        assert_eq!(snap.source_session_id, Some(first_session));

        // Stopping keeps current_session_id until resume, and triggers SCB shutdown immediately.
        let stopped = provider.stop_sandbox(created.id).await.unwrap();
        assert_eq!(stopped.current_session_id, first_session);
        assert_eq!(stopped.status, SandboxStatus::Stopped);
        assert!(shutdown_rx.changed().await.is_ok() || *shutdown_rx.borrow());
        assert!(*shutdown_rx.borrow());
        assert!(matches!(
            provider.resolve_session(first_session).await.unwrap(),
            crate::ResolvedSession::Current(ref info) if info.current_session_id == first_session
        ));

        // Resuming rotates current_session_id and retires the previous session.
        let resumed = provider.resume_sandbox(created.id).await.unwrap();
        let second_session = resumed.current_session_id;
        assert_ne!(second_session, first_session);
        assert!(matches!(
            provider.resolve_session(second_session).await.unwrap(),
            crate::ResolvedSession::Current(ref info) if info.current_session_id == second_session
        ));
        assert!(matches!(
            provider.resolve_session(first_session).await.unwrap(),
            crate::ResolvedSession::Retired { ref retired, .. } if retired.id == first_session
        ));

        // Fork mints an independent SessionId.
        let forked = provider
            .fork_sandbox(created.id, crate::ForkSandboxRequest::default())
            .await
            .unwrap();
        assert_ne!(forked.current_session_id, second_session);
        assert_ne!(forked.current_session_id, first_session);

        // Repeated stop/resume enforces MAX_RETIRED_SESSIONS cap.
        let mut rotated = vec![first_session, second_session];
        for _ in 0..(crate::MAX_RETIRED_SESSIONS + 2) {
            provider.stop_sandbox(created.id).await.unwrap();
            let next = provider.resume_sandbox(created.id).await.unwrap();
            rotated.push(next.current_session_id);
        }
        assert!(matches!(
            provider.resolve_session(rotated[0]).await,
            Err(SandboxError::SessionNotFound { .. })
        ));
        let newest_retired = rotated[rotated.len() - 2];
        assert!(matches!(
            provider.resolve_session(newest_retired).await.unwrap(),
            crate::ResolvedSession::Retired { ref retired, .. } if retired.id == newest_retired
        ));

        // Deleting the sandbox clears both current and retired session history.
        let latest_session = *rotated.last().unwrap();
        provider.delete_sandbox(created.id).await.unwrap();
        assert!(matches!(
            provider.resolve_session(latest_session).await,
            Err(SandboxError::SessionNotFound { .. })
        ));
        assert!(matches!(
            provider.resolve_session(newest_retired).await,
            Err(SandboxError::SessionNotFound { .. })
        ));
    }
}
