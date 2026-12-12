//! Guest-agent seam for command, file, and snapshot operations.

use crate::runtime::egress_trust::EgressTrustPaths;
use crate::runtime::local_socket::LocalStream;
use crate::{
    CommandId, CommandInfo, CommandOutput, CommandStatus, CommandWait, CreateCommandRequest,
    CreateSnapshotRequest, FileWrite, PtySessionStream, ReadFileRequest, ReadFileResponse,
    SandboxError, SandboxId, SandboxResult, SnapshotId, SnapshotInfo, SnapshotStatus,
    StartPtyRequest, WriteFilesRequest, WriteFilesResponse,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use guest_sandbox_protocol::{read_frame, write_frame};
use guest_sandbox_protocol::{
    validate_pty_dimensions, AgentErrorCode, AgentFileEntry, AgentIdentity, AgentRequest,
    AgentResponse, BROKER_TRUST_PROTOCOL_VERSION, FREEZE_FILESYSTEM_PROTOCOL_VERSION,
    INTERACTIVE_PTY_PROTOCOL_VERSION,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::{mpsc, Arc, Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use uuid::Uuid;

const MAX_FILES_PER_WRITE: usize = 4096;
const MAX_READ_FILE_BYTES: usize = 8 * 1024 * 1024;
const MAX_READ_FILE_BASE64_CHARS: usize = MAX_READ_FILE_BYTES / 3 * 4 + 4;
const AGENT_IDEMPOTENT_RUN_COMMAND_PROTOCOL_VERSION: u16 = 1;
const AGENT_RUN_COMMAND_TIMEOUT_PROTOCOL_VERSION: u16 = 2;
const AGENT_READ_FILE_PROTOCOL_VERSION: u16 = 2;
const AGENT_CONNECT_RETRY_DELAY: Duration = Duration::from_millis(100);
const AGENT_COMMAND_POLL_INTERVAL: Duration = Duration::from_millis(250);
const AGENT_CONTROL_ADMISSION_TIMEOUT: Duration = Duration::from_secs(5);
const AGENT_CONTROL_IO_TIMEOUT: Duration = Duration::from_secs(5);
const AGENT_COMMAND_IO_TIMEOUT: Duration = Duration::from_mins(10);
const AGENT_WAIT_DEADLINE_WATCHDOG_BUFFER: Duration = Duration::from_millis(100);
const AGENT_RUNTIME_RECV_TIMEOUT: Duration = Duration::from_secs(125);
const AGENT_WORKER_RESPONSE_BUFFER: Duration = Duration::from_secs(5);
const MAX_ACTIVE_PROXY_PIPES_PER_SANDBOX: usize = 64;
const MAX_ACTIVE_AGENT_TRANSPORTS_PER_SANDBOX: usize = 1;
const MAX_VSOCK_MUX_RESPONSE_BYTES: usize = 64;
const DEFAULT_GUEST_NODE_OPTIONS: &str = "--openssl-config=/etc/guest-sandbox/node-openssl.cnf";

/// Wire framing negotiated on the host Unix socket before guest-agent RPC or proxy frames.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum AgentSocketProtocol {
    /// Raw framed protocol directly over the Unix domain socket (macOS VZ runner).
    #[default]
    Direct,
    /// Firecracker hybrid vsock mux (`CONNECT <port>\n` -> `OK <host_port>\n`).
    VsockMux {
        /// Guest vsock listening port (for example `1024`).
        port: u32,
    },
}

/// Host Unix socket path and wire handshake protocol for reaching a sandbox's guest agent.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentSocketEndpoint {
    /// Host Unix domain socket path.
    pub path: PathBuf,
    /// Protocol used to establish a guest-agent stream over `path`.
    pub protocol: AgentSocketProtocol,
}

impl AgentSocketEndpoint {
    /// Create a direct Unix socket endpoint (no framing handshake).
    #[must_use]
    pub const fn direct(path: PathBuf) -> Self {
        Self {
            path,
            protocol: AgentSocketProtocol::Direct,
        }
    }

    /// Create a Firecracker hybrid vsock mux endpoint targeting `port`.
    #[must_use]
    pub const fn vsock_mux(path: PathBuf, port: u32) -> Self {
        Self {
            path,
            protocol: AgentSocketProtocol::VsockMux { port },
        }
    }
}

/// Handle to one sandbox's guest-agent Unix domain socket and admission limits.
#[derive(Clone)]
pub struct AgentSocketHandle {
    socket_path: PathBuf,
    protocol: AgentSocketProtocol,
    active_transports: Arc<Semaphore>,
    expected_identity: Arc<Mutex<Option<AgentIdentity>>>,
    active_proxy_pipes: Arc<Semaphore>,
    proxy_pipe_high_water: Arc<AtomicUsize>,
}

/// Permit guarding one active host-to-guest proxied TCP connection.
pub struct ProxyPipePermit {
    _permit: OwnedSemaphorePermit,
    active_pipes: usize,
    high_water_pipes: usize,
}

impl ProxyPipePermit {
    /// Active proxy pipes at the moment this permit was acquired.
    #[must_use]
    pub fn active_pipes(&self) -> usize {
        self.active_pipes
    }

    /// High-water mark of concurrent proxy pipes observed on this sandbox.
    #[must_use]
    pub fn high_water_pipes(&self) -> usize {
        self.high_water_pipes
    }
}

impl AgentSocketHandle {
    /// Create a new handle wrapping `socket_path` using [`AgentSocketProtocol::Direct`].
    #[must_use]
    pub fn new(socket_path: PathBuf) -> Self {
        Self::with_protocol(socket_path, AgentSocketProtocol::Direct)
    }

    /// Create a new handle from an [`AgentSocketEndpoint`].
    #[must_use]
    pub fn with_endpoint(endpoint: AgentSocketEndpoint) -> Self {
        Self::with_protocol(endpoint.path, endpoint.protocol)
    }

    /// Create a new handle wrapping `socket_path` with an explicit [`AgentSocketProtocol`].
    #[must_use]
    pub fn with_protocol(socket_path: PathBuf, protocol: AgentSocketProtocol) -> Self {
        Self {
            socket_path,
            protocol,
            active_transports: Arc::new(Semaphore::new(MAX_ACTIVE_AGENT_TRANSPORTS_PER_SANDBOX)),
            expected_identity: Arc::new(Mutex::new(None)),
            active_proxy_pipes: Arc::new(Semaphore::new(MAX_ACTIVE_PROXY_PIPES_PER_SANDBOX)),
            proxy_pipe_high_water: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Return the underlying Unix socket path.
    #[must_use]
    pub fn socket_path(&self) -> &PathBuf {
        &self.socket_path
    }

    /// Return the configured wire handshake protocol for this socket.
    #[must_use]
    pub const fn protocol(&self) -> AgentSocketProtocol {
        self.protocol
    }

    /// Return the socket path and wire handshake protocol as an [`AgentSocketEndpoint`].
    #[must_use]
    pub fn endpoint(&self) -> AgentSocketEndpoint {
        AgentSocketEndpoint {
            path: self.socket_path.clone(),
            protocol: self.protocol,
        }
    }

    /// Open a guest-agent Unix stream, performing the Firecracker hybrid vsock mux
    /// handshake (`CONNECT <port>\n` -> `OK <host_port>\n`) when configured.
    ///
    /// In `VsockMux` mode, the reply line is read byte-by-byte (capped at 64 bytes) so
    /// subsequent binary protocol frames or proxied TCP bytes are never over-read into a
    /// dropped buffer.
    pub async fn connect(&self) -> std::io::Result<LocalStream> {
        let mut stream = LocalStream::connect(&self.socket_path).await?;
        match self.protocol {
            AgentSocketProtocol::Direct => Ok(stream),
            AgentSocketProtocol::VsockMux { port } => {
                let request = format!("CONNECT {port}\n");
                stream.write_all(request.as_bytes()).await?;

                let mut line = [0u8; MAX_VSOCK_MUX_RESPONSE_BYTES];
                let mut len = 0usize;
                loop {
                    if len == line.len() {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!(
                                "vsock mux handshake response exceeded {MAX_VSOCK_MUX_RESPONSE_BYTES} bytes"
                            ),
                        ));
                    }
                    let mut byte = [0u8; 1];
                    let n = stream.read(&mut byte).await?;
                    if n == 0 {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            format!(
                                "vsock mux handshake closed before reply for port {port} (received {len} bytes)"
                            ),
                        ));
                    }
                    line[len] = byte[0];
                    len += 1;
                    if byte[0] == b'\n' {
                        break;
                    }
                }

                let reply = std::str::from_utf8(&line[..len]).map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "vsock mux handshake response was not valid UTF-8",
                    )
                })?;
                let trimmed = reply.strip_suffix('\n').unwrap_or(reply);
                let trimmed = trimmed.strip_suffix('\r').unwrap_or(trimmed);
                let Some(host_port) = trimmed.strip_prefix("OK ") else {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::ConnectionRefused,
                        format!("vsock mux handshake rejected port {port}: {trimmed}"),
                    ));
                };
                if host_port.is_empty() || host_port.parse::<u32>().is_err() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("vsock mux handshake returned invalid host port: {trimmed}"),
                    ));
                }
                Ok(stream)
            }
        }
    }

    /// Acquire the serialized transport permit for talking to the guest agent.
    pub async fn acquire_transport(&self) -> Option<OwnedSemaphorePermit> {
        self.active_transports.clone().acquire_owned().await.ok()
    }

    /// Number of currently active guest-agent RPC transports.
    #[must_use]
    pub fn active_transports(&self) -> usize {
        MAX_ACTIVE_AGENT_TRANSPORTS_PER_SANDBOX - self.active_transports.available_permits()
    }

    /// Maximum number of concurrent guest-agent RPC transports per sandbox.
    #[must_use]
    pub fn transport_limit() -> usize {
        MAX_ACTIVE_AGENT_TRANSPORTS_PER_SANDBOX
    }

    fn set_expected_identity(&self, identity: Option<AgentIdentity>) -> SandboxResult<()> {
        *self
            .expected_identity
            .lock()
            .map_err(|_| SandboxError::provider("guest-agent identity lock poisoned"))? = identity;
        Ok(())
    }

    fn expected_identity(&self) -> SandboxResult<Option<AgentIdentity>> {
        self.expected_identity
            .lock()
            .map(|identity| identity.clone())
            .map_err(|_| SandboxError::provider("guest-agent identity lock poisoned"))
    }

    /// Acquire a bounded proxy-pipe permit for forwarding one client connection.
    pub async fn acquire_proxy_pipe(&self) -> Option<ProxyPipePermit> {
        let permit = self.active_proxy_pipes.clone().acquire_owned().await.ok()?;
        let active_pipes = self.active_proxy_pipes();
        let high_water_pipes = self.update_proxy_pipe_high_water(active_pipes);
        Some(ProxyPipePermit {
            _permit: permit,
            active_pipes,
            high_water_pipes,
        })
    }

    /// Number of currently open proxy pipes for this sandbox.
    #[must_use]
    pub fn active_proxy_pipes(&self) -> usize {
        MAX_ACTIVE_PROXY_PIPES_PER_SANDBOX - self.active_proxy_pipes.available_permits()
    }

    /// Peak number of concurrent proxy pipes seen on this sandbox.
    #[must_use]
    pub fn proxy_pipe_high_water(&self) -> usize {
        self.proxy_pipe_high_water.load(Ordering::Relaxed)
    }

    /// Maximum number of concurrent proxy pipes allowed per sandbox.
    #[must_use]
    pub fn proxy_pipe_limit() -> usize {
        MAX_ACTIVE_PROXY_PIPES_PER_SANDBOX
    }

    fn update_proxy_pipe_high_water(&self, active_pipes: usize) -> usize {
        let mut current = self.proxy_pipe_high_water.load(Ordering::Relaxed);
        while active_pipes > current {
            match self.proxy_pipe_high_water.compare_exchange_weak(
                current,
                active_pipes,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => return active_pipes,
                Err(observed) => current = observed,
            }
        }
        current
    }
}

/// Result returned by guest-agent operations, separating control-plane transport errors
/// from domain-level sandbox errors.
pub type AgentResult<T> = Result<T, AgentOperationError>;

/// Error returned by a [`SandboxAgent`] operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AgentOperationError {
    /// Control-plane transport, timeout, or state-loss failure.
    Control(AgentControlError),
    /// Domain-level sandbox error that does not imply agent failure.
    Operation(SandboxError),
}

impl From<SandboxError> for AgentOperationError {
    fn from(error: SandboxError) -> Self {
        Self::Operation(error)
    }
}

/// Classification of a guest-agent control-plane failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgentControlFailure {
    /// Host transport admission queue timed out before connecting.
    AdmissionTimeout,
    /// Bounded command wait timed out.
    WaitTimeout,
    /// Transport error while waiting for a command with a bounded deadline.
    WaitTransport,
    /// Worker watchdog fired before the RPC returned.
    RuntimeWatchdog,
    /// Connecting to the guest-agent socket failed.
    Connect,
    /// Writing the framed request failed.
    Write,
    /// Reading the framed response timed out.
    ReadTimeout,
    /// Reading or decoding the framed response failed.
    Read,
    /// Guest agent lost remembered command state (for example after an unexpected restart).
    StateLost,
}

/// Structured detail for a guest-agent control-plane failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AgentControlError {
    /// Classified failure category.
    pub failure: AgentControlFailure,
    /// Protocol request name that failed.
    pub request_kind: &'static str,
    /// Whether the guest agent may already have accepted the request.
    pub request_accepted: bool,
    /// Human-readable error detail.
    pub detail: String,
}

type AgentControlResult<T> = Result<T, AgentControlError>;

impl AgentControlError {
    /// Build a new control error.
    #[must_use]
    pub fn new(
        failure: AgentControlFailure,
        request_kind: &'static str,
        request_accepted: bool,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            failure,
            request_kind,
            request_accepted,
            detail: detail.into(),
        }
    }

    /// Disposition string for failures that leave the sandbox running without probing health.
    #[must_use]
    pub fn health_probe_free_disposition(&self) -> Option<&'static str> {
        match self.failure {
            AgentControlFailure::AdmissionTimeout => Some("deferred by host control admission"),
            AgentControlFailure::WaitTimeout => Some("reached its bounded command wait deadline"),
            AgentControlFailure::WaitTransport => {
                Some("failed during bounded command wait transport")
            }
            AgentControlFailure::RuntimeWatchdog
            | AgentControlFailure::Connect
            | AgentControlFailure::Write
            | AgentControlFailure::ReadTimeout
            | AgentControlFailure::Read
            | AgentControlFailure::StateLost => None,
        }
    }

    /// True when this failure indicates the guest agent lost in-memory state.
    #[must_use]
    pub fn is_state_loss(&self) -> bool {
        self.failure == AgentControlFailure::StateLost
    }

    fn is_retryable_before_acceptance(&self) -> bool {
        !self.request_accepted
            && matches!(
                self.failure,
                AgentControlFailure::Connect | AgentControlFailure::Write
            )
    }
}

impl std::fmt::Display for AgentControlError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "guest-agent control failure kind={:?} request={} accepted={}: {}",
            self.failure, self.request_kind, self.request_accepted, self.detail
        )
    }
}

/// Outcome of probing a sandbox's guest-agent health and boot identity.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AgentHealth {
    /// Guest agent responded and matches its expected boot-scoped identity.
    SameInstance {
        /// Process identity reported by the guest agent, if supported.
        identity: Option<AgentIdentity>,
    },
    /// Guest agent responded with a different process identity than initially observed.
    Restarted {
        /// Previously recorded identity.
        expected: Option<AgentIdentity>,
        /// Newly observed identity.
        observed: Option<AgentIdentity>,
    },
    /// Guest agent could not be reached or failed health verification.
    Unavailable {
        /// Diagnostic error detail.
        detail: String,
    },
}

/// Fakeable guest-agent boundary.
pub trait SandboxAgent: Send + Sync {
    /// Register an in-memory or non-socketed sandbox with the agent.
    fn register(&self, sandbox_id: SandboxId) -> SandboxResult<()>;

    /// Register a Unix-socket protocol client for `sandbox_id` using [`AgentSocketProtocol::Direct`].
    fn register_protocol_client(
        &self,
        sandbox_id: SandboxId,
        socket_path: PathBuf,
    ) -> SandboxResult<AgentSocketHandle> {
        let _ = (sandbox_id, socket_path);
        Err(SandboxError::provider(
            "protocol agent socket path missing for in-memory sandbox",
        ))
    }

    /// Register a Unix-socket protocol client for `sandbox_id` with an explicit endpoint and
    /// wire handshake protocol.
    fn register_protocol_endpoint(
        &self,
        sandbox_id: SandboxId,
        endpoint: AgentSocketEndpoint,
    ) -> SandboxResult<AgentSocketHandle> {
        match endpoint.protocol {
            AgentSocketProtocol::Direct => self.register_protocol_client(sandbox_id, endpoint.path),
            AgentSocketProtocol::VsockMux { .. } => Err(SandboxError::unsupported(
                "vsock mux guest-agent transport is unsupported by this agent backend",
            )),
        }
    }

    /// Remove all client and command state for `sandbox_id`.
    fn unregister(&self, sandbox_id: SandboxId) -> SandboxResult<()>;

    /// Detach the guest-agent transport while retaining remembered command
    /// metadata so a process-persistent resume can continue querying surviving
    /// command IDs. Defaults to [`Self::unregister`] for backends that do not
    /// separate transport from command metadata.
    fn detach_transport(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.unregister(sandbox_id)
    }

    /// Export non-output command metadata for `sandbox_id` so process-persistent
    /// checkpoints can survive daemon restarts.
    fn export_commands(&self, _sandbox_id: SandboxId) -> SandboxResult<Vec<CommandInfo>> {
        Ok(Vec::new())
    }

    /// Restore previously exported command metadata for `sandbox_id` after a
    /// daemon restart or process-persistent resume.
    fn import_commands(
        &self,
        _sandbox_id: SandboxId,
        _commands: Vec<CommandInfo>,
    ) -> SandboxResult<()> {
        Ok(())
    }

    /// Install an egress broker CA certificate through the privileged guest-agent RPC.
    ///
    /// Returns `Ok(Some(paths))` when the guest reports the installed trust paths,
    /// or `Ok(None)` for older guests that send an empty `InstallTrustOk` frame.
    fn install_broker_trust(
        &self,
        _sandbox_id: SandboxId,
        _certificate: String,
    ) -> AgentResult<Option<EgressTrustPaths>> {
        Err(SandboxError::unsupported("broker_trust").into())
    }

    /// Start a command inside `sandbox_id`.
    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo>;

    /// Inspect or wait for a command inside `sandbox_id`.
    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo>;

    /// Cancel (SIGTERM) a command inside `sandbox_id`.
    fn cancel_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo>;

    /// Send an arbitrary POSIX signal to a command inside `sandbox_id`.
    fn signal_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        signal: i32,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        if signal == 15 {
            self.cancel_command(sandbox_id, command_id, now_unix_ms)
        } else {
            Err(SandboxError::unsupported("command_signal").into())
        }
    }

    /// Write files into `sandbox_id`.
    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> AgentResult<WriteFilesResponse>;

    /// Read one file from `sandbox_id`.
    fn read_file(
        &self,
        sandbox_id: SandboxId,
        request: ReadFileRequest,
    ) -> AgentResult<ReadFileResponse>;

    /// Flush guest state and prepare snapshot metadata for `sandbox_id`.
    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
        now_unix_ms: u64,
    ) -> AgentResult<SnapshotInfo>;

    /// Flush the guest filesystem before stopping a persistent sandbox.
    fn sync_filesystem(&self, sandbox_id: SandboxId) -> AgentResult<()> {
        let _ = sandbox_id;
        Ok(())
    }

    /// Freeze the guest root filesystem (`FIFREEZE`) with a guest-side auto-thaw
    /// watchdog (`timeout_ms`). Defaults to `Unsupported` for fake/in-memory agents
    /// and older guest-agent binaries so callers can fall back to `sync_filesystem`.
    fn freeze_filesystem(&self, sandbox_id: SandboxId, timeout_ms: u64) -> AgentResult<()> {
        let _ = (sandbox_id, timeout_ms);
        Err(SandboxError::unsupported("freeze_filesystem").into())
    }

    /// Thaw a previously frozen guest root filesystem (`FITHAW`), returning
    /// `Ok(true)` if the filesystem was still frozen at thaw time or `Ok(false)`
    /// if the guest auto-thaw watchdog had already fired.
    fn thaw_filesystem(&self, sandbox_id: SandboxId) -> AgentResult<bool> {
        let _ = sandbox_id;
        Err(SandboxError::unsupported("thaw_filesystem").into())
    }

    /// Set the guest wall clock (`CLOCK_REALTIME`) to host UTC (for example after VM restore).
    fn set_clock(
        &self,
        sandbox_id: SandboxId,
        unix_seconds: i64,
        subsec_nanos: u32,
    ) -> AgentResult<()> {
        let _ = (sandbox_id, unix_seconds, subsec_nanos);
        Err(SandboxError::unsupported("set_clock").into())
    }

    /// Register the guest egress trust paths injected into command environments.
    fn set_egress_trust(
        &self,
        sandbox_id: SandboxId,
        paths: Option<EgressTrustPaths>,
    ) -> SandboxResult<()> {
        let _ = (sandbox_id, paths);
        Ok(())
    }

    /// Probe the guest agent and verify its boot-scoped process identity.
    fn probe_health(&self, sandbox_id: SandboxId) -> AgentHealth;

    /// Check whether the guest agent for `sandbox_id` supports interactive PTY (`v5+`).
    fn check_pty_ready(&self, _sandbox_id: SandboxId) -> SandboxResult<()> {
        Err(SandboxError::unsupported("interactive_pty"))
    }

    /// Prepare the guest-agent socket handle, protocol identity, and enriched
    /// command environment for opening an interactive PTY stream.
    fn prepare_pty_session(
        &self,
        _sandbox_id: SandboxId,
        _request: StartPtyRequest,
    ) -> SandboxResult<(AgentSocketHandle, StartPtyRequest)> {
        Err(SandboxError::unsupported("interactive_pty"))
    }
}

/// Guest-agent client that speaks the local sandbox protocol over Unix sockets.
#[derive(Default)]
pub struct ProtocolAgent {
    clients: Mutex<BTreeMap<SandboxId, ProtocolClient>>,
    commands: Mutex<BTreeMap<(SandboxId, CommandId), ProtocolCommandMetadata>>,
    egress_trust: Mutex<BTreeMap<SandboxId, EgressTrustPaths>>,
}

#[derive(Clone)]
struct ProtocolClient {
    socket: AgentSocketHandle,
}

#[derive(Clone)]
struct ProtocolCommandMetadata {
    status: CommandStatus,
    argv: Vec<String>,
    cwd: Option<String>,
    started_at_unix_ms: Option<u64>,
    finished_at_unix_ms: Option<u64>,
    exit_code: Option<i32>,
    output: CommandOutput,
}

/// Default guest-agent implementation dispatching between protocol sockets and in-memory fallback.
#[derive(Default)]
pub struct DefaultAgent {
    in_memory: InMemoryAgent,
    protocol: ProtocolAgent,
}

impl SandboxAgent for DefaultAgent {
    fn install_broker_trust(
        &self,
        sandbox_id: SandboxId,
        certificate: String,
    ) -> AgentResult<Option<EgressTrustPaths>> {
        self.protocol.install_broker_trust(sandbox_id, certificate)
    }

    fn signal_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        signal: i32,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        if self.protocol.has_client(sandbox_id)? {
            self.protocol
                .signal_command(sandbox_id, command_id, signal, now_unix_ms)
        } else {
            self.in_memory
                .signal_command(sandbox_id, command_id, signal, now_unix_ms)
        }
    }
    fn register(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.in_memory.register(sandbox_id)
    }

    fn register_protocol_client(
        &self,
        sandbox_id: SandboxId,
        socket_path: PathBuf,
    ) -> SandboxResult<AgentSocketHandle> {
        self.protocol
            .register_protocol_client(sandbox_id, socket_path)
    }

    fn register_protocol_endpoint(
        &self,
        sandbox_id: SandboxId,
        endpoint: AgentSocketEndpoint,
    ) -> SandboxResult<AgentSocketHandle> {
        self.protocol
            .register_protocol_endpoint(sandbox_id, endpoint)
    }

    fn unregister(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.in_memory.unregister(sandbox_id)?;
        self.protocol.unregister(sandbox_id)
    }

    fn detach_transport(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.in_memory.detach_transport(sandbox_id)?;
        self.protocol.detach_transport(sandbox_id)
    }

    fn export_commands(&self, sandbox_id: SandboxId) -> SandboxResult<Vec<CommandInfo>> {
        let mut commands = self.protocol.export_commands(sandbox_id)?;
        if commands.is_empty() {
            commands = self.in_memory.export_commands(sandbox_id)?;
        }
        Ok(commands)
    }

    fn import_commands(
        &self,
        sandbox_id: SandboxId,
        commands: Vec<CommandInfo>,
    ) -> SandboxResult<()> {
        self.in_memory
            .import_commands(sandbox_id, commands.clone())?;
        self.protocol.import_commands(sandbox_id, commands)
    }

    fn set_egress_trust(
        &self,
        sandbox_id: SandboxId,
        paths: Option<EgressTrustPaths>,
    ) -> SandboxResult<()> {
        self.protocol.set_egress_trust(sandbox_id, paths)
    }

    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        if self.protocol.has_client(sandbox_id)? {
            self.protocol
                .create_command(sandbox_id, request, now_unix_ms)
        } else {
            self.in_memory
                .create_command(sandbox_id, request, now_unix_ms)
        }
    }

    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        if self.protocol.has_client(sandbox_id)? {
            self.protocol
                .get_command(sandbox_id, command_id, wait, now_unix_ms)
        } else {
            self.in_memory
                .get_command(sandbox_id, command_id, wait, now_unix_ms)
        }
    }

    fn cancel_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        if self.protocol.has_client(sandbox_id)? {
            self.protocol
                .cancel_command(sandbox_id, command_id, now_unix_ms)
        } else {
            self.in_memory
                .cancel_command(sandbox_id, command_id, now_unix_ms)
        }
    }

    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> AgentResult<WriteFilesResponse> {
        if self.protocol.has_client(sandbox_id)? {
            self.protocol.write_files(sandbox_id, request)
        } else {
            self.in_memory.write_files(sandbox_id, request)
        }
    }

    fn read_file(
        &self,
        sandbox_id: SandboxId,
        request: ReadFileRequest,
    ) -> AgentResult<ReadFileResponse> {
        if self.protocol.has_client(sandbox_id)? {
            self.protocol.read_file(sandbox_id, request)
        } else {
            self.in_memory.read_file(sandbox_id, request)
        }
    }

    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
        now_unix_ms: u64,
    ) -> AgentResult<SnapshotInfo> {
        if self.protocol.has_client(sandbox_id)? {
            self.protocol
                .create_snapshot(sandbox_id, request, now_unix_ms)
        } else {
            self.in_memory
                .create_snapshot(sandbox_id, request, now_unix_ms)
        }
    }

    fn sync_filesystem(&self, sandbox_id: SandboxId) -> AgentResult<()> {
        if self.protocol.has_client(sandbox_id)? {
            self.protocol.sync_filesystem(sandbox_id)
        } else {
            self.in_memory.sync_filesystem(sandbox_id)
        }
    }

    fn freeze_filesystem(&self, sandbox_id: SandboxId, timeout_ms: u64) -> AgentResult<()> {
        if self.protocol.has_client(sandbox_id)? {
            self.protocol.freeze_filesystem(sandbox_id, timeout_ms)
        } else {
            self.in_memory.freeze_filesystem(sandbox_id, timeout_ms)
        }
    }

    fn thaw_filesystem(&self, sandbox_id: SandboxId) -> AgentResult<bool> {
        if self.protocol.has_client(sandbox_id)? {
            self.protocol.thaw_filesystem(sandbox_id)
        } else {
            self.in_memory.thaw_filesystem(sandbox_id)
        }
    }

    fn set_clock(
        &self,
        sandbox_id: SandboxId,
        unix_seconds: i64,
        subsec_nanos: u32,
    ) -> AgentResult<()> {
        if self.protocol.has_client(sandbox_id)? {
            self.protocol
                .set_clock(sandbox_id, unix_seconds, subsec_nanos)
        } else {
            self.in_memory
                .set_clock(sandbox_id, unix_seconds, subsec_nanos)
        }
    }

    fn probe_health(&self, sandbox_id: SandboxId) -> AgentHealth {
        if self.protocol.has_client(sandbox_id).unwrap_or(false) {
            self.protocol.probe_health(sandbox_id)
        } else {
            self.in_memory.probe_health(sandbox_id)
        }
    }

    fn check_pty_ready(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        if self.protocol.has_client(sandbox_id)? {
            self.protocol.check_pty_ready(sandbox_id)
        } else {
            self.in_memory.check_pty_ready(sandbox_id)
        }
    }

    fn prepare_pty_session(
        &self,
        sandbox_id: SandboxId,
        request: StartPtyRequest,
    ) -> SandboxResult<(AgentSocketHandle, StartPtyRequest)> {
        if self.protocol.has_client(sandbox_id)? {
            self.protocol.prepare_pty_session(sandbox_id, request)
        } else {
            self.in_memory.prepare_pty_session(sandbox_id, request)
        }
    }
}

impl SandboxAgent for ProtocolAgent {
    fn install_broker_trust(
        &self,
        sandbox_id: SandboxId,
        certificate: String,
    ) -> AgentResult<Option<EgressTrustPaths>> {
        let identity = self.command_dispatch_identity(sandbox_id, None)?;
        if identity.protocol_version < BROKER_TRUST_PROTOCOL_VERSION {
            return Err(SandboxError::unsupported("broker_trust").into());
        }
        let response = self.send_with_timeout(
            sandbox_id,
            AgentRequest::InstallTrust {
                expected_instance_id: identity.instance_id,
                ca_certificate_pem: certificate,
            },
            Duration::from_secs(30),
        )?;
        match response {
            AgentResponse::InstallTrustOk {
                ca_path: Some(ca_path),
                bundle_path,
            } => Ok(Some(EgressTrustPaths {
                ca_path,
                bundle_path,
            })),
            AgentResponse::InstallTrustOk {
                ca_path: None,
                bundle_path: _,
            } => Ok(None),
            AgentResponse::Error { .. } => {
                Err(SandboxError::provider("guest broker trust installation failed").into())
            }
            response => Err(unexpected_agent_response(&response).into()),
        }
    }

    fn register(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        Err(SandboxError::provider(format!(
            "protocol agent socket path missing for sandbox {sandbox_id}"
        )))
    }

    fn register_protocol_client(
        &self,
        sandbox_id: SandboxId,
        socket_path: PathBuf,
    ) -> SandboxResult<AgentSocketHandle> {
        self.register_protocol_endpoint(sandbox_id, AgentSocketEndpoint::direct(socket_path))
    }

    fn register_protocol_endpoint(
        &self,
        sandbox_id: SandboxId,
        endpoint: AgentSocketEndpoint,
    ) -> SandboxResult<AgentSocketHandle> {
        let socket = AgentSocketHandle::with_endpoint(endpoint);
        let identity = wait_until_ready(socket.clone())?;
        socket.set_expected_identity(identity)?;
        let mut clients = self.lock_clients()?;
        clients.insert(
            sandbox_id,
            ProtocolClient {
                socket: socket.clone(),
            },
        );
        Ok(socket)
    }

    fn unregister(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        let mut clients = self.lock_clients()?;
        clients.remove(&sandbox_id);
        drop(clients);
        self.lock_egress_trust()?.remove(&sandbox_id);
        self.lock_commands()?
            .retain(|(command_sandbox_id, _), _| *command_sandbox_id != sandbox_id);
        Ok(())
    }

    fn detach_transport(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        let mut clients = self.lock_clients()?;
        clients.remove(&sandbox_id);
        drop(clients);
        self.lock_egress_trust()?.remove(&sandbox_id);
        Ok(())
    }

    fn export_commands(&self, sandbox_id: SandboxId) -> SandboxResult<Vec<CommandInfo>> {
        let commands = self.lock_commands()?;
        Ok(commands
            .iter()
            .filter(|((cmd_sandbox_id, _), _)| *cmd_sandbox_id == sandbox_id)
            .map(|((_, command_id), meta)| CommandInfo {
                id: *command_id,
                sandbox_id,
                status: meta.status,
                argv: meta.argv.clone(),
                cwd: meta.cwd.clone(),
                started_at_unix_ms: meta.started_at_unix_ms,
                finished_at_unix_ms: meta.finished_at_unix_ms,
                exit_code: meta.exit_code,
                output: CommandOutput::default(),
            })
            .collect())
    }

    fn import_commands(
        &self,
        sandbox_id: SandboxId,
        commands: Vec<CommandInfo>,
    ) -> SandboxResult<()> {
        let mut stored = self.lock_commands()?;
        for command in commands {
            if command.sandbox_id == sandbox_id {
                stored
                    .entry((sandbox_id, command.id))
                    .or_insert_with(|| ProtocolCommandMetadata {
                        status: command.status,
                        argv: command.argv,
                        cwd: command.cwd,
                        started_at_unix_ms: command.started_at_unix_ms,
                        finished_at_unix_ms: command.finished_at_unix_ms,
                        exit_code: command.exit_code,
                        output: CommandOutput::default(),
                    });
            }
        }
        Ok(())
    }

    fn set_egress_trust(
        &self,
        sandbox_id: SandboxId,
        paths: Option<EgressTrustPaths>,
    ) -> SandboxResult<()> {
        let mut trust = self.lock_egress_trust()?;
        match paths {
            Some(paths) => {
                trust.insert(sandbox_id, paths);
            }
            None => {
                trust.remove(&sandbox_id);
            }
        }
        Ok(())
    }

    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        if request.argv.is_empty() {
            return Err(SandboxError::invalid_request("command argv must not be empty").into());
        }

        let mut argv = request.argv;
        let cmd = argv.remove(0);
        let full_argv = command_argv(cmd.clone(), argv.clone());
        let trust = self.lock_egress_trust()?.get(&sandbox_id).cloned();
        let agent_command = agent_command(cmd, argv, request.env, trust.as_ref());
        let command_cwd = request.cwd.clone();
        let detached = request.detached;
        let timeout_ms = request.timeout_ms;
        let command_id = CommandId::new();
        let identity = self.command_dispatch_identity(sandbox_id, timeout_ms)?;
        let run_request = AgentRequest::RunCommand {
            cmd_id: Some(command_id.to_string()),
            expected_instance_id: Some(identity.instance_id),
            cmd: agent_command.cmd,
            args: agent_command.args,
            cwd: command_cwd.clone(),
            env: agent_command.env,
            detached: Some(true),
            timeout_ms,
        };
        let response = self.dispatch_run_command(sandbox_id, command_id, run_request)?;

        let command = match response {
            AgentResponse::CommandStarted { cmd_id } => {
                validate_run_command_id(command_id, &cmd_id)?;
                CommandInfo {
                    id: command_id,
                    sandbox_id,
                    status: CommandStatus::Running,
                    argv: full_argv,
                    cwd: command_cwd,
                    started_at_unix_ms: Some(now_unix_ms),
                    finished_at_unix_ms: None,
                    exit_code: None,
                    output: CommandOutput::default(),
                }
            }
            AgentResponse::CommandOutput {
                cmd_id,
                stdout,
                stderr,
                exit_code,
                output_incomplete,
                done,
            } => {
                validate_run_command_id(command_id, &cmd_id)?;
                command_output_info(
                    sandbox_id,
                    command_id,
                    full_argv,
                    command_cwd,
                    Some(now_unix_ms),
                    Some(now_unix_ms),
                    stdout,
                    stderr,
                    exit_code,
                    done,
                    output_incomplete,
                )
            }
            AgentResponse::Error {
                code: Some(AgentErrorCode::CommandIdConflict),
                message,
            } => return Err(SandboxError::conflict(message).into()),
            AgentResponse::Error { message, .. } => {
                return Err(SandboxError::provider(message).into());
            }
            response => return Err(unexpected_agent_response(&response).into()),
        };
        self.remember_command(&command);

        if detached || command.status != CommandStatus::Running {
            Ok(command)
        } else {
            self.get_command(
                sandbox_id,
                command_id,
                CommandWait {
                    wait: true,
                    ..CommandWait::default()
                },
                now_unix_ms,
            )
        }
    }

    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        if wait.wait && wait.timeout_ms == Some(0) {
            return self
                .cached_command(sandbox_id, command_id)
                .map_err(Into::into);
        }
        let deadline = wait
            .wait
            .then(|| Instant::now() + command_read_timeout(wait));
        let mut last_command = None;

        loop {
            let remaining = deadline.map(|end| end.saturating_duration_since(Instant::now()));
            let bounded_wait = remaining.is_some_and(|time| time <= AGENT_CONTROL_IO_TIMEOUT);
            if remaining.is_some_and(|time| time.is_zero()) {
                return match last_command {
                    Some(command) => Ok(command),
                    None => Err(AgentOperationError::Control(AgentControlError::new(
                        AgentControlFailure::WaitTimeout,
                        "GetCommand",
                        false,
                        "command wait deadline elapsed before the first poll",
                    ))),
                };
            }
            let response = match self.read_command_response(sandbox_id, command_id, remaining) {
                Ok(response) => response,
                Err(AgentOperationError::Control(error))
                    if error.failure == AgentControlFailure::WaitTimeout =>
                {
                    return last_command.ok_or(AgentOperationError::Control(error));
                }
                Err(error) => return Err(error),
            };

            let command = self.command_from_get_response(
                sandbox_id,
                command_id,
                response,
                now_unix_ms,
                bounded_wait,
            )?;

            if !wait.wait
                || command.status != CommandStatus::Running
                || deadline.is_some_and(|deadline| Instant::now() >= deadline)
            {
                return Ok(command);
            }

            last_command = Some(command);
            let poll_interval = deadline.map_or(AGENT_COMMAND_POLL_INTERVAL, |deadline| {
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(AGENT_COMMAND_POLL_INTERVAL)
            });
            if !poll_interval.is_zero() {
                std::thread::sleep(poll_interval);
            }
        }
    }

    fn cancel_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.signal_command(sandbox_id, command_id, 15, now_unix_ms)
    }

    fn signal_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        signal: i32,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        if !matches!(signal, 9 | 15) {
            return Err(SandboxError::unsupported("command_signal").into());
        }
        let response = self.send(
            sandbox_id,
            AgentRequest::KillCommand {
                cmd_id: command_id.to_string(),
                signal: Some(signal),
            },
        )?;

        match response {
            AgentResponse::KillOk => {
                let mut command = self.get_command(
                    sandbox_id,
                    command_id,
                    CommandWait {
                        wait: true,
                        timeout_ms: Some(5000),
                    },
                    now_unix_ms,
                )?;
                if command.exit_code == Some(128 + signal) {
                    command.status = CommandStatus::Cancelled;
                }
                self.remember_command(&command);
                Ok(command)
            }
            AgentResponse::Error {
                code: Some(AgentErrorCode::CommandNotFound),
                ..
            } => Err(self.agent_command_not_found_error(sandbox_id, command_id)),
            AgentResponse::Error {
                code: Some(AgentErrorCode::CommandStateLost),
                message,
            } => Err(run_command_state_loss(true, message)),
            AgentResponse::Error {
                code: None,
                message,
            } if message.contains("unknown command") => {
                Err(self.agent_command_not_found_error(sandbox_id, command_id))
            }
            AgentResponse::Error { message, .. } => Err(SandboxError::provider(message).into()),
            response => Err(unexpected_agent_response(&response).into()),
        }
    }

    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> AgentResult<WriteFilesResponse> {
        if request.files.len() > MAX_FILES_PER_WRITE {
            return Err(SandboxError::invalid_request(format!(
                "file write request exceeds {MAX_FILES_PER_WRITE} files"
            ))
            .into());
        }

        let paths = request
            .files
            .iter()
            .map(|file| file.path.clone())
            .collect::<Vec<_>>();
        let files = request
            .files
            .into_iter()
            .map(agent_file_entry_from_contract)
            .collect::<SandboxResult<Vec<_>>>()?;
        let response = self.send(sandbox_id, AgentRequest::WriteFiles { files })?;

        match response {
            AgentResponse::WriteFilesOk => Ok(WriteFilesResponse { paths }),
            AgentResponse::Error { message, .. } => Err(SandboxError::provider(message).into()),
            response => Err(unexpected_agent_response(&response).into()),
        }
    }

    fn read_file(
        &self,
        sandbox_id: SandboxId,
        request: ReadFileRequest,
    ) -> AgentResult<ReadFileResponse> {
        let identity = self.client(sandbox_id)?.socket.expected_identity()?;
        let supports_read_file = identity
            .is_some_and(|identity| identity.protocol_version >= AGENT_READ_FILE_PROTOCOL_VERSION);
        if !supports_read_file {
            return Err(SandboxError::Unsupported {
                operation: "file_read".to_string(),
            }
            .into());
        }

        let path = request.path;
        let response = self.send(sandbox_id, AgentRequest::ReadFile { path: path.clone() })?;

        match response {
            AgentResponse::ReadFileOk { content_base64 } => {
                let content = decode_read_file_content(&path, &content_base64)?;
                Ok(ReadFileResponse { path, content })
            }
            AgentResponse::Error {
                code: Some(AgentErrorCode::FileNotFound),
                ..
            } => Err(file_not_found_error(&path).into()),
            AgentResponse::Error {
                code: Some(AgentErrorCode::FileTooLarge),
                ..
            } => Err(file_too_large_error(&path).into()),
            AgentResponse::Error {
                code: Some(AgentErrorCode::InvalidRequest),
                message,
            } => Err(SandboxError::invalid_request(message).into()),
            AgentResponse::Error { message, .. } => Err(SandboxError::provider(message).into()),
            response => Err(unexpected_agent_response(&response).into()),
        }
    }

    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
        now_unix_ms: u64,
    ) -> AgentResult<SnapshotInfo> {
        let response = self.send(sandbox_id, AgentRequest::Sync)?;

        match response {
            AgentResponse::SyncOk => Ok(SnapshotInfo {
                id: SnapshotId::new(),
                sandbox_id,
                source_sandbox_name: None,
                status: SnapshotStatus::Ready,
                created_at_unix_ms: now_unix_ms,
                label: request.label,
                architecture: None,
                image: None,
                default_cwd: None,
            }),
            AgentResponse::Error { message, .. } => Err(SandboxError::provider(message).into()),
            response => Err(unexpected_agent_response(&response).into()),
        }
    }

    fn sync_filesystem(&self, sandbox_id: SandboxId) -> AgentResult<()> {
        let response = self.send(sandbox_id, AgentRequest::Sync)?;

        match response {
            AgentResponse::SyncOk => Ok(()),
            AgentResponse::Error { message, .. } => Err(SandboxError::provider(message).into()),
            response => Err(unexpected_agent_response(&response).into()),
        }
    }

    fn freeze_filesystem(&self, sandbox_id: SandboxId, timeout_ms: u64) -> AgentResult<()> {
        let identity = self.client(sandbox_id)?.socket.expected_identity()?;
        let supports_freeze = identity.is_some_and(|identity| {
            identity.protocol_version >= FREEZE_FILESYSTEM_PROTOCOL_VERSION
        });
        if !supports_freeze {
            return Err(SandboxError::unsupported("freeze_filesystem").into());
        }
        let response = self.send(sandbox_id, AgentRequest::FreezeFilesystem { timeout_ms })?;

        match response {
            AgentResponse::FreezeFilesystemOk => Ok(()),
            AgentResponse::Error { message, .. } => Err(SandboxError::provider(message).into()),
            response => Err(unexpected_agent_response(&response).into()),
        }
    }

    fn thaw_filesystem(&self, sandbox_id: SandboxId) -> AgentResult<bool> {
        let response = self.send(sandbox_id, AgentRequest::ThawFilesystem)?;

        match response {
            AgentResponse::ThawFilesystemOk { still_frozen } => Ok(still_frozen),
            AgentResponse::Error { message, .. } => Err(SandboxError::provider(message).into()),
            response => Err(unexpected_agent_response(&response).into()),
        }
    }

    fn set_clock(
        &self,
        sandbox_id: SandboxId,
        unix_seconds: i64,
        subsec_nanos: u32,
    ) -> AgentResult<()> {
        if unix_seconds < 0 || subsec_nanos >= 1_000_000_000 {
            return Err(SandboxError::invalid_request(format!(
                "invalid set_clock timestamp: unix_seconds={unix_seconds} subsec_nanos={subsec_nanos}"
            ))
            .into());
        }
        let response = self.send(
            sandbox_id,
            AgentRequest::SetClock {
                unix_sec: unix_seconds,
                unix_nsec: subsec_nanos,
            },
        )?;

        match response {
            AgentResponse::SetClockOk => Ok(()),
            AgentResponse::Error { message, .. } => Err(SandboxError::provider(message).into()),
            response => Err(unexpected_agent_response(&response).into()),
        }
    }

    fn probe_health(&self, sandbox_id: SandboxId) -> AgentHealth {
        self.probe_protocol_health(sandbox_id)
    }

    fn check_pty_ready(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        let socket = self
            .lock_clients()?
            .get(&sandbox_id)
            .map(|client| client.socket.clone())
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
        let identity = socket.expected_identity()?;
        let observed_version = identity.as_ref().map_or(0, |id| id.protocol_version);
        if observed_version < INTERACTIVE_PTY_PROTOCOL_VERSION {
            return Err(SandboxError::unsupported(format!(
                "interactive_pty requires guest-agent protocol v{INTERACTIVE_PTY_PROTOCOL_VERSION}+ (running initrd reports v{observed_version}); run `guest-sandbox runtime pull --force` and `guest-sandbox daemon stop` to update the initrd"
            )));
        }
        Ok(())
    }

    fn prepare_pty_session(
        &self,
        sandbox_id: SandboxId,
        mut request: StartPtyRequest,
    ) -> SandboxResult<(AgentSocketHandle, StartPtyRequest)> {
        validate_pty_dimensions(request.cols, request.rows)
            .map_err(|err| SandboxError::invalid_request(err.to_string()))?;
        let socket = self
            .lock_clients()?
            .get(&sandbox_id)
            .map(|client| client.socket.clone())
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
        let identity = socket.expected_identity()?;
        let observed_version = identity.as_ref().map_or(0, |id| id.protocol_version);
        if observed_version < INTERACTIVE_PTY_PROTOCOL_VERSION {
            return Err(SandboxError::unsupported(format!(
                "interactive_pty requires guest-agent protocol v{INTERACTIVE_PTY_PROTOCOL_VERSION}+ (running initrd reports v{observed_version}); run `guest-sandbox runtime pull --force` and `guest-sandbox daemon stop` to update the initrd"
            )));
        }
        let trust = self.lock_egress_trust()?.get(&sandbox_id).cloned();
        request.env = command_env(request.env, trust.as_ref());
        Ok((socket, request))
    }
}

/// Open an upgraded interactive PTY stream over an [`AgentSocketHandle`].
///
/// Acquires `active_proxy_pipes` for the lifetime of the returned
/// [`PtySessionStream`], acquires `active_transports` only for the
/// `StartPty` -> `PtyReady` handshake, and drops `active_transports`
/// immediately after `PtyReady`.
pub(crate) async fn open_agent_pty_stream(
    socket: AgentSocketHandle,
    request: StartPtyRequest,
) -> SandboxResult<PtySessionStream> {
    let proxy_permit =
        tokio::time::timeout(AGENT_CONTROL_ADMISSION_TIMEOUT, socket.acquire_proxy_pipe())
            .await
            .map_err(|_| SandboxError::timeout("interactive PTY admission timed out"))?
            .ok_or_else(|| SandboxError::provider("interactive PTY admission closed"))?;

    let transport =
        tokio::time::timeout(AGENT_CONTROL_ADMISSION_TIMEOUT, socket.acquire_transport())
            .await
            .map_err(|_| {
                SandboxError::timeout("guest-agent transport admission timed out for StartPty")
            })?
            .ok_or_else(|| SandboxError::provider("guest-agent transport admission closed"))?;

    let mut agent = tokio::time::timeout(AGENT_CONTROL_IO_TIMEOUT, socket.connect())
        .await
        .map_err(|_| SandboxError::timeout("guest-agent connect timed out for StartPty"))?
        .map_err(|error| {
            SandboxError::provider(format!(
                "failed to connect to guest agent at {}: {error}",
                socket.socket_path().display()
            ))
        })?;

    let wire_request = AgentRequest::StartPty {
        cmd: request.cmd,
        args: request.args,
        cwd: request.cwd,
        env: (!request.env.is_empty()).then_some(request.env),
        cols: request.cols,
        rows: request.rows,
        term: request.term,
    };

    tokio::time::timeout(
        AGENT_CONTROL_IO_TIMEOUT,
        write_frame(&mut agent, &wire_request),
    )
    .await
    .map_err(|_| SandboxError::timeout("StartPty write timed out"))?
    .map_err(|error| SandboxError::provider(format!("failed to write StartPty: {error}")))?;

    let response: AgentResponse =
        tokio::time::timeout(AGENT_CONTROL_IO_TIMEOUT, read_frame(&mut agent))
            .await
            .map_err(|_| SandboxError::timeout("StartPty response timed out"))?
            .map_err(|error| {
                SandboxError::provider(format!("failed to read StartPty response: {error}"))
            })?;

    drop(transport);

    match response {
        AgentResponse::PtyReady => Ok(PtySessionStream::with_guard(agent, proxy_permit)),
        AgentResponse::Error {
            code: Some(AgentErrorCode::InvalidRequest),
            message,
        } => Err(SandboxError::invalid_request(message)),
        AgentResponse::Error { message, .. } => Err(SandboxError::provider(message)),
        other => Err(unexpected_agent_response(&other)),
    }
}

impl ProtocolAgent {
    fn command_from_get_response(
        &self,
        sandbox_id: SandboxId,
        requested_command_id: CommandId,
        response: AgentResponse,
        now_unix_ms: u64,
        bounded_wait: bool,
    ) -> AgentResult<CommandInfo> {
        match response {
            AgentResponse::CommandOutput {
                cmd_id,
                stdout,
                stderr,
                exit_code,
                output_incomplete,
                done,
            } => {
                let command_id = command_id_from_agent(&cmd_id)?;
                let metadata = self.command_metadata(sandbox_id, command_id)?;
                let had_cached_output = !metadata.output.stdout_base64.is_empty()
                    || !metadata.output.stderr_base64.is_empty();
                let has_agent_output = !stdout.is_empty() || !stderr.is_empty();
                if done || (has_agent_output && !had_cached_output) {
                    log_command_output_lengths("get_command", &cmd_id, &stdout, &stderr);
                }
                let mut command = command_output_info(
                    sandbox_id,
                    command_id,
                    metadata.argv,
                    metadata.cwd,
                    metadata.started_at_unix_ms,
                    metadata
                        .finished_at_unix_ms
                        .or_else(|| done.then_some(now_unix_ms)),
                    stdout,
                    stderr,
                    exit_code,
                    done,
                    output_incomplete,
                );
                if metadata.status == CommandStatus::Cancelled && command.exit_code.is_some() {
                    command.status = CommandStatus::Cancelled;
                }
                preserve_cached_output_if_empty(&mut command, &metadata.output);
                self.remember_command(&command);
                Ok(command)
            }
            AgentResponse::Error {
                code: Some(AgentErrorCode::CommandNotFound),
                ..
            } => Err(self.command_not_found_error_for_wait(
                sandbox_id,
                requested_command_id,
                bounded_wait,
            )),
            AgentResponse::Error {
                code: Some(AgentErrorCode::CommandStateLost),
                message,
            } => Err(run_command_state_loss(true, message)),
            AgentResponse::Error {
                code: None,
                message,
            } if message.contains("unknown command") => Err(self.command_not_found_error_for_wait(
                sandbox_id,
                requested_command_id,
                bounded_wait,
            )),
            AgentResponse::Error { message, .. } => Err(SandboxError::provider(message).into()),
            response => Err(unexpected_agent_response(&response).into()),
        }
    }

    fn read_command_response(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        remaining: Option<Duration>,
    ) -> AgentResult<AgentResponse> {
        let request = AgentRequest::GetCommand {
            cmd_id: command_id.to_string(),
            wait: None,
        };
        match remaining {
            Some(remaining) if remaining <= AGENT_CONTROL_IO_TIMEOUT => {
                self.send_with_wait_deadline(sandbox_id, request, remaining)
            }
            _ => self.send_with_timeout(sandbox_id, request, AGENT_CONTROL_IO_TIMEOUT),
        }
    }

    fn command_dispatch_identity(
        &self,
        sandbox_id: SandboxId,
        timeout_ms: Option<u64>,
    ) -> AgentResult<AgentIdentity> {
        let identity = self
            .client(sandbox_id)?
            .socket
            .expected_identity()?
            .ok_or_else(|| {
                run_command_state_loss(
                    false,
                    "guest agent did not advertise the idempotent RunCommand protocol",
                )
            })?;
        if identity.protocol_version < AGENT_IDEMPOTENT_RUN_COMMAND_PROTOCOL_VERSION {
            return Err(run_command_state_loss(
                false,
                format!(
                    "guest-agent protocol version {} cannot provide RunCommand idempotency; version {AGENT_IDEMPOTENT_RUN_COMMAND_PROTOCOL_VERSION} is required",
                    identity.protocol_version
                ),
            ));
        }
        if timeout_ms.is_some()
            && identity.protocol_version < AGENT_RUN_COMMAND_TIMEOUT_PROTOCOL_VERSION
        {
            return Err(SandboxError::Unsupported {
                operation: format!(
                    "RunCommand timeout_ms requires guest-agent protocol version {AGENT_RUN_COMMAND_TIMEOUT_PROTOCOL_VERSION}; guest reports version {}",
                    identity.protocol_version
                ),
            }
            .into());
        }
        Ok(identity)
    }

    fn dispatch_run_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        request: AgentRequest,
    ) -> AgentResult<AgentResponse> {
        match self.send_with_timeout(sandbox_id, request.clone(), AGENT_CONTROL_IO_TIMEOUT) {
            Ok(response) => classify_run_command_response(response, false),
            Err(AgentOperationError::Control(error)) if error.request_accepted => {
                self.recover_run_command(sandbox_id, command_id, request, &error)
            }
            Err(error) => Err(error),
        }
    }

    fn recover_run_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        request: AgentRequest,
        initial_error: &AgentControlError,
    ) -> AgentResult<AgentResponse> {
        match self.send_with_timeout(sandbox_id, request, AGENT_CONTROL_IO_TIMEOUT) {
            Ok(response) => classify_run_command_response(response, true),
            Err(replay_error) => match self.read_command_for_recovery(sandbox_id, command_id) {
                Ok(response) if !agent_response_is_command_not_found(&response) => {
                    classify_run_command_response(response, true)
                }
                Ok(_) => Err(run_command_state_loss(
                    true,
                    format!(
                        "RunCommand remained unacknowledged after same-id recovery: command_id={command_id} initial_error={initial_error} replay_error={replay_error:?}"
                    ),
                )),
                Err(readback_error) => Err(run_command_state_loss(
                    true,
                    format!(
                        "RunCommand recovery readback failed: command_id={command_id} initial_error={initial_error} replay_error={replay_error:?} readback_error={readback_error:?}"
                    ),
                )),
            },
        }
    }

    fn read_command_for_recovery(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
    ) -> AgentResult<AgentResponse> {
        self.send_with_timeout(
            sandbox_id,
            AgentRequest::GetCommand {
                cmd_id: command_id.to_string(),
                wait: None,
            },
            AGENT_CONTROL_IO_TIMEOUT,
        )
    }

    fn send(&self, sandbox_id: SandboxId, request: AgentRequest) -> AgentResult<AgentResponse> {
        let client = self.client(sandbox_id)?;
        let read_timeout = AGENT_CONTROL_IO_TIMEOUT;
        let request_kind = agent_request_kind(&request);
        block_on_agent_io(
            request_kind,
            worker_response_timeout(read_timeout),
            send_agent_request(client.socket, request, read_timeout),
        )
        .map_err(AgentOperationError::Control)
    }

    fn send_with_timeout(
        &self,
        sandbox_id: SandboxId,
        request: AgentRequest,
        read_timeout: Duration,
    ) -> AgentResult<AgentResponse> {
        let client = self.client(sandbox_id)?;
        let request_kind = agent_request_kind(&request);
        block_on_agent_io(
            request_kind,
            worker_response_timeout(read_timeout),
            send_agent_request(client.socket, request, read_timeout),
        )
        .map_err(AgentOperationError::Control)
    }

    fn send_with_wait_deadline(
        &self,
        sandbox_id: SandboxId,
        request: AgentRequest,
        wait_timeout: Duration,
    ) -> AgentResult<AgentResponse> {
        let client = self.client(sandbox_id)?;
        let request_kind = agent_request_kind(&request);
        block_on_agent_io(
            request_kind,
            wait_timeout.saturating_add(AGENT_WAIT_DEADLINE_WATCHDOG_BUFFER),
            send_agent_request_with_wait_deadline(client.socket, request, wait_timeout),
        )
        .map_err(|error| match error.failure {
            AgentControlFailure::WaitTimeout | AgentControlFailure::RuntimeWatchdog => {
                AgentControlError::new(
                    AgentControlFailure::WaitTimeout,
                    request_kind,
                    error.request_accepted,
                    error.detail,
                )
            }
            _ => AgentControlError::new(
                AgentControlFailure::WaitTransport,
                request_kind,
                error.request_accepted,
                error.to_string(),
            ),
        })
        .map_err(AgentOperationError::Control)
    }

    fn probe_protocol_health(&self, sandbox_id: SandboxId) -> AgentHealth {
        let client = match self.client(sandbox_id) {
            Ok(client) => client,
            Err(error) => {
                return AgentHealth::Unavailable {
                    detail: error.to_string(),
                };
            }
        };
        let expected = match client.socket.expected_identity() {
            Ok(identity) => identity,
            Err(error) => {
                return AgentHealth::Unavailable {
                    detail: error.to_string(),
                };
            }
        };
        let observed = match block_on_agent_io(
            "Ping",
            worker_response_timeout(AGENT_CONTROL_IO_TIMEOUT),
            send_agent_request(
                client.socket.clone(),
                AgentRequest::Ping,
                AGENT_CONTROL_IO_TIMEOUT,
            ),
        ) {
            Ok(AgentResponse::Pong { identity }) => identity,
            Ok(response) => {
                return AgentHealth::Unavailable {
                    detail: format!("unexpected health response: {response:?}"),
                };
            }
            Err(error) => {
                return AgentHealth::Unavailable {
                    detail: error.to_string(),
                };
            }
        };

        if expected == observed {
            AgentHealth::SameInstance { identity: observed }
        } else {
            AgentHealth::Restarted { expected, observed }
        }
    }

    fn client(&self, sandbox_id: SandboxId) -> SandboxResult<ProtocolClient> {
        let clients = self.lock_clients()?;
        clients
            .get(&sandbox_id)
            .cloned()
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })
    }

    fn has_client(&self, sandbox_id: SandboxId) -> SandboxResult<bool> {
        let clients = self.lock_clients()?;
        Ok(clients.contains_key(&sandbox_id))
    }

    fn remember_command(&self, command: &CommandInfo) {
        if let Ok(mut commands) = self.lock_commands() {
            commands.insert(
                (command.sandbox_id, command.id),
                ProtocolCommandMetadata {
                    status: command.status,
                    argv: command.argv.clone(),
                    cwd: command.cwd.clone(),
                    started_at_unix_ms: command.started_at_unix_ms,
                    finished_at_unix_ms: command.finished_at_unix_ms,
                    exit_code: command.exit_code,
                    output: command.output.clone(),
                },
            );
        }
    }

    fn command_metadata(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
    ) -> SandboxResult<ProtocolCommandMetadata> {
        let commands = self.lock_commands()?;
        commands
            .get(&(sandbox_id, command_id))
            .cloned()
            .ok_or(SandboxError::CommandNotFound {
                sandbox_id,
                command_id,
            })
    }

    fn cached_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
    ) -> SandboxResult<CommandInfo> {
        let metadata = self.command_metadata(sandbox_id, command_id)?;
        Ok(CommandInfo {
            id: command_id,
            sandbox_id,
            status: metadata.status,
            argv: metadata.argv,
            cwd: metadata.cwd,
            started_at_unix_ms: metadata.started_at_unix_ms,
            finished_at_unix_ms: metadata.finished_at_unix_ms,
            exit_code: metadata.exit_code,
            output: metadata.output,
        })
    }

    fn agent_command_not_found_error(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
    ) -> AgentOperationError {
        if self.command_metadata(sandbox_id, command_id).is_ok() {
            return AgentOperationError::Control(AgentControlError::new(
                AgentControlFailure::StateLost,
                "GetCommand",
                true,
                format!(
                    "command not found after successful dispatch: sandbox_id={sandbox_id} command_id={command_id}"
                ),
            ));
        }

        AgentOperationError::Operation(SandboxError::CommandNotFound {
            sandbox_id,
            command_id,
        })
    }

    fn command_not_found_error_for_wait(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        bounded_wait: bool,
    ) -> AgentOperationError {
        let error = self.agent_command_not_found_error(sandbox_id, command_id);
        match error {
            AgentOperationError::Control(error)
                if bounded_wait && error.failure == AgentControlFailure::StateLost =>
            {
                AgentOperationError::Control(AgentControlError::new(
                    AgentControlFailure::WaitTransport,
                    "GetCommand",
                    true,
                    format!("bounded command wait observed guest state loss: {error}"),
                ))
            }
            error => error,
        }
    }

    fn lock_clients(
        &self,
    ) -> SandboxResult<std::sync::MutexGuard<'_, BTreeMap<SandboxId, ProtocolClient>>> {
        self.clients
            .lock()
            .map_err(|_| SandboxError::provider("protocol agent lock poisoned"))
    }

    fn lock_egress_trust(
        &self,
    ) -> SandboxResult<std::sync::MutexGuard<'_, BTreeMap<SandboxId, EgressTrustPaths>>> {
        self.egress_trust
            .lock()
            .map_err(|_| SandboxError::provider("protocol agent egress trust lock poisoned"))
    }

    fn lock_commands(
        &self,
    ) -> SandboxResult<
        std::sync::MutexGuard<'_, BTreeMap<(SandboxId, CommandId), ProtocolCommandMetadata>>,
    > {
        self.commands
            .lock()
            .map_err(|_| SandboxError::provider("protocol command cache lock poisoned"))
    }
}

/// In-memory guest-agent implementation for deterministic provider tests.
#[derive(Default)]
pub struct InMemoryAgent {
    state: Mutex<AgentState>,
}

#[derive(Default)]
struct AgentState {
    sandboxes: BTreeMap<SandboxId, AgentSandbox>,
}

#[derive(Default)]
struct AgentSandbox {
    commands: BTreeMap<CommandId, CommandInfo>,
    files: BTreeMap<String, FileWrite>,
    snapshots: BTreeMap<SnapshotId, SnapshotInfo>,
}

impl SandboxAgent for InMemoryAgent {
    fn register(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        let mut state = self.lock_state()?;
        state
            .sandboxes
            .entry(sandbox_id)
            .or_insert_with(AgentSandbox::default);
        Ok(())
    }

    fn unregister(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        let mut state = self.lock_state()?;
        state.sandboxes.remove(&sandbox_id);
        Ok(())
    }

    fn detach_transport(&self, _sandbox_id: SandboxId) -> SandboxResult<()> {
        Ok(())
    }

    fn export_commands(&self, sandbox_id: SandboxId) -> SandboxResult<Vec<CommandInfo>> {
        let state = self.lock_state()?;
        Ok(state
            .sandboxes
            .get(&sandbox_id)
            .map(|sandbox| {
                sandbox
                    .commands
                    .values()
                    .map(|info| {
                        let mut scrubbed = info.clone();
                        scrubbed.output = CommandOutput::default();
                        scrubbed
                    })
                    .collect()
            })
            .unwrap_or_default())
    }

    fn import_commands(
        &self,
        sandbox_id: SandboxId,
        commands: Vec<CommandInfo>,
    ) -> SandboxResult<()> {
        let mut state = self.lock_state()?;
        let sandbox = state
            .sandboxes
            .entry(sandbox_id)
            .or_insert_with(AgentSandbox::default);
        for command in commands {
            if command.sandbox_id == sandbox_id {
                sandbox.commands.entry(command.id).or_insert(command);
            }
        }
        Ok(())
    }

    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        if request.argv.is_empty() {
            return Err(SandboxError::invalid_request("command argv must not be empty").into());
        }

        let mut state = self.lock_state()?;
        let sandbox = state
            .sandboxes
            .get_mut(&sandbox_id)
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
        let command_id = CommandId::new();
        let (status, finished_at_unix_ms, exit_code) = if request.detached {
            (CommandStatus::Running, None, None)
        } else {
            (CommandStatus::Exited, Some(now_unix_ms), Some(0))
        };
        let command = CommandInfo {
            id: command_id,
            sandbox_id,
            status,
            argv: request.argv,
            cwd: request.cwd,
            started_at_unix_ms: Some(now_unix_ms),
            finished_at_unix_ms,
            exit_code,
            output: CommandOutput::default(),
        };
        sandbox.commands.insert(command_id, command.clone());
        Ok(command)
    }

    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        _wait: CommandWait,
        _now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        let state = self.lock_state()?;
        let sandbox = state
            .sandboxes
            .get(&sandbox_id)
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
        sandbox
            .commands
            .get(&command_id)
            .cloned()
            .ok_or(SandboxError::CommandNotFound {
                sandbox_id,
                command_id,
            })
            .map_err(Into::into)
    }

    fn cancel_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        let mut state = self.lock_state()?;
        let sandbox = state
            .sandboxes
            .get_mut(&sandbox_id)
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
        let command =
            sandbox
                .commands
                .get_mut(&command_id)
                .ok_or(SandboxError::CommandNotFound {
                    sandbox_id,
                    command_id,
                })?;
        command.status = CommandStatus::Cancelled;
        command.finished_at_unix_ms = Some(now_unix_ms);
        command.exit_code = None;
        Ok(command.clone())
    }

    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> AgentResult<WriteFilesResponse> {
        if request.files.len() > MAX_FILES_PER_WRITE {
            return Err(SandboxError::invalid_request(format!(
                "file write request exceeds {MAX_FILES_PER_WRITE} files"
            ))
            .into());
        }

        let mut state = self.lock_state()?;
        let sandbox = state
            .sandboxes
            .get_mut(&sandbox_id)
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
        let mut paths = Vec::new();
        for file in request.files {
            paths.push(file.path.clone());
            sandbox.files.insert(file.path.clone(), file);
        }
        Ok(WriteFilesResponse { paths })
    }

    fn read_file(
        &self,
        sandbox_id: SandboxId,
        request: ReadFileRequest,
    ) -> AgentResult<ReadFileResponse> {
        let state = self.lock_state()?;
        let sandbox = state
            .sandboxes
            .get(&sandbox_id)
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
        let file = sandbox
            .files
            .get(&request.path)
            .ok_or_else(|| file_not_found_error(&request.path))?;
        let content = decode_read_file_content(&request.path, &file.contents_base64)?;
        Ok(ReadFileResponse {
            path: request.path,
            content,
        })
    }

    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
        now_unix_ms: u64,
    ) -> AgentResult<SnapshotInfo> {
        let mut state = self.lock_state()?;
        let sandbox = state
            .sandboxes
            .get_mut(&sandbox_id)
            .ok_or(SandboxError::SandboxNotFound { sandbox_id })?;
        let snapshot_id = SnapshotId::new();
        let snapshot = SnapshotInfo {
            id: snapshot_id,
            sandbox_id,
            source_sandbox_name: None,
            status: SnapshotStatus::Ready,
            created_at_unix_ms: now_unix_ms,
            label: request.label,
            architecture: None,
            image: None,
            default_cwd: None,
        };
        sandbox.snapshots.insert(snapshot_id, snapshot.clone());
        Ok(snapshot)
    }

    fn sync_filesystem(&self, _sandbox_id: SandboxId) -> AgentResult<()> {
        Ok(())
    }

    fn set_clock(
        &self,
        _sandbox_id: SandboxId,
        unix_seconds: i64,
        subsec_nanos: u32,
    ) -> AgentResult<()> {
        if unix_seconds < 0 || subsec_nanos >= 1_000_000_000 {
            return Err(SandboxError::invalid_request(format!(
                "invalid set_clock timestamp: unix_seconds={unix_seconds} subsec_nanos={subsec_nanos}"
            ))
            .into());
        }
        Ok(())
    }

    fn probe_health(&self, _sandbox_id: SandboxId) -> AgentHealth {
        AgentHealth::SameInstance { identity: None }
    }
}

impl InMemoryAgent {
    fn lock_state(&self) -> SandboxResult<std::sync::MutexGuard<'_, AgentState>> {
        self.state
            .lock()
            .map_err(|_| SandboxError::provider("in-memory agent lock poisoned"))
    }
}

async fn send_agent_request(
    socket: AgentSocketHandle,
    request: AgentRequest,
    read_timeout: Duration,
) -> AgentControlResult<AgentResponse> {
    for attempt in 1..=2 {
        match send_agent_request_once(socket.clone(), request.clone(), read_timeout).await {
            Ok(response) => return Ok(response),
            Err(error) if attempt == 1 && is_retryable_agent_dispatch_error(&error) => {
                eprintln!(
                    "guest-sandbox: retrying guest-agent {} after dispatch failure: {error}",
                    agent_request_kind(&request)
                );
                tokio::time::sleep(AGENT_CONNECT_RETRY_DELAY).await;
            }
            Err(error) => return Err(error),
        }
    }

    unreachable!("bounded guest-agent retry loop should return on every attempt")
}

async fn send_agent_request_with_wait_deadline(
    socket: AgentSocketHandle,
    request: AgentRequest,
    wait_timeout: Duration,
) -> AgentControlResult<AgentResponse> {
    let request_kind = agent_request_kind(&request);
    tokio::time::timeout(
        wait_timeout,
        send_agent_request(socket, request, AGENT_CONTROL_IO_TIMEOUT),
    )
    .await
    .map_err(|_| {
        AgentControlError::new(
            AgentControlFailure::WaitTimeout,
            request_kind,
            true,
            format!("command wait deadline after {}ms", wait_timeout.as_millis()),
        )
    })?
}

async fn send_agent_request_once(
    socket: AgentSocketHandle,
    request: AgentRequest,
    read_timeout: Duration,
) -> AgentControlResult<AgentResponse> {
    send_agent_request_once_with_admission_timeout(
        socket,
        request,
        read_timeout,
        AGENT_CONTROL_ADMISSION_TIMEOUT,
    )
    .await
}

async fn send_agent_request_once_with_admission_timeout(
    socket: AgentSocketHandle,
    request: AgentRequest,
    read_timeout: Duration,
    admission_timeout: Duration,
) -> AgentControlResult<AgentResponse> {
    let request_kind = agent_request_kind(&request);
    let queued_at = Instant::now();
    let transport = tokio::time::timeout(admission_timeout, socket.acquire_transport())
        .await
        .map_err(|_| {
            AgentControlError::new(
                AgentControlFailure::AdmissionTimeout,
                request_kind,
                false,
                format!(
                    "admission timeout after {}ms",
                    admission_timeout.as_millis()
                ),
            )
        })?
        .ok_or_else(|| {
            AgentControlError::new(
                AgentControlFailure::AdmissionTimeout,
                request_kind,
                false,
                "transport admission closed",
            )
        })?;
    let queue_wait = queued_at.elapsed();
    if crate::runtime::diagnostics_enabled() {
        eprintln!(
            "guest-sandbox: guest-agent rpc start kind={request_kind} socket={} queue_wait_ms={} active_transports={} transport_limit={}",
            socket.socket_path().display(),
            queue_wait.as_millis(),
            socket.active_transports(),
            AgentSocketHandle::transport_limit()
        );
    }
    let mut stream = tokio::time::timeout(AGENT_CONTROL_IO_TIMEOUT, socket.connect())
        .await
        .map_err(|_| {
            AgentControlError::new(
                AgentControlFailure::Connect,
                request_kind,
                false,
                format!("connect timeout at {}", socket.socket_path().display()),
            )
        })?
        .map_err(|error| {
            AgentControlError::new(
                AgentControlFailure::Connect,
                request_kind,
                false,
                format!("connect at {}: {error}", socket.socket_path().display()),
            )
        })?;
    tokio::time::timeout(AGENT_CONTROL_IO_TIMEOUT, write_frame(&mut stream, &request))
        .await
        .map_err(|_| {
            AgentControlError::new(
                AgentControlFailure::Write,
                request_kind,
                false,
                "write timeout",
            )
        })?
        .map_err(|error| {
            AgentControlError::new(
                AgentControlFailure::Write,
                request_kind,
                false,
                format!("write frame: {error}"),
            )
        })?;
    let response = tokio::time::timeout(read_timeout, read_frame(&mut stream))
        .await
        .map_err(|_| {
            AgentControlError::new(
                AgentControlFailure::ReadTimeout,
                request_kind,
                true,
                "read timeout",
            )
        })?
        .map_err(|error| {
            AgentControlError::new(
                AgentControlFailure::Read,
                request_kind,
                true,
                format!("read frame: {error}"),
            )
        })?;
    drop(transport);
    if crate::runtime::diagnostics_enabled() {
        eprintln!("guest-sandbox: guest-agent rpc done kind={request_kind}");
    }
    Ok(response)
}

fn is_retryable_agent_dispatch_error(error: &AgentControlError) -> bool {
    error.is_retryable_before_acceptance()
}

fn block_on_agent_io<T: Send + 'static>(
    request_kind: &'static str,
    response_timeout: Duration,
    future: impl std::future::Future<Output = AgentControlResult<T>> + Send + 'static,
) -> AgentControlResult<T> {
    agent_io_worker()
        .map_err(|error| {
            AgentControlError::new(
                AgentControlFailure::RuntimeWatchdog,
                request_kind,
                false,
                error.to_string(),
            )
        })?
        .run(request_kind, response_timeout, future)
}

struct AgentIoWorker {
    runtime: tokio::runtime::Runtime,
}

impl AgentIoWorker {
    fn start() -> SandboxResult<Self> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .thread_name("guest-sandbox-agent-io-runtime")
            .enable_io()
            .enable_time()
            .build()
            .map_err(|error| {
                SandboxError::provider(format!("failed to build agent runtime: {error}"))
            })?;
        Ok(Self { runtime })
    }

    fn run<T: Send + 'static>(
        &self,
        request_kind: &'static str,
        response_timeout: Duration,
        future: impl std::future::Future<Output = AgentControlResult<T>> + Send + 'static,
    ) -> AgentControlResult<T> {
        let (result_sender, result_receiver) = mpsc::sync_channel(1);
        let task = self.runtime.spawn(async move {
            let value = future.await;
            let _ = result_sender.send(value);
        });
        match result_receiver.recv_timeout(response_timeout) {
            Ok(result) => result,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                task.abort();
                Err(AgentControlError::new(
                    AgentControlFailure::RuntimeWatchdog,
                    request_kind,
                    true,
                    format!(
                        "runtime watchdog timeout after {}ms; request cancelled",
                        response_timeout.as_millis()
                    ),
                ))
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                task.abort();
                Err(AgentControlError::new(
                    AgentControlFailure::RuntimeWatchdog,
                    request_kind,
                    false,
                    "agent runtime worker stopped",
                ))
            }
        }
    }
}

fn agent_io_worker() -> SandboxResult<&'static AgentIoWorker> {
    static WORKER: OnceLock<SandboxResult<AgentIoWorker>> = OnceLock::new();
    WORKER
        .get_or_init(AgentIoWorker::start)
        .as_ref()
        .map_err(Clone::clone)
}

fn command_argv(cmd: String, args: Vec<String>) -> Vec<String> {
    std::iter::once(cmd).chain(args).collect()
}

struct AgentCommand {
    cmd: String,
    args: Vec<String>,
    env: Option<BTreeMap<String, String>>,
}

fn agent_command(
    cmd: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    trust: Option<&EgressTrustPaths>,
) -> AgentCommand {
    let env_args = command_env(env, trust)
        .into_iter()
        .map(|(key, value)| format!("{key}={value}"));
    AgentCommand {
        cmd: "/usr/bin/env".to_string(),
        args: env_args.chain(std::iter::once(cmd)).chain(args).collect(),
        env: None,
    }
}

fn command_env(
    mut env: BTreeMap<String, String>,
    trust: Option<&EgressTrustPaths>,
) -> BTreeMap<String, String> {
    env.entry("NODE_OPTIONS".to_string())
        .or_insert_with(|| DEFAULT_GUEST_NODE_OPTIONS.to_string());
    if let Some(trust) = trust {
        env.entry("NODE_EXTRA_CA_CERTS".to_string())
            .or_insert_with(|| trust.ca_path.clone());
        if let Some(ref bundle_path) = trust.bundle_path {
            for key in [
                "SSL_CERT_FILE",
                "REQUESTS_CA_BUNDLE",
                "CURL_CA_BUNDLE",
                "GIT_SSL_CAINFO",
            ] {
                env.entry(key.to_string())
                    .or_insert_with(|| bundle_path.clone());
            }
        }
    }
    env
}

fn command_read_timeout(wait: CommandWait) -> Duration {
    if wait.wait {
        wait.timeout_ms
            .map_or(AGENT_COMMAND_IO_TIMEOUT, Duration::from_millis)
    } else {
        AGENT_CONTROL_IO_TIMEOUT
    }
}

fn worker_response_timeout(read_timeout: Duration) -> Duration {
    let dispatch_attempt = AGENT_CONTROL_ADMISSION_TIMEOUT
        .saturating_add(AGENT_CONTROL_IO_TIMEOUT)
        .saturating_add(AGENT_CONTROL_IO_TIMEOUT);
    dispatch_attempt
        .saturating_mul(2)
        .saturating_add(AGENT_CONNECT_RETRY_DELAY)
        .saturating_add(read_timeout)
        .saturating_add(AGENT_WORKER_RESPONSE_BUFFER)
}

fn agent_request_kind(request: &AgentRequest) -> &'static str {
    match request {
        AgentRequest::RunCommand { .. } => "RunCommand",
        AgentRequest::GetCommand { .. } => "GetCommand",
        AgentRequest::KillCommand { .. } => "KillCommand",
        AgentRequest::InstallTrust { .. } => "InstallTrust",
        AgentRequest::WriteFiles { .. } => "WriteFiles",
        AgentRequest::ReadFile { .. } => "ReadFile",
        AgentRequest::Connect { .. } => "Connect",
        AgentRequest::Ping => "Ping",
        AgentRequest::Sync => "Sync",
        AgentRequest::SetClock { .. } => "SetClock",
        AgentRequest::FreezeFilesystem { .. } => "FreezeFilesystem",
        AgentRequest::ThawFilesystem => "ThawFilesystem",
        AgentRequest::StartPty { .. } => "StartPty",
    }
}

#[allow(clippy::too_many_arguments)]
fn command_output_info(
    sandbox_id: SandboxId,
    command_id: CommandId,
    argv: Vec<String>,
    cwd: Option<String>,
    started_at_unix_ms: Option<u64>,
    finished_at_unix_ms: Option<u64>,
    stdout: String,
    stderr: String,
    exit_code: Option<i32>,
    done: bool,
    output_incomplete: bool,
) -> CommandInfo {
    CommandInfo {
        id: command_id,
        sandbox_id,
        status: if done {
            CommandStatus::Exited
        } else {
            CommandStatus::Running
        },
        argv,
        cwd,
        started_at_unix_ms,
        finished_at_unix_ms: finished_at_unix_ms.filter(|_| done),
        exit_code,
        output: CommandOutput {
            incomplete: output_incomplete,
            stdout_base64: STANDARD.encode(stdout),
            stderr_base64: STANDARD.encode(stderr),
        },
    }
}

fn preserve_cached_output_if_empty(command: &mut CommandInfo, cached: &CommandOutput) {
    command.output.incomplete |= cached.incomplete;
    if command.output.stdout_base64.is_empty() && !cached.stdout_base64.is_empty() {
        command
            .output
            .stdout_base64
            .clone_from(&cached.stdout_base64);
    }
    if command.output.stderr_base64.is_empty() && !cached.stderr_base64.is_empty() {
        command
            .output
            .stderr_base64
            .clone_from(&cached.stderr_base64);
    }
}

fn log_command_output_lengths(operation: &str, cmd_id: &str, stdout: &str, stderr: &str) {
    if crate::runtime::diagnostics_enabled() {
        eprintln!(
            "guest-sandbox: guest-agent command output operation={operation} cmd_id={cmd_id} stdout_bytes={} stderr_bytes={}",
            stdout.len(),
            stderr.len()
        );
    }
}

fn agent_response_is_command_not_found(response: &AgentResponse) -> bool {
    match response {
        AgentResponse::Error {
            code: Some(AgentErrorCode::CommandNotFound),
            ..
        } => true,
        AgentResponse::Error {
            code: None,
            message,
        } => message.contains("unknown command"),
        _ => false,
    }
}

fn classify_run_command_response(
    response: AgentResponse,
    instance_mismatch_request_accepted: bool,
) -> AgentResult<AgentResponse> {
    match response {
        AgentResponse::Error {
            code: Some(AgentErrorCode::AgentInstanceMismatch),
            message,
        } => Err(run_command_state_loss(
            instance_mismatch_request_accepted,
            message,
        )),
        AgentResponse::Error {
            code: Some(AgentErrorCode::CommandStateLost),
            message,
        } => Err(run_command_state_loss(true, message)),
        response => Ok(response),
    }
}

fn validate_run_command_id(expected: CommandId, observed: &str) -> AgentResult<()> {
    if observed == expected.to_string() {
        return Ok(());
    }

    Err(run_command_state_loss(
        true,
        format!("guest agent returned another command id: expected={expected} observed={observed}"),
    ))
}

fn run_command_state_loss(
    request_accepted: bool,
    detail: impl Into<String>,
) -> AgentOperationError {
    AgentOperationError::Control(AgentControlError::new(
        AgentControlFailure::StateLost,
        "RunCommand",
        request_accepted,
        detail,
    ))
}

fn command_id_from_agent(cmd_id: &str) -> SandboxResult<CommandId> {
    Uuid::parse_str(cmd_id)
        .map(CommandId::from)
        .map_err(|error| SandboxError::provider(format!("invalid guest-agent command id: {error}")))
}

fn file_not_found_error(path: &str) -> SandboxError {
    SandboxError::FileNotFound {
        path: path.to_string(),
    }
}

fn file_too_large_error(path: &str) -> SandboxError {
    SandboxError::FileTooLarge {
        path: path.to_string(),
        max_bytes: MAX_READ_FILE_BYTES,
    }
}

fn decode_read_file_content(path: &str, content_base64: &str) -> SandboxResult<Vec<u8>> {
    if content_base64.len() > MAX_READ_FILE_BASE64_CHARS {
        return Err(file_too_large_error(path));
    }
    let content = STANDARD.decode(content_base64).map_err(|error| {
        SandboxError::provider(format!("file contents are not valid base64: {error}"))
    })?;
    if content.len() > MAX_READ_FILE_BYTES {
        return Err(file_too_large_error(path));
    }
    Ok(content)
}

fn agent_file_entry_from_contract(file: FileWrite) -> SandboxResult<AgentFileEntry> {
    Ok(AgentFileEntry {
        path: file.path,
        content: STANDARD.decode(file.contents_base64).map_err(|error| {
            SandboxError::invalid_request(format!("invalid file contents_base64: {error}"))
        })?,
        mode: file.mode,
    })
}

fn wait_until_ready(socket: AgentSocketHandle) -> SandboxResult<Option<AgentIdentity>> {
    let socket_path = socket.socket_path().display().to_string();
    block_on_agent_io("Ping", AGENT_RUNTIME_RECV_TIMEOUT, async move {
        let mut last_error = None;
        for _ in 0..600 {
            match send_agent_request(socket.clone(), AgentRequest::Ping, AGENT_CONTROL_IO_TIMEOUT)
                .await
            {
                Ok(AgentResponse::Pong { identity }) => return Ok(identity),
                Ok(response) => {
                    last_error = Some(format!("unexpected readiness response: {response:?}"));
                }
                Err(error) => {
                    last_error = Some(error.to_string());
                }
            }
            tokio::time::sleep(AGENT_CONNECT_RETRY_DELAY).await;
        }

        Err(AgentControlError::new(
            AgentControlFailure::RuntimeWatchdog,
            "Ping",
            false,
            format!(
                "guest agent did not become ready at {socket_path}: {}",
                last_error.unwrap_or_else(|| "timed out".to_string())
            ),
        ))
    })
    .map_err(|error| SandboxError::provider(error.to_string()))
}

fn unexpected_agent_response(response: &AgentResponse) -> SandboxError {
    SandboxError::provider(format!("unexpected guest-agent response: {response:?}"))
}

#[cfg(test)]
mod tests {
    use super::{
        agent_command, command_env, is_retryable_agent_dispatch_error, AgentControlError,
        AgentControlFailure, AgentSocketHandle, ProtocolAgent, SandboxAgent,
        DEFAULT_GUEST_NODE_OPTIONS, MAX_ACTIVE_PROXY_PIPES_PER_SANDBOX,
    };
    use crate::runtime::egress_trust::EgressTrustPaths;
    use crate::SandboxId;
    use std::{collections::BTreeMap, path::PathBuf, time::Duration};

    #[test]
    fn command_env_leaves_omitted_path_to_guest_oci_defaults() {
        let env = command_env(BTreeMap::new(), None);

        assert_eq!(env.get("PATH"), None);
    }

    #[test]
    fn command_env_adds_guest_node_openssl_config() {
        let env = command_env(BTreeMap::new(), None);

        assert_eq!(
            env.get("NODE_OPTIONS").map(String::as_str),
            Some(DEFAULT_GUEST_NODE_OPTIONS)
        );
    }

    #[test]
    fn command_env_preserves_explicit_path() {
        let mut input = BTreeMap::new();
        input.insert("PATH".to_string(), "/custom/bin".to_string());
        input.insert("OTHER".to_string(), "value".to_string());

        let env = command_env(input, None);

        assert_eq!(env.get("PATH").map(String::as_str), Some("/custom/bin"));
        assert_eq!(env.get("OTHER").map(String::as_str), Some("value"));
    }

    #[test]
    fn command_env_preserves_explicit_node_options() {
        let mut input = BTreeMap::new();
        input.insert(
            "NODE_OPTIONS".to_string(),
            "--max-old-space-size=4096".to_string(),
        );

        let env = command_env(input, None);

        assert_eq!(
            env.get("NODE_OPTIONS").map(String::as_str),
            Some("--max-old-space-size=4096")
        );
    }

    fn test_trust() -> EgressTrustPaths {
        EgressTrustPaths {
            ca_path: "/etc/guest-sandbox/egress-ca.pem".to_string(),
            bundle_path: Some("/etc/guest-sandbox/ca-bundle.pem".to_string()),
        }
    }

    #[test]
    fn command_env_omits_replacement_bundle_vars_when_guest_reports_no_base_bundle() {
        let ca_only = EgressTrustPaths {
            ca_path: "/run/guest-sandbox/ca.pem".to_string(),
            bundle_path: None,
        };
        let env = command_env(BTreeMap::new(), Some(&ca_only));
        assert_eq!(
            env.get("NODE_EXTRA_CA_CERTS").map(String::as_str),
            Some("/run/guest-sandbox/ca.pem")
        );
        for key in [
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "GIT_SSL_CAINFO",
        ] {
            assert!(
                !env.contains_key(key),
                "{key} must not be injected when bundle_path is None"
            );
        }
    }

    #[test]
    fn command_env_injects_egress_trust_paths_only_when_registered() {
        let plain = command_env(BTreeMap::new(), None);
        for key in [
            "NODE_EXTRA_CA_CERTS",
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "GIT_SSL_CAINFO",
            "NODE_TLS_REJECT_UNAUTHORIZED",
        ] {
            assert!(!plain.contains_key(key), "{key} was injected without trust");
        }

        let trust = test_trust();
        let env = command_env(BTreeMap::new(), Some(&trust));
        assert_eq!(
            env.get("NODE_EXTRA_CA_CERTS").map(String::as_str),
            Some("/etc/guest-sandbox/egress-ca.pem")
        );
        for key in [
            "SSL_CERT_FILE",
            "REQUESTS_CA_BUNDLE",
            "CURL_CA_BUNDLE",
            "GIT_SSL_CAINFO",
        ] {
            assert_eq!(
                env.get(key).map(String::as_str),
                Some("/etc/guest-sandbox/ca-bundle.pem"),
                "{key}"
            );
        }
        assert!(!env.contains_key("NODE_TLS_REJECT_UNAUTHORIZED"));
    }

    #[test]
    fn command_env_keeps_explicit_trust_overrides() {
        let trust = test_trust();
        let input = BTreeMap::from([
            (
                "SSL_CERT_FILE".to_string(),
                "/custom/bundle.pem".to_string(),
            ),
            (
                "NODE_EXTRA_CA_CERTS".to_string(),
                "/custom/ca.pem".to_string(),
            ),
        ]);

        let env = command_env(input, Some(&trust));
        assert_eq!(
            env.get("SSL_CERT_FILE").map(String::as_str),
            Some("/custom/bundle.pem")
        );
        assert_eq!(
            env.get("NODE_EXTRA_CA_CERTS").map(String::as_str),
            Some("/custom/ca.pem")
        );
    }

    #[test]
    fn agent_command_injects_trust_into_the_guest_environment() {
        let trust = test_trust();
        let command = agent_command(
            "gh".to_string(),
            vec!["api".to_string()],
            BTreeMap::new(),
            Some(&trust),
        );

        assert!(command
            .args
            .contains(&"SSL_CERT_FILE=/etc/guest-sandbox/ca-bundle.pem".to_string()));
        assert!(command
            .args
            .contains(&"NODE_EXTRA_CA_CERTS=/etc/guest-sandbox/egress-ca.pem".to_string()));
    }

    #[test]
    fn protocol_agent_registers_and_clears_egress_trust() {
        let agent = ProtocolAgent::default();
        let sandbox_id = SandboxId::new();
        agent
            .set_egress_trust(sandbox_id, Some(test_trust()))
            .unwrap();
        assert_eq!(
            agent.lock_egress_trust().unwrap().get(&sandbox_id),
            Some(&test_trust())
        );
        agent.set_egress_trust(sandbox_id, None).unwrap();
        assert!(agent
            .lock_egress_trust()
            .unwrap()
            .get(&sandbox_id)
            .is_none());
    }

    #[test]
    fn agent_command_runs_through_env_for_guest_env_semantics() {
        let agent_command = agent_command(
            "node".to_string(),
            vec!["script.js".to_string()],
            BTreeMap::from([("SANDBOX_MODE".to_string(), "local".to_string())]),
            None,
        );

        assert_eq!(agent_command.cmd, "/usr/bin/env");
        assert_eq!(agent_command.env, None);
        assert_eq!(
            agent_command.args,
            vec![
                format!("NODE_OPTIONS={DEFAULT_GUEST_NODE_OPTIONS}"),
                "SANDBOX_MODE=local".to_string(),
                "node".to_string(),
                "script.js".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn agent_socket_handle_bounds_waits_and_releases_active_proxy_pipes() {
        let socket = AgentSocketHandle::new(PathBuf::from("/tmp/guest-sandbox-test.sock"));
        let mut permits = Vec::new();
        for _ in 0..MAX_ACTIVE_PROXY_PIPES_PER_SANDBOX {
            permits.push(
                socket
                    .acquire_proxy_pipe()
                    .await
                    .expect("proxy pipe permit should be available"),
            );
        }

        assert_eq!(
            socket.active_proxy_pipes(),
            MAX_ACTIVE_PROXY_PIPES_PER_SANDBOX
        );
        assert_eq!(
            socket.proxy_pipe_high_water(),
            MAX_ACTIVE_PROXY_PIPES_PER_SANDBOX
        );
        assert_eq!(
            AgentSocketHandle::proxy_pipe_limit(),
            MAX_ACTIVE_PROXY_PIPES_PER_SANDBOX
        );

        let waiting_socket = socket.clone();
        let mut waiter = tokio::spawn(async move {
            waiting_socket
                .acquire_proxy_pipe()
                .await
                .expect("released capacity should admit waiting pipe")
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(25), &mut waiter)
                .await
                .is_err(),
            "proxy pipe admission should wait while capacity is full"
        );

        drop(permits.pop());
        let admitted_permit = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("waiting proxy pipe should be admitted after release")
            .expect("waiting task should finish");
        assert_eq!(
            admitted_permit.active_pipes(),
            MAX_ACTIVE_PROXY_PIPES_PER_SANDBOX
        );
        assert_eq!(
            admitted_permit.high_water_pipes(),
            MAX_ACTIVE_PROXY_PIPES_PER_SANDBOX
        );

        drop(admitted_permit);
        drop(permits);
        assert_eq!(socket.active_proxy_pipes(), 0);
        assert_eq!(
            socket.proxy_pipe_high_water(),
            MAX_ACTIVE_PROXY_PIPES_PER_SANDBOX,
            "high-water mark should remain available for diagnostics"
        );
    }

    #[tokio::test]
    async fn agent_transport_capacity_is_bounded_and_shared() {
        let socket = AgentSocketHandle::new(PathBuf::from("/tmp/guest-sandbox-test.sock"));
        let permit = socket
            .acquire_transport()
            .await
            .expect("agent transport permit should be available");
        assert_eq!(socket.active_transports(), 1);

        let waiting_socket = socket.clone();
        let mut waiter = tokio::spawn(async move {
            waiting_socket
                .acquire_transport()
                .await
                .expect("released capacity should admit waiting transport")
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(25), &mut waiter)
                .await
                .is_err(),
            "agent transport admission should wait while capacity is full"
        );

        drop(permit);
        let admitted = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("waiting transport should be admitted after release")
            .expect("waiting task should finish");
        drop(admitted);
        assert_eq!(socket.active_transports(), 0);
    }

    #[test]
    fn agent_dispatch_retry_classification_stays_pre_acceptance_only() {
        assert!(is_retryable_agent_dispatch_error(&AgentControlError::new(
            AgentControlFailure::Write,
            "RunCommand",
            false,
            "broken pipe"
        )));
        assert!(is_retryable_agent_dispatch_error(&AgentControlError::new(
            AgentControlFailure::Connect,
            "Ping",
            false,
            "connection refused"
        )));
        assert!(!is_retryable_agent_dispatch_error(&AgentControlError::new(
            AgentControlFailure::ReadTimeout,
            "RunCommand",
            true,
            "read timeout"
        )));
        assert!(!is_retryable_agent_dispatch_error(&AgentControlError::new(
            AgentControlFailure::AdmissionTimeout,
            "RunCommand",
            false,
            "admission timeout"
        )));
        assert!(!is_retryable_agent_dispatch_error(&AgentControlError::new(
            AgentControlFailure::WaitTimeout,
            "GetCommand",
            true,
            "wait timeout"
        )));
        assert!(!is_retryable_agent_dispatch_error(&AgentControlError::new(
            AgentControlFailure::WaitTransport,
            "GetCommand",
            false,
            "bounded transport failure"
        )));
    }
}

#[cfg(all(test, unix))]
mod unix_tests {
    use super::{
        block_on_agent_io, command_read_timeout, is_retryable_agent_dispatch_error,
        send_agent_request, send_agent_request_once_with_admission_timeout,
        send_agent_request_with_wait_deadline, AgentControlError, AgentControlFailure, AgentHealth,
        AgentIoWorker, AgentOperationError, AgentSocketEndpoint, AgentSocketHandle,
        AgentSocketProtocol, ProtocolAgent, ProtocolClient, SandboxAgent,
        AGENT_READ_FILE_PROTOCOL_VERSION, MAX_ACTIVE_AGENT_TRANSPORTS_PER_SANDBOX,
        MAX_READ_FILE_BYTES,
    };
    use crate::{
        CommandId, CommandStatus, CommandWait, CreateCommandRequest, ReadFileRequest, SandboxError,
        SandboxId,
    };
    use base64::{engine::general_purpose::STANDARD, Engine};
    use guest_sandbox_protocol::{
        read_frame, write_frame, AgentErrorCode, AgentIdentity, AgentRequest, AgentResponse,
        AGENT_PROTOCOL_VERSION,
    };
    use std::{
        path::PathBuf,
        sync::{
            atomic::{AtomicBool, Ordering},
            mpsc, Arc,
        },
        time::{Duration, Instant},
    };

    #[derive(Clone, Copy)]
    enum RunCommandScenario {
        InitialInstanceMismatch,
        MismatchedResponse,
        Replay,
        ReplayResponseLost,
        Restarted,
        StateLost,
    }

    async fn serve_run_command_scenario(
        listener: tokio::net::UnixListener,
        scenario: RunCommandScenario,
    ) {
        answer_ping(&listener).await;

        let (mut first_run, _) = listener.accept().await.unwrap();
        let first_request: AgentRequest = read_frame(&mut first_run).await.unwrap();
        let command_id = match &first_request {
            AgentRequest::RunCommand {
                cmd_id: Some(cmd_id),
                expected_instance_id,
                ..
            } => {
                assert_eq!(expected_instance_id.as_deref(), Some("test-agent"));
                cmd_id.clone()
            }
            request => panic!("expected RunCommand, got {request:?}"),
        };
        let immediate_response = match scenario {
            RunCommandScenario::InitialInstanceMismatch => Some(AgentResponse::Error {
                code: Some(AgentErrorCode::AgentInstanceMismatch),
                message: "command targeted another guest-agent instance".to_string(),
            }),
            RunCommandScenario::MismatchedResponse => Some(AgentResponse::CommandStarted {
                cmd_id: uuid::Uuid::new_v4().to_string(),
            }),
            _ => None,
        };
        if let Some(response) = immediate_response {
            write_frame(&mut first_run, &response).await.unwrap();
            return;
        }
        drop(first_run);

        let (mut replay, _) = listener.accept().await.unwrap();
        assert_eq!(
            read_frame::<_, AgentRequest>(&mut replay).await.unwrap(),
            first_request
        );
        match scenario {
            RunCommandScenario::Replay => {
                write_frame(
                    &mut replay,
                    &AgentResponse::CommandStarted { cmd_id: command_id },
                )
                .await
                .unwrap();
            }
            RunCommandScenario::Restarted => write_frame(
                &mut replay,
                &AgentResponse::Error {
                    code: Some(AgentErrorCode::AgentInstanceMismatch),
                    message: "command targeted another guest-agent instance".to_string(),
                },
            )
            .await
            .unwrap(),
            RunCommandScenario::StateLost => write_frame(
                &mut replay,
                &AgentResponse::Error {
                    code: Some(AgentErrorCode::CommandStateLost),
                    message: "command start state was lost".to_string(),
                },
            )
            .await
            .unwrap(),
            RunCommandScenario::ReplayResponseLost => {
                drop(replay);
                let (mut readback, _) = listener.accept().await.unwrap();
                assert_eq!(
                    read_frame::<_, AgentRequest>(&mut readback).await.unwrap(),
                    AgentRequest::GetCommand {
                        cmd_id: command_id.clone(),
                        wait: None,
                    }
                );
                write_frame(
                    &mut readback,
                    &AgentResponse::CommandOutput {
                        cmd_id: command_id,
                        stdout: "done".to_string(),
                        stderr: String::new(),
                        exit_code: Some(0),
                        output_incomplete: false,
                        done: true,
                    },
                )
                .await
                .unwrap();
            }
            RunCommandScenario::InitialInstanceMismatch
            | RunCommandScenario::MismatchedResponse => unreachable!(),
        }
    }

    fn run_command_scenario(
        scenario: RunCommandScenario,
    ) -> Result<crate::CommandInfo, AgentOperationError> {
        let socket_path = PathBuf::from(format!(
            "/tmp/lsb-agent-{}.sock",
            uuid::Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_file(&socket_path);
        let (listener_ready_sender, listener_ready_receiver) = mpsc::channel();

        let server_path = socket_path.clone();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::UnixListener::bind(&server_path).unwrap();
                listener_ready_sender.send(()).unwrap();
                serve_run_command_scenario(listener, scenario).await;
            });
        });

        listener_ready_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        let sandbox_id = SandboxId::new();
        let agent = ProtocolAgent::default();
        agent
            .register_protocol_client(sandbox_id, socket_path.clone())
            .unwrap();

        let result = agent.create_command(
            sandbox_id,
            CreateCommandRequest {
                argv: vec!["true".to_string()],
                detached: true,
                ..CreateCommandRequest::default()
            },
            123,
        );

        server.join().unwrap();
        let _ = std::fs::remove_file(socket_path);
        result
    }

    #[test]
    fn accepted_run_command_replay_response_loss_recovers_from_readback() {
        let command = run_command_scenario(RunCommandScenario::ReplayResponseLost).unwrap();
        assert_eq!(command.status, CommandStatus::Exited);
        assert_eq!(command.output.stdout_base64, "ZG9uZQ==");
    }

    #[test]
    fn accepted_run_command_read_failure_replays_the_same_host_id() {
        let command = run_command_scenario(RunCommandScenario::Replay).unwrap();
        assert_eq!(command.status, CommandStatus::Running);
    }

    #[test]
    fn run_command_instance_fence_prevents_replay_after_guest_restart() {
        let result = run_command_scenario(RunCommandScenario::Restarted);
        assert!(matches!(
            result,
            Err(AgentOperationError::Control(AgentControlError {
                failure: AgentControlFailure::StateLost,
                request_accepted: true,
                ..
            }))
        ));
    }

    #[test]
    fn run_command_initial_instance_mismatch_is_pre_acceptance() {
        let result = run_command_scenario(RunCommandScenario::InitialInstanceMismatch);
        assert!(matches!(
            result,
            Err(AgentOperationError::Control(AgentControlError {
                failure: AgentControlFailure::StateLost,
                request_accepted: false,
                ..
            }))
        ));
    }

    #[test]
    fn run_command_start_state_loss_fails_closed() {
        let result = run_command_scenario(RunCommandScenario::StateLost);
        assert!(matches!(
            result,
            Err(AgentOperationError::Control(AgentControlError {
                failure: AgentControlFailure::StateLost,
                request_accepted: true,
                ..
            }))
        ));
    }

    type MockReply = Box<dyn FnOnce(&AgentRequest) -> AgentResponse + Send>;

    struct MockGuest {
        socket_path: PathBuf,
        server: std::thread::JoinHandle<Vec<AgentRequest>>,
    }

    impl MockGuest {
        fn finish(self) -> Vec<AgentRequest> {
            let requests = self.server.join().unwrap();
            let _ = std::fs::remove_file(&self.socket_path);
            requests
        }
    }

    fn spawn_mock_guest(identity: AgentIdentity, replies: Vec<MockReply>) -> MockGuest {
        let socket_path = PathBuf::from(format!(
            "/tmp/lsb-agent-{}.sock",
            uuid::Uuid::new_v4().simple()
        ));
        let server_path = socket_path.clone();
        let (ready_sender, ready_receiver) = mpsc::channel();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::UnixListener::bind(&server_path).unwrap();
                ready_sender.send(()).unwrap();
                let (mut ping, _) = listener.accept().await.unwrap();
                let ping_request: AgentRequest = read_frame(&mut ping).await.unwrap();
                assert_eq!(ping_request, AgentRequest::Ping);
                write_frame(
                    &mut ping,
                    &AgentResponse::Pong {
                        identity: Some(identity),
                    },
                )
                .await
                .unwrap();

                let mut requests = Vec::new();
                for reply in replies {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let request: AgentRequest = read_frame(&mut stream).await.unwrap();
                    let response = reply(&request);
                    requests.push(request);
                    write_frame(&mut stream, &response).await.unwrap();
                }
                requests
            })
        });
        ready_receiver.recv().unwrap();
        MockGuest {
            socket_path,
            server,
        }
    }

    fn identity(instance_id: &str, protocol_version: u16) -> AgentIdentity {
        AgentIdentity {
            instance_id: instance_id.to_string(),
            started_at_unix_ms: 1,
            protocol_version,
        }
    }

    fn read_capable_identity() -> AgentIdentity {
        identity("read-agent", AGENT_READ_FILE_PROTOCOL_VERSION)
    }

    fn fixed_reply(response: AgentResponse) -> MockReply {
        Box::new(move |_| response)
    }

    /// Builds an agent whose sandbox socket is never dialed, so only the expected identity is checked.
    fn agent_with_expected_identity(expected: AgentIdentity) -> (ProtocolAgent, SandboxId) {
        let agent = ProtocolAgent::default();
        let sandbox_id = SandboxId::new();
        let socket = AgentSocketHandle::new(PathBuf::from("/does-not-exist"));
        socket.set_expected_identity(Some(expected)).unwrap();
        agent
            .clients
            .lock()
            .unwrap()
            .insert(sandbox_id, ProtocolClient { socket });
        (agent, sandbox_id)
    }

    /// Spawns a mock guest and registers an agent client pointing at its socket.
    fn agent_with_mock_guest(
        identity: AgentIdentity,
        replies: Vec<MockReply>,
    ) -> (ProtocolAgent, SandboxId, MockGuest) {
        let guest = spawn_mock_guest(identity, replies);
        let agent = ProtocolAgent::default();
        let sandbox_id = SandboxId::new();
        agent
            .register_protocol_client(sandbox_id, guest.socket_path.clone())
            .unwrap();
        (agent, sandbox_id, guest)
    }

    #[test]
    fn read_file_returns_binary_content_from_protocol_socket() {
        let content = vec![0, 1, 2, 0x80, 0xfe, 0xff, b'\n'];
        let (agent, sandbox_id, guest) = agent_with_mock_guest(
            read_capable_identity(),
            vec![fixed_reply(AgentResponse::ReadFileOk {
                content_base64: STANDARD.encode(&content),
            })],
        );

        let response = agent
            .read_file(
                sandbox_id,
                ReadFileRequest {
                    path: "/data/blob.bin".to_string(),
                },
            )
            .unwrap();

        assert_eq!(response.path, "/data/blob.bin");
        assert_eq!(response.content, content);
        assert_eq!(
            guest.finish(),
            vec![AgentRequest::ReadFile {
                path: "/data/blob.bin".to_string(),
            }]
        );
    }

    #[test]
    fn read_file_maps_guest_errors_and_caps_guest_success() {
        let path = "/data/x".to_string();
        let oversized = vec![0u8; MAX_READ_FILE_BYTES + 1];
        let (agent, sandbox_id, guest) = agent_with_mock_guest(
            read_capable_identity(),
            vec![
                fixed_reply(AgentResponse::Error {
                    code: Some(AgentErrorCode::FileNotFound),
                    message: "no such file".to_string(),
                }),
                fixed_reply(AgentResponse::Error {
                    code: Some(AgentErrorCode::FileTooLarge),
                    message: "file too big".to_string(),
                }),
                fixed_reply(AgentResponse::Error {
                    code: Some(AgentErrorCode::InvalidRequest),
                    message: "relative path".to_string(),
                }),
                fixed_reply(AgentResponse::ReadFileOk {
                    content_base64: STANDARD.encode(&oversized),
                }),
            ],
        );
        let read = |agent: &ProtocolAgent| {
            agent
                .read_file(sandbox_id, ReadFileRequest { path: path.clone() })
                .unwrap_err()
        };

        assert_eq!(
            read(&agent),
            AgentOperationError::Operation(SandboxError::FileNotFound { path: path.clone() })
        );
        assert_eq!(
            read(&agent),
            AgentOperationError::Operation(SandboxError::FileTooLarge {
                path: path.clone(),
                max_bytes: MAX_READ_FILE_BYTES,
            })
        );
        assert_eq!(
            read(&agent),
            AgentOperationError::Operation(SandboxError::invalid_request("relative path"))
        );
        assert_eq!(
            read(&agent),
            AgentOperationError::Operation(SandboxError::FileTooLarge {
                path: path.clone(),
                max_bytes: MAX_READ_FILE_BYTES,
            })
        );
        assert_eq!(guest.finish().len(), 4);
    }

    #[test]
    fn untimed_run_command_still_dispatches_to_v1_guest() {
        let legacy = AgentIdentity {
            instance_id: "legacy-agent".to_string(),
            started_at_unix_ms: 1,
            protocol_version: 1,
        };
        let reply: MockReply = Box::new(|request: &AgentRequest| match request {
            AgentRequest::RunCommand {
                cmd_id: Some(cmd_id),
                ..
            } => AgentResponse::CommandStarted {
                cmd_id: cmd_id.clone(),
            },
            request => panic!("expected RunCommand, got {request:?}"),
        });
        let (agent, sandbox_id, guest) = agent_with_mock_guest(legacy, vec![reply]);

        let command = agent
            .create_command(
                sandbox_id,
                CreateCommandRequest {
                    argv: vec!["true".to_string()],
                    detached: true,
                    ..CreateCommandRequest::default()
                },
                123,
            )
            .unwrap();

        assert_eq!(command.status, CommandStatus::Running);
        let requests = guest.finish();
        assert!(matches!(
            requests.as_slice(),
            [AgentRequest::RunCommand {
                timeout_ms: None,
                detached: Some(true),
                expected_instance_id: Some(instance_id),
                ..
            }] if instance_id.as_str() == "legacy-agent"
        ));
    }

    #[test]
    fn run_command_timeout_requires_protocol_v2_before_dispatch() {
        let (agent, sandbox_id) = agent_with_expected_identity(identity("v1-agent", 1));

        let result = agent.create_command(
            sandbox_id,
            CreateCommandRequest {
                argv: vec!["true".to_string()],
                detached: true,
                timeout_ms: Some(1_000),
                ..CreateCommandRequest::default()
            },
            123,
        );

        assert!(matches!(
            result,
            Err(AgentOperationError::Operation(
                SandboxError::Unsupported { .. }
            ))
        ));
    }

    #[test]
    fn read_file_requires_protocol_v2_before_dispatch() {
        let (agent, sandbox_id) = agent_with_expected_identity(identity("v1-agent", 1));

        let result = agent.read_file(
            sandbox_id,
            ReadFileRequest {
                path: "/etc/hostname".to_string(),
            },
        );

        assert!(matches!(
            result,
            Err(AgentOperationError::Operation(
                SandboxError::Unsupported { .. }
            ))
        ));
    }

    #[test]
    fn run_command_requires_the_idempotent_guest_protocol() {
        let (agent, sandbox_id) = agent_with_expected_identity(identity("legacy-agent", 0));

        let result = agent.create_command(
            sandbox_id,
            CreateCommandRequest {
                argv: vec!["true".to_string()],
                detached: true,
                ..CreateCommandRequest::default()
            },
            123,
        );
        assert!(matches!(
            result,
            Err(AgentOperationError::Control(AgentControlError {
                failure: AgentControlFailure::StateLost,
                request_accepted: false,
                ..
            }))
        ));
    }

    #[test]
    fn version_one_guests_keep_commands_but_cannot_silently_ignore_deadlines() {
        let sandbox_id = SandboxId::new();
        let agent = ProtocolAgent::default();
        let socket = AgentSocketHandle::new(PathBuf::from("/tmp/unused-deadline-test.sock"));
        socket
            .set_expected_identity(Some(AgentIdentity {
                instance_id: "v1".into(),
                started_at_unix_ms: 1,
                protocol_version: 1,
            }))
            .unwrap();
        agent
            .clients
            .lock()
            .unwrap()
            .insert(sandbox_id, ProtocolClient { socket });
        assert!(agent.command_dispatch_identity(sandbox_id, None).is_ok());
        let result = agent.create_command(
            sandbox_id,
            CreateCommandRequest {
                argv: vec!["true".into()],
                timeout_ms: Some(100),
                ..CreateCommandRequest::default()
            },
            123,
        );
        assert!(matches!(
            result,
            Err(AgentOperationError::Operation(
                SandboxError::Unsupported { .. }
            ))
        ));
    }

    #[test]
    fn run_command_rejects_a_mismatched_response_id() {
        let result = run_command_scenario(RunCommandScenario::MismatchedResponse);
        assert!(matches!(
            result,
            Err(AgentOperationError::Control(AgentControlError {
                failure: AgentControlFailure::StateLost,
                ..
            }))
        ));
    }

    #[test]
    fn agent_io_worker_does_not_serialize_long_waits() {
        let (long_started_sender, long_started_receiver) = mpsc::channel();
        let (release_long_sender, release_long_receiver) = tokio::sync::oneshot::channel();

        let long_wait = std::thread::spawn(move || {
            block_on_agent_io("test-long", Duration::from_secs(5), async move {
                long_started_sender.send(()).unwrap();
                let _ = release_long_receiver.await;
                Ok::<_, AgentControlError>(())
            })
        });

        long_started_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();

        let (quick_sender, quick_receiver) = mpsc::channel();
        std::thread::spawn(move || {
            quick_sender
                .send(block_on_agent_io(
                    "test-quick",
                    Duration::from_secs(1),
                    async { Ok::<_, AgentControlError>(42) },
                ))
                .unwrap();
        });

        let quick_result = quick_receiver
            .recv_timeout(Duration::from_secs(1))
            .expect("quick request should not wait behind long request");
        assert_eq!(quick_result.unwrap(), 42);

        release_long_sender.send(()).unwrap();
        long_wait.join().unwrap().unwrap();
    }

    #[test]
    fn agent_io_worker_watchdog_aborts_timed_out_future() {
        struct DropSignal(Arc<AtomicBool>);

        impl Drop for DropSignal {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let future_dropped = dropped.clone();
        let worker = AgentIoWorker::start().unwrap();
        let result = worker.run("test-watchdog", Duration::from_millis(25), async move {
            let _signal = DropSignal(future_dropped);
            std::future::pending::<Result<(), AgentControlError>>().await
        });

        assert!(result
            .unwrap_err()
            .to_string()
            .contains("request cancelled"));
        for _ in 0..100 {
            if dropped.load(Ordering::SeqCst) {
                return;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        panic!("timed-out agent future was not aborted");
    }

    #[tokio::test]
    async fn admission_timeout_does_not_send_request_after_gate_release() {
        let socket_path = PathBuf::from(format!(
            "/tmp/lsb-agent-{}.sock",
            uuid::Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_file(&socket_path);
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let socket = AgentSocketHandle::new(socket_path.clone());
        let mut permits = Vec::new();
        for _ in 0..MAX_ACTIVE_AGENT_TRANSPORTS_PER_SANDBOX {
            permits.push(socket.acquire_transport().await.unwrap());
        }

        let error = send_agent_request_once_with_admission_timeout(
            socket.clone(),
            AgentRequest::Ping,
            Duration::from_secs(1),
            Duration::from_millis(25),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("admission timeout"));

        drop(permits);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), listener.accept())
                .await
                .is_err(),
            "an admission-timed-out request connected after the gate was released"
        );
        let _ = std::fs::remove_file(socket_path);
    }

    #[test]
    fn agent_transport_queue_wait_does_not_consume_read_timeout() {
        let socket_path = PathBuf::from(format!(
            "/tmp/lsb-agent-{}.sock",
            uuid::Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_file(&socket_path);
        let socket = AgentSocketHandle::new(socket_path.clone());
        let (listener_ready_sender, listener_ready_receiver) = mpsc::channel();
        let (first_seen_sender, first_seen_receiver) = mpsc::channel();
        let server_path = socket_path.clone();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::UnixListener::bind(&server_path).unwrap();
                listener_ready_sender.send(()).unwrap();
                let (mut first, _) = listener.accept().await.unwrap();
                let _: AgentRequest = read_frame(&mut first).await.unwrap();
                first_seen_sender.send(()).unwrap();
                tokio::time::sleep(Duration::from_millis(100)).await;
                write_frame(&mut first, &AgentResponse::Pong { identity: None })
                    .await
                    .unwrap();

                let (mut second, _) = listener.accept().await.unwrap();
                let _: AgentRequest = read_frame(&mut second).await.unwrap();
                write_frame(&mut second, &AgentResponse::Pong { identity: None })
                    .await
                    .unwrap();
            });
        });

        listener_ready_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();

        let slow_socket = socket.clone();
        let slow_request = std::thread::spawn(move || {
            block_on_agent_io("Ping", Duration::from_secs(5), async move {
                send_agent_request(slow_socket, AgentRequest::Ping, Duration::from_secs(5)).await
            })
        });

        first_seen_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();

        let queued_response = block_on_agent_io("Ping", Duration::from_secs(1), async move {
            send_agent_request(socket, AgentRequest::Ping, Duration::from_millis(25)).await
        })
        .expect("queue wait must not consume the response read timeout");
        assert_eq!(queued_response, AgentResponse::Pong { identity: None });

        assert_eq!(
            slow_request.join().unwrap().unwrap(),
            AgentResponse::Pong { identity: None }
        );
        server.join().unwrap();
        let _ = std::fs::remove_file(socket_path);
    }

    #[test]
    fn explicit_command_wait_bounds_a_stalled_transport() {
        let socket_path = PathBuf::from(format!(
            "/tmp/lsb-agent-{}.sock",
            uuid::Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_file(&socket_path);
        let (listener_ready_sender, listener_ready_receiver) = mpsc::channel();
        let (release_sender, release_receiver) = mpsc::channel();
        let command_id = CommandId::new();
        let expected_command_id = command_id.to_string();

        let server_path = socket_path.clone();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::UnixListener::bind(&server_path).unwrap();
                listener_ready_sender.send(()).unwrap();
                answer_ping(&listener).await;

                let (mut get, _) = listener.accept().await.unwrap();
                match read_frame(&mut get).await.unwrap() {
                    AgentRequest::GetCommand { cmd_id, wait } => {
                        assert_eq!(cmd_id, expected_command_id);
                        assert_eq!(wait, None);
                    }
                    request => panic!("expected GetCommand, got {request:?}"),
                }
                release_receiver.recv().unwrap();
            });
        });

        listener_ready_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        let sandbox_id = SandboxId::new();
        let agent = ProtocolAgent::default();
        agent
            .register_protocol_client(sandbox_id, socket_path.clone())
            .unwrap();
        agent.remember_command(&crate::CommandInfo {
            id: command_id,
            sandbox_id,
            status: CommandStatus::Running,
            argv: vec!["sleep".to_string(), "60".to_string()],
            cwd: None,
            started_at_unix_ms: Some(123),
            finished_at_unix_ms: None,
            exit_code: None,
            output: crate::CommandOutput::default(),
        });

        let started_at = Instant::now();
        let result = agent.get_command(
            sandbox_id,
            command_id,
            CommandWait {
                wait: true,
                timeout_ms: Some(40),
            },
            124,
        );
        let elapsed = started_at.elapsed();
        release_sender.send(()).unwrap();
        server.join().unwrap();
        let _ = std::fs::remove_file(socket_path);

        assert!(
            matches!(
                &result,
                Err(AgentOperationError::Control(AgentControlError {
                    failure: AgentControlFailure::WaitTimeout,
                    ..
                }))
            ),
            "unexpected command wait result: {result:?}"
        );
        assert!(
            elapsed < Duration::from_millis(500),
            "explicit command wait blocked for {elapsed:?}"
        );
    }

    #[tokio::test]
    async fn command_wait_deadline_includes_transport_admission() {
        let socket = AgentSocketHandle::new(PathBuf::from("/tmp/unused-agent.sock"));
        let mut permits = Vec::new();
        for _ in 0..MAX_ACTIVE_AGENT_TRANSPORTS_PER_SANDBOX {
            permits.push(socket.acquire_transport().await.unwrap());
        }

        let started_at = Instant::now();
        let result = send_agent_request_with_wait_deadline(
            socket,
            AgentRequest::Ping,
            Duration::from_millis(40),
        )
        .await;
        let elapsed = started_at.elapsed();

        assert!(matches!(
            result,
            Err(AgentControlError {
                failure: AgentControlFailure::WaitTimeout,
                ..
            })
        ));
        assert!(
            elapsed < Duration::from_millis(500),
            "transport admission exceeded command wait deadline: {elapsed:?}"
        );
        drop(permits);
    }

    #[test]
    fn zero_command_wait_returns_cached_state_without_transport() {
        let sandbox_id = SandboxId::new();
        let command_id = CommandId::new();
        let command = crate::CommandInfo {
            id: command_id,
            sandbox_id,
            status: CommandStatus::Running,
            argv: vec!["sleep".to_string(), "60".to_string()],
            cwd: Some("/vercel/sandbox".to_string()),
            started_at_unix_ms: Some(123),
            finished_at_unix_ms: None,
            exit_code: None,
            output: crate::CommandOutput::default(),
        };
        let agent = ProtocolAgent::default();
        agent.remember_command(&command);

        let observed = agent
            .get_command(
                sandbox_id,
                command_id,
                CommandWait {
                    wait: true,
                    timeout_ms: Some(0),
                },
                124,
            )
            .expect("zero wait returns cached command state");

        assert_eq!(observed, command);
    }

    #[test]
    fn foreground_create_command_polls_without_holding_the_guest_transport() {
        let socket_path = PathBuf::from(format!(
            "/tmp/lsb-agent-{}.sock",
            uuid::Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_file(&socket_path);
        let (listener_ready_sender, listener_ready_receiver) = mpsc::channel();

        let server_path = socket_path.clone();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::UnixListener::bind(&server_path).unwrap();
                listener_ready_sender.send(()).unwrap();

                let (mut ping, _) = listener.accept().await.unwrap();
                let ping_request: AgentRequest = read_frame(&mut ping).await.unwrap();
                assert_eq!(ping_request, AgentRequest::Ping);
                write_frame(
                    &mut ping,
                    &AgentResponse::Pong {
                        identity: Some(test_agent_identity()),
                    },
                )
                .await
                .unwrap();

                let (mut run, _) = listener.accept().await.unwrap();
                let server_cmd_id = match read_frame(&mut run).await.unwrap() {
                    AgentRequest::RunCommand {
                        cmd_id: Some(cmd_id),
                        expected_instance_id,
                        detached,
                        ..
                    } => {
                        assert_eq!(detached, Some(true));
                        assert_eq!(expected_instance_id.as_deref(), Some("test-agent"));
                        cmd_id
                    }
                    request => panic!("expected RunCommand, got {request:?}"),
                };
                write_frame(
                    &mut run,
                    &AgentResponse::CommandStarted {
                        cmd_id: server_cmd_id.clone(),
                    },
                )
                .await
                .unwrap();

                for done in [false, true] {
                    let (mut get, _) = listener.accept().await.unwrap();
                    match read_frame(&mut get).await.unwrap() {
                        AgentRequest::GetCommand { cmd_id, wait } => {
                            assert_eq!(cmd_id, server_cmd_id);
                            assert_eq!(wait, None);
                        }
                        request => panic!("expected GetCommand, got {request:?}"),
                    }
                    write_frame(
                        &mut get,
                        &AgentResponse::CommandOutput {
                            cmd_id: server_cmd_id.clone(),
                            stdout: if done { "done" } else { "" }.to_string(),
                            stderr: String::new(),
                            exit_code: done.then_some(0),
                            output_incomplete: false,
                            done,
                        },
                    )
                    .await
                    .unwrap();
                }
            });
        });

        listener_ready_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();

        let sandbox_id = SandboxId::new();
        let agent = ProtocolAgent::default();
        agent
            .register_protocol_client(sandbox_id, socket_path.clone())
            .unwrap();

        let command = agent
            .create_command(
                sandbox_id,
                CreateCommandRequest {
                    argv: vec!["printf".to_string(), "done".to_string()],
                    ..CreateCommandRequest::default()
                },
                123,
            )
            .unwrap();

        assert_eq!(command.status, CommandStatus::Exited);
        assert_eq!(command.output.stdout_base64, "ZG9uZQ==");

        server.join().unwrap();
        let _ = std::fs::remove_file(socket_path);
    }

    #[test]
    fn repeated_terminal_command_reads_preserve_cached_output() {
        let socket_path = PathBuf::from(format!(
            "/tmp/lsb-agent-{}.sock",
            uuid::Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_file(&socket_path);
        let (listener_ready_sender, listener_ready_receiver) = mpsc::channel();
        let server = spawn_repeated_read_server(socket_path.clone(), listener_ready_sender);

        listener_ready_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();

        let sandbox_id = SandboxId::new();
        let agent = ProtocolAgent::default();
        agent
            .register_protocol_client(sandbox_id, socket_path.clone())
            .unwrap();

        let command = agent
            .create_command(
                sandbox_id,
                CreateCommandRequest {
                    argv: vec!["printf".to_string(), "done".to_string()],
                    detached: true,
                    ..CreateCommandRequest::default()
                },
                123,
            )
            .unwrap();
        assert_eq!(command.status, CommandStatus::Running);
        assert!(command.output.stdout_base64.is_empty());

        let fetched = agent
            .get_command(
                sandbox_id,
                command.id,
                CommandWait {
                    wait: true,
                    ..CommandWait::default()
                },
                124,
            )
            .unwrap();
        assert_eq!(fetched.status, CommandStatus::Exited);
        assert_eq!(fetched.output.stdout_base64, "ZG9uZQ==");

        let fetched_again = agent
            .get_command(
                sandbox_id,
                command.id,
                CommandWait {
                    wait: true,
                    ..CommandWait::default()
                },
                125,
            )
            .unwrap();
        assert_eq!(fetched_again.status, CommandStatus::Exited);
        assert_eq!(fetched_again.output.stdout_base64, "ZG9uZQ==");

        server.join().unwrap();
        let _ = std::fs::remove_file(socket_path);
    }

    #[test]
    fn known_agent_command_not_found_is_control_plane_state_loss() {
        let socket_path = PathBuf::from(format!(
            "/tmp/lsb-agent-{}.sock",
            uuid::Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_file(&socket_path);
        let (listener_ready_sender, listener_ready_receiver) = mpsc::channel();

        let server_path = socket_path.clone();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::UnixListener::bind(&server_path).unwrap();
                listener_ready_sender.send(()).unwrap();
                answer_ping(&listener).await;

                let server_cmd_id = answer_run_command(&listener).await;

                let (mut get, _) = listener.accept().await.unwrap();
                match read_frame(&mut get).await.unwrap() {
                    AgentRequest::GetCommand { cmd_id, .. } => {
                        assert_eq!(cmd_id, server_cmd_id);
                    }
                    request => panic!("expected GetCommand, got {request:?}"),
                }
                write_frame(
                    &mut get,
                    &AgentResponse::Error {
                        message: "unknown command".to_string(),
                        code: Some(AgentErrorCode::CommandNotFound),
                    },
                )
                .await
                .unwrap();
            });
        });

        listener_ready_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();

        let sandbox_id = SandboxId::new();
        let agent = ProtocolAgent::default();
        agent
            .register_protocol_client(sandbox_id, socket_path.clone())
            .unwrap();

        let command = agent
            .create_command(
                sandbox_id,
                CreateCommandRequest {
                    argv: vec!["sleep".to_string(), "1".to_string()],
                    detached: true,
                    ..CreateCommandRequest::default()
                },
                123,
            )
            .unwrap();
        let result = agent.get_command(sandbox_id, command.id, CommandWait::default(), 124);

        assert!(matches!(
            result,
            Err(AgentOperationError::Control(AgentControlError {
                failure: AgentControlFailure::StateLost,
                ..
            }))
        ));
        server.join().unwrap();
        let _ = std::fs::remove_file(socket_path);
    }

    #[test]
    fn command_cancellation_reports_guest_supervision_loss() {
        let guest = spawn_mock_guest(
            read_capable_identity(),
            vec![fixed_reply(AgentResponse::Error {
                code: Some(AgentErrorCode::CommandStateLost),
                message: "command supervision lost".to_string(),
            })],
        );
        let agent = ProtocolAgent::default();
        let sandbox_id = SandboxId::new();
        agent
            .register_protocol_client(sandbox_id, guest.socket_path.clone())
            .unwrap();
        let result = agent.cancel_command(sandbox_id, CommandId::new(), 0);
        assert!(matches!(
            result,
            Err(AgentOperationError::Control(AgentControlError {
                failure: AgentControlFailure::StateLost,
                ..
            }))
        ));
        guest.finish();
    }

    #[test]
    fn command_readback_reports_guest_supervision_loss() {
        let agent = ProtocolAgent::default();
        for bounded_wait in [false, true] {
            let result = agent.command_from_get_response(
                SandboxId::new(),
                CommandId::new(),
                AgentResponse::Error {
                    code: Some(AgentErrorCode::CommandStateLost),
                    message: "command supervision lost".to_string(),
                },
                0,
                bounded_wait,
            );
            assert!(matches!(
                result,
                Err(AgentOperationError::Control(AgentControlError {
                    failure: AgentControlFailure::StateLost,
                    ..
                }))
            ));
        }
    }

    #[test]
    fn bounded_wait_state_loss_uses_non_probing_transport_classification() {
        let sandbox_id = SandboxId::new();
        let command_id = CommandId::new();
        let agent = ProtocolAgent::default();
        agent.remember_command(&crate::CommandInfo {
            id: command_id,
            sandbox_id,
            status: CommandStatus::Running,
            argv: vec!["sleep".to_string(), "60".to_string()],
            cwd: None,
            started_at_unix_ms: Some(123),
            finished_at_unix_ms: None,
            exit_code: None,
            output: crate::CommandOutput::default(),
        });

        assert!(matches!(
            agent.command_not_found_error_for_wait(sandbox_id, command_id, true),
            AgentOperationError::Control(AgentControlError {
                failure: AgentControlFailure::WaitTransport,
                ..
            })
        ));
        assert!(matches!(
            agent.command_not_found_error_for_wait(sandbox_id, command_id, false),
            AgentOperationError::Control(AgentControlError {
                failure: AgentControlFailure::StateLost,
                ..
            })
        ));
    }

    #[test]
    fn unknown_agent_command_not_found_remains_command_lookup_miss() {
        let socket_path = PathBuf::from(format!(
            "/tmp/lsb-agent-{}.sock",
            uuid::Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_file(&socket_path);
        let (listener_ready_sender, listener_ready_receiver) = mpsc::channel();
        let command_id = CommandId::from(uuid::Uuid::new_v4());

        let server_path = socket_path.clone();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::UnixListener::bind(&server_path).unwrap();
                listener_ready_sender.send(()).unwrap();
                answer_ping(&listener).await;

                let (mut get, _) = listener.accept().await.unwrap();
                match read_frame(&mut get).await.unwrap() {
                    AgentRequest::GetCommand { cmd_id, .. } => {
                        assert_eq!(cmd_id, command_id.to_string());
                    }
                    request => panic!("expected GetCommand, got {request:?}"),
                }
                write_frame(
                    &mut get,
                    &AgentResponse::Error {
                        message: "unknown command".to_string(),
                        code: Some(AgentErrorCode::CommandNotFound),
                    },
                )
                .await
                .unwrap();
            });
        });

        listener_ready_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();

        let sandbox_id = SandboxId::new();
        let agent = ProtocolAgent::default();
        agent
            .register_protocol_client(sandbox_id, socket_path.clone())
            .unwrap();

        let result = agent.get_command(sandbox_id, command_id, CommandWait::default(), 124);

        assert!(matches!(
            result,
            Err(AgentOperationError::Operation(
                SandboxError::CommandNotFound {
                    sandbox_id: missing_sandbox_id,
                    command_id: missing_command_id
                }
            )) if missing_sandbox_id == sandbox_id && missing_command_id == command_id
        ));
        server.join().unwrap();
        let _ = std::fs::remove_file(socket_path);
    }

    #[test]
    fn protocol_health_probe_detects_agent_restart() {
        let socket_path = PathBuf::from(format!(
            "/tmp/lsb-agent-{}.sock",
            uuid::Uuid::new_v4().simple()
        ));
        let _ = std::fs::remove_file(&socket_path);
        let (listener_ready_sender, listener_ready_receiver) = mpsc::channel();
        let expected = AgentIdentity {
            instance_id: "agent-a".to_string(),
            started_at_unix_ms: 1,
            protocol_version: AGENT_PROTOCOL_VERSION,
        };
        let observed = AgentIdentity {
            instance_id: "agent-b".to_string(),
            started_at_unix_ms: 2,
            protocol_version: AGENT_PROTOCOL_VERSION,
        };

        let server_path = socket_path.clone();
        let expected_for_server = expected.clone();
        let observed_for_server = observed.clone();
        let server = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = tokio::net::UnixListener::bind(&server_path).unwrap();
                listener_ready_sender.send(()).unwrap();
                for identity in [expected_for_server, observed_for_server] {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    assert_eq!(
                        read_frame::<_, AgentRequest>(&mut stream).await.unwrap(),
                        AgentRequest::Ping
                    );
                    write_frame(
                        &mut stream,
                        &AgentResponse::Pong {
                            identity: Some(identity),
                        },
                    )
                    .await
                    .unwrap();
                }
            });
        });

        listener_ready_receiver
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        let sandbox_id = SandboxId::new();
        let agent = ProtocolAgent::default();
        agent
            .register_protocol_client(sandbox_id, socket_path.clone())
            .unwrap();

        assert_eq!(
            agent.probe_health(sandbox_id),
            AgentHealth::Restarted {
                expected: Some(expected),
                observed: Some(observed),
            }
        );
        server.join().unwrap();
        let _ = std::fs::remove_file(socket_path);
    }

    fn spawn_repeated_read_server(
        server_path: PathBuf,
        listener_ready_sender: mpsc::Sender<()>,
    ) -> std::thread::JoinHandle<()> {
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .enable_time()
                .build()
                .unwrap();
            runtime.block_on(repeated_read_server(server_path, listener_ready_sender));
        })
    }

    async fn repeated_read_server(server_path: PathBuf, listener_ready_sender: mpsc::Sender<()>) {
        let listener = tokio::net::UnixListener::bind(&server_path).unwrap();
        listener_ready_sender.send(()).unwrap();
        answer_ping(&listener).await;
        let server_cmd_id = answer_run_command(&listener).await;
        answer_get_command(&listener, &server_cmd_id, "done", "first").await;
        answer_get_command(&listener, &server_cmd_id, "", "second").await;
    }

    fn test_agent_identity() -> AgentIdentity {
        AgentIdentity {
            instance_id: "test-agent".to_string(),
            started_at_unix_ms: 42,
            protocol_version: AGENT_PROTOCOL_VERSION,
        }
    }

    async fn answer_ping(listener: &tokio::net::UnixListener) {
        let (mut ping, _) = listener.accept().await.unwrap();
        let ping_request: AgentRequest = read_frame(&mut ping).await.unwrap();
        assert_eq!(ping_request, AgentRequest::Ping);
        write_frame(
            &mut ping,
            &AgentResponse::Pong {
                identity: Some(test_agent_identity()),
            },
        )
        .await
        .unwrap();
    }

    async fn answer_run_command(listener: &tokio::net::UnixListener) -> String {
        let (mut run, _) = listener.accept().await.unwrap();
        let cmd_id = match read_frame(&mut run).await.unwrap() {
            AgentRequest::RunCommand {
                cmd_id: Some(cmd_id),
                expected_instance_id,
                detached,
                ..
            } => {
                assert_eq!(detached, Some(true));
                assert_eq!(expected_instance_id.as_deref(), Some("test-agent"));
                cmd_id
            }
            request => panic!("expected RunCommand, got {request:?}"),
        };
        write_frame(
            &mut run,
            &AgentResponse::CommandStarted {
                cmd_id: cmd_id.clone(),
            },
        )
        .await
        .unwrap();
        cmd_id
    }

    async fn answer_get_command(
        listener: &tokio::net::UnixListener,
        expected_cmd_id: &str,
        stdout: &str,
        label: &str,
    ) {
        let (mut get, _) = listener.accept().await.unwrap();
        match read_frame(&mut get).await.unwrap() {
            AgentRequest::GetCommand { cmd_id, wait } => {
                assert_eq!(cmd_id, expected_cmd_id);
                assert_eq!(wait, None);
            }
            request => panic!("expected {label} GetCommand, got {request:?}"),
        }
        write_frame(
            &mut get,
            &AgentResponse::CommandOutput {
                cmd_id: expected_cmd_id.to_string(),
                stdout: stdout.to_string(),
                stderr: String::new(),
                exit_code: Some(0),
                output_incomplete: false,
                done: true,
            },
        )
        .await
        .unwrap();
    }

    #[test]
    fn command_wait_honors_explicit_timeout_and_keeps_default_budget() {
        assert_eq!(
            command_read_timeout(CommandWait {
                wait: true,
                timeout_ms: Some(10)
            }),
            Duration::from_millis(10)
        );
        assert_eq!(
            command_read_timeout(CommandWait {
                wait: true,
                timeout_ms: None
            }),
            Duration::from_mins(10)
        );
        assert_eq!(
            command_read_timeout(CommandWait {
                wait: false,
                timeout_ms: Some(60_000)
            }),
            Duration::from_secs(5)
        );
    }

    #[test]
    fn protocol_agent_set_clock_round_trips_and_validates_timestamp() {
        use crate::runtime::local_socket::LocalListener;

        let sandbox_id = SandboxId::new();
        let short = &sandbox_id.as_uuid().simple().to_string()[..12];
        let socket_path = std::env::temp_dir().join(format!("lsb-clk-{short}.sock"));
        let _ = std::fs::remove_file(&socket_path);
        let server_socket = socket_path.clone();
        let server = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = LocalListener::bind(&server_socket).unwrap();
                // 1. Ping during register_protocol_client
                let mut stream = listener.accept().await.unwrap();
                let ping: AgentRequest = read_frame(&mut stream).await.unwrap();
                assert_eq!(ping, AgentRequest::Ping);
                write_frame(&mut stream, &AgentResponse::Pong { identity: None })
                    .await
                    .unwrap();
                // 2. SetClock request
                let mut stream = listener.accept().await.unwrap();
                let req: AgentRequest = read_frame(&mut stream).await.unwrap();
                assert_eq!(
                    req,
                    AgentRequest::SetClock {
                        unix_sec: 1_765_000_000,
                        unix_nsec: 123_456_789,
                    }
                );
                write_frame(&mut stream, &AgentResponse::SetClockOk)
                    .await
                    .unwrap();
            });
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while !socket_path.exists() {
            assert!(Instant::now() < deadline, "test socket did not appear");
            std::thread::sleep(Duration::from_millis(10));
        }

        let agent = ProtocolAgent::default();
        agent
            .register_protocol_client(sandbox_id, socket_path.clone())
            .unwrap();
        assert!(agent.set_clock(sandbox_id, -1, 0).is_err());
        assert!(agent.set_clock(sandbox_id, 1, 1_000_000_000).is_err());
        agent
            .set_clock(sandbox_id, 1_765_000_000, 123_456_789)
            .unwrap();

        server.join().unwrap();
        let _ = std::fs::remove_file(&socket_path);
    }

    #[tokio::test]
    async fn vsock_mux_connect_reads_reply_byte_by_byte_without_overreading_payload() {
        use crate::runtime::local_socket::LocalListener;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let short = &SandboxId::new().as_uuid().simple().to_string()[..12];
        let socket_path = std::env::temp_dir().join(format!("lsb-mux-{short}.sock"));
        let _ = std::fs::remove_file(&socket_path);
        let listener = LocalListener::bind(&socket_path).unwrap();

        let trailing_payload = b"\x00\x01\x02\x03binary-frame-immediately-after-ok";
        let server_payload = trailing_payload.to_vec();
        let server = tokio::spawn(async move {
            let mut stream = listener.accept().await.unwrap();
            let mut req = [0u8; 13];
            stream.read_exact(&mut req).await.unwrap();
            assert_eq!(&req, b"CONNECT 1024\n");

            // Coalesce `OK <host_port>\n` and subsequent binary payload into a single write so any
            // buffered reader that over-reads and drops its buffer would lose payload bytes.
            let mut combined = b"OK 1073741824\n".to_vec();
            combined.extend_from_slice(&server_payload);
            stream.write_all(&combined).await.unwrap();
        });

        let handle = AgentSocketHandle::with_protocol(
            socket_path.clone(),
            AgentSocketProtocol::VsockMux { port: 1024 },
        );
        let mut stream = handle.connect().await.unwrap();
        let mut got = vec![0u8; trailing_payload.len()];
        stream.read_exact(&mut got).await.unwrap();
        assert_eq!(got, trailing_payload);

        server.await.unwrap();
        let _ = std::fs::remove_file(&socket_path);
    }

    #[tokio::test]
    async fn vsock_mux_connect_rejects_oversized_and_non_ok_replies() {
        use crate::runtime::local_socket::LocalListener;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let short = &SandboxId::new().as_uuid().simple().to_string()[..12];
        let socket_path = std::env::temp_dir().join(format!("lsb-mux-err-{short}.sock"));
        let _ = std::fs::remove_file(&socket_path);
        let listener = LocalListener::bind(&socket_path).unwrap();

        let server = tokio::spawn(async move {
            // 1. Oversized reply without newline (> 64 bytes)
            let mut s1 = listener.accept().await.unwrap();
            let mut req = [0u8; 13];
            s1.read_exact(&mut req).await.unwrap();
            let _ = s1.write_all(&[b'A'; 128]).await;
            drop(s1);

            // 2. Rejected reply
            let mut s2 = listener.accept().await.unwrap();
            s2.read_exact(&mut req).await.unwrap();
            let _ = s2.write_all(b"ERR connection refused\n").await;
            drop(s2);

            // 3. Malformed OK host port
            let mut s3 = listener.accept().await.unwrap();
            s3.read_exact(&mut req).await.unwrap();
            let _ = s3.write_all(b"OK notaport\n").await;
            drop(s3);
        });

        let handle = AgentSocketHandle::with_protocol(
            socket_path.clone(),
            AgentSocketProtocol::VsockMux { port: 1024 },
        );
        let err1 = handle.connect().await.unwrap_err();
        assert_eq!(err1.kind(), std::io::ErrorKind::InvalidData);
        let err2 = handle.connect().await.unwrap_err();
        assert_eq!(err2.kind(), std::io::ErrorKind::ConnectionRefused);
        let err3 = handle.connect().await.unwrap_err();
        assert_eq!(err3.kind(), std::io::ErrorKind::InvalidData);

        server.await.unwrap();
        let _ = std::fs::remove_file(&socket_path);
    }

    #[test]
    fn vsock_mux_early_boot_eof_maps_to_retryable_connect_failure_and_recovers() {
        use crate::runtime::local_socket::LocalListener;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let sandbox_id = SandboxId::new();
        let short = &sandbox_id.as_uuid().simple().to_string()[..12];
        let socket_path = std::env::temp_dir().join(format!("lsb-mux-boot-{short}.sock"));
        let _ = std::fs::remove_file(&socket_path);
        let server_socket = socket_path.clone();

        let server = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = LocalListener::bind(&server_socket).unwrap();
                // 1. Direct single-attempt probe: close immediately after CONNECT (early-boot EOF).
                let mut s0 = listener.accept().await.unwrap();
                let mut req = [0u8; 13];
                s0.read_exact(&mut req).await.unwrap();
                assert_eq!(&req, b"CONNECT 1024\n");
                drop(s0);

                // 2. First two wait_until_ready attempts hit early-boot EOF, third succeeds.
                for attempt in 0..3 {
                    let mut stream = listener.accept().await.unwrap();
                    stream.read_exact(&mut req).await.unwrap();
                    assert_eq!(&req, b"CONNECT 1024\n");
                    if attempt < 2 {
                        drop(stream);
                        continue;
                    }
                    stream.write_all(b"OK 1073741824\n").await.unwrap();
                    let ping: AgentRequest = read_frame(&mut stream).await.unwrap();
                    assert_eq!(ping, AgentRequest::Ping);
                    write_frame(
                        &mut stream,
                        &AgentResponse::Pong {
                            identity: Some(AgentIdentity {
                                instance_id: "vsock-boot-1".to_string(),
                                started_at_unix_ms: 42,
                                protocol_version: 2,
                            }),
                        },
                    )
                    .await
                    .unwrap();
                }
            });
        });

        let deadline = Instant::now() + Duration::from_secs(5);
        while !socket_path.exists() {
            assert!(Instant::now() < deadline, "test socket did not appear");
            std::thread::sleep(Duration::from_millis(10));
        }

        // First verify single-attempt mapping: early-boot EOF -> Connect, request_accepted = false.
        let probe_handle = AgentSocketHandle::with_protocol(
            socket_path.clone(),
            AgentSocketProtocol::VsockMux { port: 1024 },
        );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let control_err = rt
            .block_on(send_agent_request_once_with_admission_timeout(
                probe_handle,
                AgentRequest::Ping,
                Duration::from_secs(2),
                Duration::from_secs(2),
            ))
            .unwrap_err();
        assert_eq!(control_err.failure, AgentControlFailure::Connect);
        assert!(!control_err.request_accepted);
        assert!(is_retryable_agent_dispatch_error(&control_err));

        // Now verify `register_protocol_endpoint` retries cleanly through `wait_until_ready`.
        let agent = ProtocolAgent::default();
        let registered = agent
            .register_protocol_endpoint(
                sandbox_id,
                AgentSocketEndpoint::vsock_mux(socket_path.clone(), 1024),
            )
            .unwrap();
        assert_eq!(
            registered.protocol(),
            AgentSocketProtocol::VsockMux { port: 1024 }
        );

        server.join().unwrap();
        let _ = std::fs::remove_file(&socket_path);
    }
}
