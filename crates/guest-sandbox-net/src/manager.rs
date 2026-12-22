//! Host [`NetworkManager`] and [`NetworkSession`] implementation backed by the
//! pure-Rust `smoltcp` network stack and in-process `ScbProxy`.

use crate::egress::{
    CustomDialerFn, EgressAuthority, EgressTimeouts, CA_PEM_FILE, DIAL_TIMEOUT, HANDSHAKE_TIMEOUT,
    REQUEST_READ_TIMEOUT, UPSTREAM_HEADER_TIMEOUT,
};
use crate::error::NetError;
#[cfg(unix)]
use crate::network::allocate_network_socketpair;
use crate::network::{bind_vsock_frame_listener, HostLookup, NetBackend, NetOptions};
use crate::policy::{PolicySnapshot, PolicyStore, ServiceSpec};
use guest_sandbox_core::runtime::{
    egress_ca_keypair_path, policy_from_request, EgressDescribe, NetworkAttachment, NetworkHandle,
    NetworkManager, NetworkServiceSpec, NetworkSession, StdLocalListener,
};
use guest_sandbox_core::{
    GuestSandboxNetworkRuntimeDiagnostics, NetworkPolicy, SandboxError, SandboxId, SandboxResult,
    SetNetworkPolicyRequest,
};
use guest_sandbox_scb::{GrantStore, ScbProxy};
use serde_json::Value;
use std::any::Any;
use std::ffi::OsString;
use std::fs;
use std::io;
#[cfg(unix)]
use std::os::fd::OwnedFd;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc as std_mpsc, Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc as tokio_mpsc, oneshot};

const DEFAULT_READ_TIMEOUT: Duration = Duration::from_secs(5);

/// Default Firecracker hybrid vsock port for guest-initiated L2 Ethernet frames.
pub const DEFAULT_VSOCK_FRAMES_PORT: u32 = 1025;

/// Default Firecracker hybrid vsock Unix socket filename inside `runtime_dir`.
pub const DEFAULT_VSOCK_SOCKET_NAME: &str = "vsock.sock";

/// Layer-2 transport used by [`SmoltcpNetworkManager`] to exchange Ethernet frames with a VM.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub enum SmoltcpTransportMode {
    /// Inherited `AF_UNIX` `SOCK_DGRAM` socketpair (macOS `Virtualization.framework`).
    #[default]
    SocketPair,
    /// Host-bound `AF_UNIX` `SOCK_STREAM` listener carrying 2-byte little-endian length-prefixed
    /// Ethernet frames (Linux Firecracker, Windows `OpenVMM`).
    ///
    /// When `listener_dir` is `None`, binds `<runtime_dir>/vsock.sock_<port>`. When `Some(dir)`,
    /// creates an owner-only short per-sandbox directory `<dir>/<short_id>` and binds `v_<port>`
    /// there so Windows sockets never need to live under 36-char UUID sandbox directories.
    VsockFrames {
        /// Guest-to-host vsock port number (for example [`DEFAULT_VSOCK_FRAMES_PORT`]).
        port: u32,
        /// Optional decoupled short base directory for per-sandbox vsock listeners.
        listener_dir: Option<PathBuf>,
    },
}

impl SmoltcpTransportMode {
    /// Convenience constructor for [`SmoltcpTransportMode::VsockFrames`] bound inside `runtime_dir`.
    #[must_use]
    pub const fn vsock_frames(port: u32) -> Self {
        Self::VsockFrames {
            port,
            listener_dir: None,
        }
    }

    /// Convenience constructor for [`SmoltcpTransportMode::VsockFrames`] bound in a decoupled short
    /// directory (`<listener_dir>/<short_id>/v_<port>`).
    #[must_use]
    pub const fn vsock_frames_in_dir(port: u32, listener_dir: PathBuf) -> Self {
        Self::VsockFrames {
            port,
            listener_dir: Some(listener_dir),
        }
    }
}

/// Configuration for [`SmoltcpNetworkManager`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SmoltcpNetworkConfig {
    /// Daemon-owned host loopback TCP ports reachable on `192.168.64.1` under restrictive
    /// policies. Every port must be nonzero.
    pub host_service_tcp_ports: Vec<u16>,
    /// Optional host-only `0600` combined PEM path for persistent VM save/restore CA
    /// continuity.
    pub egress_ca_keypair: Option<PathBuf>,
    /// Whether to auto-derive and persist `<runtime_dir>/../egress-ca-keypairs/<sandbox_id>.pem`
    /// when `egress_ca_keypair` is `None`.
    pub persist_per_sandbox_ca_keypair: bool,
    /// Whether `start()` writes `<runtime_dir>/egress-ca.pem` (`0600`, refusing symlinks).
    pub write_public_ca_pem: bool,
    /// Outbound TCP dial and DNS lookup timeout (default `10s`).
    pub dial_timeout: Duration,
    /// Stage A classification read timeout (default `5s`).
    pub read_timeout: Duration,
    /// Guest TLS handshake timeout (default `10s`).
    pub handshake_timeout: Duration,
    /// External upstream response-header timeout (default `30s`).
    pub upstream_header_timeout: Duration,
    /// Guest MITM request-header / idle timeout (default `5m`).
    pub request_read_timeout: Duration,
    /// Layer-2 frame transport mode (defaults to [`SmoltcpTransportMode::SocketPair`]).
    pub transport: SmoltcpTransportMode,
}

impl Default for SmoltcpNetworkConfig {
    fn default() -> Self {
        Self {
            host_service_tcp_ports: Vec::new(),
            egress_ca_keypair: None,
            persist_per_sandbox_ca_keypair: false,
            write_public_ca_pem: true,
            dial_timeout: DIAL_TIMEOUT,
            read_timeout: DEFAULT_READ_TIMEOUT,
            handshake_timeout: HANDSHAKE_TIMEOUT,
            upstream_header_timeout: UPSTREAM_HEADER_TIMEOUT,
            request_read_timeout: REQUEST_READ_TIMEOUT,
            transport: SmoltcpTransportMode::SocketPair,
        }
    }
}

enum SessionCmd {
    SetGrants {
        raw_grants: Vec<Value>,
        reply: std_mpsc::Sender<SandboxResult<()>>,
    },
    RevokeGrant {
        grant_id: String,
        reply: std_mpsc::Sender<SandboxResult<bool>>,
    },
}

struct SessionState {
    backend_status: String,
    last_error: Option<String>,
    policy_revision: u64,
    policy_digest: Option<String>,
    acknowledged_policy: Option<NetworkPolicy>,
    lease_expiry: Option<u64>,
    intercepted_hosts: Vec<String>,
    reactor_thread: Option<std::thread::JoinHandle<()>>,
    cmd_tx: Option<tokio_mpsc::UnboundedSender<SessionCmd>>,
}

/// Live in-process `smoltcp` network session for one sandbox.
pub struct SmoltcpNetworkSession {
    sandbox_id: SandboxId,
    attachment: NetworkAttachment,
    backend: Arc<NetBackend>,
    egress_ca_keypair_path: Option<PathBuf>,
    #[cfg(unix)]
    vm_net_fd: Mutex<Option<OwnedFd>>,
    cleanup_socket_path: Option<PathBuf>,
    cleanup_socket_dir: Option<PathBuf>,
    reactor_exited: Arc<AtomicBool>,
    apply_mu: Mutex<()>,
    state: Mutex<SessionState>,
}

impl std::fmt::Debug for SmoltcpNetworkSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f.debug_struct("SmoltcpNetworkSession")
            .field("sandbox_id", &self.sandbox_id)
            .field("backend_status", &state.backend_status)
            .field("policy_revision", &state.policy_revision)
            .finish_non_exhaustive()
    }
}

impl SmoltcpNetworkSession {
    /// Atomically installs or replaces SCB grants on the embedded [`ScbProxy`], retires
    /// invalidated pure-SCB and hybrid keep-alive connections, and enables SCB enforcement.
    pub fn set_grants_json(&self, raw_grants: &[Value]) -> SandboxResult<()> {
        let cmd_tx = self.active_cmd_tx()?;
        let (reply_tx, reply_rx) = std_mpsc::channel();
        cmd_tx
            .send(SessionCmd::SetGrants {
                raw_grants: raw_grants.to_vec(),
                reply: reply_tx,
            })
            .map_err(|_| SandboxError::provider("smoltcp network session reactor stopped"))?;
        reply_rx
            .recv()
            .map_err(|_| SandboxError::provider("smoltcp network session reactor stopped"))?
    }

    /// Immediately revokes `grant_id`, retains a fail-closed revocation tombstone, and retires
    /// active pure-SCB and hybrid keep-alive connections bound to that grant.
    pub fn revoke_grant(&self, grant_id: &str) -> SandboxResult<bool> {
        let cmd_tx = self.active_cmd_tx()?;
        let (reply_tx, reply_rx) = std_mpsc::channel();
        cmd_tx
            .send(SessionCmd::RevokeGrant {
                grant_id: grant_id.to_owned(),
                reply: reply_tx,
            })
            .map_err(|_| SandboxError::provider("smoltcp network session reactor stopped"))?;
        reply_rx
            .recv()
            .map_err(|_| SandboxError::provider("smoltcp network session reactor stopped"))?
    }

    /// Returns a reference to the embedded [`ScbProxy`].
    #[must_use]
    pub fn scb_proxy(&self) -> &ScbProxy {
        self.backend.scb_proxy()
    }

    /// Returns a reference to the SCB [`GrantStore`].
    #[must_use]
    pub fn grant_store(&self) -> &GrantStore {
        self.backend.grant_store()
    }

    /// Returns a reference to the underlying [`NetBackend`].
    #[must_use]
    pub fn backend(&self) -> &Arc<NetBackend> {
        &self.backend
    }

    fn active_cmd_tx(&self) -> SandboxResult<tokio_mpsc::UnboundedSender<SessionCmd>> {
        let state = self
            .state
            .lock()
            .map_err(|_| SandboxError::provider("smoltcp network session state lock poisoned"))?;
        if state.backend_status != "ready" || self.reactor_exited.load(Ordering::Acquire) {
            return Err(SandboxError::provider(format!(
                "smoltcp network session is not ready (status={})",
                state.backend_status
            )));
        }
        state
            .cmd_tx
            .clone()
            .ok_or_else(|| SandboxError::provider("smoltcp network session stopped"))
    }
}

impl NetworkSession for SmoltcpNetworkSession {
    fn sandbox_id(&self) -> SandboxId {
        self.sandbox_id
    }

    fn attachment(&self) -> &NetworkAttachment {
        &self.attachment
    }

    fn runtime_diagnostics(&self) -> SandboxResult<GuestSandboxNetworkRuntimeDiagnostics> {
        let state = self
            .state
            .lock()
            .map_err(|_| SandboxError::provider("smoltcp network session state lock poisoned"))?;
        Ok(GuestSandboxNetworkRuntimeDiagnostics {
            sandbox_id: self.sandbox_id,
            policy_revision: state.policy_revision,
            backend_status: state.backend_status.clone(),
            log_path: None,
            last_error: state.last_error.clone(),
            policy_digest: state.policy_digest.clone(),
            intercepted_hosts: state.intercepted_hosts.clone(),
        })
    }

    fn describe(&self) -> SandboxResult<Option<EgressDescribe>> {
        let authority = self.backend.authority();
        let policy_inspects = self.backend.policies().current().requires_inspection();
        let grants_active = !self.backend.grant_store().summaries().is_empty();
        Ok(Some(EgressDescribe {
            egress_ca_pem: authority.ca_pem().to_owned(),
            ca_spki_sha256: authority.spki_sha256().to_owned(),
            requires_inspection: policy_inspects || grants_active,
        }))
    }

    #[cfg(unix)]
    fn take_vm_net_fd(&self) -> SandboxResult<Option<OwnedFd>> {
        let mut guard = self
            .vm_net_fd
            .lock()
            .map_err(|_| SandboxError::provider("smoltcp network VM fd lock poisoned"))?;
        Ok(guard.take())
    }

    fn egress_ca_keypair_path(&self) -> Option<&Path> {
        self.egress_ca_keypair_path.as_deref()
    }

    fn embedded_scb_proxy(&self) -> Option<ScbProxy> {
        Some(self.backend.scb_proxy().as_ref().clone())
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

/// Pure-Rust in-process [`NetworkManager`] backed by `smoltcp` and `ScbProxy`.
#[derive(Clone)]
pub struct SmoltcpNetworkManager {
    config: SmoltcpNetworkConfig,
    upstream_roots: Option<rustls::RootCertStore>,
    custom_dialer: Option<CustomDialerFn>,
    host_lookup: Option<Arc<dyn HostLookup>>,
}

impl std::fmt::Debug for SmoltcpNetworkManager {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SmoltcpNetworkManager")
            .field("config", &self.config)
            .field("has_upstream_roots", &self.upstream_roots.is_some())
            .field("has_custom_dialer", &self.custom_dialer.is_some())
            .field("has_host_lookup", &self.host_lookup.is_some())
            .finish()
    }
}

impl SmoltcpNetworkManager {
    /// Creates a new [`SmoltcpNetworkManager`] with `config`.
    #[must_use]
    pub const fn new(config: SmoltcpNetworkConfig) -> Self {
        Self {
            config,
            upstream_roots: None,
            custom_dialer: None,
            host_lookup: None,
        }
    }

    /// Overrides the upstream TLS root certificate store used for outbound HTTPS.
    #[must_use]
    pub fn with_upstream_roots(mut self, roots: rustls::RootCertStore) -> Self {
        self.upstream_roots = Some(roots);
        self
    }

    /// Overrides the outbound TCP dialer used by `EgressProxy` and `ScbProxy` (intended for tests).
    #[must_use]
    pub fn with_custom_dialer(mut self, dialer: CustomDialerFn) -> Self {
        self.custom_dialer = Some(dialer);
        self
    }

    /// Overrides host DNS resolution (intended for tests).
    #[must_use]
    pub fn with_host_lookup(mut self, host_lookup: Arc<dyn HostLookup>) -> Self {
        self.host_lookup = Some(host_lookup);
        self
    }

    /// Returns the manager's configuration.
    #[must_use]
    pub const fn config(&self) -> &SmoltcpNetworkConfig {
        &self.config
    }

    fn session(handle: &NetworkHandle) -> SandboxResult<&SmoltcpNetworkSession> {
        handle
            .downcast_ref::<SmoltcpNetworkSession>()
            .ok_or_else(|| SandboxError::provider("unexpected network session for smoltcp backend"))
    }
}

impl NetworkManager for SmoltcpNetworkManager {
    fn supports_embedded_scb(&self) -> bool {
        true
    }

    fn start(
        &self,
        sandbox_id: SandboxId,
        runtime_dir: &Path,
        initial_policy: Option<&SetNetworkPolicyRequest>,
    ) -> SandboxResult<NetworkHandle> {
        self.start_with_options(sandbox_id, runtime_dir, initial_policy, false)
    }

    fn start_with_options(
        &self,
        sandbox_id: SandboxId,
        runtime_dir: &Path,
        initial_policy: Option<&SetNetworkPolicyRequest>,
        persist_egress_ca: bool,
    ) -> SandboxResult<NetworkHandle> {
        validate_config_ports(&self.config)?;
        let resolved_keypair = self.config.egress_ca_keypair.clone().or_else(|| {
            (persist_egress_ca || self.config.persist_per_sandbox_ca_keypair)
                .then(|| egress_ca_keypair_path(sandbox_id, runtime_dir))
                .flatten()
        });
        validate_runtime_and_keypair_paths(
            runtime_dir,
            resolved_keypair.as_deref(),
            self.config.write_public_ca_pem,
        )?;

        let authority = match &resolved_keypair {
            Some(path) => EgressAuthority::load_or_create_cert_authority(path)
                .map_err(NetError::into_sandbox_error)?,
            None => EgressAuthority::generate().map_err(NetError::into_sandbox_error)?,
        };
        let authority = Arc::new(authority);

        if self.config.write_public_ca_pem {
            let public_ca_path = runtime_dir.join(CA_PEM_FILE);
            authority
                .write_public_pem(&public_ca_path)
                .map_err(NetError::into_sandbox_error)?;
        }

        let policies = Arc::new(PolicyStore::new());
        let backend = NetBackend::new(
            policies,
            NetOptions {
                host_tcp_ports: self.config.host_service_tcp_ports.clone(),
                authority: Some(authority),
                host_lookup: self.host_lookup.clone(),
                roots: self.upstream_roots.clone(),
                custom_dialer: self.custom_dialer.clone(),
                timeouts: EgressTimeouts {
                    dial_timeout: self.config.dial_timeout,
                    read_timeout: self.config.read_timeout,
                    handshake_timeout: self.config.handshake_timeout,
                    upstream_header_timeout: self.config.upstream_header_timeout,
                    request_read_timeout: self.config.request_read_timeout,
                },
                ..NetOptions::default()
            },
        )
        .map_err(NetError::into_sandbox_error)?;

        let PreparedReactorTransport {
            transport: reactor_transport,
            attachment,
            #[cfg(unix)]
            vm_fd,
            cleanup_socket_path,
            cleanup_socket_dir,
        } = prepare_reactor_transport(&self.config.transport, sandbox_id, runtime_dir)?;

        let (thread_handle, cmd_tx) =
            match spawn_reactor_thread(sandbox_id, &backend, reactor_transport) {
                Ok(pair) => pair,
                Err(err) => {
                    backend.close_connections();
                    #[cfg(unix)]
                    drop(vm_fd);
                    remove_bound_socket(
                        cleanup_socket_path.as_deref(),
                        cleanup_socket_dir.as_deref(),
                    );
                    return Err(err);
                }
            };

        let initial_summary = backend.policies().summary();
        let session = Arc::new(SmoltcpNetworkSession {
            sandbox_id,
            attachment,
            backend,
            egress_ca_keypair_path: resolved_keypair,
            #[cfg(unix)]
            vm_net_fd: Mutex::new(vm_fd),
            cleanup_socket_path,
            cleanup_socket_dir,
            reactor_exited: thread_handle.exited_flag(),
            apply_mu: Mutex::new(()),
            state: Mutex::new(SessionState {
                backend_status: "ready".to_string(),
                last_error: None,
                policy_revision: initial_summary.revision,
                policy_digest: Some(initial_summary.digest),
                acknowledged_policy: None,
                lease_expiry: None,
                intercepted_hosts: initial_summary.intercepted_hosts,
                reactor_thread: Some(thread_handle.join_handle),
                cmd_tx: Some(cmd_tx),
            }),
        });
        let handle = NetworkHandle::new(session.clone());

        if let Some(policy) = initial_policy {
            if let Err(err) = self.apply_policy(&handle, policy) {
                // Retain the session handle so the caller owns cleanup via `stop(&handle)`
                // while `ensure_healthy(&handle)` reports the failure.
                if let Ok(mut st) = session.state.lock() {
                    st.backend_status = "failed".to_string();
                    st.last_error = Some(err.to_string());
                }
                return Ok(handle);
            }
        }

        Ok(handle)
    }

    fn stop(&self, handle: &NetworkHandle) -> SandboxResult<()> {
        let session = Self::session(handle)?;
        #[cfg(unix)]
        let _ = session.take_vm_net_fd();

        let (cmd_tx, thread_handle) = {
            let mut st = session
                .state
                .lock()
                .map_err(|_| SandboxError::provider("smoltcp network state lock poisoned"))?;
            if st.backend_status == "stopped" && st.reactor_thread.is_none() {
                return Ok(());
            }
            st.backend_status = "stopping".to_string();
            (st.cmd_tx.take(), st.reactor_thread.take())
        };

        drop(cmd_tx);
        session.backend.close_connections();

        if let Some(join) = thread_handle {
            let _ = join.join();
        }
        remove_bound_socket(
            session.cleanup_socket_path.as_deref(),
            session.cleanup_socket_dir.as_deref(),
        );

        let mut st = session
            .state
            .lock()
            .map_err(|_| SandboxError::provider("smoltcp network state lock poisoned"))?;
        st.backend_status = "stopped".to_string();
        Ok(())
    }

    fn ensure_healthy(&self, handle: &NetworkHandle) -> SandboxResult<()> {
        let session = Self::session(handle)?;
        let st = session
            .state
            .lock()
            .map_err(|_| SandboxError::provider("smoltcp network state lock poisoned"))?;
        if st.backend_status != "ready" {
            let detail = st.last_error.as_deref().unwrap_or("backend is not ready");
            return Err(SandboxError::provider(format!(
                "smoltcp_network_health: backend status is {} ({detail})",
                st.backend_status
            )));
        }
        if let Some(err) = &st.last_error {
            return Err(SandboxError::provider(err.clone()));
        }
        if session.reactor_exited.load(Ordering::Acquire) {
            return Err(SandboxError::provider(
                "smoltcp_network_health: reactor thread exited unexpectedly",
            ));
        }
        Ok(())
    }

    fn apply_policy(
        &self,
        handle: &NetworkHandle,
        request: &SetNetworkPolicyRequest,
    ) -> SandboxResult<()> {
        let session = Self::session(handle)?;
        let _apply_guard = session
            .apply_mu
            .lock()
            .map_err(|_| SandboxError::provider("smoltcp network apply lock poisoned"))?;
        self.ensure_healthy(handle)?;
        let core_policy = policy_from_request(request)?;

        let (mut revision, renewal) = {
            let st = session
                .state
                .lock()
                .map_err(|_| SandboxError::provider("smoltcp network state lock poisoned"))?;
            let now = now_unix_ms();
            let renews_live_lease = st.acknowledged_policy.as_ref() == Some(&core_policy)
                && st
                    .lease_expiry
                    .is_some_and(|expiry| u128::from(expiry) > now)
                && request
                    .expires_at_unix_ms
                    .zip(st.lease_expiry)
                    .is_some_and(|(next, prior)| next >= prior);
            if renews_live_lease {
                (st.policy_revision, true)
            } else {
                (st.policy_revision.saturating_add(1), false)
            }
        };

        let build_and_apply = |rev: u64| -> Result<bool, NetError> {
            let snapshot = PolicySnapshot::from_core_request(request, rev)?;
            session.backend.apply_policy(snapshot)
        };

        let result = match build_and_apply(revision) {
            Err(NetError::LeaseExpired) if renewal => {
                revision = revision
                    .checked_add(1)
                    .ok_or_else(|| SandboxError::provider("network policy revision exhausted"))?;
                build_and_apply(revision)
            }
            other => other,
        };

        // Error isolation: invalid policy / lease rejections MUST NOT poison `backend_status`.
        result.map_err(NetError::into_sandbox_error)?;

        let summary = session.backend.policies().summary();
        let mut st = session
            .state
            .lock()
            .map_err(|_| SandboxError::provider("smoltcp network state lock poisoned"))?;
        st.policy_revision = revision;
        st.policy_digest = Some(summary.digest);
        st.acknowledged_policy = Some(core_policy);
        st.lease_expiry = request.expires_at_unix_ms;
        st.intercepted_hosts = summary.intercepted_hosts;
        Ok(())
    }

    fn apply_services(
        &self,
        handle: &NetworkHandle,
        services: &[NetworkServiceSpec],
    ) -> SandboxResult<()> {
        self.ensure_healthy(handle)?;
        let session = Self::session(handle)?;
        let specs: Vec<ServiceSpec> = services.iter().map(ServiceSpec::from).collect();
        session
            .backend
            .apply_services(&specs)
            .map(|_| ())
            .map_err(NetError::into_sandbox_error)
    }
}

struct ReactorThreadHandle {
    join_handle: std::thread::JoinHandle<()>,
    exited: Arc<AtomicBool>,
}

impl ReactorThreadHandle {
    fn exited_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.exited)
    }
}

fn validate_config_ports(config: &SmoltcpNetworkConfig) -> SandboxResult<()> {
    for &port in &config.host_service_tcp_ports {
        if port == 0 {
            return Err(SandboxError::invalid_request(
                "host TCP service port must be nonzero",
            ));
        }
    }
    if let SmoltcpTransportMode::VsockFrames { port: 0, .. } = config.transport {
        return Err(SandboxError::invalid_request(
            "vsock frames port must be nonzero",
        ));
    }
    Ok(())
}

enum ReactorTransport {
    #[cfg(unix)]
    NetFd(OwnedFd),
    VsockListener(StdLocalListener),
}

struct PreparedReactorTransport {
    transport: ReactorTransport,
    attachment: NetworkAttachment,
    #[cfg(unix)]
    vm_fd: Option<OwnedFd>,
    cleanup_socket_path: Option<PathBuf>,
    cleanup_socket_dir: Option<PathBuf>,
}

fn create_owner_only_socket_dir(dir: &Path) -> SandboxResult<()> {
    #[cfg(windows)]
    {
        if let Some(parent) = dir.parent() {
            guest_sandbox_win32::create_dir_all_owner_only(parent).map_err(|err| {
                SandboxError::provider(format!(
                    "create vsock socket parent directory '{}': {err}",
                    parent.display()
                ))
            })?;
        }
        match guest_sandbox_win32::create_dir_owner_only(dir) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                guest_sandbox_win32::verify_dir_owner_only(dir).map_err(|verify_err| {
                    SandboxError::provider(format!(
                        "verify vsock socket directory '{}': {verify_err}",
                        dir.display()
                    ))
                })
            }
            Err(err) => Err(SandboxError::provider(format!(
                "create vsock socket directory '{}': {err}",
                dir.display()
            ))),
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700);
        builder.create(dir).map_err(|err| {
            SandboxError::provider(format!(
                "create vsock socket directory '{}': {err}",
                dir.display()
            ))
        })
    }
}

fn prepare_reactor_transport(
    mode: &SmoltcpTransportMode,
    sandbox_id: SandboxId,
    runtime_dir: &Path,
) -> SandboxResult<PreparedReactorTransport> {
    match mode {
        SmoltcpTransportMode::SocketPair => {
            #[cfg(unix)]
            {
                let (backend_fd, vm_fd) =
                    allocate_network_socketpair().map_err(NetError::into_sandbox_error)?;
                Ok(PreparedReactorTransport {
                    transport: ReactorTransport::NetFd(backend_fd),
                    attachment: NetworkAttachment::SocketPair,
                    vm_fd: Some(vm_fd),
                    cleanup_socket_path: None,
                    cleanup_socket_dir: None,
                })
            }
            #[cfg(not(unix))]
            {
                let _ = (sandbox_id, runtime_dir);
                Err(SandboxError::unsupported("socketpair_network"))
            }
        }
        SmoltcpTransportMode::VsockFrames { port, listener_dir } => {
            let (bind_dir, file_name, cleanup_socket_dir) = if let Some(base_dir) = listener_dir {
                let hex = sandbox_id.as_uuid().simple().to_string();
                let short_len = if base_dir.to_string_lossy().len() > 55 {
                    8
                } else {
                    12
                };
                let sandbox_sock_dir = base_dir.join(&hex[..short_len]);
                create_owner_only_socket_dir(&sandbox_sock_dir)?;
                (
                    sandbox_sock_dir.clone(),
                    format!("v_{port}"),
                    Some(sandbox_sock_dir),
                )
            } else {
                #[cfg(windows)]
                {
                    if !runtime_dir.as_os_str().is_empty() {
                        create_owner_only_socket_dir(runtime_dir)?;
                    }
                }
                #[cfg(not(windows))]
                {
                    if !runtime_dir.as_os_str().is_empty() && !runtime_dir.exists() {
                        fs::create_dir_all(runtime_dir).map_err(|err| {
                            SandboxError::provider(format!(
                                "create runtime directory '{}': {err}",
                                runtime_dir.display()
                            ))
                        })?;
                    }
                }
                (
                    runtime_dir.to_path_buf(),
                    format!("{DEFAULT_VSOCK_SOCKET_NAME}_{port}"),
                    None,
                )
            };

            let (listener, listener_path) = match bind_vsock_frame_listener(&bind_dir, &file_name) {
                Ok(pair) => pair,
                Err(err) => {
                    if let Some(dir) = &cleanup_socket_dir {
                        let _ = fs::remove_dir(dir);
                    }
                    return Err(err.into_sandbox_error());
                }
            };
            Ok(PreparedReactorTransport {
                transport: ReactorTransport::VsockListener(listener),
                attachment: NetworkAttachment::VsockFrames {
                    listener_path: listener_path.clone(),
                    port: *port,
                },
                #[cfg(unix)]
                vm_fd: None,
                cleanup_socket_path: Some(listener_path),
                cleanup_socket_dir,
            })
        }
    }
}

fn remove_bound_socket(path: Option<&Path>, dir: Option<&Path>) {
    if let Some(path) = path {
        #[cfg(windows)]
        {
            let _ = guest_sandbox_win32::remove_stale_unix_socket(path);
        }
        #[cfg(not(windows))]
        if let Ok(meta) = fs::symlink_metadata(path) {
            if !meta.file_type().is_symlink() {
                let _ = fs::remove_file(path);
            }
        }
    }
    if let Some(dir) = dir {
        let _ = fs::remove_dir(dir);
    }
}

async fn serve_reactor_transport(
    backend: Arc<NetBackend>,
    transport: ReactorTransport,
    ready: oneshot::Sender<()>,
) -> Result<(), NetError> {
    match transport {
        #[cfg(unix)]
        ReactorTransport::NetFd(backend_fd) => backend.serve_net_fd(backend_fd, Some(ready)).await,
        ReactorTransport::VsockListener(listener) => {
            backend.serve_vsock_listener(listener, Some(ready)).await
        }
    }
}

async fn run_reactor_runtime(
    backend: Arc<NetBackend>,
    transport: ReactorTransport,
    mut cmd_rx: tokio_mpsc::UnboundedReceiver<SessionCmd>,
    ready_tx: std_mpsc::Sender<SandboxResult<()>>,
) {
    let (reactor_ready_tx, reactor_ready_rx) = oneshot::channel::<()>();
    let mut reactor_task = tokio::spawn(serve_reactor_transport(
        Arc::clone(&backend),
        transport,
        reactor_ready_tx,
    ));

    let cmd_task = tokio::spawn(async move {
        while let Some(cmd) = cmd_rx.recv().await {
            match cmd {
                SessionCmd::SetGrants { raw_grants, reply } => {
                    let _ = reply.send(handle_set_grants(&backend, &raw_grants).await);
                }
                SessionCmd::RevokeGrant { grant_id, reply } => {
                    let _ = reply.send(handle_revoke_grant(&backend, &grant_id).await);
                }
            }
        }
    });

    tokio::select! {
        biased;
        outcome = &mut reactor_task => {
            let err = match outcome {
                Ok(Ok(())) => SandboxError::provider("smoltcp_network: reactor exited early"),
                Ok(Err(e)) => e.into_sandbox_error(),
                Err(e) => SandboxError::provider(format!("smoltcp_network: reactor panicked: {e}")),
            };
            let _ = ready_tx.send(Err(err));
            cmd_task.abort();
            return;
        }
        res = reactor_ready_rx => {
            if res.is_err() {
                let err = match reactor_task.await {
                    Ok(Ok(())) => SandboxError::provider("smoltcp_network: reactor exited before ready"),
                    Ok(Err(e)) => e.into_sandbox_error(),
                    Err(e) => SandboxError::provider(format!("smoltcp_network: reactor panicked: {e}")),
                };
                let _ = ready_tx.send(Err(err));
                cmd_task.abort();
                return;
            }
            let _ = ready_tx.send(Ok(()));
        }
    }

    let _ = reactor_task.await;
    cmd_task.abort();
}

fn spawn_reactor_thread(
    sandbox_id: SandboxId,
    backend: &Arc<NetBackend>,
    transport: ReactorTransport,
) -> SandboxResult<(ReactorThreadHandle, tokio_mpsc::UnboundedSender<SessionCmd>)> {
    let (ready_tx, ready_rx) = std_mpsc::channel::<SandboxResult<()>>();
    let (cmd_tx, cmd_rx) = tokio_mpsc::unbounded_channel::<SessionCmd>();
    let reactor_exited = Arc::new(AtomicBool::new(false));
    let reactor_exited_bg = Arc::clone(&reactor_exited);
    let backend_bg = Arc::clone(backend);

    let join_handle = std::thread::Builder::new()
        .name(format!("smoltcp-net-{sandbox_id}"))
        .spawn(move || {
            let _exited_guard = ReactorExitGuard(Arc::clone(&reactor_exited_bg));
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(err) => {
                    let _ = ready_tx.send(Err(SandboxError::provider(format!(
                        "smoltcp_network: failed to build tokio runtime: {err}"
                    ))));
                    return;
                }
            };

            rt.block_on(run_reactor_runtime(backend_bg, transport, cmd_rx, ready_tx));
        })
        .map_err(|err| {
            SandboxError::provider(format!(
                "smoltcp_network: failed to spawn reactor thread: {err}"
            ))
        })?;

    match ready_rx.recv() {
        Ok(Ok(())) => Ok((
            ReactorThreadHandle {
                join_handle,
                exited: reactor_exited,
            },
            cmd_tx,
        )),
        Ok(Err(err)) => {
            backend.close_connections();
            let _ = join_handle.join();
            Err(err)
        }
        Err(_) => {
            backend.close_connections();
            let _ = join_handle.join();
            Err(SandboxError::provider(
                "smoltcp_network: reactor startup channel closed unexpectedly",
            ))
        }
    }
}

async fn handle_set_grants(backend: &NetBackend, raw_grants: &[Value]) -> SandboxResult<()> {
    backend
        .scb_proxy()
        .set_grants_json(raw_grants)
        .await
        .map_err(|err| SandboxError::invalid_request(err.to_string()))
}

async fn handle_revoke_grant(backend: &NetBackend, grant_id: &str) -> SandboxResult<bool> {
    Ok(backend.scb_proxy().revoke_grant(grant_id).await)
}

struct ReactorExitGuard(Arc<AtomicBool>);

impl Drop for ReactorExitGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

fn now_unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

/// Validates `runtime_dir` and `egress_ca_keypair` paths.
pub(crate) fn validate_runtime_and_keypair_paths(
    runtime_dir: &Path,
    egress_ca_keypair: Option<&Path>,
    check_public_ca: bool,
) -> SandboxResult<()> {
    if has_parent_dir_segment(runtime_dir) {
        return Err(SandboxError::invalid_request(
            "runtime_dir must not contain '..' path segments",
        ));
    }
    if check_public_ca && !runtime_dir.as_os_str().is_empty() {
        let public_ca_path = runtime_dir.join(CA_PEM_FILE);
        match fs::symlink_metadata(&public_ca_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(SandboxError::invalid_request(format!(
                        "public egress CA path '{}' must not be a symlink",
                        public_ca_path.display()
                    )));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(SandboxError::provider(format!(
                    "inspect public egress CA path '{}': {err}",
                    public_ca_path.display()
                )));
            }
        }
    }

    let Some(keypair_path) = egress_ca_keypair else {
        return Ok(());
    };
    if keypair_path.as_os_str().is_empty() {
        return Err(SandboxError::invalid_request(
            "egress_ca_keypair path must not be empty",
        ));
    }
    if has_parent_dir_segment(keypair_path) {
        return Err(SandboxError::invalid_request(
            "egress_ca_keypair must not contain '..' path segments",
        ));
    }
    if !runtime_dir.as_os_str().is_empty() {
        if path_within_dir(keypair_path, runtime_dir)? {
            return Err(SandboxError::invalid_request(
                "egress_ca_keypair must not reside inside runtime_dir",
            ));
        }
        let public_ca_path = runtime_dir.join(CA_PEM_FILE);
        if paths_collide(&public_ca_path, keypair_path)? {
            return Err(SandboxError::invalid_request(
                "egress_ca_keypair must not collide with the published egress CA certificate path",
            ));
        }
    }
    Ok(())
}

pub(crate) fn has_parent_dir_segment(path: &Path) -> bool {
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return true;
    }
    path.to_string_lossy()
        .split(['/', std::path::MAIN_SEPARATOR])
        .any(|part| part == "..")
}

/// Resolves symlinks across existing ancestor directories even when the trailing path
/// components do not yet exist.
pub(crate) fn canonical_path(path: &Path) -> SandboxResult<PathBuf> {
    if has_parent_dir_segment(path) {
        return Err(SandboxError::invalid_request(format!(
            "path '{}' must not contain '..' segments",
            path.display()
        )));
    }
    let abs = if path.is_absolute() {
        clean_cur_dir_only(path)
    } else {
        let cwd = std::env::current_dir().map_err(|err| {
            SandboxError::provider(format!("resolve current working directory: {err}"))
        })?;
        clean_cur_dir_only(&cwd.join(path))
    };

    let mut suffix: Vec<OsString> = Vec::new();
    let mut cur = abs.clone();
    loop {
        match fs::canonicalize(&cur) {
            Ok(resolved) => {
                #[cfg(windows)]
                let mut resolved = guest_sandbox_win32::strip_verbatim_prefix(resolved);
                #[cfg(not(windows))]
                let mut resolved = resolved;
                for part in suffix.into_iter().rev() {
                    resolved.push(part);
                }
                return Ok(resolved);
            }
            Err(eval_err) => match fs::symlink_metadata(&cur) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    return Err(SandboxError::invalid_request(format!(
                        "unresolved symlink '{}': {eval_err}",
                        cur.display()
                    )));
                }
                Ok(_) => {
                    return Err(SandboxError::invalid_request(format!(
                        "resolve path '{}': {eval_err}",
                        cur.display()
                    )));
                }
                Err(lstat_err) if lstat_err.kind() == io::ErrorKind::NotFound => {
                    let Some(name) = cur.file_name().map(ToOwned::to_owned) else {
                        return Err(SandboxError::invalid_request(format!(
                            "resolve path '{}': {eval_err}",
                            abs.display()
                        )));
                    };
                    let Some(parent) = cur.parent() else {
                        return Err(SandboxError::invalid_request(format!(
                            "resolve path '{}': {eval_err}",
                            abs.display()
                        )));
                    };
                    if parent == cur {
                        return Err(SandboxError::invalid_request(format!(
                            "resolve path '{}': {eval_err}",
                            abs.display()
                        )));
                    }
                    suffix.push(name);
                    cur = parent.to_path_buf();
                }
                Err(lstat_err) => {
                    return Err(SandboxError::provider(format!(
                        "inspect path '{}': {lstat_err}",
                        cur.display()
                    )));
                }
            },
        }
    }
}

fn clean_cur_dir_only(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

pub(crate) fn path_within_dir(path: &Path, dir: &Path) -> SandboxResult<bool> {
    let resolved_path = canonical_path(path)?;
    let resolved_dir = canonical_path(dir)?;

    #[cfg(unix)]
    if let Ok(dir_meta) = fs::metadata(&resolved_dir) {
        let mut cur = resolved_path.as_path();
        loop {
            if let Ok(anc_meta) = fs::metadata(cur) {
                if anc_meta.dev() == dir_meta.dev() && anc_meta.ino() == dir_meta.ino() {
                    return Ok(true);
                }
            }
            let Some(parent) = cur.parent() else {
                break;
            };
            if parent == cur {
                break;
            }
            cur = parent;
        }
    }

    if cfg!(any(target_os = "macos", target_os = "windows")) {
        return Ok(is_path_within_fold(&resolved_path, &resolved_dir));
    }
    Ok(resolved_path.starts_with(&resolved_dir))
}

pub(crate) fn paths_collide(a: &Path, b: &Path) -> SandboxResult<bool> {
    let resolved_a = canonical_path(a)?;
    let resolved_b = canonical_path(b)?;
    if paths_lexically_equal(&resolved_a, &resolved_b) {
        return Ok(true);
    }
    #[cfg(unix)]
    if let (Ok(meta_a), Ok(meta_b)) = (fs::metadata(&resolved_a), fs::metadata(&resolved_b)) {
        if meta_a.dev() == meta_b.dev() && meta_a.ino() == meta_b.ino() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn paths_lexically_equal(a: &Path, b: &Path) -> bool {
    if cfg!(any(target_os = "macos", target_os = "windows")) {
        let parts_a = split_abs_parts(a);
        let parts_b = split_abs_parts(b);
        return parts_a.len() == parts_b.len()
            && parts_a
                .iter()
                .zip(parts_b.iter())
                .all(|(x, y)| x.eq_ignore_ascii_case(y));
    }
    a == b
}

/// Checks whether `path` is lexically equal to or inside `dir` using ASCII case-folding
/// per path component, preserving Windows drive/UNC prefixes so `C:\foo` never matches `D:\foo`.
#[must_use]
pub fn is_path_within_fold(path: &Path, dir: &Path) -> bool {
    let dir_parts = split_abs_parts(dir);
    let path_parts = split_abs_parts(path);
    if path_parts.len() < dir_parts.len() {
        return false;
    }
    dir_parts
        .iter()
        .zip(path_parts.iter())
        .all(|(d, p)| p.eq_ignore_ascii_case(d))
}

fn split_abs_parts(path: &Path) -> Vec<String> {
    path.components()
        .filter_map(|comp| match comp {
            Component::Prefix(prefix) => {
                let raw = prefix.as_os_str().to_string_lossy();
                let normalized = raw
                    .strip_prefix(r"\\?\UNC\")
                    .map(|rest| format!(r"\\{rest}"))
                    .or_else(|| raw.strip_prefix(r"\\?\").map(ToOwned::to_owned))
                    .unwrap_or_else(|| raw.into_owned());
                Some(normalized)
            }
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use guest_sandbox_core::{NetworkPolicyMode, SetNetworkPolicyRequest};
    use serde_json::json;

    fn test_transport() -> SmoltcpTransportMode {
        #[cfg(unix)]
        {
            SmoltcpTransportMode::SocketPair
        }
        #[cfg(not(unix))]
        {
            SmoltcpTransportMode::vsock_frames(DEFAULT_VSOCK_FRAMES_PORT)
        }
    }

    #[test]
    fn path_validation_rejects_parent_segments_symlinks_and_case_folding() {
        let base = tempfile::tempdir().unwrap();
        let runtime_dir = base.path().join("runtime");
        let runtime_child = runtime_dir.join("child");
        let outside_dir = base.path().join("outside");
        fs::create_dir_all(&runtime_child).unwrap();
        fs::create_dir_all(&outside_dir).unwrap();

        let link_in_outside = outside_dir.join("link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&runtime_child, &link_in_outside).unwrap();

        let traversal = link_in_outside.join("..").join("private.pem");
        assert!(validate_runtime_and_keypair_paths(&runtime_dir, Some(&traversal), true).is_err());
        assert!(validate_runtime_and_keypair_paths(
            &runtime_dir,
            Some(&outside_dir.join("ca..v1.pem")),
            true,
        )
        .is_ok());

        assert!(is_path_within_fold(
            Path::new("/tmp/runtime/private.pem"),
            Path::new("/tmp/Runtime"),
        ));
        assert!(!is_path_within_fold(
            Path::new("/tmp/runtime-keys/private.pem"),
            Path::new("/tmp/Runtime"),
        ));

        if cfg!(any(target_os = "macos", windows)) {
            assert!(validate_runtime_and_keypair_paths(
                &base.path().join("NewRuntime"),
                Some(&base.path().join("newruntime").join("private.pem")),
                true,
            )
            .is_err());
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn manager_lifecycle_from_inside_tokio_runtime_and_error_isolation() {
        let base = tempfile::tempdir().unwrap();
        let runtime_dir = base.path().join("rt");
        let keypair_path = base.path().join("keys").join("egress-ca-keypair.pem");

        let mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
            host_service_tcp_ports: vec![9000],
            egress_ca_keypair: Some(keypair_path),
            transport: test_transport(),
            ..SmoltcpNetworkConfig::default()
        });

        let sandbox_id = SandboxId::new();
        let handle = mgr.start(sandbox_id, &runtime_dir, None).unwrap();
        mgr.ensure_healthy(&handle).unwrap();
        #[cfg(unix)]
        {
            assert!(handle.take_vm_net_fd().unwrap().is_some());
            assert!(handle.take_vm_net_fd().unwrap().is_none());
        }
        #[cfg(not(unix))]
        assert!(matches!(
            handle.attachment(),
            NetworkAttachment::VsockFrames { .. }
        ));

        // Invalid policy must fail as InvalidRequest WITHOUT poisoning backend_status.
        let invalid_req = SetNetworkPolicyRequest::from_policy(NetworkPolicy {
            mode: NetworkPolicyMode::AllowList,
            rules: Vec::new(),
            subnets: guest_sandbox_core::SubnetPolicy::default(),
        });
        let err = mgr.apply_policy(&handle, &invalid_req).unwrap_err();
        assert!(matches!(err, SandboxError::InvalidRequest { .. }));
        mgr.ensure_healthy(&handle).unwrap();

        // Valid grant via SmoltcpNetworkSession::set_grants_json marks requires_inspection.
        let session = handle.downcast_ref::<SmoltcpNetworkSession>().unwrap();
        session
            .set_grants_json(&[json!({
                "spec_version": "0.1",
                "grant_id": "g-1",
                "expires_at": "2099-01-01T00:00:00Z",
                "mode": "placeholder",
                "profile": {
                    "spec_version": "0.1",
                    "id": "api",
                    "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                    "endpoints": [{ "host": "api.example.com", "port": 443 }]
                },
                "bindings": {
                    "t": {
                        "placeholder": "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
                        "secret": { "kind": "inline", "value": "super-secret-value" }
                    }
                }
            })])
            .unwrap();
        let desc = handle.describe().unwrap().unwrap();
        assert!(desc.requires_inspection);
        assert!(session.revoke_grant("g-1").unwrap());

        mgr.stop(&handle).unwrap();
        mgr.stop(&handle).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn manager_serializes_concurrent_apply_policy_and_wires_timeouts() {
        let base = tempfile::tempdir().unwrap();
        let runtime_dir = base.path().join("rt");
        let mgr = Arc::new(SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
            dial_timeout: Duration::from_secs(3),
            read_timeout: Duration::from_secs(4),
            handshake_timeout: Duration::from_secs(6),
            upstream_header_timeout: Duration::from_secs(12),
            request_read_timeout: Duration::from_secs(30),
            transport: test_transport(),
            ..SmoltcpNetworkConfig::default()
        }));

        let handle = Arc::new(mgr.start(SandboxId::new(), &runtime_dir, None).unwrap());
        let session = handle.downcast_ref::<SmoltcpNetworkSession>().unwrap();
        let timeouts = session.backend().timeouts();
        assert_eq!(timeouts.dial_timeout, Duration::from_secs(3));
        assert_eq!(timeouts.read_timeout, Duration::from_secs(4));
        assert_eq!(timeouts.handshake_timeout, Duration::from_secs(6));
        assert_eq!(timeouts.upstream_header_timeout, Duration::from_secs(12));
        assert_eq!(timeouts.request_read_timeout, Duration::from_secs(30));
        assert_eq!(session.backend().proxy().timeouts(), timeouts);

        // Concurrent apply_policy calls must serialize cleanly without RevisionConflict.
        let mut tasks = Vec::new();
        for idx in 0..8u32 {
            let mgr = Arc::clone(&mgr);
            let handle = Arc::clone(&handle);
            tasks.push(tokio::task::spawn_blocking(move || {
                let req = SetNetworkPolicyRequest::from_policy(NetworkPolicy {
                    mode: NetworkPolicyMode::AllowList,
                    rules: vec![guest_sandbox_core::HostRule {
                        host: format!("svc-{idx}.example.com"),
                        rules: Vec::new(),
                    }],
                    subnets: guest_sandbox_core::SubnetPolicy::default(),
                });
                mgr.apply_policy(&handle, &req)
            }));
        }
        for task in tasks {
            task.await.unwrap().unwrap();
        }
        let diag = handle.runtime_diagnostics().unwrap();
        assert_eq!(diag.policy_revision, 8);
        mgr.stop(&handle).unwrap();
    }

    #[test]
    fn start_with_options_gates_egress_ca_keypair_persistence() {
        let base = tempfile::tempdir().unwrap();
        let runtime_dir = base.path().join("sandbox-1");
        let sandbox_id = SandboxId::new();
        let mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
            transport: test_transport(),
            ..SmoltcpNetworkConfig::default()
        });

        // Ephemeral / disk-only (`persist_egress_ca = false`): CA stays in memory.
        let mem_handle = mgr
            .start_with_options(sandbox_id, &runtime_dir, None, false)
            .unwrap();
        assert!(mem_handle.egress_ca_keypair_path().is_none());
        let expected_ca_path = egress_ca_keypair_path(sandbox_id, &runtime_dir).unwrap();
        assert!(!expected_ca_path.exists());
        mgr.stop(&mem_handle).unwrap();

        // Process-persistent (`persist_egress_ca = true`): CA is persisted outside
        // `runtime_dir` and reloaded with identical SPKI across restart.
        let h1 = mgr
            .start_with_options(sandbox_id, &runtime_dir, None, true)
            .unwrap();
        assert_eq!(
            h1.egress_ca_keypair_path(),
            Some(expected_ca_path.as_path())
        );
        assert!(expected_ca_path.is_file());
        let spki1 = h1.describe().unwrap().unwrap().ca_spki_sha256;
        mgr.stop(&h1).unwrap();

        let h2 = mgr
            .start_with_options(sandbox_id, &runtime_dir, None, true)
            .unwrap();
        assert_eq!(
            h2.egress_ca_keypair_path(),
            Some(expected_ca_path.as_path())
        );
        let spki2 = h2.describe().unwrap().unwrap().ca_spki_sha256;
        assert_eq!(spki1, spki2);
        mgr.stop(&h2).unwrap();
    }

    #[cfg(unix)]
    fn build_gateway_icmp_echo(
        guest_mac: [u8; 6],
        ident: u16,
        seq_no: u16,
        data: &[u8],
    ) -> Vec<u8> {
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::wire::{
            EthernetAddress, EthernetFrame, EthernetProtocol, Icmpv4Packet, Icmpv4Repr, IpProtocol,
            Ipv4Packet, Ipv4Repr,
        };
        use std::net::Ipv4Addr;

        let checksums = ChecksumCapabilities::default();
        let icmp_repr = Icmpv4Repr::EchoRequest {
            ident,
            seq_no,
            data,
        };
        let ip_repr = Ipv4Repr {
            src_addr: Ipv4Addr::new(192, 168, 64, 2),
            dst_addr: crate::network::GATEWAY_IP,
            next_header: IpProtocol::Icmp,
            payload_len: icmp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut ping =
            vec![
                0u8;
                EthernetFrame::<&[u8]>::buffer_len(ip_repr.buffer_len() + ip_repr.payload_len)
            ];
        let mut eth = EthernetFrame::new_unchecked(&mut ping);
        eth.set_src_addr(EthernetAddress(guest_mac));
        eth.set_dst_addr(EthernetAddress(crate::network::GATEWAY_MAC));
        eth.set_ethertype(EthernetProtocol::Ipv4);
        let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
        ip_repr.emit(&mut ip, &checksums);
        let mut icmp = Icmpv4Packet::new_unchecked(ip.payload_mut());
        icmp_repr.emit(&mut icmp, &checksums);
        ping
    }

    #[cfg(unix)]
    #[test]
    fn vsock_frames_mode_binds_0600_socket_passes_health_before_guest_and_cleans_up_on_stop() {
        use guest_sandbox_core::runtime::prepare_unix_socket_path;
        use smoltcp::phy::ChecksumCapabilities;
        use smoltcp::wire::{EthernetFrame, Icmpv4Packet, Icmpv4Repr, Ipv4Packet};
        use std::io::{Read, Write};
        use std::os::unix::net::UnixStream;

        let base = tempfile::tempdir().unwrap();
        // Use a > 100-byte deep runtime_dir to exercise the 96-byte short-symlink bind path.
        let runtime_dir = base
            .path()
            .join("nested-aaaaaaaaaaaaaaaaaaaaaaaaaa")
            .join("nested-bbbbbbbbbbbbbbbbbbbbbbbbbb")
            .join("nested-cccccccccccccccccccccccccc")
            .join("sandbox-vsock-test");
        fs::create_dir_all(&runtime_dir).unwrap();

        let sandbox_id = SandboxId::new();
        let mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
            transport: SmoltcpTransportMode::vsock_frames(DEFAULT_VSOCK_FRAMES_PORT),
            ..SmoltcpNetworkConfig::default()
        });

        let handle = mgr
            .start_with_options(sandbox_id, &runtime_dir, None, false)
            .unwrap();

        // Session must be healthy immediately BEFORE any guest connects.
        mgr.ensure_healthy(&handle).unwrap();
        assert!(handle.take_vm_net_fd().unwrap().is_none());

        let expected_path = runtime_dir.join(format!(
            "{DEFAULT_VSOCK_SOCKET_NAME}_{DEFAULT_VSOCK_FRAMES_PORT}"
        ));
        assert_eq!(
            handle.attachment(),
            &NetworkAttachment::VsockFrames {
                listener_path: expected_path.clone(),
                port: DEFAULT_VSOCK_FRAMES_PORT,
            }
        );
        let sock_meta = fs::symlink_metadata(&expected_path).unwrap();
        assert_eq!(sock_meta.mode() & 0o777, 0o600);

        // Connect using the shared short-path helper and send an ICMP echo to the gateway.
        let connect_guard = prepare_unix_socket_path(
            &runtime_dir,
            &format!("{DEFAULT_VSOCK_SOCKET_NAME}_{DEFAULT_VSOCK_FRAMES_PORT}"),
        )
        .unwrap();
        let mut guest = UnixStream::connect(connect_guard.bind_path()).unwrap();
        guest
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();

        let ping = build_gateway_icmp_echo(
            [0x52, 0x54, 0x00, 0xaa, 0xbb, 0xcc],
            0x1337,
            9,
            b"mgr-vsock",
        );
        let len_le = u16::try_from(ping.len()).unwrap().to_le_bytes();
        guest.write_all(&len_le).unwrap();
        guest.write_all(&ping).unwrap();

        let mut hdr = [0u8; 2];
        guest.read_exact(&mut hdr).unwrap();
        let reply_len = usize::from(u16::from_le_bytes(hdr));
        let mut reply = vec![0u8; reply_len];
        guest.read_exact(&mut reply).unwrap();

        let eth = EthernetFrame::new_checked(&reply).unwrap();
        let ipv4 = Ipv4Packet::new_checked(eth.payload()).unwrap();
        let icmp = Icmpv4Packet::new_checked(ipv4.payload()).unwrap();
        let parsed = Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::default()).unwrap();
        assert!(matches!(
            parsed,
            Icmpv4Repr::EchoReply {
                ident: 0x1337,
                seq_no: 9,
                data: b"mgr-vsock",
            }
        ));

        drop(guest);
        drop(connect_guard);
        mgr.stop(&handle).unwrap();
        assert!(
            !expected_path.exists(),
            "stop() must remove the bound vsock listener socket"
        );
    }

    #[test]
    fn vsock_frames_mode_rejects_port_zero() {
        let dir = tempfile::tempdir().unwrap();
        let mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
            transport: SmoltcpTransportMode::vsock_frames(0),
            ..SmoltcpNetworkConfig::default()
        });
        let err = mgr
            .start_with_options(SandboxId::new(), dir.path(), None, false)
            .unwrap_err();
        assert!(matches!(err, SandboxError::InvalidRequest { .. }));
    }

    #[test]
    fn vsock_frames_decoupled_listener_dir_binds_short_path_and_cleans_up() {
        let runtime_base = tempfile::tempdir().unwrap();
        let socket_base = tempfile::tempdir().unwrap();
        let sandbox_id = SandboxId::new();
        let mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
            transport: SmoltcpTransportMode::vsock_frames_in_dir(
                DEFAULT_VSOCK_FRAMES_PORT,
                socket_base.path().to_path_buf(),
            ),
            ..SmoltcpNetworkConfig::default()
        });

        let handle = mgr
            .start_with_options(sandbox_id, runtime_base.path(), None, false)
            .unwrap();
        mgr.ensure_healthy(&handle).unwrap();
        let NetworkAttachment::VsockFrames {
            listener_path,
            port,
        } = handle.attachment()
        else {
            panic!("expected VsockFrames attachment");
        };
        assert_eq!(*port, DEFAULT_VSOCK_FRAMES_PORT);
        assert!(listener_path.starts_with(socket_base.path()));
        assert!(!listener_path.starts_with(runtime_base.path()));
        assert!(listener_path.exists());
        let sock_dir = listener_path.parent().unwrap().to_path_buf();

        mgr.stop(&handle).unwrap();
        assert!(!listener_path.exists());
        assert!(!sock_dir.exists());
    }

    #[cfg(windows)]
    #[test]
    fn windows_path_fold_preserves_drive_letters_and_case_folds() {
        assert!(is_path_within_fold(
            Path::new(r"c:\users\alice\sandbox\key.pem"),
            Path::new(r"C:\Users\Alice\Sandbox"),
        ));
        assert!(is_path_within_fold(
            Path::new(r"\\?\C:\Users\Alice\Sandbox\key.pem"),
            Path::new(r"C:\users\alice\sandbox"),
        ));
        assert!(!is_path_within_fold(
            Path::new(r"D:\Users\Alice\Sandbox\key.pem"),
            Path::new(r"C:\Users\Alice\Sandbox"),
        ));
        assert!(!paths_lexically_equal(
            Path::new(r"C:\foo\bar"),
            Path::new(r"D:\foo\bar"),
        ));
        assert!(paths_lexically_equal(
            Path::new(r"C:\Foo\Bar"),
            Path::new(r"c:\foo\bar"),
        ));
    }

    #[cfg(windows)]
    #[test]
    fn vsock_frames_existing_runtime_dir_rejects_non_owner_only_dacl() {
        let base = tempfile::tempdir().unwrap();
        let runtime_dir = base.path().join("shared-rt");
        guest_sandbox_win32::create_dir_owner_only(&runtime_dir).unwrap();
        let status = std::process::Command::new("icacls")
            .arg(&runtime_dir)
            .args(["/grant", "*S-1-5-32-545:(OI)(CI)R"])
            .status()
            .expect("run icacls to broaden DACL");
        assert!(status.success(), "icacls grant failed: {status}");

        let mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
            transport: SmoltcpTransportMode::vsock_frames(DEFAULT_VSOCK_FRAMES_PORT),
            ..SmoltcpNetworkConfig::default()
        });
        let err = mgr
            .start_with_options(SandboxId::new(), &runtime_dir, None, false)
            .expect_err("must reject existing runtime_dir with broadened DACL");
        assert!(
            matches!(err, SandboxError::Provider { .. }),
            "unexpected error: {err:?}"
        );
        assert!(!runtime_dir
            .join(format!(
                "{DEFAULT_VSOCK_SOCKET_NAME}_{DEFAULT_VSOCK_FRAMES_PORT}"
            ))
            .exists());
    }
}
