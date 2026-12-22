//! Pure-Rust `smoltcp` network stack, `DHCPv4` server, policy-gated DNS server,
//! `AF_UNIX` `SOCK_DGRAM` tap adapter, and revision-leased TCP/UDP forwarders.

pub mod dhcp;
pub mod dns;
pub mod frame_tap;
pub mod net_fd;
pub mod stack;
pub mod tap;
pub mod vsock_frames;

pub use dhcp::{DhcpServer, DHCP_DEFAULT_LEASE_SECS, DHCP_POOL_END, DHCP_POOL_START};
pub use dns::{
    build_query_bytes, DnsServer, HostLookup, LookedUpAddr, PolicyResolver, SystemHostLookup,
    DEFAULT_DNS_UDP_PAYLOAD, DNS_TCP_TIMEOUT, LOCAL_DNS_TTL_SECS, MAX_DNS_TCP_MSG_BYTES,
};
pub use frame_tap::FrameTap;
#[cfg(unix)]
pub use net_fd::{allocate_network_socketpair, ensure_net_fd_buffers, validate_net_fd, NetFdTap};
pub use net_fd::{
    ETHERNET_MIN_LEN, NET_FD_MIN_RECV_BUF, NET_FD_MIN_SEND_BUF, NET_FD_TARGET_RECV_BUF,
};
pub use stack::{
    allows_direct_target, MAX_ACTIVE_TCP_SOCKETS, MAX_LISTEN_BACKLOG, UDP_IDLE_TIMEOUT,
};
pub use tap::{
    create_interface, poll_interface, FilteredEndpoint, TapDevice, BROADCAST_IP, GATEWAY_IP,
    GATEWAY_MAC, GUEST_SUBNET, HOST_IP, HOST_LOOPBACK_IP, HOST_MAC, TAP_MTU,
};
pub use vsock_frames::{bind_vsock_frame_listener, VsockFrameTap, VSOCK_MAX_FRAME_LEN};

use crate::egress::{
    ConnectionRegistry, CustomDialerFn, EgressAuthority, EgressProxy, EgressTimeouts, FlowCloser,
    ScbHybridConnections, ServiceConnections, ServiceDialerFn,
};
use crate::error::{NetError, NetResult};
use crate::policy::{
    is_reserved_service_host, PolicySnapshot, PolicyStore, ServiceSpec, ServiceStore,
};
use guest_sandbox_scb::proxy::BoxedAsyncStream;
use guest_sandbox_scb::{
    ErrorCode, GrantLifecycleObserver, GrantStore, ScbError, ScbProxy, UpstreamDialer,
};
use rustls::pki_types::ServerName;
use std::collections::HashSet;
use std::future::Future;
use std::net::IpAddr;
#[cfg(unix)]
use std::os::fd::OwnedFd;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::{oneshot, watch};
use tokio_rustls::TlsConnector;

/// Options configuring a [`NetBackend`] instance.
#[derive(Default)]
pub struct NetOptions {
    /// Daemon-owned host loopback TCP ports reachable on `192.168.64.1` even under
    /// restrictive policies.
    pub host_tcp_ports: Vec<u16>,
    /// Optional pre-loaded or persisted egress CA (minted if `None`).
    pub authority: Option<Arc<EgressAuthority>>,
    /// Optional injectable host DNS resolver (defaults to [`SystemHostLookup`]).
    pub host_lookup: Option<Arc<dyn HostLookup>>,
    /// Optional custom upstream root certificates (for tests).
    pub roots: Option<rustls::RootCertStore>,
    /// Optional custom external TCP dialer hook (for tests).
    pub custom_dialer: Option<CustomDialerFn>,
    /// Optional custom SCB upstream dialer override (for tests).
    pub upstream_dialer: Option<Arc<dyn UpstreamDialer>>,
    /// Optional custom loopback service dialer hook (for tests).
    pub service_dialer: Option<ServiceDialerFn>,
    /// Configurable timeouts for Stage A/B egress and DNS operations.
    pub timeouts: EgressTimeouts,
}

struct CustomScbUpstreamDialer {
    policies: Arc<PolicyStore>,
    connections: Arc<ConnectionRegistry>,
    dialer: CustomDialerFn,
    tls_config: Arc<rustls::ClientConfig>,
    timeouts: EgressTimeouts,
}

impl UpstreamDialer for CustomScbUpstreamDialer {
    fn dial_upstream<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        is_tls: bool,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedAsyncStream, ScbError>> + Send + 'a>> {
        Box::pin(async move {
            let snapshot = self.policies.current();
            if snapshot.expired() {
                return Err(ScbError::new(
                    ErrorCode::EndpointDenied,
                    "policy lease expired before upstream dial",
                ));
            }
            if is_reserved_service_host(host) {
                return Err(ScbError::new(
                    ErrorCode::EndpointDenied,
                    "reserved .internal host refused by outbound policy",
                ));
            }

            let mut dial_ctx = self.connections.dial_context(snapshot.revision);
            if dial_ctx.is_cancelled() {
                return Err(ScbError::new(
                    ErrorCode::UpstreamFailed,
                    "upstream dial cancelled by policy revision",
                ));
            }

            let dial_fut = tokio::time::timeout(
                self.timeouts.dial_timeout,
                (self.dialer)(dial_ctx.clone(), host.to_owned(), port),
            );
            let tcp = tokio::select! {
                biased;
                () = dial_ctx.cancelled() => {
                    return Err(ScbError::new(
                        ErrorCode::UpstreamFailed,
                        "upstream dial cancelled by policy revision",
                    ));
                }
                res = dial_fut => match res {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(err)) => {
                        return Err(ScbError::new(
                            ErrorCode::UpstreamFailed,
                            format!("custom dialer failed: {err}"),
                        ));
                    }
                    Err(_) => {
                        return Err(ScbError::new(
                            ErrorCode::UpstreamFailed,
                            "upstream dial timed out",
                        ));
                    }
                }
            };

            if !is_tls {
                return Ok(tcp);
            }

            let server_name = ServerName::try_from(host.to_owned()).map_err(|err| {
                ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("invalid TLS server name {host}: {err}"),
                )
            })?;
            let connector = TlsConnector::from(Arc::clone(&self.tls_config));
            let tls_fut = tokio::time::timeout(
                self.timeouts.handshake_timeout,
                connector.connect(server_name, tcp),
            );
            let tls_stream = tokio::select! {
                biased;
                () = dial_ctx.cancelled() => {
                    return Err(ScbError::new(
                        ErrorCode::UpstreamFailed,
                        "upstream TLS handshake cancelled by policy revision",
                    ));
                }
                res = tls_fut => match res {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(err)) => {
                        return Err(ScbError::new(
                            ErrorCode::UpstreamFailed,
                            format!("upstream TLS handshake failed: {err}"),
                        ));
                    }
                    Err(_) => {
                        return Err(ScbError::new(
                            ErrorCode::UpstreamFailed,
                            "upstream TLS handshake timed out",
                        ));
                    }
                }
            };
            Ok(Box::new(tls_stream))
        })
    }
}

struct NetScbObserver {
    connections: Arc<ConnectionRegistry>,
    hybrid_conns: Arc<ScbHybridConnections>,
    has_scb_state: Arc<AtomicBool>,
}

impl GrantLifecycleObserver for NetScbObserver {
    fn on_grants_updated<'a>(
        &'a self,
        retire_grant_ids: &'a [String],
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
        Box::pin(async move {
            if !self.has_scb_state.swap(true, Ordering::AcqRel) {
                self.connections.retire_all();
            }
            if !retire_grant_ids.is_empty() {
                self.hybrid_conns.retire_and_wait(retire_grant_ids).await;
            }
        })
    }
}

struct ExpiryTimer {
    id: u64,
    cancel: Arc<(Mutex<bool>, Condvar)>,
}

impl ExpiryTimer {
    fn cancel(&self) {
        let mut flag = self
            .cancel
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *flag = true;
        self.cancel.1.notify_all();
    }
}

/// Complete in-process network backend for one sandbox.
pub struct NetBackend {
    pub(crate) policies: Arc<PolicyStore>,
    pub(crate) services: Option<Arc<ServiceStore>>,
    host_tcp_ports: HashSet<u16>,
    pub(crate) connections: Arc<ConnectionRegistry>,
    service_conns: Arc<ServiceConnections>,
    hybrid_conns: Arc<ScbHybridConnections>,
    has_scb_state: Arc<AtomicBool>,
    pub(crate) proxy: Arc<EgressProxy>,
    scb_proxy: Arc<ScbProxy>,
    pub(crate) grant_store: GrantStore,
    authority: Arc<EgressAuthority>,
    host_lookup: Arc<dyn HostLookup>,
    timeouts: EgressTimeouts,
    policy_mu: Mutex<()>,
    expiry: Mutex<Option<ExpiryTimer>>,
    next_timer_id: AtomicU64,
    #[cfg(test)]
    fail_expiry_timer_spawn: AtomicBool,
    shutdown_tx: watch::Sender<bool>,
}

impl std::fmt::Debug for NetBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NetBackend")
            .field("host_tcp_ports", &self.host_tcp_ports)
            .field("has_scb_state", &self.has_scb_state.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl NetBackend {
    /// Assembles DHCP, DNS, packet admission, Stage A/B egress proxy, local `.internal`
    /// services, and in-process `ScbProxy`.
    pub fn new(policies: Arc<PolicyStore>, options: NetOptions) -> NetResult<Arc<Self>> {
        let mut host_tcp_ports = HashSet::with_capacity(options.host_tcp_ports.len());
        for port in options.host_tcp_ports {
            if port == 0 {
                return Err(NetError::InvalidInput(
                    "host TCP service port must be nonzero".to_string(),
                ));
            }
            host_tcp_ports.insert(port);
        }

        let authority = match options.authority {
            Some(auth) => auth,
            None => Arc::new(EgressAuthority::generate()?),
        };
        let services = Arc::new(ServiceStore::new());
        let connections = Arc::new(ConnectionRegistry::new());
        let service_conns = Arc::new(ServiceConnections::new());
        let hybrid_conns = Arc::new(ScbHybridConnections::new());
        let has_scb_state = Arc::new(AtomicBool::new(false));
        let grant_store = GrantStore::new();

        let mut proxy = match options.roots {
            Some(roots) => EgressProxy::with_roots(
                Arc::clone(&policies),
                Some(Arc::clone(&authority)),
                Arc::clone(&connections),
                roots,
            )?,
            None => EgressProxy::new(
                Arc::clone(&policies),
                Some(Arc::clone(&authority)),
                Arc::clone(&connections),
            )?,
        };
        proxy.use_timeouts(options.timeouts);
        proxy.use_services(Arc::clone(&services), Arc::clone(&service_conns));
        let custom_dialer_for_scb = options.custom_dialer.clone();
        if let Some(dialer) = options.custom_dialer {
            proxy.use_dialer(dialer);
        }
        if let Some(svc_dialer) = options.service_dialer {
            proxy.use_service_dialer(svc_dialer);
        }

        let upstream_dialer: Arc<dyn UpstreamDialer> = if let Some(dialer) = options.upstream_dialer
        {
            dialer
        } else if let Some(dialer) = custom_dialer_for_scb {
            Arc::new(CustomScbUpstreamDialer {
                policies: Arc::clone(&policies),
                connections: Arc::clone(&connections),
                dialer,
                tls_config: Arc::clone(proxy.upstream_dialer().tls_config()),
                timeouts: options.timeouts,
            })
        } else {
            Arc::clone(proxy.upstream_dialer()) as Arc<dyn UpstreamDialer>
        };
        let observer = Arc::new(NetScbObserver {
            connections: Arc::clone(&connections),
            hybrid_conns: Arc::clone(&hybrid_conns),
            has_scb_state: Arc::clone(&has_scb_state),
        });
        let scb_proxy = Arc::new(
            ScbProxy::new(
                grant_store.clone(),
                Arc::clone(authority.scb_ca()),
                upstream_dialer,
            )
            .with_observer(observer),
        );
        proxy.use_scb(
            Arc::clone(&scb_proxy),
            Arc::clone(&hybrid_conns),
            Arc::clone(&has_scb_state),
        );

        let host_lookup = options
            .host_lookup
            .unwrap_or_else(|| Arc::new(SystemHostLookup::new()));
        let (shutdown_tx, _) = watch::channel(false);

        Ok(Arc::new(Self {
            policies,
            services: Some(services),
            host_tcp_ports,
            connections,
            service_conns,
            hybrid_conns,
            has_scb_state,
            proxy: Arc::new(proxy),
            scb_proxy,
            grant_store,
            authority,
            host_lookup,
            timeouts: options.timeouts,
            policy_mu: Mutex::new(()),
            expiry: Mutex::new(None),
            next_timer_id: AtomicU64::new(0),
            #[cfg(test)]
            fail_expiry_timer_spawn: AtomicBool::new(false),
            shutdown_tx,
        }))
    }

    /// Returns the shared [`PolicyStore`].
    #[must_use]
    pub const fn policies(&self) -> &Arc<PolicyStore> {
        &self.policies
    }

    /// Returns the local `.internal` [`ServiceStore`], if configured.
    #[must_use]
    pub const fn services(&self) -> Option<&Arc<ServiceStore>> {
        self.services.as_ref()
    }

    /// Returns the per-sandbox [`EgressAuthority`].
    #[must_use]
    pub const fn authority(&self) -> &Arc<EgressAuthority> {
        &self.authority
    }

    /// Returns the shared [`ConnectionRegistry`].
    #[must_use]
    pub const fn connections(&self) -> &Arc<ConnectionRegistry> {
        &self.connections
    }

    /// Returns the [`ServiceConnections`] tracker.
    #[must_use]
    pub const fn service_conns(&self) -> &Arc<ServiceConnections> {
        &self.service_conns
    }

    /// Returns the [`ScbHybridConnections`] tracker.
    #[must_use]
    pub const fn hybrid_conns(&self) -> &Arc<ScbHybridConnections> {
        &self.hybrid_conns
    }

    /// Returns the Stage B [`EgressProxy`].
    #[must_use]
    pub const fn proxy(&self) -> &Arc<EgressProxy> {
        &self.proxy
    }

    /// Returns the embedded [`ScbProxy`].
    #[must_use]
    pub const fn scb_proxy(&self) -> &Arc<ScbProxy> {
        &self.scb_proxy
    }

    /// Returns the SCB [`GrantStore`].
    #[must_use]
    pub const fn grant_store(&self) -> &GrantStore {
        &self.grant_store
    }

    /// Returns the configured [`EgressTimeouts`].
    #[must_use]
    pub const fn timeouts(&self) -> EgressTimeouts {
        self.timeouts
    }

    /// Sets whether SCB grants or revocation tombstones are active for this sandbox.
    pub fn set_has_scb_state(&self, active: bool) {
        self.proxy.set_has_scb_state(active);
    }

    /// Reports whether `port` is an admitted daemon-owned host TCP port on `192.168.64.1`.
    #[must_use]
    pub fn allows_host_tcp_port(&self, port: u16) -> bool {
        self.host_tcp_ports.contains(&port)
    }

    /// Creates a [`PolicyResolver`] bound to this backend's policy/service stores and
    /// connection registry.
    #[must_use]
    pub fn dns_resolver(&self) -> PolicyResolver {
        PolicyResolver::with_lookup(
            Arc::clone(&self.policies),
            self.services.clone(),
            Arc::clone(&self.connections),
            Arc::clone(&self.host_lookup),
        )
        .with_dial_timeout(self.timeouts.dial_timeout)
    }

    /// Creates a [`DnsServer`] backed by this backend's [`PolicyResolver`].
    #[must_use]
    pub fn dns_server(&self) -> DnsServer {
        DnsServer::new(self.dns_resolver()).with_tcp_timeout(self.timeouts.read_timeout)
    }

    /// Atomically replaces registered local `.internal` services and synchronously retires
    /// connections to any removed or retargeted destination.
    pub fn apply_services(&self, specs: &[ServiceSpec]) -> NetResult<bool> {
        let _mu = self
            .policy_mu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(services) = &self.services else {
            return Err(NetError::Backend(
                "service registry is not configured".to_string(),
            ));
        };
        let (removed, changed) = services.apply(specs)?;
        if !changed {
            return Ok(false);
        }
        for route in removed {
            self.service_conns.retire(&crate::egress::ServiceKey {
                host: route.host,
                loopback_port: route.loopback_port,
                generation: route.generation,
            });
        }
        Ok(true)
    }

    /// Validates, compiles, and applies `next`, revoking prior policy revisions and scheduling
    /// wall-clock lease expiration.
    pub fn apply_policy(self: &Arc<Self>, next: PolicySnapshot) -> NetResult<bool> {
        let _mu = self
            .policy_mu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        next.validate_lease()?;
        let normalized = next.normalize()?;
        let changed = self.policies.apply(normalized.clone())?;
        if !changed {
            return Ok(false);
        }
        self.connections.revoke(normalized.revision);
        {
            let mut expiry = self
                .expiry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(old) = expiry.take() {
                old.cancel();
            }
            if normalized.expires_at_unix_ms != 0 {
                let deadline = UNIX_EPOCH + Duration::from_millis(normalized.expires_at_unix_ms);
                let delay = deadline
                    .duration_since(SystemTime::now())
                    .unwrap_or(Duration::from_millis(1));
                if let Err(err) =
                    self.schedule_expiry_locked(&mut expiry, normalized.clone(), delay)
                {
                    drop(expiry);
                    self.connections.expire(normalized.revision);
                    return Err(err);
                }
            }
        }
        Ok(true)
    }

    fn schedule_expiry_locked(
        self: &Arc<Self>,
        expiry_slot: &mut Option<ExpiryTimer>,
        next: PolicySnapshot,
        delay: Duration,
    ) -> NetResult<()> {
        if let Some(old) = expiry_slot.take() {
            old.cancel();
        }
        let id = self.next_timer_id.fetch_add(1, Ordering::Relaxed) + 1;
        let cancel = Arc::new((Mutex::new(false), Condvar::new()));
        let cancel_bg = Arc::clone(&cancel);
        let backend = Arc::clone(self);
        let wait_dur = delay.max(Duration::from_millis(1));
        #[cfg(test)]
        if self.fail_expiry_timer_spawn.load(Ordering::Acquire) {
            return Err(NetError::Backend(
                "spawn lease expiry timer thread: simulated failure".to_string(),
            ));
        }
        std::thread::Builder::new()
            .name(format!("lsn-lease-{id}"))
            .spawn(move || {
                let mut guard = cancel_bg
                    .0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let mut remaining = wait_dur;
                let start = std::time::Instant::now();
                while !*guard {
                    let (g, res) = cancel_bg
                        .1
                        .wait_timeout(guard, remaining)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    guard = g;
                    if *guard || res.timed_out() {
                        break;
                    }
                    let elapsed = start.elapsed();
                    if elapsed >= wait_dur {
                        break;
                    }
                    remaining = wait_dur.saturating_sub(elapsed);
                }
                if *guard {
                    return;
                }
                drop(guard);
                backend.expire_lease(&next, SystemTime::now());
            })
            .map_err(|err| NetError::Backend(format!("spawn lease expiry timer thread: {err}")))?;
        *expiry_slot = Some(ExpiryTimer { id, cancel });
        Ok(())
    }

    /// Re-checks the wall-clock lease deadline against `now` and either rearms the timer if
    /// awakened early or expires `next.revision`.
    pub fn expire_lease(self: &Arc<Self>, next: &PolicySnapshot, now: SystemTime) {
        let _mu = self
            .policy_mu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = self.policies.current();
        let mut expiry = self
            .expiry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if expiry.is_none()
            || current.revision != next.revision
            || current.expires_at_unix_ms != next.expires_at_unix_ms
        {
            return;
        }
        let deadline = UNIX_EPOCH + Duration::from_millis(next.expires_at_unix_ms);
        if let Ok(remaining) = deadline.duration_since(now) {
            if !remaining.is_zero()
                && self
                    .schedule_expiry_locked(&mut expiry, next.clone(), remaining)
                    .is_ok()
            {
                return;
            }
        }
        if let Some(old) = expiry.take() {
            old.cancel();
        }
        drop(expiry);
        self.connections.expire(next.revision);
    }

    /// Returns an opaque ID of the currently armed lease expiry timer, if any (for tests).
    #[must_use]
    pub fn expiry_timer_id(&self) -> Option<u64> {
        self.expiry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
            .map(|t| t.id)
    }

    /// Cancels the background expiry thread without clearing the logical expiry state, allowing
    /// tests to invoke [`Self::expire_lease`] deterministically.
    pub fn pause_expiry_timer_thread(&self) {
        if let Some(timer) = self
            .expiry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_ref()
        {
            timer.cancel();
        }
    }

    /// Permanently retires all policy and service authority, active flows, and in-flight dials.
    /// Idempotent.
    pub fn close_connections(&self) {
        let _mu = self
            .policy_mu
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        {
            let mut expiry = self
                .expiry
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(old) = expiry.take() {
                old.cancel();
            }
        }
        if let Some(services) = &self.services {
            services.revoke();
        }
        self.policies.revoke();
        self.service_conns.retire_all();
        self.connections.close();
        let _ = self.shutdown_tx.send(true);
    }

    /// Runs the Stage A/B TCP forwarder against an arbitrary async stream.
    pub async fn forward_tcp<S>(&self, guest: S, destination: IpAddr, port: u16)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.forward_tcp_with_closer(guest, destination, port, None)
            .await;
    }

    pub(crate) async fn forward_tcp_with_closer<S>(
        &self,
        guest: S,
        destination: IpAddr,
        port: u16,
        closer: Option<Arc<dyn FlowCloser>>,
    ) where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        stack::forward_tcp_impl(self, guest, destination, port, closer).await;
    }

    /// Validates `fd`, raises socketpair buffer sizes, and serves raw Ethernet frames over
    /// `smoltcp` until shutdown.
    #[cfg(unix)]
    pub async fn serve_net_fd(
        self: &Arc<Self>,
        fd: OwnedFd,
        ready: Option<oneshot::Sender<()>>,
    ) -> NetResult<()> {
        let tap = NetFdTap::from_owned_fd(fd)?;
        self.serve_tap(tap, ready).await
    }

    /// Serves raw Ethernet frames accepted from `listener` over Firecracker/`OpenVMM` hybrid
    /// vsock framing (`u16` little-endian length prefix, `14..=1514` bytes) until shutdown.
    pub async fn serve_vsock_listener(
        self: &Arc<Self>,
        listener: guest_sandbox_core::runtime::StdLocalListener,
        ready: Option<oneshot::Sender<()>>,
    ) -> NetResult<()> {
        let shutdown_rx = self.shutdown_tx.subscribe();
        let tap = VsockFrameTap::from_std_listener(listener, shutdown_rx)?;
        self.serve_tap(tap, ready).await
    }

    /// Serves raw Ethernet frames from `tap` over `smoltcp` until shutdown.
    pub async fn serve_tap<T: FrameTap>(
        self: &Arc<Self>,
        tap: T,
        ready: Option<oneshot::Sender<()>>,
    ) -> NetResult<()> {
        let dns_server = self.dns_server();
        let shutdown_rx = self.shutdown_tx.subscribe();
        stack::run_reactor(Arc::clone(self), tap, dns_server, shutdown_rx, ready).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn scb_observer_retires_existing_connections_when_scb_first_activates() {
        let policies = Arc::new(PolicyStore::new());
        let backend = NetBackend::new(policies, NetOptions::default()).unwrap();
        let (cancel_rx, _reg) = backend
            .connections()
            .add_cancel_for_revision(0)
            .expect("register flow before SCB");
        assert!(!*cancel_rx.borrow());

        backend
            .scb_proxy()
            .set_grants_json(&[json!({
                "spec_version": "0.1",
                "grant_id": "g-retire",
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
                        "secret": { "kind": "inline", "value": "secret-val" }
                    }
                }
            })])
            .await
            .unwrap();

        assert!(
            *cancel_rx.borrow(),
            "first SCB activation must retire existing passthrough connections"
        );
    }

    #[test]
    fn lease_timer_spawn_failure_fails_closed_and_retires_active_flows() {
        let policies = Arc::new(PolicyStore::new());
        let backend = NetBackend::new(policies, NetOptions::default()).unwrap();
        let now_ms = u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap();

        let initial = PolicySnapshot {
            revision: 1,
            mode: crate::policy::PolicyMode::AllowList,
            allowed_hosts: vec!["api.example.com".to_string()],
            expires_at_unix_ms: now_ms + 60_000,
            ..PolicySnapshot::default()
        };
        assert!(backend.apply_policy(initial).unwrap());
        let (cancel_rx, _reg) = backend
            .connections()
            .add_cancel_for_revision(1)
            .expect("flow admitted under rev 1");
        assert!(!*cancel_rx.borrow());

        // Same-revision renewal when timer spawn fails must fail closed: return an error,
        // clear the expiry slot, and retire established rev-1 flows immediately.
        backend
            .fail_expiry_timer_spawn
            .store(true, Ordering::Release);
        let renewal = PolicySnapshot {
            revision: 1,
            mode: crate::policy::PolicyMode::AllowList,
            allowed_hosts: vec!["api.example.com".to_string()],
            expires_at_unix_ms: now_ms + 120_000,
            ..PolicySnapshot::default()
        };
        assert!(backend.apply_policy(renewal).is_err());
        assert!(backend.expiry_timer_id().is_none());
        assert!(
            *cancel_rx.borrow(),
            "established flows must be retired when lease timer spawn fails"
        );
        assert!(
            backend.connections().add_cancel_for_revision(1).is_none(),
            "rev 1 must remain blocked after timer spawn failure"
        );
        backend.close_connections();
    }
}
