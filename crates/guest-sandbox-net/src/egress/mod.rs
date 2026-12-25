//! Stage A flow classification, routing plans, egress CA, outbound address checks,
//! connection tracking, passthrough, TLS MITM, and in-process `ScbProxy` integration.

pub mod address;
pub mod ca;
pub mod classify;
pub mod connections;
pub(crate) mod http_relay;
pub mod mitm;
pub mod passthrough;
pub mod plan;
pub mod service_conns;
pub mod service_tls;

pub use address::{
    build_upstream_tls_config, check_outbound_address, is_link_local_or_broadcast,
    load_native_root_certs, permits_address, public_address, NetUpstreamDialer,
};
pub use ca::{
    EgressAuthority, LeafCert, CA_PEM_FILE, CA_VALIDITY, LEAF_CACHE_LIMIT, LEAF_VALIDITY,
};
pub use classify::{
    classify, classify_with_dest, extract_hostname, Classification, ClassifiedHttpRequest,
    ClassifyError, FlowClass,
};
pub use connections::{ConnRegistration, ConnectionRegistry, DialContext, FlowCloser};
pub use mitm::{
    has_path_scope, intercept_tls, unambiguous_request_path, unambiguous_scoped_headers,
    unambiguous_scoped_query, validate_header_ops,
};
pub use passthrough::{execute_passthrough, passthrough_http, passthrough_tcp, PrefixedStream};
pub use plan::{
    allow_all_blocked_address, plan_flow, plan_flow_with_scb, plan_flow_with_services,
    plan_request, Plan, RequestPlan, Step, REASON_ALLOW_ALL, REASON_HOST_NOT_ALLOWED,
    REASON_HOST_PASSTHROUGH, REASON_LOOPBACK_DENIED, REASON_MISSING_IDENTITY,
    REASON_NO_RULE_MATCHED, REASON_PLAINTEXT_TRANSFORM_REFUSE, REASON_RULE_INSPECTION,
    REASON_RULE_MATCHED, REASON_SCB_INTERCEPTION, REASON_SERVICE_DENIED,
    REASON_SERVICE_FORWARD_REFUSED, REASON_SERVICE_POLICY_REQUIRED, REASON_SUBNET_ALLOWED,
    REASON_SUBNET_DENIED, REASON_UNCLASSIFIED,
};
pub use service_conns::{
    HybridConnGuard, ScbHybridConnections, ServiceConnRegistration, ServiceConnections,
    ServiceContext, ServiceKey,
};
pub use service_tls::{authenticate_service, SERVICE_TLS_SERVER_NAME};

use crate::error::{NetError, NetResult};
use crate::policy::{PolicyStore, ServiceStore};
use guest_sandbox_scb::proxy::BoxedAsyncStream;
use guest_sandbox_scb::ScbProxy;
use rustls::pki_types::ServerName;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// Outbound TCP dial and DNS resolution timeout (`10s`).
pub const DIAL_TIMEOUT: Duration = Duration::from_secs(10);

/// Guest TLS handshake timeout (`10s`).
pub const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// Upstream TLS handshake timeout (`10s`).
pub const UPSTREAM_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

/// External upstream response-header timeout (`30s`).
pub const UPSTREAM_HEADER_TIMEOUT: Duration = Duration::from_secs(30);

/// Guest MITM request-header / idle timeout (`5m`).
pub const REQUEST_READ_TIMEOUT: Duration = Duration::from_mins(5);

/// Connection close grace timeout (`2s`).
pub const CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// Maximum MITM request header size (`64 KiB - 4 KiB = 60 KiB`).
pub const MAX_MITM_REQUEST_HEADER_BYTES: usize = 64 * 1024 - 4 * 1024;

/// Maximum upstream response header size (`1 MiB`).
pub const MAX_UPSTREAM_RESPONSE_HEADER_BYTES: usize = 1 << 20;

/// Configurable timeouts for Stage A/B egress operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EgressTimeouts {
    /// Outbound TCP dial and DNS resolution timeout (`10s` default).
    pub dial_timeout: Duration,
    /// Stage A guest stream classification read timeout (`5s` default).
    pub read_timeout: Duration,
    /// Guest and upstream TLS handshake timeout (`10s` default).
    pub handshake_timeout: Duration,
    /// External upstream response-header timeout (`30s` default).
    pub upstream_header_timeout: Duration,
    /// Guest MITM request-header / idle timeout (`5m` default).
    pub request_read_timeout: Duration,
}

impl Default for EgressTimeouts {
    fn default() -> Self {
        Self {
            dial_timeout: DIAL_TIMEOUT,
            read_timeout: Duration::from_secs(5),
            handshake_timeout: HANDSHAKE_TIMEOUT,
            upstream_header_timeout: UPSTREAM_HEADER_TIMEOUT,
            request_read_timeout: REQUEST_READ_TIMEOUT,
        }
    }
}

/// Custom upstream TCP dialer hook (used for deterministic testing).
pub type CustomDialerFn = Arc<
    dyn Fn(
            DialContext,
            String,
            u16,
        ) -> Pin<Box<dyn Future<Output = NetResult<BoxedAsyncStream>> + Send>>
        + Send
        + Sync,
>;

/// Custom loopback service TCP dialer hook (used for deterministic testing).
pub type ServiceDialerFn = Arc<
    dyn Fn(
            DialContext,
            ServiceContext,
            u16,
        ) -> Pin<Box<dyn Future<Output = NetResult<BoxedAsyncStream>> + Send>>
        + Send
        + Sync,
>;

/// Executes Stage B egress [`Plan`]s against guest and upstream streams, bridging
/// `NetworkPolicy`, `.internal` local services, and in-process `ScbProxy`.
#[derive(Clone)]
pub struct EgressProxy {
    policies: Arc<PolicyStore>,
    services: Option<Arc<ServiceStore>>,
    authority: Option<Arc<EgressAuthority>>,
    connections: Arc<ConnectionRegistry>,
    service_conns: Option<Arc<ServiceConnections>>,
    upstream_dialer: Arc<NetUpstreamDialer>,
    tls_config: Arc<rustls::ClientConfig>,
    scb_proxy: Option<Arc<ScbProxy>>,
    hybrid_conns: Option<Arc<ScbHybridConnections>>,
    has_scb_state: Arc<AtomicBool>,
    timeouts: EgressTimeouts,
    custom_dialer: Option<CustomDialerFn>,
    service_dialer: Option<ServiceDialerFn>,
}

impl std::fmt::Debug for EgressProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EgressProxy")
            .field("has_authority", &self.authority.is_some())
            .field("has_services", &self.services.is_some())
            .field("has_scb_proxy", &self.scb_proxy.is_some())
            .field("has_scb_state", &self.has_scb_state())
            .field("timeouts", &self.timeouts)
            .finish_non_exhaustive()
    }
}

impl EgressProxy {
    /// Creates an [`EgressProxy`] using the system native root CA store for upstream HTTPS.
    pub fn new(
        policies: Arc<PolicyStore>,
        authority: Option<Arc<EgressAuthority>>,
        connections: Arc<ConnectionRegistry>,
    ) -> NetResult<Self> {
        Self::with_roots(policies, authority, connections, load_native_root_certs())
    }

    /// Creates an [`EgressProxy`] trusting `roots` for upstream HTTPS verification.
    pub fn with_roots(
        policies: Arc<PolicyStore>,
        authority: Option<Arc<EgressAuthority>>,
        connections: Arc<ConnectionRegistry>,
        roots: rustls::RootCertStore,
    ) -> NetResult<Self> {
        connections.revoke(policies.current().revision);
        let upstream_dialer = Arc::new(NetUpstreamDialer::with_roots(
            Arc::clone(&policies),
            Arc::clone(&connections),
            roots,
        )?);
        let tls_config = Arc::clone(upstream_dialer.tls_config());
        Ok(Self {
            policies,
            services: None,
            authority,
            connections,
            service_conns: None,
            upstream_dialer,
            tls_config,
            scb_proxy: None,
            hybrid_conns: None,
            has_scb_state: Arc::new(AtomicBool::new(false)),
            timeouts: EgressTimeouts::default(),
            custom_dialer: None,
            service_dialer: None,
        })
    }

    /// Configures custom egress timeouts and propagates dial/handshake bounds to
    /// [`NetUpstreamDialer`].
    pub fn use_timeouts(&mut self, timeouts: EgressTimeouts) {
        self.timeouts = timeouts;
        Arc::make_mut(&mut self.upstream_dialer)
            .set_timeouts(timeouts.dial_timeout, timeouts.handshake_timeout);
    }

    /// Returns the configured [`EgressTimeouts`].
    #[must_use]
    pub const fn timeouts(&self) -> EgressTimeouts {
        self.timeouts
    }

    /// Attaches the `.internal` service registry and per-service connection tracker.
    pub fn use_services(
        &mut self,
        services: Arc<ServiceStore>,
        service_conns: Arc<ServiceConnections>,
    ) {
        self.services = Some(services);
        self.service_conns = Some(service_conns);
    }

    /// Attaches the in-process `ScbProxy`, hybrid connection tracker, and active-SCB-state flag.
    pub fn use_scb(
        &mut self,
        scb_proxy: Arc<ScbProxy>,
        hybrid_conns: Arc<ScbHybridConnections>,
        has_scb_state: Arc<AtomicBool>,
    ) {
        self.scb_proxy = Some(scb_proxy);
        self.hybrid_conns = Some(hybrid_conns);
        self.has_scb_state = has_scb_state;
    }

    /// Replaces the external upstream TCP dialer (for tests).
    pub fn use_dialer(&mut self, dialer: CustomDialerFn) {
        self.custom_dialer = Some(dialer);
    }

    /// Replaces the loopback local-service dialer (for tests).
    pub fn use_service_dialer(&mut self, dialer: ServiceDialerFn) {
        self.service_dialer = Some(dialer);
    }

    /// Updates the `has_scb_state` latch (set when grants or revocation tombstones exist).
    pub fn set_has_scb_state(&self, active: bool) {
        self.has_scb_state.store(active, Ordering::Release);
    }

    /// Reports whether SCB grants or revocation tombstones are active for this sandbox.
    #[must_use]
    pub fn has_scb_state(&self) -> bool {
        self.has_scb_state.load(Ordering::Acquire)
    }

    /// Returns the shared [`PolicyStore`].
    #[must_use]
    pub const fn policies(&self) -> &Arc<PolicyStore> {
        &self.policies
    }

    /// Returns the attached [`ServiceStore`], if any.
    #[must_use]
    pub const fn services(&self) -> Option<&Arc<ServiceStore>> {
        self.services.as_ref()
    }

    /// Returns the [`EgressAuthority`], if configured.
    #[must_use]
    pub const fn authority(&self) -> Option<&Arc<EgressAuthority>> {
        self.authority.as_ref()
    }

    /// Returns the shared [`ConnectionRegistry`].
    #[must_use]
    pub const fn connections(&self) -> &Arc<ConnectionRegistry> {
        &self.connections
    }

    /// Returns the attached [`ServiceConnections`], if any.
    #[must_use]
    pub const fn service_conns(&self) -> Option<&Arc<ServiceConnections>> {
        self.service_conns.as_ref()
    }

    /// Returns the shared [`NetUpstreamDialer`].
    #[must_use]
    pub const fn upstream_dialer(&self) -> &Arc<NetUpstreamDialer> {
        &self.upstream_dialer
    }

    /// Returns the attached [`ScbProxy`], if any.
    #[must_use]
    pub const fn scb_proxy(&self) -> Option<&Arc<ScbProxy>> {
        self.scb_proxy.as_ref()
    }

    /// Returns the attached [`ScbHybridConnections`], if any.
    #[must_use]
    pub const fn hybrid_conns(&self) -> Option<&Arc<ScbHybridConnections>> {
        self.hybrid_conns.as_ref()
    }

    /// Executes one Stage B [`Plan`] for a classified guest flow (`Proxy.Execute`).
    pub async fn execute<S>(
        &self,
        guest: S,
        classification: Classification,
        plan: &Plan,
    ) -> NetResult<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if self.stale_plan(plan) {
            return Err(NetError::InvalidInput(
                "egress: policy revision changed before the flow was admitted".to_string(),
            ));
        }
        self.connections.revoke_async(plan.revision).await;
        match plan.step {
            Step::InterceptTls => intercept_tls(self, guest, classification, plan).await,
            Step::PassthroughTcp => execute_passthrough(self, guest, classification, plan).await,
            Step::Deny => Ok(()),
        }
    }

    /// Reports whether `plan` is stale relative to the current policy revision, lease
    /// expiration, or service registration generation.
    #[must_use]
    pub fn stale_plan(&self, plan: &Plan) -> bool {
        let current = self.policies.current();
        if current.revision != plan.revision || current.expired() {
            return true;
        }
        if let Some(svc) = &plan.service {
            let Some(store) = &self.services else {
                return true;
            };
            if !store.matches(&svc.host, svc.loopback_port, svc.generation) {
                return true;
            }
        }
        false
    }

    /// Returns the wall-clock lease deadline for `revision` if the active snapshot matches
    /// `revision` and carries a bounded lease.
    #[must_use]
    pub fn lease_deadline_for_revision(&self, revision: u64) -> Option<std::time::SystemTime> {
        let current = self.policies.current();
        if current.revision == revision && !current.expired() && current.expires_at_unix_ms != 0 {
            Some(std::time::UNIX_EPOCH + Duration::from_millis(current.expires_at_unix_ms))
        } else {
            None
        }
    }

    /// Reports whether `plan.service` still matches the active [`ServiceStore`] generation.
    #[must_use]
    pub fn service_matches(&self, plan: &Plan) -> bool {
        let Some(svc) = &plan.service else {
            return true;
        };
        let Some(store) = &self.services else {
            return false;
        };
        store.matches(&svc.host, svc.loopback_port, svc.generation)
    }

    pub(crate) async fn dial_tcp(
        &self,
        revision: u64,
        host: &str,
        port: u16,
        admitted: Option<IpAddr>,
        dial_ctx: &mut DialContext,
    ) -> NetResult<BoxedAsyncStream> {
        if let Some(hook) = &self.custom_dialer {
            let fut = tokio::time::timeout(
                self.timeouts.dial_timeout,
                hook(dial_ctx.clone(), host.to_owned(), port),
            );
            return tokio::select! {
                biased;
                () = dial_ctx.cancelled() => Err(NetError::Backend("egress: upstream dial failed".to_string())),
                res = fut => res.map_err(|_| NetError::Backend("egress: upstream dial failed".to_string()))?,
            };
        }
        self.upstream_dialer
            .dial_stream_for_revision(revision, host, port, admitted, false)
            .await
            .map_err(|err| NetError::Backend(err.to_string()))
    }

    pub(crate) async fn dial_tls(
        &self,
        revision: u64,
        host: &str,
        port: u16,
        dial_ctx: &mut DialContext,
    ) -> NetResult<BoxedAsyncStream> {
        if let Some(hook) = &self.custom_dialer {
            let fut = tokio::time::timeout(
                self.timeouts.dial_timeout,
                hook(dial_ctx.clone(), host.to_owned(), port),
            );
            let tcp = tokio::select! {
                biased;
                () = dial_ctx.cancelled() => return Err(NetError::Backend("egress: upstream dial failed".to_string())),
                res = fut => res.map_err(|_| NetError::Backend("egress: upstream dial failed".to_string()))??,
            };
            let server_name = ServerName::try_from(host.to_owned())
                .map_err(|_| NetError::Backend("egress: upstream dial failed".to_string()))?;
            let connector = TlsConnector::from(Arc::clone(&self.tls_config));
            let tls_fut = tokio::time::timeout(
                self.timeouts.handshake_timeout,
                connector.connect(server_name, tcp),
            );
            let tls = tokio::select! {
                biased;
                () = dial_ctx.cancelled() => return Err(NetError::Backend("egress: upstream dial failed".to_string())),
                res = tls_fut => {
                    res.map_err(|_| NetError::Backend("egress: upstream dial failed".to_string()))?
                        .map_err(|_| NetError::Backend("egress: upstream dial failed".to_string()))?
                }
            };
            return Ok(Box::new(tls) as BoxedAsyncStream);
        }
        self.upstream_dialer
            .dial_stream_for_revision(revision, host, port, None, true)
            .await
            .map_err(|_| NetError::Backend("egress: upstream dial failed".to_string()))
    }

    pub(crate) async fn dial_service_tcp(
        &self,
        loopback_port: u16,
        dial_ctx: &mut DialContext,
        svc_ctx: &mut ServiceContext,
    ) -> NetResult<BoxedAsyncStream> {
        if let Some(hook) = &self.service_dialer {
            let fut = tokio::time::timeout(
                self.timeouts.dial_timeout,
                hook(dial_ctx.clone(), svc_ctx.clone(), loopback_port),
            );
            return tokio::select! {
                biased;
                () = dial_ctx.cancelled() => Err(NetError::Backend("egress: upstream dial failed".to_string())),
                () = svc_ctx.cancelled() => Err(NetError::Backend("egress: upstream dial failed".to_string())),
                res = fut => res.map_err(|_| NetError::Backend("egress: upstream dial failed".to_string()))?,
            };
        }
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, loopback_port));
        let fut = tokio::time::timeout(self.timeouts.dial_timeout, TcpStream::connect(addr));
        let tcp = tokio::select! {
            biased;
            () = dial_ctx.cancelled() => return Err(NetError::Backend("egress: upstream dial failed".to_string())),
            () = svc_ctx.cancelled() => return Err(NetError::Backend("egress: upstream dial failed".to_string())),
            res = fut => {
                res.map_err(|_| NetError::Backend("egress: upstream dial failed".to_string()))?
                    .map_err(|_| NetError::Backend("egress: upstream dial failed".to_string()))?
            }
        };
        Ok(Box::new(tcp) as BoxedAsyncStream)
    }
}
