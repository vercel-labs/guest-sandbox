//! Stage B HTTP/TLS MITM proxy and keep-alive grant retirement.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request, Response, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{watch, Notify};
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

use crate::ca::CertAuthority;
use crate::error::{ErrorCode, ScbError};
use crate::eval::{evaluate_request, EvalOutcome, ProxyRequest, RequestHeader};
use crate::parse::GrantSet;
use crate::store::{GrantStore, StoreDiff};
use crate::types::{normalize_host, split_authority, ResolvedGrant};

/// Type-erased async stream returned by [`UpstreamDialer`].
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}

/// Boxed [`AsyncStream`] used by [`UpstreamDialer`].
pub type BoxedAsyncStream = Box<dyn AsyncStream>;

type ProxyBody = BoxBody<Bytes, hyper::Error>;

/// Abstracts dialing the real upstream destination so callers and tests can plug
/// in custom routing or test TLS roots without global state.
pub trait UpstreamDialer: Send + Sync {
    /// Opens an HTTP or TLS-wrapped upstream stream for `(host, port)`.
    fn dial_upstream<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        is_tls: bool,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedAsyncStream, ScbError>> + Send + 'a>>;
}

/// Test-only [`UpstreamDialer`] dialing TCP directly and negotiating TLS via `ring`
/// against a caller-supplied [`rustls::RootCertStore`], without SSRF or DNS-rebinding
/// protection. Production callers must use [`crate::PolicyAwareDialer`] or a
/// policy-enforcing custom [`UpstreamDialer`].
#[doc(hidden)]
#[derive(Clone)]
pub struct TcpUpstreamDialer {
    tls_config: Arc<rustls::ClientConfig>,
}

impl std::fmt::Debug for TcpUpstreamDialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpUpstreamDialer").finish_non_exhaustive()
    }
}

impl TcpUpstreamDialer {
    /// Creates a [`TcpUpstreamDialer`] trusting `roots`.
    ///
    /// # Errors
    /// Returns [`ErrorCode::UpstreamFailed`] if `rustls` configuration fails.
    pub fn with_roots(roots: rustls::RootCertStore) -> Result<Self, ScbError> {
        #[allow(deprecated)]
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("upstream TLS setup failed: {err}"),
            )
        })?
        .with_root_certificates(roots)
        .with_no_client_auth();
        cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            tls_config: Arc::new(cfg),
        })
    }
}

impl UpstreamDialer for TcpUpstreamDialer {
    fn dial_upstream<'a>(
        &'a self,
        host: &'a str,
        port: u16,
        is_tls: bool,
    ) -> Pin<Box<dyn Future<Output = Result<BoxedAsyncStream, ScbError>> + Send + 'a>> {
        Box::pin(async move {
            let tcp = TcpStream::connect((host, port)).await.map_err(|err| {
                ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("upstream TCP dial {host}:{port} failed: {err}"),
                )
            })?;
            if !is_tls {
                return Ok(Box::new(tcp) as BoxedAsyncStream);
            }
            let server_name = ServerName::try_from(host.to_owned()).map_err(|err| {
                ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("invalid upstream SNI '{host}': {err}"),
                )
            })?;
            let connector = TlsConnector::from(self.tls_config.clone());
            let tls = connector.connect(server_name, tcp).await.map_err(|err| {
                ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("upstream TLS handshake {host}:{port} failed: {err}"),
                )
            })?;
            Ok(Box::new(tls) as BoxedAsyncStream)
        })
    }
}

struct ConnSlot {
    grant_ids: BTreeSet<String>,
    cancel_tx: watch::Sender<bool>,
    closed_tx: watch::Sender<bool>,
}

/// Tracks active proxy connections bound to grant IDs so revoking or narrowing a
/// grant immediately retires keep-alive sockets (`SCB-09`, §7).
#[derive(Clone, Default)]
pub struct GrantConnections {
    next_id: Arc<AtomicU64>,
    slots: Arc<Mutex<HashMap<u64, ConnSlot>>>,
}

impl std::fmt::Debug for GrantConnections {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrantConnections").finish_non_exhaustive()
    }
}

struct ConnectionGuard {
    id: u64,
    conns: GrantConnections,
    closed_tx: watch::Sender<bool>,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let _ = self.closed_tx.send(true);
        let mut slots = self
            .conns
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        slots.remove(&self.id);
    }
}

impl GrantConnections {
    /// Creates an empty [`GrantConnections`] registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn register(&self) -> (u64, watch::Receiver<bool>, ConnectionGuard) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed) + 1;
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let (closed_tx, _closed_rx) = watch::channel(false);
        {
            let mut slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            slots.insert(
                id,
                ConnSlot {
                    grant_ids: BTreeSet::new(),
                    cancel_tx,
                    closed_tx: closed_tx.clone(),
                },
            );
        }
        let guard = ConnectionGuard {
            id,
            conns: self.clone(),
            closed_tx,
        };
        (id, cancel_rx, guard)
    }

    fn bind_grants(&self, conn_id: u64, grant_ids: &[String]) {
        if grant_ids.is_empty() {
            return;
        }
        let mut slots = self
            .slots
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = slots.get_mut(&conn_id) {
            for gid in grant_ids {
                slot.grant_ids.insert(gid.clone());
            }
        }
    }

    /// Triggers cancellation on all connections bound to any `grant_id` in
    /// `retire_ids`, returning receivers that resolve when each connection exits.
    #[must_use]
    pub fn retire(&self, retire_ids: &[String]) -> Vec<watch::Receiver<bool>> {
        if retire_ids.is_empty() {
            return Vec::new();
        }
        let mut to_cancel = Vec::new();
        let mut closed_watchers = Vec::new();
        {
            let slots = self
                .slots
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for slot in slots.values() {
                if retire_ids.iter().any(|gid| slot.grant_ids.contains(gid)) {
                    to_cancel.push(slot.cancel_tx.clone());
                    closed_watchers.push(slot.closed_tx.subscribe());
                }
            }
        }
        for tx in to_cancel {
            let _ = tx.send(true);
        }
        closed_watchers
    }

    /// Retires connections bound to `retire_ids` and waits briefly for the
    /// underlying tasks to drop their sockets.
    pub async fn retire_and_wait(&self, retire_ids: &[String]) {
        let mut watchers = self.retire(retire_ids);
        for rx in &mut watchers {
            let _ = tokio::time::timeout(Duration::from_millis(250), rx.wait_for(|closed| *closed))
                .await;
        }
    }
}

/// Optional tuning knobs for [`ScbProxy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyConfig {
    /// Connected destination port assumed for HTTPS connections when `Host` omits a port.
    pub default_tls_port: u16,
    /// Connected destination port assumed for plaintext HTTP connections when `Host` omits a port.
    pub default_plain_port: u16,
    /// Maximum duration for downstream TLS `ClientHello` and handshake completion.
    pub handshake_timeout: Duration,
    /// Maximum duration allowed for reading HTTP/1.1 request headers per request.
    pub header_read_timeout: Duration,
    /// Maximum idle time between HTTP/1.1 requests on a keep-alive connection.
    pub idle_timeout: Duration,
    /// Maximum duration for upstream TCP/TLS dial, HTTP handshake, and response headers.
    pub upstream_header_timeout: Duration,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            default_tls_port: 443,
            default_plain_port: 80,
            handshake_timeout: Duration::from_secs(10),
            header_read_timeout: Duration::from_secs(30),
            idle_timeout: Duration::from_mins(1),
            upstream_header_timeout: Duration::from_secs(30),
        }
    }
}

/// Observer notified when grants are installed, rotated, or revoked on [`ScbProxy`].
pub trait GrantLifecycleObserver: Send + Sync {
    /// Invoked after active `ScbProxy` grant connections for `retire_grant_ids` have retired.
    fn on_grants_updated<'a>(
        &'a self,
        retire_grant_ids: &'a [String],
    ) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>>;
}

/// Pure-Rust SCB v0.1 Stage B HTTPS/HTTP proxy.
#[derive(Clone)]
pub struct ScbProxy {
    store: GrantStore,
    ca: Arc<CertAuthority>,
    connections: GrantConnections,
    dialer: Arc<dyn UpstreamDialer>,
    observer: Option<Arc<dyn GrantLifecycleObserver>>,
    config: ProxyConfig,
}

impl std::fmt::Debug for ScbProxy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScbProxy")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl ScbProxy {
    /// Constructs a new [`ScbProxy`] with default [`ProxyConfig`].
    #[must_use]
    pub fn new(store: GrantStore, ca: Arc<CertAuthority>, dialer: Arc<dyn UpstreamDialer>) -> Self {
        Self::with_config(store, ca, dialer, ProxyConfig::default())
    }

    /// Constructs a new [`ScbProxy`] with explicit [`ProxyConfig`].
    #[must_use]
    pub fn with_config(
        store: GrantStore,
        ca: Arc<CertAuthority>,
        dialer: Arc<dyn UpstreamDialer>,
        config: ProxyConfig,
    ) -> Self {
        Self {
            store,
            ca,
            connections: GrantConnections::new(),
            dialer,
            observer: None,
            config,
        }
    }

    /// Attaches a [`GrantLifecycleObserver`] notified on every grant update or revocation.
    #[must_use]
    pub fn with_observer(mut self, observer: Arc<dyn GrantLifecycleObserver>) -> Self {
        self.observer = Some(observer);
        self
    }

    /// Returns a reference to the underlying [`GrantStore`].
    #[must_use]
    pub const fn store(&self) -> &GrantStore {
        &self.store
    }

    /// Returns a reference to the [`CertAuthority`].
    #[must_use]
    pub const fn ca(&self) -> &Arc<CertAuthority> {
        &self.ca
    }

    /// Returns a reference to [`GrantConnections`].
    #[must_use]
    pub const fn connections(&self) -> &GrantConnections {
        &self.connections
    }

    /// Returns a reference to the [`UpstreamDialer`].
    #[must_use]
    pub const fn dialer(&self) -> &Arc<dyn UpstreamDialer> {
        &self.dialer
    }

    /// Installs or replaces grants via explicit authenticated Owner Replace (§7.2)
    /// and retires any invalidated or narrowed keep-alive connections.
    ///
    /// # Errors
    /// Returns [`ScbError`] if grant parsing, admission, or owner-replace rules fail.
    pub async fn set_grants_json(&self, raw_grants: &[Value]) -> Result<(), ScbError> {
        let _ = self.replace_grants_json(raw_grants).await?;
        Ok(())
    }

    /// Replaces the active grant set via explicit authenticated Owner Replace (§7.2),
    /// returning the [`StoreDiff`] (retired grant IDs and newly tombstoned placeholders).
    ///
    /// # Errors
    /// Returns [`ScbError`] if an owner-replace lifecycle rule is violated.
    pub async fn replace_grants(&self, grant_set: GrantSet) -> Result<StoreDiff, ScbError> {
        let diff = self.store.replace_grants(grant_set)?;
        self.retire_and_notify(&diff.retire_grant_ids).await;
        Ok(diff)
    }

    /// Parses, admits, and replaces the active grant set via explicit authenticated
    /// Owner Replace (§7.2), returning the [`StoreDiff`].
    ///
    /// # Errors
    /// Returns [`ScbError`] if grant admission or owner-replace rules fail.
    pub async fn replace_grants_json(&self, raw_grants: &[Value]) -> Result<StoreDiff, ScbError> {
        let diff = self.store.replace_grants_json(raw_grants)?;
        self.retire_and_notify(&diff.retire_grant_ids).await;
        Ok(diff)
    }

    pub(crate) async fn replace_grants_with_revisions(
        &self,
        grant_set: GrantSet,
    ) -> Result<BTreeMap<String, u64>, ScbError> {
        let (diff, revisions) = self.store.replace_grants_with_revisions(grant_set)?;
        self.retire_and_notify(&diff.retire_grant_ids).await;
        Ok(revisions)
    }

    /// Performs an automated in-place refresh (§7.2) of an already-active grant.
    ///
    /// # Errors
    /// Returns [`ScbError`] if the grant is not active, was revoked, or violates
    /// in-place refresh monotonicity rules.
    pub async fn refresh_grant(&self, grant: ResolvedGrant) -> Result<StoreDiff, ScbError> {
        let diff = self.store.refresh_grant(grant)?;
        if !diff.retire_grant_ids.is_empty() {
            self.retire_and_notify(&diff.retire_grant_ids).await;
        }
        Ok(diff)
    }

    /// Parses and performs an automated in-place refresh (§7.2) of an already-active grant.
    ///
    /// # Errors
    /// Returns [`ScbError`] if admission fails or refresh monotonicity is violated.
    pub async fn refresh_grant_json(&self, raw_grant: &Value) -> Result<StoreDiff, ScbError> {
        let diff = self.store.refresh_grant_json(raw_grant)?;
        if !diff.retire_grant_ids.is_empty() {
            self.retire_and_notify(&diff.retire_grant_ids).await;
        }
        Ok(diff)
    }

    async fn retire_and_notify(&self, retire_grant_ids: &[String]) {
        self.connections.retire_and_wait(retire_grant_ids).await;
        if let Some(observer) = &self.observer {
            observer.on_grants_updated(retire_grant_ids).await;
        }
    }

    pub(crate) async fn merge_refreshed_grants(
        &self,
        updates: Vec<(ResolvedGrant, u64)>,
    ) -> Result<BTreeMap<String, u64>, ScbError> {
        let (diff, applied_revisions) = self.store.merge_refreshed_grants(updates)?;
        if !diff.retire_grant_ids.is_empty() {
            self.connections
                .retire_and_wait(&diff.retire_grant_ids)
                .await;
            if let Some(observer) = &self.observer {
                observer.on_grants_updated(&diff.retire_grant_ids).await;
            }
        }
        Ok(applied_revisions)
    }

    /// Parses and installs refreshed JSON grants atomically ONLY if `revoke_generation`
    /// has not changed since the refresh pass began, retiring invalidated connections.
    ///
    /// Returns `Ok(true)` if installed, or `Ok(false)` if a concurrent revocation raced.
    ///
    /// # Errors
    /// Returns [`ScbError`] if grant parsing or capability admission fails.
    pub async fn commit_refresh_if_unrevoked(
        &self,
        expected_revoke_gen: u64,
        raw_grants: &[Value],
    ) -> Result<bool, ScbError> {
        let Some(diff) = self
            .store
            .commit_refresh_if_unrevoked(expected_revoke_gen, raw_grants)?
        else {
            return Ok(false);
        };
        self.connections
            .retire_and_wait(&diff.retire_grant_ids)
            .await;
        if let Some(observer) = &self.observer {
            observer.on_grants_updated(&diff.retire_grant_ids).await;
        }
        Ok(true)
    }

    /// Immediately revokes `grant_id`, retains its tombstone, and closes any
    /// active keep-alive connections bound to that grant.
    pub async fn revoke_grant(&self, grant_id: &str) -> bool {
        let removed = self.store.revoke_grant(grant_id);
        let retired = if removed {
            let ids = [grant_id.to_owned()];
            self.connections.retire_and_wait(&ids).await;
            Vec::from(ids)
        } else {
            Vec::new()
        };
        if let Some(observer) = &self.observer {
            observer.on_grants_updated(&retired).await;
        }
        removed
    }

    /// Immediately revokes all active grants, retains tombstones, and closes any
    /// active keep-alive connections bound to those grants.
    pub async fn revoke_all_grants(&self) -> Vec<String> {
        let retired = self.store.revoke_all_grants();
        if !retired.is_empty() {
            self.connections.retire_and_wait(&retired).await;
        }
        if let Some(observer) = &self.observer {
            observer.on_grants_updated(&retired).await;
        }
        retired
    }

    /// Terminates TLS on `stream` via [`CertAuthority`] (inspecting `ClientHello` SNI)
    /// and serves HTTP/1.1 requests with SCB evaluation and credential substitution.
    ///
    /// # Errors
    /// Returns [`ScbError`] on TLS handshake or HTTP connection failure.
    pub async fn serve_intercepted_tls<S>(
        &self,
        stream: S,
        fallback_host: Option<&str>,
        connected_port: Option<u16>,
    ) -> Result<(), ScbError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let start = tokio::time::timeout(
            self.config.handshake_timeout,
            LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream),
        )
        .await
        .map_err(|_| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                "client TLS ClientHello timed out",
            )
        })?
        .map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("client TLS ClientHello failed: {err}"),
            )
        })?;

        let sni = start.client_hello().server_name().map(ToOwned::to_owned);
        if let Some(pin) = fallback_host {
            let norm_pin = normalize_host(pin);
            match sni.as_deref() {
                Some(raw_sni) => {
                    if normalize_host(raw_sni) != norm_pin {
                        return Err(ScbError::new(
                            ErrorCode::AuthorityMismatch,
                            format!("TLS SNI '{raw_sni}' does not match pinned host '{pin}'"),
                        ));
                    }
                }
                None => {
                    if norm_pin.parse::<IpAddr>().is_err() {
                        return Err(ScbError::new(
                            ErrorCode::AuthorityMismatch,
                            "missing TLS SNI for non-IP pinned host",
                        ));
                    }
                }
            }
        }

        let cert_host = sni.as_deref().or(fallback_host).ok_or_else(|| {
            ScbError::new(
                ErrorCode::AuthorityMismatch,
                "HTTPS connection missing both TLS SNI and fallback host",
            )
        })?;

        let server_cfg = self.ca.server_config_for_host_async(cert_host).await?;
        let tls_stream =
            tokio::time::timeout(self.config.handshake_timeout, start.into_stream(server_cfg))
                .await
                .map_err(|_| {
                    ScbError::new(ErrorCode::UpstreamFailed, "client TLS handshake timed out")
                })?
                .map_err(|err| {
                    ScbError::new(
                        ErrorCode::UpstreamFailed,
                        format!("client TLS handshake failed: {err}"),
                    )
                })?;

        let port = connected_port.unwrap_or(self.config.default_tls_port);
        self.serve_http_stream(
            tls_stream,
            true,
            sni,
            fallback_host.map(ToOwned::to_owned),
            Some(port),
        )
        .await
    }

    /// Serves plaintext HTTP/1.1 requests on `stream`, refusing any credential
    /// placeholder or `inject` grant targeting plaintext HTTP (`scb_plaintext_refused`).
    ///
    /// # Errors
    /// Returns [`ScbError`] on HTTP connection failure.
    pub async fn serve_plain_http<S>(
        &self,
        stream: S,
        connected_port: Option<u16>,
    ) -> Result<(), ScbError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_plain_http_pinned(stream, None, connected_port)
            .await
    }

    /// Serves plaintext HTTP/1.1 requests on `stream` with an optional pinned host.
    ///
    /// # Errors
    /// Returns [`ScbError`] on HTTP connection failure.
    pub async fn serve_plain_http_pinned<S>(
        &self,
        stream: S,
        pinned_host: Option<&str>,
        connected_port: Option<u16>,
    ) -> Result<(), ScbError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        self.serve_http_stream(
            stream,
            false,
            None,
            pinned_host.map(ToOwned::to_owned),
            connected_port,
        )
        .await
    }

    /// Reads one [`crate::HandoffHeader`] prelude from `stream` (preserving any
    /// already-buffered TLS `ClientHello` or HTTP bytes) and serves the handed-off
    /// stream through TLS interception or plaintext refusal accordingly.
    ///
    /// # Errors
    /// Returns [`ScbError`] if reading the handoff prelude or serving the stream fails.
    pub async fn serve_handoff_stream<S>(&self, stream: S) -> Result<(), ScbError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let mut buffered = tokio::io::BufReader::new(stream);
        let header = crate::handoff::read_handoff_header(&mut buffered).await?;
        if header.is_tls {
            self.serve_intercepted_tls(buffered, Some(&header.host), Some(header.port))
                .await
        } else {
            self.serve_plain_http_pinned(buffered, Some(&header.host), Some(header.port))
                .await
        }
    }

    async fn serve_http_stream<S>(
        &self,
        stream: S,
        is_tls: bool,
        sni: Option<String>,
        pinned_host: Option<String>,
        connected_port: Option<u16>,
    ) -> Result<(), ScbError>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (conn_id, mut cancel_rx, _guard) = self.connections.register();
        let service_cancel_rx = cancel_rx.clone();
        let in_flight = Arc::new(AtomicUsize::new(0));
        let activity_notify = Arc::new(Notify::new());
        let service_in_flight = in_flight.clone();
        let service_notify = activity_notify.clone();
        let proxy = self.clone();

        let service = service_fn(move |req: Request<Incoming>| {
            let proxy = proxy.clone();
            let sni = sni.clone();
            let pinned_host = pinned_host.clone();
            let req_cancel_rx = service_cancel_rx.clone();
            let req_guard = InFlightGuard::enter(service_in_flight.clone(), service_notify.clone());
            async move {
                let resp = proxy
                    .handle_http_request(
                        conn_id,
                        is_tls,
                        sni,
                        pinned_host,
                        connected_port,
                        req_cancel_rx,
                        req,
                    )
                    .await;
                Ok::<_, std::convert::Infallible>(resp.map(|body| {
                    GuardedBody {
                        inner: body,
                        _guard: req_guard,
                    }
                    .boxed()
                }))
            }
        });

        let mut builder = server_http1::Builder::new();
        builder
            .preserve_header_case(true)
            .keep_alive(true)
            .timer(TokioTimer::new())
            .header_read_timeout(self.config.header_read_timeout);
        let mut conn = std::pin::pin!(builder.serve_connection(TokioIo::new(stream), service));

        let res = tokio::select! {
            res = conn.as_mut() => res,
            _ = cancel_rx.wait_for(|cancelled| *cancelled) => {
                // Returning drops `conn` + `stream`, closing the retired keep-alive socket at once.
                return Ok(());
            }
            () = wait_for_idle(in_flight, activity_notify, self.config.idle_timeout) => {
                return Ok(());
            }
        };

        res.map_err(|err| {
            ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("proxy HTTP connection error: {err}"),
            )
        })
    }

    #[allow(clippy::too_many_arguments)]
    #[allow(clippy::too_many_lines)]
    async fn handle_http_request(
        &self,
        conn_id: u64,
        is_tls: bool,
        sni: Option<String>,
        pinned_host: Option<String>,
        explicit_port: Option<u16>,
        mut cancel_rx: watch::Receiver<bool>,
        req: Request<Incoming>,
    ) -> Response<ProxyBody> {
        let proxy_req = match extract_proxy_request(
            &self.store,
            &req,
            is_tls,
            sni,
            pinned_host,
            explicit_port,
            self.config.default_plain_port,
        ) {
            Ok(parsed) => parsed,
            Err(err) => return self.error_response(&err),
        };

        let eval = match evaluate_request(&self.store, &proxy_req) {
            Ok(outcome) => outcome,
            Err(err) => return self.error_response(&err),
        };

        let dest_host = eval.dest_host().to_owned();
        let dest_port = eval.dest_port();

        let (bound_grant_revisions, expiry_deadline) =
            match self.bind_eval_revisions(conn_id, &eval) {
                Ok(pair) => pair,
                Err(err) => return self.error_response(&err),
            };

        let upstream_stream = match self
            .run_with_cancel_and_timeout(
                &mut cancel_rx,
                expiry_deadline,
                self.dialer.dial_upstream(&dest_host, dest_port, is_tls),
                "upstream dial",
            )
            .await
        {
            Ok(Ok(io)) => io,
            Ok(Err(err)) | Err(err) => return self.error_response(&err),
        };

        let (mut parts, body) = req.into_parts();
        if let Err(err) = prepare_outbound_parts(&self.store, &mut parts, eval) {
            return self.error_response(&err);
        }

        let outbound_req = Request::from_parts(parts, body);
        let (mut sender, up_conn) = match self
            .run_with_cancel_and_timeout(
                &mut cancel_rx,
                expiry_deadline,
                hyper::client::conn::http1::Builder::new()
                    .preserve_header_case(true)
                    .handshake(TokioIo::new(upstream_stream)),
                "upstream HTTP handshake",
            )
            .await
        {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                return self.error_response(&ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("upstream HTTP handshake failed: {err}"),
                ));
            }
            Err(err) => return self.error_response(&err),
        };

        if !bound_grant_revisions.is_empty() {
            if let Err(err) = self
                .store
                .validate_bound_revisions_now(&bound_grant_revisions)
            {
                return self.error_response(&err);
            }
        }

        let mut up_cancel_rx = cancel_rx.clone();
        tokio::spawn(async move {
            let cancel_fut = async {
                loop {
                    if *up_cancel_rx.borrow() {
                        return;
                    }
                    if up_cancel_rx.changed().await.is_err() {
                        return;
                    }
                }
            };
            let expiry_fut = async {
                if let Some(deadline) = expiry_deadline {
                    tokio::time::sleep_until(deadline).await;
                } else {
                    std::future::pending::<()>().await;
                }
            };
            tokio::select! {
                _ = up_conn => {}
                () = cancel_fut => {}
                () = expiry_fut => {}
            }
        });

        match self
            .run_with_cancel_and_timeout(
                &mut cancel_rx,
                expiry_deadline,
                sender.send_request(outbound_req),
                "upstream HTTP request",
            )
            .await
        {
            Ok(Ok(resp)) => resp.map(BodyExt::boxed),
            Ok(Err(err)) => self.error_response(&ScbError::new(
                ErrorCode::UpstreamFailed,
                format!("upstream HTTP request failed: {err}"),
            )),
            Err(err) => self.error_response(&err),
        }
    }

    #[allow(clippy::type_complexity)]
    fn bind_eval_revisions(
        &self,
        conn_id: u64,
        eval: &EvalOutcome,
    ) -> Result<(Vec<(String, u64)>, Option<tokio::time::Instant>), ScbError> {
        let EvalOutcome::Forward(rewrite) = eval else {
            return Ok((Vec::new(), None));
        };
        self.connections
            .bind_grants(conn_id, &rewrite.bound_grant_ids);
        let remaining = self
            .store
            .validate_bound_revisions_now(&rewrite.bound_grant_revisions)?;
        let deadline = remaining.map(|d| tokio::time::Instant::now() + d);
        Ok((rewrite.bound_grant_revisions.clone(), deadline))
    }

    async fn run_with_cancel_and_timeout<F, T>(
        &self,
        cancel_rx: &mut watch::Receiver<bool>,
        expiry_deadline: Option<tokio::time::Instant>,
        fut: F,
        label: &'static str,
    ) -> Result<T, ScbError>
    where
        F: Future<Output = T>,
    {
        if *cancel_rx.borrow() {
            return Err(ScbError::new(
                ErrorCode::GrantRevoked,
                "connection retired due to grant revocation",
            ));
        }
        if let Some(deadline) = expiry_deadline {
            if tokio::time::Instant::now() >= deadline {
                return Err(ScbError::new(
                    ErrorCode::GrantExpired,
                    "grant expired before upstream send",
                ));
            }
            tokio::select! {
                res = fut => Ok(res),
                _ = cancel_rx.wait_for(|cancelled| *cancelled) => Err(ScbError::new(
                    ErrorCode::GrantRevoked,
                    "connection retired due to grant revocation",
                )),
                () = tokio::time::sleep_until(deadline) => Err(ScbError::new(
                    ErrorCode::GrantExpired,
                    "grant expired before upstream send",
                )),
                () = tokio::time::sleep(self.config.upstream_header_timeout) => Err(ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("{label} timed out"),
                )),
            }
        } else {
            tokio::select! {
                res = fut => Ok(res),
                _ = cancel_rx.wait_for(|cancelled| *cancelled) => Err(ScbError::new(
                    ErrorCode::GrantRevoked,
                    "connection retired due to grant revocation",
                )),
                () = tokio::time::sleep(self.config.upstream_header_timeout) => Err(ScbError::new(
                    ErrorCode::UpstreamFailed,
                    format!("{label} timed out"),
                )),
            }
        }
    }

    fn error_response(&self, err: &ScbError) -> Response<ProxyBody> {
        let mut body_obj = err.to_body();
        body_obj.message = self.store.redact_secrets(&body_obj.message);
        let payload = serde_json::to_vec(&body_obj).unwrap_or_else(|_| {
            br#"{"error":"scb_upstream_failed","message":"internal error"}"#.to_vec()
        });

        let mut resp = Response::new(
            Full::new(Bytes::from(payload))
                .map_err(|never| match never {})
                .boxed(),
        );
        *resp.status_mut() = err.code.http_status();
        let headers = resp.headers_mut();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        if let Ok(code_val) = HeaderValue::from_str(err.code.as_str()) {
            headers.insert(HeaderName::from_static("x-scb-error"), code_val);
        }
        headers.insert(http::header::CONNECTION, HeaderValue::from_static("close"));
        resp
    }
}

fn extract_proxy_request(
    store: &GrantStore,
    req: &Request<Incoming>,
    is_tls: bool,
    sni: Option<String>,
    pinned_host: Option<String>,
    explicit_port: Option<u16>,
    default_plain_port: u16,
) -> Result<ProxyRequest, ScbError> {
    let uri_scheme = req.uri().scheme_str().map(ToOwned::to_owned);
    let uri_authority = req.uri().authority().map(|a| a.as_str().to_owned());
    let raw_target = req
        .uri()
        .path_and_query()
        .map_or_else(|| req.uri().path(), http::uri::PathAndQuery::as_str)
        .to_owned();

    let mut host_headers = Vec::new();
    let mut headers = Vec::with_capacity(req.headers().len());
    for (name, val) in req.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        let Ok(val_str) = val.to_str() else {
            if name == http::header::HOST {
                return Err(ScbError::new(
                    ErrorCode::AuthorityMismatch,
                    "non-UTF-8 Host header in request",
                ));
            }
            if store.is_inspected_header(&lower) {
                return Err(ScbError::new(
                    ErrorCode::MalformedPath,
                    format!("non-ASCII bytes in inspected header '{lower}'"),
                ));
            }
            continue;
        };
        if !val_str.is_ascii() {
            if name == http::header::HOST {
                return Err(ScbError::new(
                    ErrorCode::AuthorityMismatch,
                    "non-ASCII Host header in request",
                ));
            }
            if store.is_inspected_header(&lower) {
                return Err(ScbError::new(
                    ErrorCode::MalformedPath,
                    format!("non-ASCII characters in inspected header '{lower}'"),
                ));
            }
            continue;
        }
        if name == http::header::HOST {
            host_headers.push(val_str.to_owned());
        } else {
            headers.push(RequestHeader {
                name: name.as_str().to_owned(),
                value: val_str.to_owned(),
            });
        }
    }

    let connected_port = if let Some(port) = explicit_port {
        port
    } else {
        let hdr_port = host_headers
            .first()
            .and_then(|h| split_authority(h))
            .and_then(|(_, p)| p);
        let uri_port = uri_authority
            .as_deref()
            .and_then(split_authority)
            .and_then(|(_, p)| p);
        hdr_port.or(uri_port).unwrap_or(default_plain_port)
    };

    Ok(ProxyRequest {
        is_tls,
        sni,
        pinned_host,
        uri_scheme,
        uri_authority,
        host_headers,
        connected_port,
        method: req.method().as_str().to_owned(),
        raw_target,
        headers,
    })
}

fn prepare_outbound_parts(
    store: &GrantStore,
    parts: &mut http::request::Parts,
    eval: EvalOutcome,
) -> Result<(), ScbError> {
    let nominated_hop_headers: BTreeSet<String> = parts
        .headers
        .get_all(http::header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|tok| tok.trim().to_ascii_lowercase())
        .filter(|tok| {
            !tok.is_empty()
                && !matches!(
                    tok.as_str(),
                    "host" | "content-length" | "transfer-encoding"
                )
        })
        .collect();

    if !(parts.method == http::Method::OPTIONS && parts.uri == "*") {
        let new_target = eval.target().to_owned();

        let new_uri = Uri::builder()
            .path_and_query(new_target)
            .build()
            .map_err(|err| {
                ScbError::new(
                    ErrorCode::MalformedPath,
                    format!("rewritten request target is invalid: {err}"),
                )
            })?;
        parts.uri = new_uri;
    }

    match eval {
        EvalOutcome::Passthrough(_) => {
            strip_hop_by_hop_headers(&mut parts.headers, &nominated_hop_headers, None);
        }
        EvalOutcome::Forward(rewrite) => {
            let saved_hosts: Vec<HeaderValue> = parts
                .headers
                .get_all(http::header::HOST)
                .iter()
                .cloned()
                .collect();
            let preserved_raw_headers: Vec<(HeaderName, HeaderValue)> = parts
                .headers
                .iter()
                .filter(|(name, val)| {
                    *name != http::header::HOST
                        && !store.is_inspected_header(&name.as_str().to_ascii_lowercase())
                        && !val.to_str().is_ok_and(str::is_ascii)
                })
                .map(|(name, val)| (name.clone(), val.clone()))
                .collect();
            let mut new_map = HeaderMap::with_capacity(
                rewrite.headers.len() + saved_hosts.len() + preserved_raw_headers.len(),
            );
            for h_val in saved_hosts {
                new_map.append(http::header::HOST, h_val);
            }
            for h in &rewrite.headers {
                let name = HeaderName::from_bytes(h.name.as_bytes()).map_err(|err| {
                    ScbError::new(
                        ErrorCode::MalformedPath,
                        format!("invalid header name '{}': {err}", h.name),
                    )
                })?;
                let val = HeaderValue::from_str(&h.value).map_err(|err| {
                    ScbError::new(
                        ErrorCode::MalformedPath,
                        format!("invalid rewritten header value for '{}': {err}", h.name),
                    )
                })?;
                new_map.append(name, val);
            }
            for (name, val) in preserved_raw_headers {
                new_map.append(name, val);
            }
            strip_hop_by_hop_headers(&mut new_map, &nominated_hop_headers, Some(store));
            parts.headers = new_map;
        }
    }

    Ok(())
}

fn strip_hop_by_hop_headers(
    headers: &mut HeaderMap,
    nominated: &BTreeSet<String>,
    protect_store: Option<&GrantStore>,
) {
    const STATIC_HOP_BY_HOP: &[&str] = &[
        "connection",
        "proxy-connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "upgrade",
    ];
    let keys: Vec<HeaderName> = headers.keys().cloned().collect();
    for key in keys {
        let lower = key.as_str().to_ascii_lowercase();
        let is_static = STATIC_HOP_BY_HOP.contains(&lower.as_str());
        let is_nominated = nominated.contains(&lower)
            && !protect_store.is_some_and(|s| s.is_inspected_header(&lower));
        if is_static || is_nominated {
            headers.remove(&key);
        }
    }
}

struct InFlightGuard {
    counter: Arc<AtomicUsize>,
    notify: Arc<Notify>,
}

impl InFlightGuard {
    fn enter(counter: Arc<AtomicUsize>, notify: Arc<Notify>) -> Self {
        counter.fetch_add(1, Ordering::AcqRel);
        notify.notify_one();
        Self { counter, notify }
    }
}

impl Drop for InFlightGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
        self.notify.notify_one();
    }
}

struct GuardedBody {
    inner: ProxyBody,
    _guard: InFlightGuard,
}

impl hyper::body::Body for GuardedBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

async fn wait_for_idle(in_flight: Arc<AtomicUsize>, notify: Arc<Notify>, idle_timeout: Duration) {
    loop {
        let notified = notify.notified();
        if in_flight.load(Ordering::Acquire) > 0 {
            notified.await;
            continue;
        }
        tokio::select! {
            () = tokio::time::sleep(idle_timeout) => {
                if in_flight.load(Ordering::Acquire) == 0 {
                    return;
                }
            }
            () = notified => {}
        }
    }
}

/// Helper to create an empty body if needed by proxy callers.
#[must_use]
pub fn empty_body() -> ProxyBody {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::UpstreamRewrite;

    #[test]
    fn prepare_outbound_parts_preserves_uninspected_non_ascii_headers() {
        let store = GrantStore::new();
        let req = Request::builder()
            .method("GET")
            .uri("/v1/items")
            .header(http::header::HOST, "api.example.test")
            .header("x-raw-latin1", HeaderValue::from_bytes(b"caf\xe9").unwrap())
            .header(http::header::AUTHORIZATION, "Bearer placeholder")
            .body(())
            .unwrap();
        let (mut parts, ()) = req.into_parts();

        let eval = EvalOutcome::Forward(UpstreamRewrite {
            host: "api.example.test".to_owned(),
            port: 443,
            target: "/v1/items".to_owned(),
            headers: vec![RequestHeader {
                name: "authorization".to_owned(),
                value: "Bearer real-secret".to_owned(),
            }],
            bound_grant_ids: vec!["gr-1".to_owned()],
            bound_grant_revisions: vec![("gr-1".to_owned(), 1)],
        });

        prepare_outbound_parts(&store, &mut parts, eval).unwrap();
        assert_eq!(
            parts.headers.get("x-raw-latin1").map(HeaderValue::as_bytes),
            Some(&b"caf\xe9"[..])
        );
        assert_eq!(
            parts.headers.get(http::header::AUTHORIZATION),
            Some(&HeaderValue::from_static("Bearer real-secret"))
        );
    }

    #[tokio::test]
    async fn guarded_body_holds_in_flight_until_stream_finishes() {
        let in_flight = Arc::new(AtomicUsize::new(0));
        let notify = Arc::new(Notify::new());
        let guard = InFlightGuard::enter(in_flight.clone(), notify.clone());
        assert_eq!(in_flight.load(Ordering::Acquire), 1);

        let body = GuardedBody {
            inner: Full::new(Bytes::from_static(b"chunk"))
                .map_err(|never| match never {})
                .boxed(),
            _guard: guard,
        }
        .boxed();

        // While the response body is still open, wait_for_idle must not fire.
        let idle = tokio::time::timeout(
            Duration::from_millis(40),
            wait_for_idle(in_flight.clone(), notify.clone(), Duration::from_millis(10)),
        )
        .await;
        assert!(idle.is_err(), "idle timer fired while response body open");

        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(&collected[..], b"chunk");
        assert_eq!(in_flight.load(Ordering::Acquire), 0);

        tokio::time::timeout(
            Duration::from_millis(200),
            wait_for_idle(in_flight, notify, Duration::from_millis(10)),
        )
        .await
        .expect("idle timer should fire once response body is drained and dropped");
    }

    struct DelayedDialer {
        delay: Duration,
        dial_started: Arc<std::sync::atomic::AtomicBool>,
        dial_completed: Arc<std::sync::atomic::AtomicBool>,
    }

    impl UpstreamDialer for DelayedDialer {
        fn dial_upstream<'a>(
            &'a self,
            _host: &'a str,
            _port: u16,
            _is_tls: bool,
        ) -> Pin<Box<dyn Future<Output = Result<BoxedAsyncStream, ScbError>> + Send + 'a>> {
            let delay = self.delay;
            let started = self.dial_started.clone();
            let completed = self.dial_completed.clone();
            Box::pin(async move {
                started.store(true, Ordering::SeqCst);
                tokio::time::sleep(delay).await;
                completed.store(true, Ordering::SeqCst);
                let (client, _server) = tokio::io::duplex(4096);
                Ok(Box::new(client) as BoxedAsyncStream)
            })
        }
    }

    #[tokio::test]
    async fn delayed_dial_expiry_aborts_before_sending_secret_upstream() {
        use std::sync::atomic::AtomicBool;

        use serde_json::json;
        use time::format_description::well_known::Rfc3339;
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let dial_started = Arc::new(AtomicBool::new(false));
        let dial_completed = Arc::new(AtomicBool::new(false));
        let dialer = Arc::new(DelayedDialer {
            delay: Duration::from_millis(500),
            dial_started: dial_started.clone(),
            dial_completed: dial_completed.clone(),
        });
        let ca = Arc::new(CertAuthority::generate().unwrap());
        let store = GrantStore::new();
        let proxy = ScbProxy::new(store.clone(), ca.clone(), dialer);
        let proxy_for_grants = proxy.clone();

        let (client_raw, proxy_raw) = tokio::io::duplex(16 * 1024);
        let proxy_task = tokio::spawn(async move {
            let _ = proxy
                .serve_intercepted_tls(proxy_raw, Some("api.example.test"), Some(443))
                .await;
        });

        let roots = ca.root_cert_store().unwrap();
        #[allow(deprecated)]
        let tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let mut tls = connector
            .connect(
                ServerName::try_from("api.example.test".to_owned()).unwrap(),
                client_raw,
            )
            .await
            .unwrap();

        // Install the short-lived grant *after* CA generation and TLS handshake so slow CI
        // runners cannot expire the grant before `dial_upstream` is entered.
        let ph = "scb_ph_v1_delayeddialexpiry1234567";
        let expires_at = (time::OffsetDateTime::now_utc() + time::Duration::milliseconds(200))
            .format(&Rfc3339)
            .unwrap();
        proxy_for_grants
            .set_grants_json(&[json!({
                "spec_version": "0.1",
                "grant_id": "gr-exp-dial",
                "expires_at": expires_at,
                "mode": "placeholder",
                "profile": {
                    "spec_version": "0.1",
                    "id": "exp-dial",
                    "credentials": [{
                        "id": "tok",
                        "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                    }],
                    "endpoints": [{ "host": "api.example.test", "port": 443 }]
                },
                "bindings": {
                    "tok": {
                        "placeholder": ph,
                        "secret": { "kind": "inline", "value": "must-not-be-sent" }
                    }
                }
            })])
            .await
            .unwrap();

        let req = format!(
            "GET /v1/data HTTP/1.1\r\nHost: api.example.test\r\nAuthorization: Bearer {ph}\r\n\r\n"
        );
        tls.write_all(req.as_bytes()).await.unwrap();
        tls.flush().await.unwrap();

        let mut resp_buf = vec![0u8; 4096];
        let n = tokio::time::timeout(Duration::from_secs(2), tls.read(&mut resp_buf))
            .await
            .expect("proxy must respond promptly when grant expires during dial")
            .unwrap();
        let resp = String::from_utf8_lossy(&resp_buf[..n]);
        assert!(resp.starts_with("HTTP/1.1 403"), "got: {resp}");
        assert!(resp.contains("scb_grant_expired"), "got: {resp}");
        assert!(!resp.contains("must-not-be-sent"));
        assert!(
            dial_started.load(Ordering::SeqCst),
            "delayed dial should have been entered before grant expiry"
        );
        assert!(
            !dial_completed.load(Ordering::SeqCst),
            "delayed dial should have been cancelled on expiry"
        );
        proxy_task.abort();
    }
}
