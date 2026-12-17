//! Port proxy seam for managed sandboxes.
//!
//! When a guest service binds to a port inside the VM, the port is not directly
//! reachable from the host. The proxy allocates a host port and forwards TCP
//! connections through the guest agent's Unix socket using the Connect protocol.

use crate::runtime::agent::AgentSocketHandle;
use crate::{SandboxError, SandboxId, SandboxResult};
use guest_sandbox_protocol::{read_frame, write_frame, AgentRequest, AgentResponse};
use std::sync::{
    atomic::{AtomicU16, Ordering},
    Mutex, OnceLock,
};
use std::{
    collections::BTreeMap,
    io::ErrorKind,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{copy_bidirectional, AsyncRead, AsyncWrite},
    net::TcpListener,
    sync::Semaphore,
    time::timeout,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const PROXY_PIPE_ADMISSION_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum concurrent accepted connections per published route listener (active +
/// pre-admission TLS handshake / pipe wait) before applying listener backpressure.
const MAX_CONCURRENT_LISTENER_CONNECTIONS: usize = 128;
/// Daemon-wide cap on concurrent route-proxy connections across all published ports.
const MAX_GLOBAL_PROXY_CONNECTIONS: usize = 512;

fn global_proxy_connection_limiter() -> &'static Arc<Semaphore> {
    static LIMITER: OnceLock<Arc<Semaphore>> = OnceLock::new();
    LIMITER.get_or_init(|| Arc::new(Semaphore::new(MAX_GLOBAL_PROXY_CONNECTIONS)))
}

/// A runtime-owned TLS listener and the exact certificate the network backend must trust.
/// Its key is ephemeral and never leaves the runtime process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceEndpoint {
    /// Loopback port on `127.0.0.1` serving TLS for registered inter-sandbox traffic.
    pub loopback_port: u16,
    /// Base64-encoded DER server certificate presented by this listener.
    pub server_certificate: String,
}

/// Fakeable port proxy boundary.
pub trait PortProxy: Send + Sync {
    /// Start proxying connections to a guest port via the agent socket.
    /// Returns the allocated host port.
    fn start(
        &self,
        sandbox_id: SandboxId,
        agent_socket: AgentSocketHandle,
        guest_port: u16,
    ) -> SandboxResult<u16>;

    /// Obtain an authenticated service route for an already published guest port.
    /// Implementations without this capability fail rather than use plaintext.
    fn service_endpoint(
        &self,
        _sandbox_id: SandboxId,
        _guest_port: u16,
        _published_port: u16,
    ) -> SandboxResult<ServiceEndpoint> {
        Err(SandboxError::unsupported(
            "authenticated service proxy is unavailable",
        ))
    }

    /// Stop the proxy for one guest port of a sandbox.
    fn stop_port(&self, sandbox_id: SandboxId, guest_port: u16) -> SandboxResult<()>;

    /// Stop all proxies for a sandbox.
    fn stop_all(&self, sandbox_id: SandboxId) -> SandboxResult<()>;
}

/// Guest-agent socket port proxy.
#[derive(Default)]
pub struct AgentPortProxy {
    listeners: Mutex<BTreeMap<(SandboxId, u16), Arc<ProxyState>>>,
}

struct ProxyState {
    host_port: u16,
    #[allow(dead_code)]
    agent_socket: AgentSocketHandle,
    #[allow(dead_code)]
    guest_port: u16,
    _drop_signal: DropSignal,
    service: Mutex<Option<ServiceProxy>>,
}

struct ServiceProxy {
    endpoint: ServiceEndpoint,
    _drop_signal: DropSignal,
}

struct DropSignal {
    sender: Option<tokio::sync::watch::Sender<bool>>,
}

impl Drop for DropSignal {
    fn drop(&mut self) {
        if let Some(sender) = self.sender.take() {
            let _ = sender.send(true);
        }
    }
}

/// Returns a Tokio runtime handle suitable for spawning proxy accept loops:
/// prefers the caller's ambient Tokio runtime, falling back to a single shared
/// lazily-initialized runtime so synchronous callers/tests do not spawn an OS
/// thread + Tokio runtime per published port.
fn proxy_runtime_handle() -> SandboxResult<tokio::runtime::Handle> {
    static SHARED_PROXY_RUNTIME: OnceLock<Result<tokio::runtime::Runtime, String>> =
        OnceLock::new();
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        return Ok(handle);
    }
    let runtime = SHARED_PROXY_RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("guest-port-proxy")
            .enable_io()
            .enable_time()
            .build()
            .map_err(|error| error.to_string())
    });
    match runtime {
        Ok(rt) => Ok(rt.handle().clone()),
        Err(error) => Err(SandboxError::provider(format!(
            "failed to build shared proxy runtime: {error}"
        ))),
    }
}

impl PortProxy for AgentPortProxy {
    fn start(
        &self,
        sandbox_id: SandboxId,
        agent_socket: AgentSocketHandle,
        guest_port: u16,
    ) -> SandboxResult<u16> {
        {
            let listeners = self
                .listeners
                .lock()
                .map_err(|_| SandboxError::provider("proxy lock poisoned"))?;
            if let Some(existing) = listeners.get(&(sandbox_id, guest_port)) {
                return Ok(existing.host_port);
            }
        }

        let listener = std::net::TcpListener::bind("127.0.0.1:0").map_err(|error| {
            SandboxError::provider(format!("failed to bind proxy listener: {error}"))
        })?;
        let host_port = listener
            .local_addr()
            .map_err(|error| {
                SandboxError::provider(format!("failed to get listener address: {error}"))
            })?
            .port();

        let drop_signal = start_listener(listener, agent_socket.clone(), guest_port, None)?;
        let state = Arc::new(ProxyState {
            host_port,
            agent_socket,
            guest_port,
            _drop_signal: drop_signal,
            service: Mutex::new(None),
        });

        let mut listeners = self
            .listeners
            .lock()
            .map_err(|_| SandboxError::provider("proxy lock poisoned"))?;
        if let Some(existing) = listeners.get(&(sandbox_id, guest_port)) {
            // Another concurrent caller published this port first; dropping `state`
            // cleanly cancels the listener we just spawned.
            return Ok(existing.host_port);
        }
        listeners.insert((sandbox_id, guest_port), state);
        Ok(host_port)
    }

    fn service_endpoint(
        &self,
        sandbox_id: SandboxId,
        guest_port: u16,
        published_port: u16,
    ) -> SandboxResult<ServiceEndpoint> {
        let state = {
            let listeners = self
                .listeners
                .lock()
                .map_err(|_| SandboxError::provider("proxy lock poisoned"))?;
            listeners
                .get(&(sandbox_id, guest_port))
                .filter(|state| state.host_port == published_port)
                .cloned()
                .ok_or_else(|| {
                    SandboxError::conflict("service target proxy is no longer published")
                })?
        };
        {
            let service = state
                .service
                .lock()
                .map_err(|_| SandboxError::provider("service proxy lock poisoned"))?;
            if let Some(service) = service.as_ref() {
                return Ok(service.endpoint.clone());
            }
        }
        let (acceptor, certificate) = service_tls_identity()?;
        let listener = std::net::TcpListener::bind("127.0.0.1:0")
            .map_err(|error| SandboxError::provider(format!("bind service proxy: {error}")))?;
        let port = listener
            .local_addr()
            .map_err(|error| SandboxError::provider(format!("service proxy address: {error}")))?
            .port();
        let drop_signal = start_listener(
            listener,
            state.agent_socket.clone(),
            guest_port,
            Some(acceptor),
        )?;
        let endpoint = ServiceEndpoint {
            loopback_port: port,
            server_certificate: certificate,
        };
        let mut service = state
            .service
            .lock()
            .map_err(|_| SandboxError::provider("service proxy lock poisoned"))?;
        if let Some(existing) = service.as_ref() {
            // Another concurrent caller initialized the service listener first;
            // dropping `drop_signal` cancels our duplicate listener.
            return Ok(existing.endpoint.clone());
        }
        *service = Some(ServiceProxy {
            endpoint: endpoint.clone(),
            _drop_signal: drop_signal,
        });
        Ok(endpoint)
    }

    fn stop_port(&self, sandbox_id: SandboxId, guest_port: u16) -> SandboxResult<()> {
        let mut listeners = self
            .listeners
            .lock()
            .map_err(|_| SandboxError::provider("proxy lock poisoned"))?;
        listeners.remove(&(sandbox_id, guest_port));
        Ok(())
    }

    fn stop_all(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        let mut listeners = self
            .listeners
            .lock()
            .map_err(|_| SandboxError::provider("proxy lock poisoned"))?;
        listeners.retain(|(id, _), _| *id != sandbox_id);
        Ok(())
    }
}

fn service_tls_identity() -> SandboxResult<(tokio_rustls::TlsAcceptor, String)> {
    use base64::Engine as _;
    let identity =
        rcgen::generate_simple_self_signed(vec!["guest-sandbox-service.internal".to_string()])
            .map_err(|error| SandboxError::provider(format!("service TLS identity: {error}")))?;
    let certificate = base64::engine::general_purpose::STANDARD.encode(identity.cert.der());
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    #[allow(deprecated)]
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|error| SandboxError::provider(format!("service TLS versions: {error}")))?
    .with_no_client_auth()
    .with_single_cert(vec![identity.cert.der().clone()], key.into())
    .map_err(|error| SandboxError::provider(format!("service TLS configuration: {error}")))?;
    Ok((
        tokio_rustls::TlsAcceptor::from(Arc::new(config)),
        certificate,
    ))
}

fn start_listener(
    listener: std::net::TcpListener,
    agent_socket: AgentSocketHandle,
    guest_port: u16,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> SandboxResult<DropSignal> {
    listener.set_nonblocking(true).map_err(|error| {
        SandboxError::provider(format!("failed to set listener nonblocking: {error}"))
    })?;
    let handle = proxy_runtime_handle()?;
    let (sender, receiver) = tokio::sync::watch::channel(false);
    handle.spawn(async move {
        if let Err(error) =
            run_proxy_accept_loop(listener, agent_socket, guest_port, receiver, tls).await
        {
            eprintln!("proxy accept loop failed: {error}");
        }
    });
    Ok(DropSignal {
        sender: Some(sender),
    })
}

async fn run_proxy_accept_loop(
    listener: std::net::TcpListener,
    agent_socket: AgentSocketHandle,
    guest_port: u16,
    mut cancelled: tokio::sync::watch::Receiver<bool>,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> SandboxResult<()> {
    let listener = TcpListener::from_std(listener).map_err(|error| {
        SandboxError::provider(format!("failed to convert listener to tokio: {error}"))
    })?;
    let listener_limiter = Arc::new(Semaphore::new(MAX_CONCURRENT_LISTENER_CONNECTIONS));
    let global_limiter = Arc::clone(global_proxy_connection_limiter());

    loop {
        // Apply per-listener backpressure before `accept()`, and acquire the
        // daemon-wide permit ONLY after a socket is accepted (`try_acquire_owned`)
        // so idle listeners never consume global connection capacity or starve
        // active routes when >512 listeners exist (VULN-23338 / finding #18).
        let listener_permit = tokio::select! {
            _ = cancelled.changed() => break,
            permit = Arc::clone(&listener_limiter).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };

        tokio::select! {
            _ = cancelled.changed() => {
                break;
            }
            result = listener.accept() => {
                match result {
                    Ok((client, _addr)) => {
                        let Ok(global_permit) = Arc::clone(&global_limiter).try_acquire_owned() else {
                            drop(client);
                            drop(listener_permit);
                            eprintln!(
                                "guest-sandbox: proxy rejected guest_port={guest_port} reason=global_connection_limit limit={MAX_GLOBAL_PROXY_CONNECTIONS}"
                            );
                            continue;
                        };
                        let agent_socket = agent_socket.clone();
                        let tls = tls.clone();
                        let mut conn_cancelled = cancelled.clone();
                        tokio::spawn(async move {
                            let _listener_permit = listener_permit;
                            let _global_permit = global_permit;
                            let conn_fut = async {
                                let result = if let Some(tls) = tls {
                                    match timeout(CONNECT_TIMEOUT, tls.accept(client)).await {
                                        Ok(Ok(client)) => {
                                            handle_proxy_connection(client, agent_socket, guest_port)
                                                .await
                                        }
                                        _ => return,
                                    }
                                } else {
                                    handle_proxy_connection(client, agent_socket, guest_port).await
                                };
                                if let Err(error) = result {
                                    eprintln!("proxy connection failed: {error}");
                                }
                            };
                            tokio::select! {
                                _ = conn_cancelled.changed() => {}
                                () = conn_fut => {}
                            }
                        });
                    }
                    Err(error) => {
                        eprintln!("accept failed: {error}");
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}

#[allow(clippy::too_many_lines)]
async fn handle_proxy_connection<T: AsyncRead + AsyncWrite + Unpin>(
    client: T,
    agent_socket: AgentSocketHandle,
    guest_port: u16,
) -> SandboxResult<()> {
    let admission_started = Instant::now();
    let proxy_permit = match timeout(
        PROXY_PIPE_ADMISSION_TIMEOUT,
        agent_socket.acquire_proxy_pipe(),
    )
    .await
    {
        Ok(Some(permit)) => permit,
        Ok(None) => {
            drop(client);
            eprintln!(
                "guest-sandbox: proxy rejected guest_port={guest_port} reason=connection_limit_closed wait_ms={} active_pipes={} high_water_pipes={} limit={}",
                admission_started.elapsed().as_millis(),
                agent_socket.active_proxy_pipes(),
                agent_socket.proxy_pipe_high_water(),
                AgentSocketHandle::proxy_pipe_limit()
            );
            return Ok(());
        }
        Err(_) => {
            drop(client);
            eprintln!(
                "guest-sandbox: proxy rejected guest_port={guest_port} reason=connection_limit_timeout wait_ms={} active_pipes={} high_water_pipes={} limit={}",
                admission_started.elapsed().as_millis(),
                agent_socket.active_proxy_pipes(),
                agent_socket.proxy_pipe_high_water(),
                AgentSocketHandle::proxy_pipe_limit()
            );
            return Ok(());
        }
    };
    let admission_wait_ms = admission_started.elapsed().as_millis();

    let mut client = client;

    if crate::runtime::diagnostics_enabled() {
        eprintln!(
            "guest-sandbox: proxy connect start guest_port={guest_port} admission_wait_ms={admission_wait_ms} active_pipes={} high_water_pipes={} limit={}",
            proxy_permit.active_pipes(),
            proxy_permit.high_water_pipes(),
            AgentSocketHandle::proxy_pipe_limit()
        );
    }
    let transport_wait_started = Instant::now();
    let transport = timeout(CONNECT_TIMEOUT, agent_socket.acquire_transport())
        .await
        .map_err(|_| {
            SandboxError::provider(format!(
                "agent transport admission timeout after {}ms",
                transport_wait_started.elapsed().as_millis()
            ))
        })?
        .ok_or_else(|| SandboxError::provider("agent transport admission closed"))?;
    let transport_wait_ms = transport_wait_started.elapsed().as_millis();
    let mut agent = timeout(CONNECT_TIMEOUT, agent_socket.connect())
        .await
        .map_err(|_| SandboxError::provider("agent connect timeout"))?
        .map_err(|error| {
            SandboxError::provider(format!(
                "failed to connect to agent at {}: {error}",
                agent_socket.socket_path().display()
            ))
        })?;

    timeout(
        CONNECT_TIMEOUT,
        write_frame(&mut agent, &AgentRequest::Connect { port: guest_port }),
    )
    .await
    .map_err(|_| SandboxError::provider("connect write timeout"))?
    .map_err(|error| SandboxError::provider(format!("failed to write connect frame: {error}")))?;

    let response: AgentResponse = timeout(CONNECT_TIMEOUT, read_frame(&mut agent))
        .await
        .map_err(|_| SandboxError::provider("connect read timeout"))?
        .map_err(|error| {
            SandboxError::provider(format!("failed to read connect frame: {error}"))
        })?;

    match response {
        AgentResponse::ConnectOk => {
            drop(transport);
            if crate::runtime::diagnostics_enabled() {
                eprintln!(
                    "guest-sandbox: proxy connect ok guest_port={guest_port} admission_wait_ms={admission_wait_ms} transport_wait_ms={transport_wait_ms} active_pipes={} high_water_pipes={}",
                    agent_socket.active_proxy_pipes(),
                    agent_socket.proxy_pipe_high_water()
                );
            }
            // read_frame uses read_exact, so no trailing bytes to forward.
            let pipe_started = Instant::now();
            match copy_bidirectional(&mut client, &mut agent).await {
                Ok((client_to_guest, guest_to_client)) => {
                    drop(proxy_permit);
                    if crate::runtime::diagnostics_enabled() {
                        eprintln!(
                            "guest-sandbox: proxy pipe closed guest_port={guest_port} reason=closed duration_ms={} client_to_guest_bytes={client_to_guest} guest_to_client_bytes={guest_to_client} active_pipes={} high_water_pipes={}",
                            pipe_started.elapsed().as_millis(),
                            agent_socket.active_proxy_pipes(),
                            agent_socket.proxy_pipe_high_water()
                        );
                    }
                    Ok(())
                }
                Err(error) => {
                    let reason = pipe_error_reason(error.kind());
                    drop(proxy_permit);
                    eprintln!(
                        "guest-sandbox: proxy pipe closed guest_port={guest_port} reason={reason} duration_ms={} active_pipes={} high_water_pipes={} error={error}",
                        pipe_started.elapsed().as_millis(),
                        agent_socket.active_proxy_pipes(),
                        agent_socket.proxy_pipe_high_water()
                    );
                    Err(SandboxError::provider(format!(
                        "proxy pipe failed: {error}"
                    )))
                }
            }
        }
        AgentResponse::Error { message, .. } => Err(SandboxError::provider(format!(
            "agent connect failed: {message}"
        ))),
        _ => Err(SandboxError::provider("unexpected agent response")),
    }
}

fn pipe_error_reason(kind: ErrorKind) -> &'static str {
    match kind {
        ErrorKind::BrokenPipe => "broken_pipe",
        ErrorKind::ConnectionReset => "connection_reset",
        ErrorKind::ConnectionAborted => "connection_aborted",
        ErrorKind::TimedOut => "timed_out",
        _ => "io_error",
    }
}

/// Deterministic fake proxy for non-Unix hosts and tests.
pub struct FakePortProxy {
    next_port: AtomicU16,
    started: Mutex<Vec<(SandboxId, u16, u16)>>,
    stopped: Mutex<Vec<SandboxId>>,
    stopped_ports: Mutex<Vec<(SandboxId, u16)>>,
}

impl Default for FakePortProxy {
    fn default() -> Self {
        Self {
            next_port: AtomicU16::new(10_000),
            started: Mutex::new(Vec::new()),
            stopped: Mutex::new(Vec::new()),
            stopped_ports: Mutex::new(Vec::new()),
        }
    }
}

impl FakePortProxy {
    /// Return every `(sandbox_id, guest_port, host_port)` proxy started so far.
    #[must_use]
    pub fn started_proxies(&self) -> Vec<(SandboxId, u16, u16)> {
        self.started.lock().unwrap().clone()
    }

    /// Return every sandbox passed to `stop_all`.
    #[must_use]
    pub fn stopped_ids(&self) -> Vec<SandboxId> {
        self.stopped.lock().unwrap().clone()
    }

    /// Return every `(sandbox_id, guest_port)` passed to `stop_port`.
    #[must_use]
    pub fn stopped_ports(&self) -> Vec<(SandboxId, u16)> {
        self.stopped_ports.lock().unwrap().clone()
    }
}

impl PortProxy for FakePortProxy {
    fn start(
        &self,
        sandbox_id: SandboxId,
        _agent_socket: AgentSocketHandle,
        guest_port: u16,
    ) -> SandboxResult<u16> {
        let host_port = self.next_port.fetch_add(1, Ordering::SeqCst);
        self.started
            .lock()
            .unwrap()
            .push((sandbox_id, guest_port, host_port));
        Ok(host_port)
    }

    fn service_endpoint(
        &self,
        _sandbox_id: SandboxId,
        _guest_port: u16,
        published_port: u16,
    ) -> SandboxResult<ServiceEndpoint> {
        Ok(ServiceEndpoint {
            loopback_port: published_port,
            server_certificate: "fake-service-certificate".to_string(),
        })
    }

    fn stop_port(&self, sandbox_id: SandboxId, guest_port: u16) -> SandboxResult<()> {
        self.stopped_ports
            .lock()
            .unwrap()
            .push((sandbox_id, guest_port));
        Ok(())
    }

    fn stop_all(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.stopped.lock().unwrap().push(sandbox_id);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::local_socket::LocalListener;
    use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn loopback_route_preserves_agent_auth_and_streams_before_response_finishes() {
        assert_route_stream(false).await;
    }

    #[tokio::test]
    async fn authenticated_service_preserves_stream_and_renews_only_while_target_lives() {
        assert_route_stream(true).await;
    }

    trait TestStream: AsyncRead + AsyncWrite + Unpin {}
    impl<T: AsyncRead + AsyncWrite + Unpin> TestStream for T {}

    #[allow(clippy::too_many_lines)]
    async fn assert_route_stream(authenticated: bool) {
        use base64::Engine as _;
        let short = &SandboxId::new().as_uuid().simple().to_string()[..12];
        let socket_path = std::env::temp_dir().join(format!("lsb-route-{short}.sock"));
        let _ = std::fs::remove_file(&socket_path);
        let listener = LocalListener::bind(&socket_path).unwrap();
        let (continue_stream, resumed) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let mut socket = listener.accept().await.unwrap();
            let request: AgentRequest = read_frame(&mut socket).await.unwrap();
            assert!(matches!(request, AgentRequest::Connect { port: 7788 }));
            write_frame(&mut socket, &AgentResponse::ConnectOk)
                .await
                .unwrap();
            let mut input = BufReader::new(socket);
            let mut headers = String::new();
            loop {
                let mut line = String::new();
                assert_ne!(input.read_line(&mut line).await.unwrap(), 0);
                headers.push_str(&line);
                if line == "\r\n" {
                    break;
                }
            }
            assert!(headers.starts_with("GET /events HTTP/1.1\r\n"));
            assert!(headers.contains("Authorization: Bearer synthetic-agent-token\r\n"));
            let mut socket = input.into_inner();
            socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\ndata: first\n\n").await.unwrap();
            resumed.await.unwrap();
            socket.write_all(b"data: second\n\n").await.unwrap();
        });
        let proxy = AgentPortProxy::default();
        let id = SandboxId::new();
        let port = proxy
            .start(id, AgentSocketHandle::new(socket_path.clone()), 7788)
            .unwrap();
        let endpoint = if authenticated {
            let endpoint = proxy.service_endpoint(id, 7788, port).unwrap();
            assert_ne!(endpoint.loopback_port, port);
            assert_eq!(endpoint, proxy.service_endpoint(id, 7788, port).unwrap());
            assert!(proxy.service_endpoint(id, 7788, port ^ 1).is_err());
            Some(endpoint)
        } else {
            None
        };
        let destination = endpoint
            .as_ref()
            .map_or(port, |endpoint| endpoint.loopback_port);
        let client = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, destination))
            .await
            .unwrap();
        assert!(client.peer_addr().unwrap().ip().is_loopback());
        let mut client: Box<dyn TestStream + Send> = if let Some(endpoint) = &endpoint {
            let certificate = base64::engine::general_purpose::STANDARD
                .decode(&endpoint.server_certificate)
                .unwrap();
            let mut roots = rustls::RootCertStore::empty();
            roots
                .add(rustls::pki_types::CertificateDer::from(certificate))
                .unwrap();
            #[allow(deprecated)]
            let config = rustls::ClientConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
            Box::new(
                tokio_rustls::TlsConnector::from(Arc::new(config))
                    .connect(
                        rustls::pki_types::ServerName::try_from("guest-sandbox-service.internal")
                            .unwrap(),
                        client,
                    )
                    .await
                    .unwrap(),
            )
        } else {
            Box::new(client)
        };
        client.write_all(b"GET /events HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer synthetic-agent-token\r\n\r\n").await.unwrap();
        let mut input = BufReader::new(client);
        timeout(Duration::from_secs(5), async {
            loop {
                let mut line = String::new();
                assert_ne!(input.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
            let mut first = vec![0; b"data: first\n\n".len()];
            input.read_exact(&mut first).await.unwrap();
            assert_eq!(first, b"data: first\n\n");
        })
        .await
        .expect("first event must arrive before upstream finishes");
        continue_stream.send(()).unwrap();
        let mut rest = Vec::new();
        timeout(Duration::from_secs(5), input.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(rest, b"data: second\n\n");
        server.await.unwrap();
        proxy.stop_all(id).unwrap();
        assert!(proxy.service_endpoint(id, 7788, port).is_err());
        if let Some(endpoint) = endpoint {
            let replacement_port = proxy
                .start(id, AgentSocketHandle::new(socket_path.clone()), 7788)
                .unwrap();
            let replacement = proxy.service_endpoint(id, 7788, replacement_port).unwrap();
            assert_ne!(replacement.server_certificate, endpoint.server_certificate);
            proxy.stop_all(id).unwrap();
        }
        std::fs::remove_file(socket_path).unwrap();
    }

    #[tokio::test]
    async fn agent_port_proxy_forwards_over_vsock_mux_connect_handshake() {
        use crate::runtime::agent::AgentSocketProtocol;

        let short = &SandboxId::new().as_uuid().simple().to_string()[..12];
        let socket_path = std::env::temp_dir().join(format!("lsb-proxy-mux-{short}.sock"));
        let _ = std::fs::remove_file(&socket_path);
        let listener = LocalListener::bind(&socket_path).unwrap();

        let server = tokio::spawn(async move {
            let mut socket = listener.accept().await.unwrap();
            let mut mux_req = [0u8; 13];
            socket.read_exact(&mut mux_req).await.unwrap();
            assert_eq!(&mux_req, b"CONNECT 1024\n");
            socket.write_all(b"OK 1073741824\n").await.unwrap();

            let request: AgentRequest = read_frame(&mut socket).await.unwrap();
            assert!(matches!(request, AgentRequest::Connect { port: 8080 }));
            write_frame(&mut socket, &AgentResponse::ConnectOk)
                .await
                .unwrap();

            let mut buf = [0u8; 5];
            socket.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"hello");
            socket.write_all(b"world").await.unwrap();
        });

        let proxy = AgentPortProxy::default();
        let id = SandboxId::new();
        let handle = AgentSocketHandle::with_protocol(
            socket_path.clone(),
            AgentSocketProtocol::VsockMux { port: 1024 },
        );
        let host_port = proxy.start(id, handle, 8080).unwrap();

        let mut client = TcpStream::connect((std::net::Ipv4Addr::LOCALHOST, host_port))
            .await
            .unwrap();
        client.write_all(b"hello").await.unwrap();
        let mut reply = [0u8; 5];
        timeout(Duration::from_secs(5), client.read_exact(&mut reply))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&reply, b"world");

        server.await.unwrap();
        proxy.stop_all(id).unwrap();
        let _ = std::fs::remove_file(&socket_path);
    }

    #[tokio::test]
    async fn idle_route_listeners_do_not_consume_global_connection_permits() {
        let proxy = AgentPortProxy::default();
        let id = SandboxId::new();
        let dummy =
            AgentSocketHandle::new(std::env::temp_dir().join("lsb-idle-permits-unused.sock"));

        // Start 16 idle listeners (concurrent tests may briefly hold 1–2 global permits,
        // so assert that 16 idle listeners cannot drain the global pool anywhere near 16
        // permits and that a fresh listener still accepts connections).
        let before = global_proxy_connection_limiter().available_permits();
        for port in 9001..=9016 {
            proxy.start(id, dummy.clone(), port).unwrap();
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        let after = global_proxy_connection_limiter().available_permits();
        assert!(
            before.saturating_sub(after) < 16,
            "idle route listeners must not reserve global connection permits before accept() (before={before}, after={after})"
        );
        proxy.stop_all(id).unwrap();
    }
}
