//! Port proxy seam for managed sandboxes.
//!
//! When a guest service binds to a port inside the VM, the port is not directly
//! reachable from the host. The proxy allocates a host port and forwards TCP
//! connections through the guest agent's Unix socket using the Connect protocol.

use crate::runtime::agent::AgentSocketHandle;
use crate::{SandboxError, SandboxId, SandboxResult};
#[cfg(unix)]
use local_sandbox_protocol::{read_frame, write_frame, AgentRequest, AgentResponse};
use std::sync::{
    atomic::{AtomicU16, Ordering},
    Mutex,
};
#[cfg(unix)]
use std::{
    collections::BTreeMap,
    io::ErrorKind,
    sync::Arc,
    time::{Duration, Instant},
};
#[cfg(unix)]
use tokio::{
    io::{copy_bidirectional, AsyncRead, AsyncWrite},
    net::TcpListener,
    time::timeout,
};

#[cfg(unix)]
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(unix)]
const PROXY_PIPE_ADMISSION_TIMEOUT: Duration = Duration::from_secs(5);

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

/// Guest-agent socket port proxy for Unix hosts.
#[cfg(unix)]
#[derive(Default)]
pub struct AgentPortProxy {
    listeners: Mutex<BTreeMap<(SandboxId, u16), Arc<ProxyState>>>,
}

#[cfg(unix)]
struct ProxyState {
    host_port: u16,
    #[allow(dead_code)]
    agent_socket: AgentSocketHandle,
    #[allow(dead_code)]
    guest_port: u16,
    _drop_signal: DropSignal,
    service: Mutex<Option<ServiceProxy>>,
}

#[cfg(unix)]
struct ServiceProxy {
    endpoint: ServiceEndpoint,
    _drop_signal: DropSignal,
}

#[cfg(unix)]
struct DropSignal {
    sender: Option<tokio::sync::oneshot::Sender<()>>,
}

#[cfg(unix)]
impl Drop for DropSignal {
    fn drop(&mut self) {
        if let Some(sender) = self.sender.take() {
            let _ = sender.send(());
        }
    }
}

#[cfg(unix)]
impl PortProxy for AgentPortProxy {
    fn start(
        &self,
        sandbox_id: SandboxId,
        agent_socket: AgentSocketHandle,
        guest_port: u16,
    ) -> SandboxResult<u16> {
        let mut listeners = self
            .listeners
            .lock()
            .map_err(|_| SandboxError::provider("proxy lock poisoned"))?;
        if let Some(existing) = listeners.get(&(sandbox_id, guest_port)) {
            return Ok(existing.host_port);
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

        listeners.insert((sandbox_id, guest_port), state);
        Ok(host_port)
    }

    fn service_endpoint(
        &self,
        sandbox_id: SandboxId,
        guest_port: u16,
        published_port: u16,
    ) -> SandboxResult<ServiceEndpoint> {
        let listeners = self
            .listeners
            .lock()
            .map_err(|_| SandboxError::provider("proxy lock poisoned"))?;
        let state = listeners
            .get(&(sandbox_id, guest_port))
            .filter(|state| state.host_port == published_port)
            .ok_or_else(|| SandboxError::conflict("service target proxy is no longer published"))?;
        let mut service = state
            .service
            .lock()
            .map_err(|_| SandboxError::provider("service proxy lock poisoned"))?;
        if let Some(service) = service.as_ref() {
            return Ok(service.endpoint.clone());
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

#[cfg(unix)]
fn service_tls_identity() -> SandboxResult<(tokio_rustls::TlsAcceptor, String)> {
    use base64::Engine as _;
    let identity =
        rcgen::generate_simple_self_signed(vec!["local-sandbox-service.internal".to_string()])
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

#[cfg(unix)]
fn start_listener(
    listener: std::net::TcpListener,
    agent_socket: AgentSocketHandle,
    guest_port: u16,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> SandboxResult<DropSignal> {
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
        .map_err(|error| {
            SandboxError::provider(format!("failed to build proxy runtime: {error}"))
        })?;
    std::thread::Builder::new()
        .name("guest-port-proxy".to_string())
        .spawn(move || {
            runtime.block_on(async {
                if let Err(error) =
                    run_proxy_accept_loop(listener, agent_socket, guest_port, receiver, tls).await
                {
                    eprintln!("proxy accept loop failed: {error}");
                }
            });
        })
        .map_err(|error| {
            SandboxError::provider(format!("failed to start proxy thread: {error}"))
        })?;
    Ok(DropSignal {
        sender: Some(sender),
    })
}

#[cfg(unix)]
async fn run_proxy_accept_loop(
    listener: std::net::TcpListener,
    agent_socket: AgentSocketHandle,
    guest_port: u16,
    mut cancelled: tokio::sync::oneshot::Receiver<()>,
    tls: Option<tokio_rustls::TlsAcceptor>,
) -> SandboxResult<()> {
    listener.set_nonblocking(true).map_err(|error| {
        SandboxError::provider(format!("failed to set listener nonblocking: {error}"))
    })?;

    let listener = TcpListener::from_std(listener).map_err(|error| {
        SandboxError::provider(format!("failed to convert listener to tokio: {error}"))
    })?;

    loop {
        tokio::select! {
            _ = &mut cancelled => {
                break;
            }
            result = listener.accept() => {
                match result {
                    Ok((client, _addr)) => {
                        let agent_socket = agent_socket.clone();
                        let tls = tls.clone();
                        tokio::spawn(async move {
                            let result = if let Some(tls) = tls {
                                match timeout(CONNECT_TIMEOUT, tls.accept(client)).await {
                                    Ok(Ok(client)) => handle_proxy_connection(client, agent_socket, guest_port).await,
                                    _ => return,
                                }
                            } else {
                                handle_proxy_connection(client, agent_socket, guest_port).await
                            };
                            if let Err(error) = result {
                                eprintln!("proxy connection failed: {error}");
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

#[cfg(unix)]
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
                "local-sandbox: proxy rejected guest_port={guest_port} reason=connection_limit_closed wait_ms={} active_pipes={} high_water_pipes={} limit={}",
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
                "local-sandbox: proxy rejected guest_port={guest_port} reason=connection_limit_timeout wait_ms={} active_pipes={} high_water_pipes={} limit={}",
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
            "local-sandbox: proxy connect start guest_port={guest_port} admission_wait_ms={admission_wait_ms} active_pipes={} high_water_pipes={} limit={}",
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
                    "local-sandbox: proxy connect ok guest_port={guest_port} admission_wait_ms={admission_wait_ms} transport_wait_ms={transport_wait_ms} active_pipes={} high_water_pipes={}",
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
                            "local-sandbox: proxy pipe closed guest_port={guest_port} reason=closed duration_ms={} client_to_guest_bytes={client_to_guest} guest_to_client_bytes={guest_to_client} active_pipes={} high_water_pipes={}",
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
                        "local-sandbox: proxy pipe closed guest_port={guest_port} reason={reason} duration_ms={} active_pipes={} high_water_pipes={} error={error}",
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

#[cfg(unix)]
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

#[cfg(all(test, unix))]
mod tests {
    use super::*;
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
        let socket_path = std::path::PathBuf::from(format!(
            "/tmp/local-sandbox-route-{}.sock",
            SandboxId::new()
        ));
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();
        let (continue_stream, resumed) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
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
                        rustls::pki_types::ServerName::try_from("local-sandbox-service.internal")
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
        let listener = tokio::net::UnixListener::bind(&socket_path).unwrap();

        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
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
}
