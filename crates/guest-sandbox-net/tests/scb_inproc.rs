//! End-to-end in-process `ScbProxy` tests over a real `smoltcp` `AF_UNIX` `SOCK_DGRAM`
//! socketpair with a guest-side `smoltcp` TCP/TLS/HTTP client.

#![cfg(unix)]
#![allow(missing_docs, clippy::too_many_lines)]

use bytes::Bytes;
use guest_sandbox_net::egress::{EgressAuthority, NetUpstreamDialer};
use guest_sandbox_net::error::NetError;
use guest_sandbox_net::network::{
    allocate_network_socketpair, NetBackend, NetFdTap, NetOptions, TapDevice, GATEWAY_IP,
};
use guest_sandbox_net::policy::{
    HeaderOp, HostRule, MatchCondition, PathMatch, PolicyMode, PolicySnapshot, PolicyStore,
    RequestRule, SubnetSet,
};
use guest_sandbox_scb::proxy::BoxedAsyncStream;
use guest_sandbox_scb::{
    CertAuthority, DialPolicy, ErrorCode, GrantStore, ScbProxy, UpstreamDialer,
};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use serde_json::{json, Value};
use smoltcp::iface::{Config as SmolConfig, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{EthernetAddress, HardwareAddress, IpAddress, IpCidr, Ipv4Cidr};
use std::collections::VecDeque;
use std::fmt::Write as _;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::tempdir;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch, Notify};
use tokio::task::JoinHandle;
use tokio_rustls::{LazyConfigAcceptor, TlsConnector};

const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const GUEST_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 64, 2);
const REMOTE_HTTPS_IP: Ipv4Addr = Ipv4Addr::new(93, 184, 216, 34);
const TCP_RING_CAPACITY: usize = 64 * 1024;

fn now_unix_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch");
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

fn smol_now(start: Instant) -> SmolInstant {
    let elapsed_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);
    SmolInstant::from_millis(elapsed_ms)
}

// ---------------------------------------------------------------------------
// Guest-side smoltcp TCP/TLS/HTTP stack over the peer UnixDatagram fd
// ---------------------------------------------------------------------------

#[allow(clippy::struct_excessive_bools)]
struct GuestTcpShared {
    rx_buf: VecDeque<u8>,
    tx_buf: VecDeque<u8>,
    remote_eof: bool,
    host_eof: bool,
    aborted: bool,
    closed: bool,
    rx_waker: Option<Waker>,
    tx_waker: Option<Waker>,
    reactor_notify: Arc<Notify>,
}

impl GuestTcpShared {
    fn new(reactor_notify: Arc<Notify>) -> Self {
        Self {
            rx_buf: VecDeque::with_capacity(4096),
            tx_buf: VecDeque::with_capacity(4096),
            remote_eof: false,
            host_eof: false,
            aborted: false,
            closed: false,
            rx_waker: None,
            tx_waker: None,
            reactor_notify,
        }
    }

    fn wake_both(&mut self) {
        if let Some(w) = self.rx_waker.take() {
            w.wake();
        }
        if let Some(w) = self.tx_waker.take() {
            w.wake();
        }
    }
}

struct GuestTcpStream {
    shared: Arc<Mutex<GuestTcpShared>>,
}

impl Drop for GuestTcpStream {
    fn drop(&mut self) {
        let notify = {
            let mut guard = self
                .shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.host_eof = true;
            guard.closed = true;
            guard.wake_both();
            Arc::clone(&guard.reactor_notify)
        };
        notify.notify_one();
    }
}

impl AsyncRead for GuestTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut guard = self
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !guard.rx_buf.is_empty() {
            let to_copy = guard.rx_buf.len().min(buf.remaining());
            let (front, back) = guard.rx_buf.as_slices();
            let first = to_copy.min(front.len());
            buf.put_slice(&front[..first]);
            if first < to_copy {
                buf.put_slice(&back[..to_copy - first]);
            }
            guard.rx_buf.drain(..to_copy);
            let notify = Arc::clone(&guard.reactor_notify);
            drop(guard);
            notify.notify_one();
            return Poll::Ready(Ok(()));
        }
        if guard.aborted {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::ConnectionReset,
                "guest TCP flow aborted",
            )));
        }
        if guard.remote_eof || guard.closed {
            return Poll::Ready(Ok(()));
        }
        guard.rx_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for GuestTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut guard = self
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.aborted || guard.remote_eof || guard.closed || guard.host_eof {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "guest TCP flow closed",
            )));
        }
        let avail = TCP_RING_CAPACITY.saturating_sub(guard.tx_buf.len());
        if avail == 0 {
            guard.tx_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf.len().min(avail);
        guard.tx_buf.extend(&buf[..n]);
        let notify = Arc::clone(&guard.reactor_notify);
        drop(guard);
        notify.notify_one();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let notify = {
            let mut guard = self
                .shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.host_eof = true;
            Arc::clone(&guard.reactor_notify)
        };
        notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

struct GuestConnectCmd {
    dst_ip: Ipv4Addr,
    dst_port: u16,
    reply: oneshot::Sender<io::Result<GuestTcpStream>>,
}

struct GuestConnEntry {
    handle: SocketHandle,
    reply: Option<oneshot::Sender<io::Result<GuestTcpStream>>>,
    shared: Option<Arc<Mutex<GuestTcpShared>>>,
    close_sent: bool,
}

struct GuestSmoltcpClient {
    cmd_tx: mpsc::UnboundedSender<GuestConnectCmd>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<JoinHandle<()>>,
}

impl GuestSmoltcpClient {
    fn start(vm_tap: NetFdTap) -> Self {
        let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<GuestConnectCmd>();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let next_port = AtomicU16::new(40_000);

        let task = tokio::spawn(async move {
            let start = Instant::now();
            let mut tap_dev = TapDevice::new();
            let mut cfg = SmolConfig::new(HardwareAddress::Ethernet(EthernetAddress(GUEST_MAC)));
            cfg.random_seed = 0x51a0_17c9_0001_0002;
            let mut iface = Interface::new(cfg, &mut tap_dev, smol_now(start));
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::Ipv4(Ipv4Cidr::new(GUEST_IP, 24)));
            });
            iface
                .routes_mut()
                .add_default_ipv4_route(GATEWAY_IP)
                .expect("guest default route");

            let mut sockets = SocketSet::new(vec![]);
            let mut entries: Vec<GuestConnEntry> = Vec::new();
            let reactor_notify = Arc::new(Notify::new());
            let mut rx_buf = vec![0u8; 65_536];

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }

                while let Ok(cmd) = cmd_rx.try_recv() {
                    let local_port = next_port.fetch_add(1, Ordering::Relaxed);
                    let rx_b = tcp::SocketBuffer::new(vec![0u8; TCP_RING_CAPACITY]);
                    let tx_b = tcp::SocketBuffer::new(vec![0u8; TCP_RING_CAPACITY]);
                    let mut sock = tcp::Socket::new(rx_b, tx_b);
                    let res = sock.connect(
                        iface.context(),
                        (IpAddress::Ipv4(cmd.dst_ip), cmd.dst_port),
                        local_port,
                    );
                    if let Err(err) = res {
                        let _ = cmd.reply.send(Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            format!("smoltcp connect failed: {err}"),
                        )));
                    } else {
                        let handle = sockets.add(sock);
                        entries.push(GuestConnEntry {
                            handle,
                            reply: Some(cmd.reply),
                            shared: None,
                            close_sent: false,
                        });
                    }
                }

                let now_smol = smol_now(start);
                iface.poll(now_smol, &mut tap_dev, &mut sockets);
                let mut changed = false;

                entries.retain_mut(|entry| {
                    let sock = sockets.get_mut::<tcp::Socket>(entry.handle);
                    let state = sock.state();
                    if entry.shared.is_none() {
                        if state == tcp::State::Established || sock.may_send() {
                            let shared = Arc::new(Mutex::new(GuestTcpShared::new(Arc::clone(
                                &reactor_notify,
                            ))));
                            let stream = GuestTcpStream {
                                shared: Arc::clone(&shared),
                            };
                            entry.shared = Some(shared);
                            if let Some(reply) = entry.reply.take() {
                                let _ = reply.send(Ok(stream));
                            }
                            changed = true;
                        } else if state == tcp::State::Closed {
                            if let Some(reply) = entry.reply.take() {
                                let _ = reply.send(Err(io::Error::new(
                                    io::ErrorKind::ConnectionReset,
                                    "TCP connection closed before established",
                                )));
                            }
                            sockets.remove(entry.handle);
                            return false;
                        }
                    }

                    if let Some(shared) = &entry.shared {
                        let mut guard = shared
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        let room = TCP_RING_CAPACITY.saturating_sub(guard.rx_buf.len());
                        if room > 0 && sock.can_recv() {
                            let mut total = 0usize;
                            let mut tmp = [0u8; 8192];
                            while total < room && sock.can_recv() {
                                let take = (room - total).min(tmp.len());
                                match sock.recv_slice(&mut tmp[..take]) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        guard.rx_buf.extend(&tmp[..n]);
                                        total += n;
                                    }
                                }
                            }
                            if total > 0 {
                                changed = true;
                                if let Some(w) = guard.rx_waker.take() {
                                    w.wake();
                                }
                            }
                        }

                        if ((!sock.may_recv() && sock.recv_queue() == 0)
                            || state == tcp::State::Closed)
                            && !guard.remote_eof
                        {
                            guard.remote_eof = true;
                            changed = true;
                            guard.wake_both();
                        }

                        if !guard.tx_buf.is_empty() && sock.can_send() {
                            let mut sent = 0usize;
                            while !guard.tx_buf.is_empty() && sock.can_send() {
                                let (front, _) = guard.tx_buf.as_slices();
                                match sock.send_slice(front) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => {
                                        guard.tx_buf.drain(..n);
                                        sent += n;
                                    }
                                }
                            }
                            if sent > 0 {
                                changed = true;
                                if let Some(w) = guard.tx_waker.take() {
                                    w.wake();
                                }
                            }
                        }

                        if guard.host_eof && guard.tx_buf.is_empty() && !entry.close_sent {
                            sock.close();
                            entry.close_sent = true;
                            changed = true;
                        }
                    }

                    if sock.state() == tcp::State::Closed
                        && entry
                            .shared
                            .as_ref()
                            .is_some_and(|s| s.lock().unwrap().closed)
                    {
                        sockets.remove(entry.handle);
                        return false;
                    }
                    true
                });

                if changed {
                    iface.poll(smol_now(start), &mut tap_dev, &mut sockets);
                }

                while let Some(frame) = tap_dev.pop_tx() {
                    if vm_tap.send_frame(&frame).await.is_err() {
                        return;
                    }
                }

                let sleep_dur = iface.poll_delay(smol_now(start), &sockets).map_or(
                    Duration::from_millis(50),
                    |d| {
                        Duration::from_millis(d.total_millis().max(1))
                            .min(Duration::from_millis(50))
                    },
                );

                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = reactor_notify.notified() => {}
                    () = tokio::time::sleep(sleep_dur) => {}
                    res = vm_tap.recv_frame(&mut rx_buf) => {
                        match res {
                            Ok(n) => {
                                tap_dev.push_rx(rx_buf[..n].to_vec());
                                for _ in 0..63 {
                                    match vm_tap.try_recv_frame(&mut rx_buf) {
                                        Ok(m) => tap_dev.push_rx(rx_buf[..m].to_vec()),
                                        Err(_) => break,
                                    }
                                }
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Self {
            cmd_tx,
            shutdown_tx,
            task: Some(task),
        }
    }

    async fn connect_tcp(&self, dst_ip: Ipv4Addr, dst_port: u16) -> io::Result<GuestTcpStream> {
        let (tx, rx) = oneshot::channel();
        self.cmd_tx
            .send(GuestConnectCmd {
                dst_ip,
                dst_port,
                reply: tx,
            })
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "guest reactor stopped"))?;
        tokio::time::timeout(Duration::from_secs(5), rx)
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "guest TCP connect timed out"))?
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "guest connect cancelled"))?
    }

    async fn connect_tls(
        &self,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        sni: &str,
        tls_cfg: Arc<rustls::ClientConfig>,
    ) -> io::Result<tokio_rustls::client::TlsStream<GuestTcpStream>> {
        let tcp = self.connect_tcp(dst_ip, dst_port).await?;
        let server_name = ServerName::try_from(sni.to_owned())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("bad sni: {e}")))?;
        tokio::time::timeout(
            Duration::from_secs(5),
            TlsConnector::from(tls_cfg).connect(server_name, tcp),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "guest TLS handshake timed out"))?
    }

    async fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
    }
}

// ---------------------------------------------------------------------------
// Test HTTPS/HTTP upstream listener & wire helpers
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct RecordedUpstream {
    sni: Option<String>,
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

impl RecordedUpstream {
    fn header_first(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct TestUpstream {
    tls_addr: SocketAddr,
    ca: Arc<CertAuthority>,
    recorded: Arc<Mutex<Vec<RecordedUpstream>>>,
    task: JoinHandle<()>,
}

impl Drop for TestUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TestUpstream {
    async fn start() -> Self {
        let ca = Arc::new(CertAuthority::generate().expect("upstream CA"));
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind upstream TLS");
        let tls_addr = listener.local_addr().unwrap();

        let task = {
            let ca = Arc::clone(&ca);
            let recorded = Arc::clone(&recorded);
            tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let ca = Arc::clone(&ca);
                    let recorded = Arc::clone(&recorded);
                    tokio::spawn(async move {
                        let Ok(start) =
                            LazyConfigAcceptor::new(rustls::server::Acceptor::default(), tcp).await
                        else {
                            return;
                        };
                        let sni = start.client_hello().server_name().map(ToOwned::to_owned);
                        let host = sni.as_deref().unwrap_or("api.example.com");
                        let Ok(cfg) = ca.server_config_for_host(host) else {
                            return;
                        };
                        let Ok(tls) = start.into_stream(cfg).await else {
                            return;
                        };
                        let service = service_fn(move |req: Request<Incoming>| {
                            let recorded = Arc::clone(&recorded);
                            let sni = sni.clone();
                            async move {
                                let method = req.method().as_str().to_owned();
                                let target = req
                                    .uri()
                                    .path_and_query()
                                    .map_or_else(
                                        || req.uri().path(),
                                        http::uri::PathAndQuery::as_str,
                                    )
                                    .to_owned();
                                let headers: Vec<(String, String)> = req
                                    .headers()
                                    .iter()
                                    .filter_map(|(k, v)| {
                                        v.to_str()
                                            .ok()
                                            .map(|val| (k.as_str().to_owned(), val.to_owned()))
                                    })
                                    .collect();
                                let _body = req
                                    .into_body()
                                    .collect()
                                    .await
                                    .map(|c| c.to_bytes().to_vec())
                                    .unwrap_or_default();
                                let path_only = target
                                    .split_once('?')
                                    .map_or(target.as_str(), |(p, _)| p)
                                    .to_owned();
                                recorded.lock().unwrap().push(RecordedUpstream {
                                    sni,
                                    method,
                                    target,
                                    headers,
                                });
                                let resp_json =
                                    json!({ "ok": true, "path": path_only }).to_string();
                                let mut resp = Response::new(Full::new(Bytes::from(resp_json)));
                                *resp.status_mut() = StatusCode::OK;
                                resp.headers_mut().insert(
                                    http::header::CONTENT_TYPE,
                                    http::HeaderValue::from_static("application/json"),
                                );
                                Ok::<_, std::convert::Infallible>(resp)
                            }
                        });
                        let _ = server_http1::Builder::new()
                            .preserve_header_case(true)
                            .keep_alive(true)
                            .serve_connection(TokioIo::new(tls), service)
                            .await;
                    });
                }
            })
        };

        Self {
            tls_addr,
            ca,
            recorded,
            task,
        }
    }

    fn roots(&self) -> rustls::RootCertStore {
        self.ca.root_cert_store().expect("upstream roots")
    }

    fn drain_recorded(&self) -> Vec<RecordedUpstream> {
        let mut g = self.recorded.lock().unwrap();
        std::mem::take(&mut *g)
    }
}

struct WireHttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl WireHttpResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn send_http_wire<S>(
    reader: &mut BufReader<S>,
    raw_request: &str,
    keep_alive: bool,
) -> io::Result<WireHttpResponse>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    reader.get_mut().write_all(raw_request.as_bytes()).await?;
    reader.get_mut().flush().await?;
    read_http_wire_response(reader, keep_alive).await
}

async fn read_http_wire_response<S>(
    reader: &mut BufReader<S>,
    keep_alive: bool,
) -> io::Result<WireHttpResponse>
where
    S: AsyncRead + Unpin,
{
    let mut status_line = String::new();
    let n = tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut status_line))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "response status line timeout"))??;
    if n == 0 {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "connection closed before status line",
        ));
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid HTTP status line: {status_line:?}"),
            )
        })?;

    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    let mut conn_close = false;
    loop {
        let mut line = String::new();
        let bytes = reader.read_line(&mut line).await?;
        if bytes == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((name, val)) = line.trim_end_matches(['\r', '\n']).split_once(':') {
            let trimmed_val = val.trim().to_owned();
            if name.trim().eq_ignore_ascii_case("content-length") {
                content_length = trimmed_val.parse().ok();
            } else if name.trim().eq_ignore_ascii_case("transfer-encoding")
                && trimmed_val.to_ascii_lowercase().contains("chunked")
            {
                chunked = true;
            } else if name.trim().eq_ignore_ascii_case("connection")
                && trimmed_val.to_ascii_lowercase().contains("close")
            {
                conn_close = true;
            }
            headers.push((name.trim().to_owned(), trimmed_val));
        }
    }

    let body = if let Some(len) = content_length {
        let mut buf = vec![0u8; len];
        if len > 0 {
            reader.read_exact(&mut buf).await?;
        }
        buf
    } else if chunked {
        let mut out = Vec::new();
        loop {
            let mut size_line = String::new();
            let sz_n = reader.read_line(&mut size_line).await?;
            if sz_n == 0 {
                break;
            }
            let hex = size_line.trim().split(';').next().unwrap_or("");
            let sz = usize::from_str_radix(hex, 16)
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad chunk size"))?;
            if sz == 0 {
                let mut trailer = String::new();
                let _ = reader.read_line(&mut trailer).await?;
                break;
            }
            let mut chunk = vec![0u8; sz];
            reader.read_exact(&mut chunk).await?;
            out.extend_from_slice(&chunk);
            let mut crlf = [0u8; 2];
            reader.read_exact(&mut crlf).await?;
        }
        out
    } else if !keep_alive || conn_close {
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).await?;
        buf
    } else {
        Vec::new()
    };

    Ok(WireHttpResponse {
        status,
        headers,
        body,
    })
}

fn guest_tls_config(roots: rustls::RootCertStore) -> Arc<rustls::ClientConfig> {
    #[allow(deprecated)]
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
}

struct ScbSocketpairHarness {
    upstream: TestUpstream,
    backend: Arc<NetBackend>,
    guest: GuestSmoltcpClient,
    guest_tls_cfg: Arc<rustls::ClientConfig>,
    backend_task: Option<JoinHandle<()>>,
    _tmp_dir: tempfile::TempDir,
}

impl ScbSocketpairHarness {
    async fn start() -> Self {
        let tmp_dir = tempdir().expect("tempdir");
        let keypair_path = tmp_dir.path().join("egress-ca-keypair.pem");
        let egress_auth = Arc::new(
            EgressAuthority::load_or_create_cert_authority(&keypair_path)
                .expect("persist egress CA keypair"),
        );

        // Verify CertAuthority::load_from_file interoperates with the persisted 0600 file.
        let loaded_scb_ca =
            CertAuthority::load_from_file(&keypair_path).expect("CertAuthority::load_from_file");
        assert_eq!(loaded_scb_ca.ca_cert_pem(), egress_auth.ca_pem());
        let guest_tls_cfg = guest_tls_config(loaded_scb_ca.root_cert_store().expect("scb roots"));

        let upstream = TestUpstream::start().await;
        let up_addr = upstream.tls_addr;
        let up_roots = upstream.roots();

        let policies = Arc::new(PolicyStore::new());
        let backend = NetBackend::new(
            Arc::clone(&policies),
            NetOptions {
                authority: Some(egress_auth),
                roots: Some(up_roots),
                custom_dialer: Some(Arc::new(move |_ctx, _host, _port| {
                    Box::pin(async move {
                        let tcp = TcpStream::connect(up_addr)
                            .await
                            .map_err(|e| NetError::Backend(e.to_string()))?;
                        Ok(Box::new(tcp) as BoxedAsyncStream)
                    })
                })),
                ..NetOptions::default()
            },
        )
        .expect("NetBackend::new");

        let (backend_fd, vm_fd) = allocate_network_socketpair().expect("socketpair");
        let (ready_tx, ready_rx) = oneshot::channel();
        let backend_bg = Arc::clone(&backend);
        let backend_task = tokio::spawn(async move {
            let _ = backend_bg.serve_net_fd(backend_fd, Some(ready_tx)).await;
        });
        ready_rx.await.expect("backend reactor ready");

        let vm_tap = NetFdTap::from_owned_fd(vm_fd).expect("vm_fd tap");
        let guest = GuestSmoltcpClient::start(vm_tap);

        Self {
            upstream,
            backend,
            guest,
            guest_tls_cfg,
            backend_task: Some(backend_task),
            _tmp_dir: tmp_dir,
        }
    }

    fn apply_policy(&self, snapshot: PolicySnapshot) {
        self.backend
            .apply_policy(snapshot)
            .expect("apply_policy on NetBackend");
    }

    async fn set_grants(&self, grants: &[Value]) {
        let diff = self
            .backend
            .scb_proxy()
            .store()
            .set_grants_json(grants)
            .expect("set_grants_json");
        self.backend
            .scb_proxy()
            .connections()
            .retire_and_wait(&diff.retire_grant_ids)
            .await;
        self.backend
            .hybrid_conns()
            .retire_and_wait(&diff.retire_grant_ids)
            .await;
        self.backend.set_has_scb_state(true);
    }

    async fn revoke_grant(&self, grant_id: &str) -> bool {
        let removed = self.backend.scb_proxy().revoke_grant(grant_id).await;
        if removed {
            self.backend
                .hybrid_conns()
                .retire_and_wait(&[grant_id.to_owned()])
                .await;
        }
        self.backend.set_has_scb_state(true);
        removed
    }

    async fn shutdown(mut self) {
        self.guest.shutdown().await;
        self.backend.close_connections();
        if let Some(t) = self.backend_task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), t).await;
        }
    }
}

fn placeholder_grant(grant_id: &str, host: &str, placeholder: &str, secret: &str) -> Value {
    json!({
        "spec_version": "0.1",
        "grant_id": grant_id,
        "expires_at": "2099-01-01T00:00:00Z",
        "mode": "placeholder",
        "profile": {
            "spec_version": "0.1",
            "id": "api-profile",
            "credentials": [{
                "id": "tok",
                "placements": [
                    { "kind": "authorization", "scheme": "bearer" },
                    { "kind": "query", "param": "api_key" }
                ]
            }],
            "endpoints": [{ "host": host, "port": 443 }]
        },
        "bindings": {
            "tok": {
                "placeholder": placeholder,
                "secret": { "kind": "inline", "value": secret }
            }
        }
    })
}

fn inject_grant(grant_id: &str, host: &str, port: u16, secret: &str) -> Value {
    json!({
        "spec_version": "0.1",
        "grant_id": grant_id,
        "expires_at": "2099-01-01T00:00:00Z",
        "mode": "inject",
        "profile": {
            "spec_version": "0.1",
            "id": "inject-profile",
            "credentials": [
                {
                    "id": "tok",
                    "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                },
                {
                    "id": "qk",
                    "placements": [{ "kind": "query", "param": "api_key" }]
                }
            ],
            "endpoints": [{ "host": host, "port": port }]
        },
        "bindings": {
            "tok": {
                "secret": { "kind": "inline", "value": secret }
            },
            "qk": {
                "secret": { "kind": "inline", "value": secret }
            }
        }
    })
}

// ===========================================================================
// 1. Placeholder (Authorization: Bearer + query) & Inject across:
//    - AllowList inspecting HostRule (hybrid NetworkPolicy + GrantStore)
//    - AllowList passthrough HostRule (rules: [])
//    - AllowAll
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scb_inproc_placeholder_and_inject_across_allow_list_and_allow_all() {
    let h = ScbSocketpairHarness::start().await;
    let ph_secret = "REAL_PLACEHOLDER_SECRET_42";
    let inj_secret = "REAL_INJECT_SECRET_99";

    let policies_to_test = vec![
        (
            "allow_list_inspecting_hybrid",
            PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowList,
                expires_at_unix_ms: now_unix_ms() + 60_000,
                rules: vec![HostRule {
                    host: "api.example.com".to_string(),
                    rules: vec![RequestRule::new(
                        Some(MatchCondition {
                            methods: vec!["GET".to_string()],
                            path: Some(PathMatch::prefix("/v1")),
                            query_string: Vec::new(),
                            headers: std::collections::BTreeMap::new(),
                        }),
                        vec![HeaderOp {
                            name: "X-Hybrid-Policy".to_string(),
                            value: Some("active".to_string()),
                        }],
                        None,
                    )],
                }],
                ..PolicySnapshot::default()
            },
            true,
        ),
        (
            "allow_list_passthrough",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowList,
                rules: vec![HostRule {
                    host: "api.example.com".to_string(),
                    rules: Vec::new(),
                }],
                ..PolicySnapshot::default()
            },
            false,
        ),
        (
            "allow_all",
            PolicySnapshot {
                revision: 3,
                mode: PolicyMode::AllowAll,
                ..PolicySnapshot::default()
            },
            false,
        ),
    ];

    for (idx, (label, policy, expect_hybrid_header)) in policies_to_test.into_iter().enumerate() {
        h.apply_policy(policy);
        let ph = format!("scb_ph_v1_inproc_{idx}_aaaaaaaaaaaaa");
        let ph = ph.as_str();

        // A. Placeholder substitution (Authorization: Bearer + query param)
        h.set_grants(&[placeholder_grant("g-ph", "api.example.com", ph, ph_secret)])
            .await;
        let _ = h.upstream.drain_recorded();

        let tls = h
            .guest
            .connect_tls(
                REMOTE_HTTPS_IP,
                443,
                "api.example.com",
                Arc::clone(&h.guest_tls_cfg),
            )
            .await
            .unwrap_or_else(|e| panic!("{label} placeholder connect_tls: {e}"));
        let mut reader = BufReader::new(tls);
        let req = format!(
            "GET /v1/items?api_key={ph}&extra=1 HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {ph}\r\nConnection: close\r\n\r\n"
        );
        let resp = send_http_wire(&mut reader, &req, false)
            .await
            .unwrap_or_else(|e| panic!("{label} placeholder wire: {e}"));
        assert_eq!(resp.status, 200, "{label} placeholder status");
        let resp_body = String::from_utf8_lossy(&resp.body);
        assert!(
            !resp_body.contains(ph_secret),
            "{label} response leaked secret"
        );

        let recorded = h.upstream.drain_recorded();
        assert_eq!(recorded.len(), 1, "{label} placeholder upstream count");
        assert_eq!(recorded[0].method, "GET");
        assert_eq!(recorded[0].sni.as_deref(), Some("api.example.com"));
        assert_eq!(
            recorded[0].header_first("authorization"),
            Some(format!("Bearer {ph_secret}").as_str()),
            "{label} placeholder Authorization mismatch"
        );
        assert!(
            recorded[0].target.contains(&format!("api_key={ph_secret}"))
                && !recorded[0].target.contains(ph),
            "{label} placeholder query param not substituted: {}",
            recorded[0].target
        );
        if expect_hybrid_header {
            assert_eq!(
                recorded[0].header_first("x-hybrid-policy"),
                Some("active"),
                "{label} hybrid policy transform missing"
            );
        }

        // B. GrantMode::Inject over TLS MITM
        h.set_grants(&[inject_grant("g-inj", "api.example.com", 443, inj_secret)])
            .await;
        let _ = h.upstream.drain_recorded();

        let tls_inj = h
            .guest
            .connect_tls(
                REMOTE_HTTPS_IP,
                443,
                "api.example.com",
                Arc::clone(&h.guest_tls_cfg),
            )
            .await
            .unwrap_or_else(|e| panic!("{label} inject connect_tls: {e}"));
        let mut reader_inj = BufReader::new(tls_inj);
        let req_inj =
            "GET /v1/inject?mode=auto HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n";
        let resp_inj = send_http_wire(&mut reader_inj, req_inj, false)
            .await
            .unwrap_or_else(|e| panic!("{label} inject wire: {e}"));
        assert_eq!(resp_inj.status, 200, "{label} inject status");

        let recorded_inj = h.upstream.drain_recorded();
        assert_eq!(recorded_inj.len(), 1, "{label} inject upstream count");
        assert_eq!(
            recorded_inj[0].header_first("authorization"),
            Some(format!("Bearer {inj_secret}").as_str()),
            "{label} inject Authorization mismatch"
        );
        assert!(
            recorded_inj[0]
                .target
                .contains(&format!("api_key={inj_secret}")),
            "{label} inject query param missing: {}",
            recorded_inj[0].target
        );
        if expect_hybrid_header {
            assert_eq!(
                recorded_inj[0].header_first("x-hybrid-policy"),
                Some("active"),
                "{label} hybrid inject transform missing"
            );
        }
    }

    h.shutdown().await;
}

// ===========================================================================
// 2. Plaintext HTTP refusal (`403 scb_plaintext_refused`) across AllowAll
//    and AllowList, verifying Stage A HTTP prefix replay.
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scb_inproc_plaintext_http_refused_with_prefix_replay() {
    let h = ScbSocketpairHarness::start().await;
    let secret = "PLAIN_SECRET_MUST_NEVER_LEAK";

    for (idx, (label, policy)) in [
        (
            "allow_all",
            PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowAll,
                ..PolicySnapshot::default()
            },
        ),
        (
            "allow_list_passthrough",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowList,
                rules: vec![HostRule {
                    host: "api.example.com".to_string(),
                    rules: Vec::new(),
                }],
                ..PolicySnapshot::default()
            },
        ),
    ]
    .into_iter()
    .enumerate()
    {
        h.apply_policy(policy);
        let ph = format!("scb_ph_v1_plain_{idx}_bbbbbbbbbbbbbb");
        let ph = ph.as_str();

        // Case 1: Placeholder in Authorization header + overread body bytes in single write.
        h.set_grants(&[placeholder_grant(
            "g-plain-ph",
            "api.example.com",
            ph,
            secret,
        )])
        .await;
        let _ = h.upstream.drain_recorded();

        let tcp1 = h
            .guest
            .connect_tcp(REMOTE_HTTPS_IP, 80)
            .await
            .unwrap_or_else(|e| panic!("{label} connect_tcp 80: {e}"));
        let mut reader1 = BufReader::new(tcp1);
        let body_payload = r#"{"hello":"world"}"#;
        let raw_req = format!(
            "POST /v1/echo HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {ph}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_payload}",
            body_payload.len()
        );
        let resp1 = send_http_wire(&mut reader1, &raw_req, false)
            .await
            .unwrap_or_else(|e| panic!("{label} plaintext placeholder response: {e}"));
        assert_eq!(resp1.status, 403, "{label} placeholder plaintext status");
        assert_eq!(
            resp1.header("x-scb-error"),
            Some("scb_plaintext_refused"),
            "{label} X-Scb-Error mismatch"
        );
        let parsed1: Value = serde_json::from_slice(&resp1.body).expect("JSON error body");
        assert_eq!(parsed1["error"], "scb_plaintext_refused");
        assert!(!String::from_utf8_lossy(&resp1.body).contains(secret));
        assert!(h.upstream.drain_recorded().is_empty());

        // Case 2: GrantMode::Inject targeting port 80 refused over plaintext HTTP.
        h.set_grants(&[inject_grant("g-plain-inj", "api.example.com", 80, secret)])
            .await;
        let tcp2 = h
            .guest
            .connect_tcp(REMOTE_HTTPS_IP, 80)
            .await
            .unwrap_or_else(|e| panic!("{label} inject connect_tcp 80: {e}"));
        let mut reader2 = BufReader::new(tcp2);
        let raw_inj =
            "GET /v1/items HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n";
        let resp2 = send_http_wire(&mut reader2, raw_inj, false)
            .await
            .unwrap_or_else(|e| panic!("{label} plaintext inject response: {e}"));
        assert_eq!(resp2.status, 403, "{label} inject plaintext status");
        assert_eq!(resp2.header("x-scb-error"), Some("scb_plaintext_refused"));
        assert!(h.upstream.drain_recorded().is_empty());
    }

    h.shutdown().await;
}

// ===========================================================================
// 3. `revoke_grant` retires active keep-alive sockets (pure-SCB & hybrid)
//    and rejects subsequent replay with `403 scb_grant_revoked`.
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scb_inproc_revoke_grant_retires_keepalive_and_rejects_replay() {
    let h = ScbSocketpairHarness::start().await;
    let secret = "REVOKED_KEEPALIVE_SECRET";

    for (idx, (label, policy, co_resident_grant)) in [
        (
            "pure_scb_allow_all",
            PolicySnapshot {
                revision: 1,
                mode: PolicyMode::AllowAll,
                ..PolicySnapshot::default()
            },
            true,
        ),
        (
            "hybrid_allow_list_inspecting",
            PolicySnapshot {
                revision: 2,
                mode: PolicyMode::AllowList,
                expires_at_unix_ms: now_unix_ms() + 60_000,
                rules: vec![HostRule {
                    host: "api.example.com".to_string(),
                    rules: vec![RequestRule::new(
                        Some(MatchCondition {
                            methods: vec!["GET".to_string()],
                            path: Some(PathMatch::prefix("/v1")),
                            query_string: Vec::new(),
                            headers: std::collections::BTreeMap::new(),
                        }),
                        Vec::new(),
                        None,
                    )],
                }],
                ..PolicySnapshot::default()
            },
            false,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        h.apply_policy(policy);
        let ph = format!("scb_ph_v1_rev_{idx}_cccccccccccccccc");
        let ph = ph.as_str();
        let mut grants = vec![placeholder_grant("g-revoke", "api.example.com", ph, secret)];
        if co_resident_grant {
            // Keep a co-resident grant on the same host so pure AllowAll continues
            // routing new connections to ScbProxy::serve_intercepted_tls to reject replay.
            grants.push(placeholder_grant(
                "g-other",
                "api.example.com",
                "scb_ph_v1_other_eeeeeeeeeeeeeeeee",
                "OTHER_SECRET_KEEP_TLS_INTERCEPT",
            ));
        }
        h.set_grants(&grants).await;
        let _ = h.upstream.drain_recorded();

        // Request #1 on keep-alive socket succeeds.
        let tls = h
            .guest
            .connect_tls(
                REMOTE_HTTPS_IP,
                443,
                "api.example.com",
                Arc::clone(&h.guest_tls_cfg),
            )
            .await
            .unwrap_or_else(|e| panic!("{label} connect_tls: {e}"));
        let mut reader = BufReader::new(tls);
        let req = format!(
            "GET /v1/ka HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {ph}\r\nConnection: keep-alive\r\n\r\n"
        );
        let resp1 = send_http_wire(&mut reader, &req, true)
            .await
            .unwrap_or_else(|e| panic!("{label} ka req1: {e}"));
        assert_eq!(resp1.status, 200, "{label} ka req1 status");
        assert_eq!(h.upstream.drain_recorded().len(), 1);

        // Revoke the grant: active keep-alive socket must retire immediately.
        assert!(h.revoke_grant("g-revoke").await, "{label} revoke_grant");

        let req2_res = send_http_wire(&mut reader, &req, true).await;
        assert!(
            req2_res.is_err(),
            "{label}: retired keep-alive socket must fail on subsequent request, got Ok"
        );
        assert!(
            h.upstream.drain_recorded().is_empty(),
            "{label}: upstream must receive 0 requests on retired socket"
        );

        // Replay on a brand-new connection fails with 403 scb_grant_revoked.
        let tls_new = h
            .guest
            .connect_tls(
                REMOTE_HTTPS_IP,
                443,
                "api.example.com",
                Arc::clone(&h.guest_tls_cfg),
            )
            .await
            .unwrap_or_else(|e| panic!("{label} replay connect_tls: {e}"));
        let mut reader_new = BufReader::new(tls_new);
        let replay_req = format!(
            "GET /v1/replay HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {ph}\r\nConnection: close\r\n\r\n"
        );
        let replay_resp = send_http_wire(&mut reader_new, &replay_req, false)
            .await
            .unwrap_or_else(|e| panic!("{label} replay resp: {e}"));
        assert_eq!(replay_resp.status, 403, "{label} replay status");
        assert_eq!(
            replay_resp.header("x-scb-error"),
            Some("scb_grant_revoked"),
            "{label} X-Scb-Error"
        );
        let err_json: Value = serde_json::from_slice(&replay_resp.body).expect("error JSON");
        assert_eq!(err_json["error"], "scb_grant_revoked");
        assert!(!String::from_utf8_lossy(&replay_resp.body).contains(secret));
        assert!(h.upstream.drain_recorded().is_empty());
    }

    h.shutdown().await;
}

// ===========================================================================
// 4. `NetworkPolicy` expiry and revocation retire active `ScbProxy`
//    keep-alive sockets.
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scb_inproc_policy_expiry_and_revocation_retire_scb_keepalive() {
    let h = ScbSocketpairHarness::start().await;
    let ph = "scb_ph_v1_exp_dddddddddddddddddd";
    let secret = "EXPIRY_KEEPALIVE_SECRET";
    h.set_grants(&[placeholder_grant("g-exp", "api.example.com", ph, secret)])
        .await;

    // Part A: Policy revision update (AllowAll -> DenyAll) retires active ScbProxy keep-alive.
    h.apply_policy(PolicySnapshot {
        revision: 1,
        mode: PolicyMode::AllowAll,
        ..PolicySnapshot::default()
    });
    let tls_a = h
        .guest
        .connect_tls(
            REMOTE_HTTPS_IP,
            443,
            "api.example.com",
            Arc::clone(&h.guest_tls_cfg),
        )
        .await
        .expect("part A connect_tls");
    let mut reader_a = BufReader::new(tls_a);
    let req = format!(
        "GET /v1/ping HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {ph}\r\nConnection: keep-alive\r\n\r\n"
    );
    let resp_a1 = send_http_wire(&mut reader_a, &req, true)
        .await
        .expect("part A req1");
    assert_eq!(resp_a1.status, 200);
    assert_eq!(h.upstream.drain_recorded().len(), 1);

    h.apply_policy(PolicySnapshot {
        revision: 2,
        mode: PolicyMode::DenyAll,
        ..PolicySnapshot::default()
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        send_http_wire(&mut reader_a, &req, true).await.is_err(),
        "policy revocation to DenyAll must retire active ScbProxy keep-alive"
    );
    assert!(h.upstream.drain_recorded().is_empty());

    // Part B: Policy lease expiry retires active ScbProxy keep-alive.
    h.apply_policy(PolicySnapshot {
        revision: 3,
        mode: PolicyMode::AllowAll,
        expires_at_unix_ms: now_unix_ms() + 350,
        ..PolicySnapshot::default()
    });
    let tls_b = h
        .guest
        .connect_tls(
            REMOTE_HTTPS_IP,
            443,
            "api.example.com",
            Arc::clone(&h.guest_tls_cfg),
        )
        .await
        .expect("part B connect_tls");
    let mut reader_b = BufReader::new(tls_b);
    let expired_resp = send_http_wire(&mut reader_b, &req, true)
        .await
        .expect("part B req1");
    assert_eq!(expired_resp.status, 200);
    assert_eq!(h.upstream.drain_recorded().len(), 1);

    // Wait until lease expiration collapses policy to DenyAll and retires rev 3 flows.
    let expiry_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while h.backend.policies().current().mode != PolicyMode::DenyAll {
        assert!(
            tokio::time::Instant::now() < expiry_deadline,
            "timed out waiting for policy lease expiration"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        send_http_wire(&mut reader_b, &req, true).await.is_err(),
        "expired policy lease must retire active ScbProxy keep-alive"
    );
    assert!(h.upstream.drain_recorded().is_empty());

    h.shutdown().await;
}

// ===========================================================================
// 5. Hybrid `NetworkPolicy` + `GrantStore` + `forward_url` conflict refusal
//    (`403 scb_placeholder_misbound`).
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scb_inproc_hybrid_forward_url_conflict_refused() {
    let h = ScbSocketpairHarness::start().await;
    let ph = "scb_ph_v1_fwd_eeeeeeeeeeeeeeeeee";
    let secret = "FORWARD_CONFLICT_SECRET";

    h.apply_policy(PolicySnapshot {
        revision: 1,
        mode: PolicyMode::AllowList,
        rules: vec![HostRule {
            host: "api.example.com".to_string(),
            rules: vec![RequestRule::new(
                None,
                Vec::new(),
                Some("https://other.example.com/proxy".to_string()),
            )],
        }],
        ..PolicySnapshot::default()
    });
    h.set_grants(&[placeholder_grant("g-fwd", "api.example.com", ph, secret)])
        .await;
    let _ = h.upstream.drain_recorded();

    // Request carrying placeholder against forward_url rule -> 403 scb_placeholder_misbound.
    let tls_conflict = h
        .guest
        .connect_tls(
            REMOTE_HTTPS_IP,
            443,
            "api.example.com",
            Arc::clone(&h.guest_tls_cfg),
        )
        .await
        .expect("conflict connect_tls");
    let mut reader_conflict = BufReader::new(tls_conflict);
    let conflict_req = format!(
        "GET /v1/resource HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer {ph}\r\nConnection: close\r\n\r\n"
    );
    let resp_conflict = send_http_wire(&mut reader_conflict, &conflict_req, false)
        .await
        .expect("conflict response");
    assert_eq!(resp_conflict.status, 403);
    assert_eq!(
        resp_conflict.header("x-scb-error"),
        Some("scb_placeholder_misbound")
    );
    let err_json: Value = serde_json::from_slice(&resp_conflict.body).expect("error JSON");
    assert_eq!(err_json["error"], "scb_placeholder_misbound");
    assert!(!String::from_utf8_lossy(&resp_conflict.body).contains(secret));
    assert!(
        h.upstream.drain_recorded().is_empty(),
        "forward_url conflict must never dial upstream"
    );

    // Non-placeholder request on the same rule still forwards to forward_url target.
    let tls_ok = h
        .guest
        .connect_tls(
            REMOTE_HTTPS_IP,
            443,
            "api.example.com",
            Arc::clone(&h.guest_tls_cfg),
        )
        .await
        .expect("passthrough forward_url connect_tls");
    let mut reader_ok = BufReader::new(tls_ok);
    let ok_req =
        "GET /v1/resource?k=1 HTTP/1.1\r\nHost: api.example.com\r\nConnection: close\r\n\r\n";
    let resp_ok = send_http_wire(&mut reader_ok, ok_req, false)
        .await
        .expect("ok forward_url response");
    assert_eq!(resp_ok.status, 200);
    let rec = h.upstream.drain_recorded();
    assert_eq!(rec.len(), 1);
    assert_eq!(rec[0].header_first("host"), Some("other.example.com"));
    assert_eq!(rec[0].target, "/proxy?k=1");

    h.shutdown().await;
}

// ===========================================================================
// 6. SSRF / loopback denial via `DialPolicy` and `NetUpstreamDialer`
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scb_inproc_ssrf_and_loopback_denied_by_dial_policy_and_net_upstream_dialer() {
    // 1. Direct DialPolicy checks.
    let dial_policy = DialPolicy::allow_all_public();
    for blocked in [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "0.0.0.0",
        "169.254.169.254",
        "198.18.0.1",
        "198.19.254.1",
        "fe80::1",
    ] {
        let ip: IpAddr = blocked.parse().unwrap();
        let err = dial_policy
            .check_ip(ip)
            .expect_err(&format!("{blocked} must be denied by DialPolicy"));
        assert_eq!(err.code, ErrorCode::EndpointDenied);
    }

    // 2. NetUpstreamDialer refuses loopback, metadata, and service VIPs even when subnets.allow
    //    broadly attempts to list them.
    let policies = Arc::new(PolicyStore::new());
    policies
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowAll,
            subnets: SubnetSet::from_strings(
                &[
                    "127.0.0.0/8".to_string(),
                    "169.254.0.0/16".to_string(),
                    "198.18.0.0/15".to_string(),
                ],
                &[],
            )
            .expect("subnets"),
            ..PolicySnapshot::default()
        })
        .expect("apply policy");
    let connections = Arc::new(guest_sandbox_net::egress::ConnectionRegistry::new());
    connections.revoke(1);

    let dialer = Arc::new(
        NetUpstreamDialer::with_roots(
            Arc::clone(&policies),
            Arc::clone(&connections),
            rustls::RootCertStore::empty(),
        )
        .expect("NetUpstreamDialer"),
    );

    let hit_count = Arc::new(AtomicUsize::new(0));
    let loopback_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let loopback_port = loopback_listener.local_addr().unwrap().port();
    let hit_bg = Arc::clone(&hit_count);
    let accept_task = tokio::spawn(async move {
        while let Ok((_sock, _)) = loopback_listener.accept().await {
            hit_bg.fetch_add(1, Ordering::SeqCst);
        }
    });

    for forbidden_target in [
        ("127.0.0.1", loopback_port),
        ("::1", loopback_port),
        ("198.19.254.1", 443),
        ("0.0.0.0", 443),
        ("secret.internal", 443),
    ] {
        let err = dialer
            .dial_upstream(forbidden_target.0, forbidden_target.1, false)
            .await
            .err()
            .unwrap_or_else(|| panic!("expected denial for {}", forbidden_target.0));
        assert_eq!(
            err.code,
            ErrorCode::EndpointDenied,
            "wrong error code for {}: {err}",
            forbidden_target.0
        );
    }
    assert!(
        dialer
            .dial_upstream("gateway.containers.internal", 443, false)
            .await
            .is_err(),
        "gateway.containers.internal must not dial host"
    );

    // 3. End-to-end ScbProxy wired with NetUpstreamDialer refuses loopback dial from guest.
    let ca_dir = tempdir().expect("ca tempdir");
    let ca_path = ca_dir.path().join("egress-ca-keypair.pem");
    let egress_auth = EgressAuthority::load_or_create_cert_authority(&ca_path).expect("persist CA");
    let scb_ca = Arc::new(CertAuthority::load_from_file(&ca_path).expect("CertAuthority::load"));
    let guest_cfg = guest_tls_config(scb_ca.root_cert_store().expect("roots"));

    let grant_store = GrantStore::new();
    let ph = "scb_ph_v1_ssrf_ffffffffffffffffff";
    grant_store
        .set_grants_json(&[placeholder_grant(
            "g-ssrf",
            "127.0.0.1",
            ph,
            "SSRF_SECRET_NEVER_SENT",
        )])
        .expect("set grant");

    let scb_proxy = Arc::new(ScbProxy::new(grant_store, scb_ca, dialer));
    let (client, server) = tokio::io::duplex(64 * 1024);
    let scb_task = tokio::spawn(async move {
        let _ = scb_proxy
            .serve_intercepted_tls(server, Some("127.0.0.1"), Some(443))
            .await;
    });

    let tls = TlsConnector::from(guest_cfg)
        .connect(ServerName::try_from("127.0.0.1").unwrap(), client)
        .await
        .expect("guest TLS to ScbProxy");
    let mut reader = BufReader::new(tls);
    let mut req = String::new();
    let _ = write!(
        req,
        "GET /admin HTTP/1.1\r\nHost: 127.0.0.1\r\nAuthorization: Bearer {ph}\r\nConnection: close\r\n\r\n"
    );
    let resp = send_http_wire(&mut reader, &req, false)
        .await
        .expect("SSRF denial response");
    assert_eq!(resp.status, 403);
    assert_eq!(resp.header("x-scb-error"), Some("scb_endpoint_denied"));
    assert_eq!(hit_count.load(Ordering::SeqCst), 0);
    assert_eq!(egress_auth.ca_pem(), egress_auth.ca_pem());

    drop(reader);
    scb_task.abort();
    accept_task.abort();
}
