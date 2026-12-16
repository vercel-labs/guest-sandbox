//! `smoltcp::Interface` single-owner reactor loop, bounded TCP acceptor, and `AllowAll`
//! UDP forwarder with 90s idle reaping.

use crate::egress::{
    classify_with_dest, permits_address, plan_flow_with_scb, ConnectionRegistry, FlowClass,
    FlowCloser, Step,
};
use crate::error::{NetError, NetResult};
use crate::network::dhcp::DhcpServer;
use crate::network::dns::DnsServer;
use crate::network::frame_tap::FrameTap;
use crate::network::tap::{
    create_interface, gateway_smoltcp_ip, FilteredEndpoint, TapDevice, GATEWAY_IP, HOST_IP,
    HOST_LOOPBACK_IP,
};
use crate::network::NetBackend;
use crate::policy::{is_service_vip, unmap_ip, PolicyMode, PolicySnapshot};
use smoltcp::iface::{Interface, SocketHandle, SocketSet};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    EthernetFrame, EthernetProtocol, IpAddress, IpEndpoint, IpListenEndpoint, IpProtocol,
    Ipv4Packet, TcpPacket, UdpPacket, DHCP_SERVER_PORT,
};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket as TokioUdpSocket;
use tokio::sync::{mpsc, oneshot, watch, Notify, Semaphore};

/// Maximum queued/half-open `Listen` + `SynReceived` TCP sockets.
pub const MAX_LISTEN_BACKLOG: usize = 128;

/// Maximum concurrent tracked TCP sockets in `smoltcp` `SocketSet`.
pub const MAX_ACTIVE_TCP_SOCKETS: usize = 512;

/// Idle timeout for forwarded `AllowAll` UDP flows.
pub const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(90);

const TCP_RING_CAPACITY: usize = 64 * 1024;
const UDP_SOCKET_SLOTS: usize = 64;
const UDP_PAYLOAD_BYTES: usize = 2048;
const DNS_UDP_PORT: u16 = 53;
const MAX_UDP_LISTENERS: usize = 256;
const MAX_UDP_FLOWS: usize = 512;
const MAX_DNS_CONCURRENT_TASKS: usize = 64;
const TIME_WAIT_LINGER: Duration = Duration::from_secs(2);
const FIN_WAIT2_TIMEOUT: Duration = Duration::from_secs(30);
const SYN_BACKLOG_TIMEOUT: Duration = Duration::from_secs(5);

/// Validates an `AllowAll` direct IP target.
///
/// Refuses invalid/service-VIP/`subnets.deny`/unpermitted addresses, and maps
/// `192.168.64.1` -> `127.0.0.1` ONLY when `192.168.64.1/32` is explicitly allowed
/// and `127.0.0.1` is not in `subnets.deny`.
#[must_use]
pub fn allows_direct_target(snapshot: &PolicySnapshot, destination: IpAddr) -> Option<IpAddr> {
    let addr = unmap_ip(destination);
    if is_service_vip(addr) || snapshot.subnets.denies(addr) {
        return None;
    }
    if !permits_address(snapshot, addr) {
        return None;
    }
    if addr == IpAddr::V4(HOST_IP) {
        if !snapshot.subnets.allows_exact_ipv4(HOST_IP)
            || snapshot.subnets.denies(IpAddr::V4(HOST_LOOPBACK_IP))
        {
            return None;
        }
        return Some(IpAddr::V4(HOST_LOOPBACK_IP));
    }
    Some(addr)
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct TcpFourTuple {
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct UdpFourTuple {
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

#[allow(clippy::struct_excessive_bools)]
struct TcpBridgeShared {
    rx_buf: VecDeque<u8>,
    tx_buf: VecDeque<u8>,
    guest_eof: bool,
    host_eof: bool,
    aborted: bool,
    closed: bool,
    rx_waker: Option<Waker>,
    tx_waker: Option<Waker>,
    reactor_notify: Arc<Notify>,
}

impl TcpBridgeShared {
    fn new(reactor_notify: Arc<Notify>) -> Self {
        Self {
            rx_buf: VecDeque::with_capacity(4096),
            tx_buf: VecDeque::with_capacity(4096),
            guest_eof: false,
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

struct TcpBridgeCloser {
    shared: Arc<Mutex<TcpBridgeShared>>,
}

impl FlowCloser for TcpBridgeCloser {
    fn close(&self) {
        let notify = {
            let mut guard = self
                .shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.aborted = true;
            guard.wake_both();
            Arc::clone(&guard.reactor_notify)
        };
        notify.notify_one();
    }
}

/// Async stream bridging a `smoltcp` TCP socket inside the reactor to a spawned Tokio task.
pub(crate) struct SmoltcpTcpStream {
    shared: Arc<Mutex<TcpBridgeShared>>,
}

impl SmoltcpTcpStream {
    fn new(shared: Arc<Mutex<TcpBridgeShared>>) -> Self {
        Self { shared }
    }

    pub(crate) fn closer(&self) -> Arc<dyn FlowCloser> {
        Arc::new(TcpBridgeCloser {
            shared: Arc::clone(&self.shared),
        })
    }
}

impl Drop for SmoltcpTcpStream {
    fn drop(&mut self) {
        let notify = {
            let mut guard = self
                .shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !guard.host_eof {
                guard.aborted = true;
            }
            guard.closed = true;
            guard.wake_both();
            Arc::clone(&guard.reactor_notify)
        };
        notify.notify_one();
    }
}

impl AsyncRead for SmoltcpTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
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
                "TCP flow aborted",
            )));
        }
        if guard.guest_eof || guard.closed {
            return Poll::Ready(Ok(()));
        }
        guard.rx_waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl AsyncWrite for SmoltcpTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let mut guard = self
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.aborted || guard.closed {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TCP flow closed",
            )));
        }
        if guard.host_eof {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "TCP flow shut down",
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

#[derive(Clone, Copy, Eq, PartialEq)]
enum TcpCloseState {
    Open,
    FinSent,
    AbortSent,
}

struct TcpEntry {
    handle: SocketHandle,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    is_dns: bool,
    spawned: bool,
    saw_syn_received: bool,
    created_at: Instant,
    close_state: TcpCloseState,
    time_wait_since: Option<Instant>,
    fin_wait2_since: Option<Instant>,
    bridge: Option<Arc<Mutex<TcpBridgeShared>>>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for TcpEntry {
    fn drop(&mut self) {
        if let Some(bridge) = self.bridge.take() {
            let mut guard = bridge
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            guard.closed = true;
            guard.aborted = true;
            guard.wake_both();
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

struct DnsUdpReply {
    meta: udp::UdpMetadata,
    payload: Vec<u8>,
}

struct UdpFlowHandle {
    tx_to_remote: mpsc::Sender<Vec<u8>>,
    last_active: Instant,
    closed_flag: Arc<AtomicBool>,
    revision: u64,
    generation: u64,
}

struct UdpFlowCloser {
    cancel_tx: watch::Sender<bool>,
    closed_flag: Arc<AtomicBool>,
}

impl FlowCloser for UdpFlowCloser {
    fn close(&self) {
        self.closed_flag.store(true, Ordering::Release);
        let _ = self.cancel_tx.send(true);
    }
}

struct UdpReplyMessage {
    listener_key: (Ipv4Addr, u16),
    flow_tuple: UdpFourTuple,
    flow_revision: u64,
    flow_generation: u64,
    meta: udp::UdpMetadata,
    payload: Vec<u8>,
}

struct UdpListenerEntry {
    handle: SocketHandle,
    last_active: Instant,
}

/// Runs the single-owner `smoltcp` reactor loop over `tap` until `shutdown_rx` signals or
/// the underlying frame transport closes.
#[allow(clippy::too_many_lines)]
pub(crate) async fn run_reactor<T: FrameTap>(
    backend: Arc<NetBackend>,
    mut tap: T,
    dns_server: DnsServer,
    mut shutdown_rx: watch::Receiver<bool>,
    ready: Option<oneshot::Sender<()>>,
) -> NetResult<()> {
    let start_instant = Instant::now();
    let mut tap_dev = TapDevice::new();
    let mut iface = create_interface(&mut tap_dev, smol_now(start_instant));
    let mut sockets = SocketSet::new(vec![]);

    let dns_udp_rx =
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; 64 * 2048]);
    let dns_udp_tx =
        udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 64], vec![0u8; 64 * 2048]);
    let mut dns_udp_socket = udp::Socket::new(dns_udp_rx, dns_udp_tx);
    dns_udp_socket
        .bind(IpListenEndpoint {
            addr: Some(gateway_smoltcp_ip()),
            port: DNS_UDP_PORT,
        })
        .map_err(|err| NetError::Backend(format!("bind smoltcp UDP DNS socket: {err}")))?;
    let dns_udp_handle = sockets.add(dns_udp_socket);

    let mut dhcp = DhcpServer::new();
    let endpoint_filter =
        FilteredEndpoint::new(Arc::clone(&backend.policies), backend.services.clone());
    let reactor_notify = Arc::new(Notify::new());

    let (dns_reply_tx, mut dns_reply_rx) = mpsc::channel::<DnsUdpReply>(256);
    let (udp_reply_tx, mut udp_reply_rx) = mpsc::channel::<UdpReplyMessage>(512);
    let dns_semaphore = Arc::new(Semaphore::new(MAX_DNS_CONCURRENT_TASKS));

    let mut tcp_entries: HashMap<TcpFourTuple, TcpEntry> = HashMap::new();
    let mut udp_listeners: HashMap<(Ipv4Addr, u16), UdpListenerEntry> = HashMap::new();
    let mut udp_flows: HashMap<UdpFourTuple, UdpFlowHandle> = HashMap::new();
    let mut next_udp_flow_generation = 0_u64;

    if let Some(tx) = ready {
        let _ = tx.send(());
    }

    let mut rx_buf = vec![0u8; 65_536];
    let mut last_udp_reap = Instant::now();

    loop {
        if *shutdown_rx.borrow() {
            break;
        }

        let now_std = Instant::now();
        let now_smol = smol_now(start_instant);

        // Drain outbound DNS replies from worker tasks.
        while let Ok(reply) = dns_reply_rx.try_recv() {
            let sock = sockets.get_mut::<udp::Socket>(dns_udp_handle);
            let _ = sock.send_slice(&reply.payload, reply.meta);
        }

        // Drain outbound UDP forwarder replies from worker tasks, dropping any
        // queued reply whose flow was closed, superseded, or belongs to a revoked
        // or expired policy revision.
        let current_policy = backend.policies.current();
        while let Ok(reply) = udp_reply_rx.try_recv() {
            if !udp_reply_is_authorized(&current_policy, &udp_flows, &reply) {
                continue;
            }
            if let Some(flow) = udp_flows.get_mut(&reply.flow_tuple) {
                flow.last_active = now_std;
            }
            if let Some(listener) = udp_listeners.get_mut(&reply.listener_key) {
                listener.last_active = now_std;
                let sock = sockets.get_mut::<udp::Socket>(listener.handle);
                let _ = sock.send_slice(&reply.payload, reply.meta);
            }
        }

        // Poll smoltcp and service all TCP/UDP sockets.
        iface.poll(now_smol, &mut tap_dev, &mut sockets);
        service_dns_udp(
            &mut sockets,
            dns_udp_handle,
            &dns_server,
            &dns_reply_tx,
            &dns_semaphore,
            &reactor_notify,
        );
        service_forwarded_udp(
            &backend,
            &mut sockets,
            &mut udp_listeners,
            &mut udp_flows,
            &mut next_udp_flow_generation,
            &udp_reply_tx,
            &reactor_notify,
            now_std,
        )
        .await;
        let tcp_changed = service_tcp_sockets(
            &backend,
            &dns_server,
            &dns_semaphore,
            &mut sockets,
            &mut tcp_entries,
            &reactor_notify,
        );
        if tcp_changed {
            iface.poll(now_smol, &mut tap_dev, &mut sockets);
        }
        reap_closed_tcp_sockets(&mut sockets, &mut tcp_entries, now_std);
        flush_tap_tx(&mut tap_dev, &tap, &mut shutdown_rx).await?;
        if *shutdown_rx.borrow() {
            break;
        }

        if now_std.duration_since(last_udp_reap) >= Duration::from_secs(5) {
            reap_idle_udp(&mut sockets, &mut udp_listeners, &mut udp_flows, now_std);
            last_udp_reap = now_std;
        }

        let delay = iface
            .poll_delay(now_smol, &sockets)
            .map(|d| Duration::from_millis(d.total_millis().max(1)));
        let sleep_dur = delay
            .unwrap_or(Duration::from_secs(1))
            .min(Duration::from_secs(1));

        tokio::select! {
            biased;
            res = shutdown_rx.changed() => {
                if res.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            () = reactor_notify.notified() => {}
            () = tokio::time::sleep(sleep_dur) => {}
            res = tap.recv_frame(&mut rx_buf) => {
                match res {
                    Ok(n) => {
                        process_rx_frame(
                            &backend,
                            &endpoint_filter,
                            &mut dhcp,
                            &mut iface,
                            &mut tap_dev,
                            &mut sockets,
                            &mut tcp_entries,
                            &mut udp_listeners,
                            &rx_buf[..n],
                            start_instant,
                        );
                        // Drain any immediately queued frames one by one so concurrent SYNs never collide.
                        for _ in 0..63 {
                            match tap.try_recv_frame(&mut rx_buf) {
                                Ok(m) => {
                                    process_rx_frame(
                                        &backend,
                                        &endpoint_filter,
                                        &mut dhcp,
                                        &mut iface,
                                        &mut tap_dev,
                                        &mut sockets,
                                        &mut tcp_entries,
                                        &mut udp_listeners,
                                        &rx_buf[..m],
                                        start_instant,
                                    );
                                }
                                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                                Err(_) => break,
                            }
                        }
                        reap_closed_tcp_sockets(&mut sockets, &mut tcp_entries, Instant::now());
                        flush_tap_tx(&mut tap_dev, &tap, &mut shutdown_rx).await?;
                    }
                    Err(err) => {
                        if *shutdown_rx.borrow() {
                            break;
                        }
                        return Err(NetError::Backend(format!("serve net fd: {err}")));
                    }
                }
            }
        }
    }

    // Abort remaining bridged TCP sockets cleanly on reactor exit.
    for (_, entry) in tcp_entries.drain() {
        let handle = entry.handle;
        drop(entry);
        sockets.remove(handle);
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn process_rx_frame(
    backend: &NetBackend,
    filter: &FilteredEndpoint,
    dhcp: &mut DhcpServer,
    iface: &mut Interface,
    tap_dev: &mut TapDevice,
    sockets: &mut SocketSet<'_>,
    tcp_entries: &mut HashMap<TcpFourTuple, TcpEntry>,
    udp_listeners: &mut HashMap<(Ipv4Addr, u16), UdpListenerEntry>,
    frame: &[u8],
    start_instant: Instant,
) {
    if DhcpServer::is_dhcp_request_frame(frame) {
        if let Some(reply) = dhcp.handle_frame(frame) {
            tap_dev.push_rx_bypass_tx(reply);
        }
        return;
    }

    if !filter.allows_ethernet_frame(frame) {
        return;
    }

    if let Some(icmp_reply) = filter.try_build_icmp_echo_reply(frame) {
        tap_dev.push_rx_bypass_tx(icmp_reply);
        return;
    }

    let mut inserted_syn_tuple = None;
    if let Some((tuple, is_pure_syn)) = inspect_ipv4_tcp(frame) {
        if is_pure_syn {
            inserted_syn_tuple = ensure_tcp_listener_for_syn(sockets, tcp_entries, tuple);
        }
    } else if let Some((dst_ip, dst_port)) = inspect_ipv4_udp(frame) {
        if !ensure_udp_listener(backend, sockets, udp_listeners, dst_ip, dst_port) {
            return;
        }
    }

    tap_dev.push_rx(frame.to_vec());
    iface.poll(smol_now(start_instant), tap_dev, sockets);

    if let Some(tuple) = inserted_syn_tuple {
        if let Some(entry) = tcp_entries.get_mut(&tuple) {
            let state = sockets.get::<tcp::Socket>(entry.handle).state();
            if state == tcp::State::Listen {
                if let Some(removed) = tcp_entries.remove(&tuple) {
                    sockets.remove(removed.handle);
                }
            } else if matches!(state, tcp::State::SynReceived | tcp::State::Established) {
                entry.saw_syn_received = true;
            }
        }
    }
}

fn ensure_tcp_listener_for_syn(
    sockets: &mut SocketSet<'_>,
    tcp_entries: &mut HashMap<TcpFourTuple, TcpEntry>,
    tuple: TcpFourTuple,
) -> Option<TcpFourTuple> {
    if let Some(existing) = tcp_entries.get(&tuple) {
        let state = sockets.get::<tcp::Socket>(existing.handle).state();
        if matches!(state, tcp::State::Closed | tcp::State::TimeWait)
            || (existing.saw_syn_received && state == tcp::State::Listen)
        {
            if let Some(old) = tcp_entries.remove(&tuple) {
                let handle = old.handle;
                drop(old);
                sockets.remove(handle);
            }
        }
    }
    if tcp_entries.contains_key(&tuple) {
        return None;
    }
    let listen_backlog_count = tcp_entries
        .values()
        .filter(|e| {
            matches!(
                sockets.get::<tcp::Socket>(e.handle).state(),
                tcp::State::Listen | tcp::State::SynReceived
            )
        })
        .count();
    if tcp_entries.len() >= MAX_ACTIVE_TCP_SOCKETS || listen_backlog_count >= MAX_LISTEN_BACKLOG {
        return None;
    }
    let rx_b = tcp::SocketBuffer::new(vec![0u8; TCP_RING_CAPACITY]);
    let tx_b = tcp::SocketBuffer::new(vec![0u8; TCP_RING_CAPACITY]);
    let mut sock = tcp::Socket::new(rx_b, tx_b);
    let listen_ep = IpListenEndpoint {
        addr: Some(IpAddress::Ipv4(tuple.dst_ip)),
        port: tuple.dst_port,
    };
    if sock.listen(listen_ep).is_ok() {
        let handle = sockets.add(sock);
        let is_dns = tuple.dst_ip == GATEWAY_IP && tuple.dst_port == DNS_UDP_PORT;
        tcp_entries.insert(
            tuple,
            TcpEntry {
                handle,
                dst_ip: tuple.dst_ip,
                dst_port: tuple.dst_port,
                is_dns,
                spawned: false,
                saw_syn_received: false,
                created_at: Instant::now(),
                close_state: TcpCloseState::Open,
                time_wait_since: None,
                fin_wait2_since: None,
                bridge: None,
                task: None,
            },
        );
        return Some(tuple);
    }
    None
}

fn ensure_udp_listener(
    backend: &NetBackend,
    sockets: &mut SocketSet<'_>,
    udp_listeners: &mut HashMap<(Ipv4Addr, u16), UdpListenerEntry>,
    dst_ip: Ipv4Addr,
    dst_port: u16,
) -> bool {
    let is_control_udp =
        (dst_ip == GATEWAY_IP && dst_port == DNS_UDP_PORT) || dst_port == DHCP_SERVER_PORT;
    if is_control_udp {
        return true;
    }
    let current = backend.policies.current();
    if current.mode != PolicyMode::AllowAll
        || allows_direct_target(&current, IpAddr::V4(dst_ip)).is_none()
    {
        return false;
    }
    let key = (dst_ip, dst_port);
    if !udp_listeners.contains_key(&key) && udp_listeners.len() < MAX_UDP_LISTENERS {
        let rx_b = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; UDP_SOCKET_SLOTS],
            vec![0u8; UDP_SOCKET_SLOTS * UDP_PAYLOAD_BYTES],
        );
        let tx_b = udp::PacketBuffer::new(
            vec![udp::PacketMetadata::EMPTY; UDP_SOCKET_SLOTS],
            vec![0u8; UDP_SOCKET_SLOTS * UDP_PAYLOAD_BYTES],
        );
        let mut sock = udp::Socket::new(rx_b, tx_b);
        if sock
            .bind(IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(dst_ip)),
                port: dst_port,
            })
            .is_ok()
        {
            let handle = sockets.add(sock);
            udp_listeners.insert(
                key,
                UdpListenerEntry {
                    handle,
                    last_active: Instant::now(),
                },
            );
        }
    }
    true
}

trait TapPushTxExt {
    fn push_rx_bypass_tx(&mut self, frame: Vec<u8>);
}

impl TapPushTxExt for TapDevice {
    fn push_rx_bypass_tx(&mut self, frame: Vec<u8>) {
        use smoltcp::phy::{Device, TxToken};
        if let Some(tx) = self.transmit(SmolInstant::from_millis(0)) {
            tx.consume(frame.len(), |buf| buf.copy_from_slice(&frame));
        }
    }
}

async fn flush_tap_tx<T: FrameTap>(
    tap_dev: &mut TapDevice,
    tap: &T,
    shutdown_rx: &mut watch::Receiver<bool>,
) -> NetResult<()> {
    while let Some(frame) = tap_dev.pop_tx() {
        match tap.try_send_frame(&frame) {
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                if *shutdown_rx.borrow() {
                    return Ok(());
                }
                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            return Ok(());
                        }
                    }
                    _ = tap.send_frame(&frame) => {}
                }
            }
            Ok(_) | Err(_) => {}
        }
    }
    Ok(())
}

fn service_dns_udp(
    sockets: &mut SocketSet<'_>,
    dns_udp_handle: SocketHandle,
    dns_server: &DnsServer,
    reply_tx: &mpsc::Sender<DnsUdpReply>,
    dns_semaphore: &Arc<Semaphore>,
    reactor_notify: &Arc<Notify>,
) {
    let sock = sockets.get_mut::<udp::Socket>(dns_udp_handle);
    while let Ok((payload, meta)) = sock.recv() {
        let Ok(permit) = Arc::clone(dns_semaphore).try_acquire_owned() else {
            continue;
        };
        let query_bytes = payload.to_vec();
        let server = dns_server.clone();
        let tx = reply_tx.clone();
        let notify = Arc::clone(reactor_notify);
        tokio::spawn(async move {
            let _permit = permit;
            if let Some(reply_bytes) = server.handle_udp_query(&query_bytes).await {
                let reply_meta = udp::UdpMetadata {
                    endpoint: meta.endpoint,
                    local_address: meta.local_address,
                    meta: smoltcp::phy::PacketMeta::default(),
                };
                if tx
                    .send(DnsUdpReply {
                        meta: reply_meta,
                        payload: reply_bytes,
                    })
                    .await
                    .is_ok()
                {
                    notify.notify_one();
                }
            }
        });
    }
}

const fn is_valid_guest_source_ipv4(ip: Ipv4Addr) -> bool {
    let oct = ip.octets();
    oct[0] == 192
        && oct[1] == 168
        && oct[2] == 64
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && ip.octets()[3] != GATEWAY_IP.octets()[3]
        && ip.octets()[3] != HOST_IP.octets()[3]
}

fn udp_reply_is_authorized(
    current_policy: &PolicySnapshot,
    udp_flows: &HashMap<UdpFourTuple, UdpFlowHandle>,
    reply: &UdpReplyMessage,
) -> bool {
    if current_policy.mode != PolicyMode::AllowAll
        || current_policy.expired()
        || current_policy.revision != reply.flow_revision
    {
        return false;
    }
    let Some(flow) = udp_flows.get(&reply.flow_tuple) else {
        return false;
    };
    flow.generation == reply.flow_generation
        && flow.revision == reply.flow_revision
        && !flow.closed_flag.load(Ordering::Acquire)
}

#[allow(clippy::too_many_arguments)]
async fn service_forwarded_udp(
    backend: &NetBackend,
    sockets: &mut SocketSet<'_>,
    udp_listeners: &mut HashMap<(Ipv4Addr, u16), UdpListenerEntry>,
    udp_flows: &mut HashMap<UdpFourTuple, UdpFlowHandle>,
    next_udp_flow_generation: &mut u64,
    udp_reply_tx: &mpsc::Sender<UdpReplyMessage>,
    reactor_notify: &Arc<Notify>,
    now: Instant,
) {
    let keys: Vec<(Ipv4Addr, u16)> = udp_listeners.keys().copied().collect();
    for key in keys {
        let Some(listener) = udp_listeners.get_mut(&key) else {
            continue;
        };
        let mut received = Vec::new();
        {
            let sock = sockets.get_mut::<udp::Socket>(listener.handle);
            while let Ok((payload, meta)) = sock.recv() {
                received.push((payload.to_vec(), meta));
            }
        }
        for (data, meta) in received {
            listener.last_active = now;
            let current = backend.policies.current();
            if current.mode != PolicyMode::AllowAll || current.expired() {
                continue;
            }
            backend.connections.revoke_async(current.revision).await;
            let Some(target_ip) = allows_direct_target(&current, IpAddr::V4(key.0)) else {
                continue;
            };
            let IpAddress::Ipv4(src_v4) = meta.endpoint.addr;
            if !is_valid_guest_source_ipv4(src_v4) {
                continue;
            }
            let tuple = UdpFourTuple {
                src_ip: src_v4,
                src_port: meta.endpoint.port,
                dst_ip: key.0,
                dst_port: key.1,
            };

            let needs_new = udp_flows.get(&tuple).is_none_or(|f| {
                f.revision != current.revision || f.closed_flag.load(Ordering::Acquire)
            });

            if needs_new {
                let removing_existing = udp_flows.remove(&tuple).is_some();
                if !removing_existing && udp_flows.len() >= MAX_UDP_FLOWS {
                    continue;
                }
                *next_udp_flow_generation = next_udp_flow_generation.wrapping_add(1);
                let generation = *next_udp_flow_generation;
                if let Some(flow) = spawn_udp_flow(
                    &backend.connections,
                    current.revision,
                    generation,
                    tuple,
                    target_ip,
                    meta,
                    udp_reply_tx.clone(),
                    Arc::clone(reactor_notify),
                    now,
                ) {
                    udp_flows.insert(tuple, flow);
                }
            }

            if let Some(flow) = udp_flows.get_mut(&tuple) {
                flow.last_active = now;
                let _ = flow.tx_to_remote.try_send(data);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_udp_flow(
    connections: &Arc<ConnectionRegistry>,
    revision: u64,
    generation: u64,
    tuple: UdpFourTuple,
    target_ip: IpAddr,
    client_meta: udp::UdpMetadata,
    reply_tx: mpsc::Sender<UdpReplyMessage>,
    reactor_notify: Arc<Notify>,
    now: Instant,
) -> Option<UdpFlowHandle> {
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let closed_flag = Arc::new(AtomicBool::new(false));
    let closer = Arc::new(UdpFlowCloser {
        cancel_tx,
        closed_flag: Arc::clone(&closed_flag),
    });
    let reg = connections.add_for_revision(revision, closer)?;
    let (tx_to_remote, mut rx_from_guest) = mpsc::channel::<Vec<u8>>(64);
    let closed_task = Arc::clone(&closed_flag);

    tokio::spawn(async move {
        let _reg = reg;
        let bind_addr: SocketAddr = match target_ip {
            IpAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
            IpAddr::V6(_) => SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0)),
        };
        let Ok(udp_sock) = TokioUdpSocket::bind(bind_addr).await else {
            closed_task.store(true, Ordering::Release);
            return;
        };
        if udp_sock
            .connect(SocketAddr::new(target_ip, tuple.dst_port))
            .await
            .is_err()
        {
            closed_task.store(true, Ordering::Release);
            return;
        }

        let mut remote_buf = vec![0u8; 4096];
        let idle = tokio::time::sleep(UDP_IDLE_TIMEOUT);
        tokio::pin!(idle);

        loop {
            tokio::select! {
                biased;
                _ = cancel_rx.changed() => {
                    if *cancel_rx.borrow() {
                        break;
                    }
                }
                () = &mut idle => {
                    break;
                }
                maybe_pkt = rx_from_guest.recv() => {
                    let Some(pkt) = maybe_pkt else { break; };
                    idle.as_mut().reset(tokio::time::Instant::now() + UDP_IDLE_TIMEOUT);
                    if udp_sock.send(&pkt).await.is_err() {
                        break;
                    }
                }
                recv_res = udp_sock.recv(&mut remote_buf) => {
                    match recv_res {
                        Ok(n) => {
                            idle.as_mut().reset(tokio::time::Instant::now() + UDP_IDLE_TIMEOUT);
                            let msg = UdpReplyMessage {
                                listener_key: (tuple.dst_ip, tuple.dst_port),
                                flow_tuple: tuple,
                                flow_revision: revision,
                                flow_generation: generation,
                                meta: udp::UdpMetadata {
                                    endpoint: IpEndpoint {
                                        addr: client_meta.endpoint.addr,
                                        port: client_meta.endpoint.port,
                                    },
                                    local_address: Some(IpAddress::Ipv4(tuple.dst_ip)),
                                    meta: smoltcp::phy::PacketMeta::default(),
                                },
                                payload: remote_buf[..n].to_vec(),
                            };
                            if reply_tx.send(msg).await.is_err() {
                                break;
                            }
                            reactor_notify.notify_one();
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        closed_task.store(true, Ordering::Release);
    });

    Some(UdpFlowHandle {
        tx_to_remote,
        last_active: now,
        closed_flag,
        revision,
        generation,
    })
}

fn reap_idle_udp(
    sockets: &mut SocketSet<'_>,
    udp_listeners: &mut HashMap<(Ipv4Addr, u16), UdpListenerEntry>,
    udp_flows: &mut HashMap<UdpFourTuple, UdpFlowHandle>,
    now: Instant,
) {
    udp_flows.retain(|_, flow| {
        !flow.closed_flag.load(Ordering::Acquire)
            && now.duration_since(flow.last_active) < UDP_IDLE_TIMEOUT
    });

    let mut to_remove = Vec::new();
    for (key, entry) in udp_listeners.iter() {
        let has_active_flow = udp_flows
            .keys()
            .any(|ft| ft.dst_ip == key.0 && ft.dst_port == key.1);
        if !has_active_flow && now.duration_since(entry.last_active) >= UDP_IDLE_TIMEOUT {
            to_remove.push(*key);
        }
    }
    for key in to_remove {
        if let Some(entry) = udp_listeners.remove(&key) {
            sockets.remove(entry.handle);
        }
    }
}

fn service_tcp_sockets(
    backend: &Arc<NetBackend>,
    dns_server: &DnsServer,
    dns_semaphore: &Arc<Semaphore>,
    sockets: &mut SocketSet<'_>,
    tcp_entries: &mut HashMap<TcpFourTuple, TcpEntry>,
    reactor_notify: &Arc<Notify>,
) -> bool {
    let mut changed = false;

    for entry in tcp_entries.values_mut() {
        let sock = sockets.get_mut::<tcp::Socket>(entry.handle);
        changed |= service_one_tcp_socket(
            backend,
            dns_server,
            dns_semaphore,
            sock,
            entry,
            reactor_notify,
        );
    }

    changed
}

fn reap_closed_tcp_sockets(
    sockets: &mut SocketSet<'_>,
    tcp_entries: &mut HashMap<TcpFourTuple, TcpEntry>,
    now: Instant,
) {
    let mut to_reap = Vec::new();
    for (tuple, entry) in tcp_entries.iter_mut() {
        let sock = sockets.get::<tcp::Socket>(entry.handle);
        let state = sock.state();
        if state != tcp::State::FinWait2 {
            entry.fin_wait2_since = None;
        }
        match state {
            tcp::State::Closed => to_reap.push(*tuple),
            tcp::State::Listen
                if entry.saw_syn_received
                    || now.duration_since(entry.created_at) >= SYN_BACKLOG_TIMEOUT =>
            {
                to_reap.push(*tuple);
            }
            tcp::State::SynReceived => {
                entry.saw_syn_received = true;
                if now.duration_since(entry.created_at) >= SYN_BACKLOG_TIMEOUT {
                    to_reap.push(*tuple);
                }
            }
            tcp::State::Established => {
                entry.saw_syn_received = true;
            }
            tcp::State::FinWait2 => {
                let started = entry.fin_wait2_since.get_or_insert(now);
                if now.duration_since(*started) >= FIN_WAIT2_TIMEOUT {
                    to_reap.push(*tuple);
                }
            }
            tcp::State::TimeWait => {
                let started = entry.time_wait_since.get_or_insert(now);
                let bridge_done = entry.bridge.as_ref().is_none_or(|b| {
                    let g = b.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
                    g.closed || g.aborted
                });
                if bridge_done && now.duration_since(*started) >= TIME_WAIT_LINGER {
                    to_reap.push(*tuple);
                }
            }
            _ => {}
        }
    }

    for tuple in to_reap {
        if let Some(entry) = tcp_entries.remove(&tuple) {
            let handle = entry.handle;
            drop(entry);
            sockets.remove(handle);
        }
    }
}

fn service_one_tcp_socket(
    backend: &Arc<NetBackend>,
    dns_server: &DnsServer,
    dns_semaphore: &Arc<Semaphore>,
    sock: &mut tcp::Socket<'_>,
    entry: &mut TcpEntry,
    reactor_notify: &Arc<Notify>,
) -> bool {
    let mut changed = false;
    let state = sock.state();
    if matches!(state, tcp::State::SynReceived | tcp::State::Established) {
        entry.saw_syn_received = true;
    }

    // Spawn handler immediately on Established or may_send(), NOT gated on may_recv()!
    if !entry.spawned && (state == tcp::State::Established || sock.may_send()) {
        entry.spawned = true;
        let shared = Arc::new(Mutex::new(TcpBridgeShared::new(Arc::clone(reactor_notify))));
        let stream = SmoltcpTcpStream::new(Arc::clone(&shared));
        entry.bridge = Some(shared);
        changed = true;
        if entry.is_dns {
            if let Ok(permit) = Arc::clone(dns_semaphore).try_acquire_owned() {
                let srv = dns_server.clone();
                entry.task = Some(tokio::spawn(async move {
                    let _permit = permit;
                    let _ = srv.serve_tcp_stream(stream).await;
                }));
            } else {
                sock.abort();
            }
        } else {
            let backend = Arc::clone(backend);
            let dst_ip = IpAddr::V4(entry.dst_ip);
            let dst_port = entry.dst_port;
            let closer = stream.closer();
            entry.task = Some(tokio::spawn(async move {
                backend
                    .forward_tcp_with_closer(stream, dst_ip, dst_port, Some(closer))
                    .await;
            }));
        }
    }

    if let Some(bridge) = &entry.bridge {
        let mut guard = bridge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        changed |= pump_tcp_bridge(sock, &mut entry.close_state, &mut guard);
    }

    changed
}

fn pump_tcp_bridge(
    sock: &mut tcp::Socket<'_>,
    close_state: &mut TcpCloseState,
    guard: &mut TcpBridgeShared,
) -> bool {
    let mut changed = false;
    let room = TCP_RING_CAPACITY.saturating_sub(guard.rx_buf.len());
    if room > 0 && sock.can_recv() {
        let mut total_read = 0usize;
        let mut tmp = [0u8; 8192];
        while total_read < room && sock.can_recv() {
            let max_take = (room - total_read).min(tmp.len());
            match sock.recv_slice(&mut tmp[..max_take]) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    guard.rx_buf.extend(&tmp[..n]);
                    total_read += n;
                }
            }
        }
        if total_read > 0 {
            changed = true;
            if let Some(w) = guard.rx_waker.take() {
                w.wake();
            }
        }
    }

    if !sock.may_recv() && sock.recv_queue() == 0 && !guard.guest_eof {
        guard.guest_eof = true;
        changed = true;
        if let Some(w) = guard.rx_waker.take() {
            w.wake();
        }
    }

    if !guard.tx_buf.is_empty() && sock.can_send() {
        let mut total_sent = 0usize;
        while !guard.tx_buf.is_empty() && sock.can_send() {
            let (front, _) = guard.tx_buf.as_slices();
            match sock.send_slice(front) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    guard.tx_buf.drain(..n);
                    total_sent += n;
                }
            }
        }
        if total_sent > 0 {
            changed = true;
            if let Some(w) = guard.tx_waker.take() {
                w.wake();
            }
        }
    }

    if guard.host_eof && guard.tx_buf.is_empty() && *close_state == TcpCloseState::Open {
        sock.close();
        *close_state = TcpCloseState::FinSent;
        changed = true;
    }
    if guard.aborted && *close_state != TcpCloseState::AbortSent {
        sock.abort();
        *close_state = TcpCloseState::AbortSent;
        changed = true;
    }
    changed
}

fn inspect_ipv4_tcp(frame: &[u8]) -> Option<(TcpFourTuple, bool)> {
    let eth = EthernetFrame::new_checked(frame).ok()?;
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return None;
    }
    let ip = Ipv4Packet::new_checked(eth.payload()).ok()?;
    if ip.frag_offset() != 0 || ip.next_header() != IpProtocol::Tcp {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    if !tcp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()) {
        return None;
    }
    let is_pure_syn = tcp.syn() && !tcp.ack() && !tcp.rst();
    Some((
        TcpFourTuple {
            src_ip: ip.src_addr(),
            src_port: tcp.src_port(),
            dst_ip: ip.dst_addr(),
            dst_port: tcp.dst_port(),
        },
        is_pure_syn,
    ))
}

fn inspect_ipv4_udp(frame: &[u8]) -> Option<(Ipv4Addr, u16)> {
    let eth = EthernetFrame::new_checked(frame).ok()?;
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return None;
    }
    let ip = Ipv4Packet::new_checked(eth.payload()).ok()?;
    if ip.frag_offset() != 0 || ip.next_header() != IpProtocol::Udp {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    Some((ip.dst_addr(), udp.dst_port()))
}

fn smol_now(start: Instant) -> SmolInstant {
    let elapsed_ms = i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX);
    SmolInstant::from_millis(elapsed_ms)
}

/// Executes Stage A/B TCP egress forwarding for one guest TCP stream.
pub(crate) async fn forward_tcp_impl<S>(
    backend: &NetBackend,
    guest: S,
    destination: IpAddr,
    port: u16,
    custom_closer: Option<Arc<dyn FlowCloser>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let current = backend.policies.current();
    backend.connections.revoke_async(current.revision).await;
    if current.expired() {
        return;
    }

    let Some((cancel_rx, _reg)) = backend
        .connections
        .add_cancel_for_revision(current.revision)
    else {
        return;
    };
    let _custom_reg = if let Some(closer) = custom_closer {
        let Some(reg) = backend
            .connections
            .add_for_revision(current.revision, closer)
        else {
            return;
        };
        Some(reg)
    } else {
        None
    };

    let dest = unmap_ip(destination);
    if dest == IpAddr::V4(HOST_IP) {
        if !backend.allows_host_tcp_port(port) {
            return;
        }
        dial_and_proxy(
            backend,
            guest,
            IpAddr::V4(HOST_LOOPBACK_IP),
            port,
            current.revision,
            cancel_rx,
        )
        .await;
        return;
    }

    if current.mode == PolicyMode::AllowAll && !backend.proxy.has_scb_state() {
        let is_registered_service = backend
            .services
            .as_ref()
            .is_some_and(|services| services.by_ip(dest).is_some());
        if is_registered_service || is_service_vip(dest) {
            return;
        }
        let Some(target) = allows_direct_target(&current, dest) else {
            return;
        };
        dial_and_proxy(backend, guest, target, port, current.revision, cancel_rx).await;
        return;
    }

    forward_tcp_classified(backend, guest, &current, dest, port, cancel_rx).await;
}

async fn forward_tcp_classified<S>(
    backend: &NetBackend,
    mut guest: S,
    current: &PolicySnapshot,
    dest: IpAddr,
    port: u16,
    mut cancel_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let classify_fut = tokio::time::timeout(
        backend.timeouts().read_timeout,
        classify_with_dest(&mut guest, Some(dest)),
    );
    let classification = tokio::select! {
        biased;
        () = wait_watch(&mut cancel_rx) => return,
        res = classify_fut => match res {
            Ok(Ok(c)) => c,
            Ok(Err(_)) | Err(_) => return,
        },
    };

    if current.mode == PolicyMode::AllowAll
        && backend.proxy.has_scb_state()
        && classification.class == FlowClass::Unclassified
    {
        if is_service_vip(dest) {
            return;
        }
        let Some(target) = allows_direct_target(current, dest) else {
            return;
        };
        let prefixed = crate::egress::PrefixedStream::new(classification.prefix, guest);
        dial_and_proxy(backend, prefixed, target, port, current.revision, cancel_rx).await;
        return;
    }

    let service_snap = backend.services.as_ref().map(|s| s.current());
    let scb_arg = if backend.proxy.has_scb_state() {
        Some((&backend.grant_store, true))
    } else {
        None
    };
    let plan = plan_flow_with_scb(
        current,
        service_snap.as_ref(),
        scb_arg,
        classification.class,
        &classification.host,
        Some(dest),
        port,
    );
    if plan.step == Step::Deny {
        return;
    }
    let _ = backend.proxy.execute(guest, classification, &plan).await;
}

async fn dial_and_proxy<S>(
    backend: &NetBackend,
    guest: S,
    target_ip: IpAddr,
    port: u16,
    revision: u64,
    mut cancel_rx: watch::Receiver<bool>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut dial_ctx = backend.connections.dial_context(revision);
    let addr = SocketAddr::new(target_ip, port);
    let connect_fut = tokio::time::timeout(
        backend.timeouts().dial_timeout,
        tokio::net::TcpStream::connect(addr),
    );
    let outbound = tokio::select! {
        biased;
        () = dial_ctx.cancelled() => return,
        () = wait_watch(&mut cancel_rx) => return,
        res = connect_fut => match res {
            Ok(Ok(stream)) => stream,
            _ => return,
        }
    };

    let Some((mut flow_cancel_rx, _flow_reg)) =
        backend.connections.add_cancel_for_revision(revision)
    else {
        return;
    };
    let (mut gr, mut gw) = tokio::io::split(guest);
    let (mut or, mut ow) = tokio::io::split(outbound);
    let g_to_o = async {
        let _ = tokio::io::copy(&mut gr, &mut ow).await;
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut ow).await;
    };
    let o_to_g = async {
        let _ = tokio::io::copy(&mut or, &mut gw).await;
        let _ = tokio::io::AsyncWriteExt::shutdown(&mut gw).await;
    };

    let lease_expiry = async {
        loop {
            let Some(deadline) = backend.proxy.lease_deadline_for_revision(revision) else {
                let current = backend.policies.current();
                if current.revision != revision || current.expired() {
                    break;
                }
                std::future::pending::<()>().await;
                return;
            };
            match deadline.duration_since(std::time::SystemTime::now()) {
                Ok(remaining) if !remaining.is_zero() => {
                    tokio::time::sleep(remaining).await;
                }
                _ => {
                    let current = backend.policies.current();
                    if current.revision != revision || current.expired() {
                        break;
                    }
                    if let Some(updated) = backend.proxy.lease_deadline_for_revision(revision) {
                        if let Ok(rem) = updated.duration_since(std::time::SystemTime::now()) {
                            if !rem.is_zero() {
                                continue;
                            }
                        }
                    }
                    break;
                }
            }
        }
    };

    tokio::select! {
        biased;
        () = wait_watch(&mut flow_cancel_rx) => {}
        () = wait_watch(&mut cancel_rx) => {}
        () = lease_expiry => {}
        _ = async { tokio::join!(g_to_o, o_to_g) } => {}
    }
}

async fn wait_watch(rx: &mut watch::Receiver<bool>) {
    if *rx.borrow_and_update() {
        return;
    }
    while rx.changed().await.is_ok() {
        if *rx.borrow_and_update() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::tap::{GATEWAY_MAC, HOST_MAC};
    use crate::policy::PolicyStore;
    use smoltcp::phy::ChecksumCapabilities;
    use smoltcp::wire::{EthernetAddress, Ipv4Repr, TcpControl, TcpRepr, UdpRepr};

    fn build_ipv4_tcp_frame(
        src_ip: Ipv4Addr,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        control: TcpControl,
        frag_offset: u16,
        corrupt_checksum: bool,
    ) -> Vec<u8> {
        let tcp_repr = TcpRepr {
            src_port,
            dst_port,
            control,
            seq_number: smoltcp::wire::TcpSeqNumber(if control == TcpControl::Rst {
                1001
            } else {
                1000
            }),
            ack_number: None,
            window_len: 65535,
            window_scale: None,
            max_seg_size: Some(1460),
            sack_permitted: false,
            sack_ranges: [None, None, None],
            timestamp: None,
            payload: &[],
        };
        let ip_repr = Ipv4Repr {
            src_addr: src_ip,
            dst_addr: dst_ip,
            next_header: IpProtocol::Tcp,
            payload_len: tcp_repr.buffer_len(),
            hop_limit: 64,
        };
        let mut frame =
            vec![
                0u8;
                EthernetFrame::<&[u8]>::buffer_len(ip_repr.buffer_len() + ip_repr.payload_len)
            ];
        let mut eth = EthernetFrame::new_unchecked(&mut frame);
        eth.set_src_addr(EthernetAddress(HOST_MAC));
        eth.set_dst_addr(EthernetAddress(GATEWAY_MAC));
        eth.set_ethertype(EthernetProtocol::Ipv4);

        let checksums = ChecksumCapabilities::default();
        let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
        ip_repr.emit(&mut ip, &checksums);
        if frag_offset != 0 {
            ip.set_frag_offset(frag_offset);
            ip.fill_checksum();
        }
        let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
        tcp_repr.emit(
            &mut tcp,
            &ip_repr.src_addr.into(),
            &ip_repr.dst_addr.into(),
            &checksums,
        );
        if corrupt_checksum {
            let bad = tcp.checksum().wrapping_add(1);
            tcp.set_checksum(bad);
        }
        frame
    }

    fn build_ipv4_udp_frame(dst_ip: Ipv4Addr, dst_port: u16, frag_offset: u16) -> Vec<u8> {
        let payload = b"hello";
        let udp_repr = UdpRepr {
            src_port: 45000,
            dst_port,
        };
        let ip_repr = Ipv4Repr {
            src_addr: Ipv4Addr::new(192, 168, 64, 2),
            dst_addr: dst_ip,
            next_header: IpProtocol::Udp,
            payload_len: udp_repr.header_len() + payload.len(),
            hop_limit: 64,
        };
        let mut frame =
            vec![
                0u8;
                EthernetFrame::<&[u8]>::buffer_len(ip_repr.buffer_len() + ip_repr.payload_len)
            ];
        let mut eth = EthernetFrame::new_unchecked(&mut frame);
        eth.set_src_addr(EthernetAddress(HOST_MAC));
        eth.set_dst_addr(EthernetAddress(GATEWAY_MAC));
        eth.set_ethertype(EthernetProtocol::Ipv4);

        let checksums = ChecksumCapabilities::default();
        let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
        ip_repr.emit(&mut ip, &checksums);
        if frag_offset != 0 {
            ip.set_frag_offset(frag_offset);
            ip.fill_checksum();
        }
        let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
        udp_repr.emit(
            &mut udp,
            &ip_repr.src_addr.into(),
            &ip_repr.dst_addr.into(),
            payload.len(),
            |buf| buf.copy_from_slice(payload),
            &checksums,
        );
        frame
    }

    #[test]
    fn inspect_rejects_bad_tcp_checksum_and_ipv4_fragments() {
        let valid_syn = build_ipv4_tcp_frame(
            Ipv4Addr::new(192, 168, 64, 2),
            40000,
            GATEWAY_IP,
            443,
            TcpControl::Syn,
            0,
            false,
        );
        assert!(matches!(inspect_ipv4_tcp(&valid_syn), Some((_, true))));

        let bad_csum_syn = build_ipv4_tcp_frame(
            Ipv4Addr::new(192, 168, 64, 2),
            40001,
            GATEWAY_IP,
            443,
            TcpControl::Syn,
            0,
            true,
        );
        assert!(inspect_ipv4_tcp(&bad_csum_syn).is_none());

        let frag2_syn = build_ipv4_tcp_frame(
            Ipv4Addr::new(192, 168, 64, 2),
            40002,
            GATEWAY_IP,
            443,
            TcpControl::Syn,
            185,
            false,
        );
        assert!(inspect_ipv4_tcp(&frag2_syn).is_none());

        let udp_frag0 = build_ipv4_udp_frame(Ipv4Addr::new(93, 184, 216, 34), 9000, 0);
        assert_eq!(
            inspect_ipv4_udp(&udp_frag0),
            Some((Ipv4Addr::new(93, 184, 216, 34), 9000))
        );

        let udp_frag2 = build_ipv4_udp_frame(Ipv4Addr::new(93, 184, 216, 34), 9000, 185);
        assert!(inspect_ipv4_udp(&udp_frag2).is_none());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn syn_backlog_reaps_bad_checksum_rst_and_expired_syn_received() {
        let policies = Arc::new(PolicyStore::new());
        let backend = NetBackend::new(Arc::clone(&policies), crate::network::NetOptions::default())
            .expect("backend");
        let mut dhcp = DhcpServer::new();
        let filter = FilteredEndpoint::new(policies, backend.services.clone());
        let start = Instant::now();
        let mut tap_dev = TapDevice::new();
        let mut iface = create_interface(&mut tap_dev, smol_now(start));
        let mut sockets = SocketSet::new(vec![]);
        let mut tcp_entries: HashMap<TcpFourTuple, TcpEntry> = HashMap::new();
        let mut udp_listeners: HashMap<(Ipv4Addr, u16), UdpListenerEntry> = HashMap::new();

        // 1. Bad checksum SYNs must never allocate a Listen socket.
        for port in 50_000..50_140u16 {
            let bad_syn = build_ipv4_tcp_frame(
                Ipv4Addr::new(192, 168, 64, 2),
                port,
                GATEWAY_IP,
                53,
                TcpControl::Syn,
                0,
                true,
            );
            process_rx_frame(
                &backend,
                &filter,
                &mut dhcp,
                &mut iface,
                &mut tap_dev,
                &mut sockets,
                &mut tcp_entries,
                &mut udp_listeners,
                &bad_syn,
                start,
            );
        }
        assert!(tcp_entries.is_empty());

        // 2. Valid SYN transitions to SynReceived -> saw_syn_received=true; RST resets to Listen -> reaped!
        let syn = build_ipv4_tcp_frame(
            Ipv4Addr::new(192, 168, 64, 2),
            51_000,
            GATEWAY_IP,
            53,
            TcpControl::Syn,
            0,
            false,
        );
        process_rx_frame(
            &backend,
            &filter,
            &mut dhcp,
            &mut iface,
            &mut tap_dev,
            &mut sockets,
            &mut tcp_entries,
            &mut udp_listeners,
            &syn,
            start,
        );
        assert_eq!(tcp_entries.len(), 1);
        let entry = tcp_entries.values().next().unwrap();
        assert!(entry.saw_syn_received);
        assert_eq!(
            sockets.get::<tcp::Socket>(entry.handle).state(),
            tcp::State::SynReceived
        );

        let rst = build_ipv4_tcp_frame(
            Ipv4Addr::new(192, 168, 64, 2),
            51_000,
            GATEWAY_IP,
            53,
            TcpControl::Rst,
            0,
            false,
        );
        process_rx_frame(
            &backend,
            &filter,
            &mut dhcp,
            &mut iface,
            &mut tap_dev,
            &mut sockets,
            &mut tcp_entries,
            &mut udp_listeners,
            &rst,
            start,
        );
        reap_closed_tcp_sockets(&mut sockets, &mut tcp_entries, Instant::now());
        assert!(tcp_entries.is_empty());

        // 3. Stalled SynReceived is reaped once SYN_BACKLOG_TIMEOUT elapses.
        process_rx_frame(
            &backend,
            &filter,
            &mut dhcp,
            &mut iface,
            &mut tap_dev,
            &mut sockets,
            &mut tcp_entries,
            &mut udp_listeners,
            &syn,
            start,
        );
        assert_eq!(tcp_entries.len(), 1);
        let future = Instant::now() + SYN_BACKLOG_TIMEOUT + Duration::from_millis(1);
        reap_closed_tcp_sockets(&mut sockets, &mut tcp_entries, future);
        assert!(tcp_entries.is_empty());
    }

    #[test]
    fn allows_direct_target_requires_exact_host_ip_slash_32() {
        let broad = PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowAll,
            subnets: crate::policy::SubnetSet::from_strings(&["192.168.0.0/16".into()], &[])
                .unwrap(),
            ..PolicySnapshot::default()
        };
        assert_eq!(allows_direct_target(&broad, IpAddr::V4(HOST_IP)), None);

        let exact = PolicySnapshot {
            revision: 2,
            mode: PolicyMode::AllowAll,
            subnets: crate::policy::SubnetSet::from_strings(&["192.168.64.1/32".into()], &[])
                .unwrap(),
            ..PolicySnapshot::default()
        };
        assert_eq!(
            allows_direct_target(&exact, IpAddr::V4(HOST_IP)),
            Some(IpAddr::V4(HOST_LOOPBACK_IP))
        );
    }

    #[tokio::test]
    async fn reap_closed_tcp_sockets_aborts_pending_forwarding_task_on_rst() {
        struct DropProbe(Arc<AtomicBool>);
        impl Drop for DropProbe {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }

        let mut sockets = SocketSet::new(vec![]);
        let mut tcp_entries = HashMap::new();
        let sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0; 1024]),
            tcp::SocketBuffer::new(vec![0; 1024]),
        );
        let handle = sockets.add(sock);
        let dropped = Arc::new(AtomicBool::new(false));
        let probe = DropProbe(Arc::clone(&dropped));
        let task = tokio::spawn(async move {
            let _probe = probe;
            std::future::pending::<()>().await;
        });

        let tuple = TcpFourTuple {
            src_ip: Ipv4Addr::new(192, 168, 64, 2),
            src_port: 40_000,
            dst_ip: Ipv4Addr::new(93, 184, 216, 34),
            dst_port: 443,
        };
        tcp_entries.insert(
            tuple,
            TcpEntry {
                handle,
                dst_ip: tuple.dst_ip,
                dst_port: tuple.dst_port,
                is_dns: false,
                spawned: true,
                saw_syn_received: true,
                created_at: Instant::now(),
                close_state: TcpCloseState::Open,
                time_wait_since: None,
                fin_wait2_since: None,
                bridge: None,
                task: Some(task),
            },
        );

        // Unlistened/unopened socket is in Closed state -> reap removes entry and aborts task.
        reap_closed_tcp_sockets(&mut sockets, &mut tcp_entries, Instant::now());
        assert!(tcp_entries.is_empty());

        for _ in 0..50 {
            if dropped.load(Ordering::Acquire) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            dropped.load(Ordering::Acquire),
            "pending forwarding task must be aborted and dropped when TCP flow is reaped"
        );
    }

    #[test]
    fn udp_reply_is_authorized_rejects_closed_superseded_and_revoked_replies() {
        let tuple = UdpFourTuple {
            src_ip: Ipv4Addr::new(192, 168, 64, 2),
            src_port: 42_000,
            dst_ip: Ipv4Addr::new(93, 184, 216, 34),
            dst_port: 9999,
        };
        let (tx, _rx) = mpsc::channel(1);
        let closed_flag = Arc::new(AtomicBool::new(false));
        let mut flows = HashMap::new();
        flows.insert(
            tuple,
            UdpFlowHandle {
                tx_to_remote: tx,
                last_active: Instant::now(),
                closed_flag: Arc::clone(&closed_flag),
                revision: 5,
                generation: 1,
            },
        );
        let reply = UdpReplyMessage {
            listener_key: (tuple.dst_ip, tuple.dst_port),
            flow_tuple: tuple,
            flow_revision: 5,
            flow_generation: 1,
            meta: udp::UdpMetadata {
                endpoint: IpEndpoint {
                    addr: IpAddress::Ipv4(tuple.src_ip),
                    port: tuple.src_port,
                },
                local_address: Some(IpAddress::Ipv4(tuple.dst_ip)),
                meta: smoltcp::phy::PacketMeta::default(),
            },
            payload: b"pong".to_vec(),
        };

        let allow_rev5 = PolicySnapshot {
            revision: 5,
            mode: PolicyMode::AllowAll,
            ..PolicySnapshot::default()
        };
        assert!(udp_reply_is_authorized(&allow_rev5, &flows, &reply));

        // 1. Policy switched to DenyAll or advanced revision -> reject queued reply.
        let deny_rev6 = PolicySnapshot {
            revision: 6,
            mode: PolicyMode::DenyAll,
            ..PolicySnapshot::default()
        };
        assert!(!udp_reply_is_authorized(&deny_rev6, &flows, &reply));
        let allow_rev6 = PolicySnapshot {
            revision: 6,
            mode: PolicyMode::AllowAll,
            ..PolicySnapshot::default()
        };
        assert!(!udp_reply_is_authorized(&allow_rev6, &flows, &reply));

        // 2. Active lease expired -> reject queued reply.
        let expired_rev5 = PolicySnapshot {
            revision: 5,
            mode: PolicyMode::AllowAll,
            expires_at_unix_ms: 1,
            ..PolicySnapshot::default()
        };
        assert!(!udp_reply_is_authorized(&expired_rev5, &flows, &reply));

        // 3. Flow superseded by newer generation -> reject stale reply.
        let stale_gen_reply = UdpReplyMessage {
            flow_generation: 0,
            ..reply
        };
        assert!(!udp_reply_is_authorized(
            &allow_rev5,
            &flows,
            &stale_gen_reply
        ));

        // 4. Flow closed via UdpFlowCloser -> reject queued reply even if policy still matches.
        let fresh_reply = UdpReplyMessage {
            flow_generation: 1,
            ..stale_gen_reply
        };
        closed_flag.store(true, Ordering::Release);
        assert!(!udp_reply_is_authorized(&allow_rev5, &flows, &fresh_reply));
    }
}
