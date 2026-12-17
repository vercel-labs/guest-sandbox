//! Black-box integration tests for `guest_sandbox_net::network`.

#![cfg(unix)]
#![allow(clippy::too_many_lines)]

use guest_sandbox_net::egress::{
    classify, passthrough_http, passthrough_tcp, plan_flow, EgressAuthority, EgressProxy,
    FlowClass, FlowCloser, Step,
};
use guest_sandbox_net::error::{NetError, NetResult};
use guest_sandbox_net::network::{
    allocate_network_socketpair, allows_direct_target, build_query_bytes, ensure_net_fd_buffers,
    validate_net_fd, DnsServer, FilteredEndpoint, HostLookup, LookedUpAddr, TapDevice,
    DHCP_DEFAULT_LEASE_SECS, GATEWAY_IP, GATEWAY_MAC, HOST_IP, HOST_LOOPBACK_IP,
    NET_FD_MIN_RECV_BUF, NET_FD_MIN_SEND_BUF, UDP_IDLE_TIMEOUT,
};
use guest_sandbox_net::policy::{
    HeaderOp, HostRule, MatchCondition, PathMatch, PolicyMode, PolicySnapshot, PolicyStore,
    RequestRule, ServiceSpec, ServiceStore, SubnetSet,
};
use guest_sandbox_net::{NetBackend, NetOptions};
use guest_sandbox_scb::proxy::BoxedAsyncStream;
use hickory_proto::op::ResponseCode;
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_proto::serialize::binary::BinDecodable;
use rustls::pki_types::ServerName;
use smoltcp::iface::{Config as SmolConfig, Interface, SocketSet};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::socket::tcp as smol_tcp;
use smoltcp::socket::udp as smol_udp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, DhcpMessageType, DhcpPacket, DhcpRepr, EthernetAddress,
    EthernetFrame, EthernetProtocol, HardwareAddress, Icmpv4Packet, Icmpv4Repr, IpAddress, IpCidr,
    IpEndpoint, IpProtocol, Ipv4Address, Ipv4Cidr, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket,
    TcpRepr, UdpPacket, UdpRepr, DHCP_CLIENT_PORT, DHCP_SERVER_PORT,
};
use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsFd;
use std::os::unix::net::{UnixDatagram as StdUnixDatagram, UnixStream as StdUnixStream};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, UdpSocket as TokioUdpSocket, UnixDatagram};
use tokio::sync::{oneshot, watch, Notify};
use tokio_rustls::TlsConnector;

const STATIC_GUEST_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 64, 2);
const STATIC_GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const ALT_GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x57];

fn now_unix_ms() -> u64 {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock after epoch");
    u64::try_from(dur.as_millis()).unwrap_or(u64::MAX)
}

fn open_net_fd_pair() -> (std::os::fd::OwnedFd, UnixDatagram) {
    let (server_fd, guest_fd) = allocate_network_socketpair().expect("allocate socketpair");
    let std_guest = StdUnixDatagram::from(guest_fd);
    std_guest
        .set_nonblocking(true)
        .expect("set guest socket nonblocking");
    let guest_sock = UnixDatagram::from_std(std_guest).expect("wrap guest UnixDatagram");
    (server_fd, guest_sock)
}

async fn start_serve_net_fd(
    backend: &Arc<NetBackend>,
) -> (UnixDatagram, tokio::task::JoinHandle<NetResult<()>>) {
    let (server_fd, guest_sock) = open_net_fd_pair();
    let (ready_tx, ready_rx) = oneshot::channel();
    let b = Arc::clone(backend);
    let handle = tokio::spawn(async move { b.serve_net_fd(server_fd, Some(ready_tx)).await });
    tokio::time::timeout(Duration::from_secs(2), ready_rx)
        .await
        .expect("serve_net_fd ready timeout")
        .expect("serve_net_fd dropped ready");
    (guest_sock, handle)
}

// ---------------------------------------------------------------------------
// Mock HostLookup & Cancellable Flow Helpers
// ---------------------------------------------------------------------------

struct MockHostLookup {
    calls: AtomicUsize,
    addrs: Mutex<Vec<LookedUpAddr>>,
    fail_records: bool,
}

impl MockHostLookup {
    fn new(addrs: Vec<LookedUpAddr>) -> Arc<Self> {
        Arc::new(Self {
            calls: AtomicUsize::new(0),
            addrs: Mutex::new(addrs),
            fail_records: false,
        })
    }

    fn set_addrs(&self, next: Vec<LookedUpAddr>) {
        *self.addrs.lock().expect("lock addrs") = next;
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl HostLookup for MockHostLookup {
    fn lookup_ip<'a>(
        &'a self,
        _host: &'a str,
    ) -> Pin<Box<dyn Future<Output = NetResult<Vec<LookedUpAddr>>> + Send + 'a>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let out = self.addrs.lock().expect("lock addrs").clone();
        Box::pin(async move { Ok(out) })
    }

    fn lookup_records<'a>(
        &'a self,
        _name: &'a Name,
        _record_type: RecordType,
    ) -> Pin<Box<dyn Future<Output = NetResult<Vec<Record>>> + Send + 'a>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let fail = self.fail_records;
        Box::pin(async move {
            if fail {
                Err(NetError::Backend("mock lookup failed".to_string()))
            } else {
                Ok(Vec::new())
            }
        })
    }
}

struct WatchFlagCloser {
    flag: Arc<AtomicBool>,
    tx: watch::Sender<bool>,
}

impl WatchFlagCloser {
    fn new() -> (Arc<Self>, Arc<AtomicBool>, watch::Receiver<bool>) {
        let flag = Arc::new(AtomicBool::new(false));
        let (tx, rx) = watch::channel(false);
        let closer = Arc::new(Self {
            flag: Arc::clone(&flag),
            tx,
        });
        (closer, flag, rx)
    }
}

impl FlowCloser for WatchFlagCloser {
    fn close(&self) {
        self.flag.store(true, Ordering::Release);
        let _ = self.tx.send(true);
    }
}

// ---------------------------------------------------------------------------
// Raw Ethernet / IPv4 / ARP / ICMP / UDP / TCP / DHCP Frame Helpers
// ---------------------------------------------------------------------------

fn build_arp_request_frame(src_mac: [u8; 6], src_ip: Ipv4Addr, target_ip: Ipv4Addr) -> Vec<u8> {
    let repr = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        source_hardware_addr: EthernetAddress(src_mac),
        source_protocol_addr: src_ip,
        target_hardware_addr: EthernetAddress([0; 6]),
        target_protocol_addr: target_ip,
    };
    let mut frame = vec![0u8; EthernetFrame::<&[u8]>::buffer_len(repr.buffer_len())];
    let mut eth = EthernetFrame::new_unchecked(&mut frame);
    eth.set_src_addr(EthernetAddress(src_mac));
    eth.set_dst_addr(EthernetAddress::BROADCAST);
    eth.set_ethertype(EthernetProtocol::Arp);
    repr.emit(&mut ArpPacket::new_unchecked(eth.payload_mut()));
    frame
}

struct ArpReplyInfo {
    dst_mac: [u8; 6],
    src_mac: [u8; 6],
    sender_mac: [u8; 6],
    target_ip: Ipv4Addr,
}

fn parse_arp_reply_from(frame: &[u8], expected_sender_ip: Ipv4Addr) -> Option<ArpReplyInfo> {
    let eth = EthernetFrame::new_checked(frame).ok()?;
    if eth.ethertype() != EthernetProtocol::Arp {
        return None;
    }
    let arp = ArpPacket::new_checked(eth.payload()).ok()?;
    let ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Reply,
        source_hardware_addr,
        source_protocol_addr,
        target_protocol_addr,
        ..
    } = ArpRepr::parse(&arp).ok()?
    else {
        return None;
    };
    if source_protocol_addr != expected_sender_ip {
        return None;
    }
    Some(ArpReplyInfo {
        dst_mac: eth.dst_addr().0,
        src_mac: eth.src_addr().0,
        sender_mac: source_hardware_addr.0,
        target_ip: target_protocol_addr,
    })
}

fn build_icmp_echo_request_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    ident: u16,
    seq_no: u16,
    data: &[u8],
) -> Vec<u8> {
    let checksums = ChecksumCapabilities::default();
    let icmp_repr = Icmpv4Repr::EchoRequest {
        ident,
        seq_no,
        data,
    };
    let ip_repr = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Icmp,
        payload_len: icmp_repr.buffer_len(),
        hop_limit: 64,
    };
    let mut frame =
        vec![0u8; EthernetFrame::<&[u8]>::buffer_len(ip_repr.buffer_len() + ip_repr.payload_len)];
    let mut eth = EthernetFrame::new_unchecked(&mut frame);
    eth.set_src_addr(EthernetAddress(src_mac));
    eth.set_dst_addr(EthernetAddress(dst_mac));
    eth.set_ethertype(EthernetProtocol::Ipv4);
    let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
    ip_repr.emit(&mut ip, &checksums);
    let mut icmp = Icmpv4Packet::new_unchecked(ip.payload_mut());
    icmp_repr.emit(&mut icmp, &checksums);
    frame
}

fn is_icmp_echo_reply(
    frame: &[u8],
    want_src_ip: Ipv4Addr,
    want_dst_ip: Ipv4Addr,
    want_ident: u16,
    want_seq: u16,
    want_data: &[u8],
) -> bool {
    let Ok(eth) = EthernetFrame::new_checked(frame) else {
        return false;
    };
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return false;
    }
    let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) else {
        return false;
    };
    if ip.next_header() != IpProtocol::Icmp
        || ip.src_addr() != want_src_ip
        || ip.dst_addr() != want_dst_ip
    {
        return false;
    }
    let Ok(icmp) = Icmpv4Packet::new_checked(ip.payload()) else {
        return false;
    };
    let Ok(Icmpv4Repr::EchoReply {
        ident,
        seq_no,
        data,
    }) = Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::default())
    else {
        return false;
    };
    ident == want_ident && seq_no == want_seq && data == want_data
}

fn build_udp_ethernet_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let checksums = ChecksumCapabilities::default();
    let udp_repr = UdpRepr { src_port, dst_port };
    let ip_repr = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + payload.len(),
        hop_limit: 64,
    };
    let mut frame =
        vec![0u8; EthernetFrame::<&[u8]>::buffer_len(ip_repr.buffer_len() + ip_repr.payload_len)];
    let mut eth = EthernetFrame::new_unchecked(&mut frame);
    eth.set_src_addr(EthernetAddress(src_mac));
    eth.set_dst_addr(EthernetAddress(dst_mac));
    eth.set_ethertype(EthernetProtocol::Ipv4);
    let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
    ip_repr.emit(&mut ip, &checksums);
    let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
    udp_repr.emit(
        &mut udp,
        &src_ip.into(),
        &dst_ip.into(),
        payload.len(),
        |dst| dst.copy_from_slice(payload),
        &checksums,
    );
    frame
}

fn extract_udp_payload(
    frame: &[u8],
    want_src_ip: Ipv4Addr,
    want_dst_ip: Ipv4Addr,
    want_src_port: u16,
    want_dst_port: u16,
) -> Option<Vec<u8>> {
    let eth = EthernetFrame::new_checked(frame).ok()?;
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return None;
    }
    let ip = Ipv4Packet::new_checked(eth.payload()).ok()?;
    if ip.next_header() != IpProtocol::Udp
        || ip.src_addr() != want_src_ip
        || ip.dst_addr() != want_dst_ip
    {
        return None;
    }
    let udp = UdpPacket::new_checked(ip.payload()).ok()?;
    if udp.src_port() != want_src_port || udp.dst_port() != want_dst_port {
        return None;
    }
    Some(udp.payload().to_vec())
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_ethernet_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq_number: u32,
    ack_number: Option<u32>,
    control: TcpControl,
    payload: &[u8],
) -> Vec<u8> {
    let checksums = ChecksumCapabilities::default();
    let tcp_repr = TcpRepr {
        src_port,
        dst_port,
        control,
        seq_number: smoltcp::wire::TcpSeqNumber(i32::from_ne_bytes(seq_number.to_ne_bytes())),
        ack_number: ack_number
            .map(|a| smoltcp::wire::TcpSeqNumber(i32::from_ne_bytes(a.to_ne_bytes()))),
        window_len: 65_535,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload,
    };
    let ip_repr = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Tcp,
        payload_len: tcp_repr.buffer_len(),
        hop_limit: 64,
    };
    let mut frame =
        vec![0u8; EthernetFrame::<&[u8]>::buffer_len(ip_repr.buffer_len() + ip_repr.payload_len)];
    let mut eth = EthernetFrame::new_unchecked(&mut frame);
    eth.set_src_addr(EthernetAddress(src_mac));
    eth.set_dst_addr(EthernetAddress(dst_mac));
    eth.set_ethertype(EthernetProtocol::Ipv4);
    let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
    ip_repr.emit(&mut ip, &checksums);
    let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
    tcp_repr.emit(&mut tcp, &src_ip.into(), &dst_ip.into(), &checksums);
    frame
}

fn extract_tcp(
    frame: &[u8],
    want_src_ip: Ipv4Addr,
    want_dst_ip: Ipv4Addr,
    want_src_port: u16,
    want_dst_port: u16,
) -> Option<(u32, bool, bool, bool, Vec<u8>)> {
    let eth = EthernetFrame::new_checked(frame).ok()?;
    if eth.ethertype() != EthernetProtocol::Ipv4 {
        return None;
    }
    let ip = Ipv4Packet::new_checked(eth.payload()).ok()?;
    if ip.next_header() != IpProtocol::Tcp
        || ip.src_addr() != want_src_ip
        || ip.dst_addr() != want_dst_ip
    {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    if tcp.src_port() != want_src_port || tcp.dst_port() != want_dst_port {
        return None;
    }
    let seq = u32::from_ne_bytes(tcp.seq_number().0.to_ne_bytes());
    let syn = tcp.syn();
    let ack = tcp.ack();
    let fin = tcp.fin();
    let hdr_len = usize::from(tcp.header_len());
    let payload = tcp.into_inner().get(hdr_len..)?.to_vec();
    Some((seq, syn, ack, fin, payload))
}

async fn write_frame(sock: &UnixDatagram, frame: &[u8]) {
    tokio::time::timeout(Duration::from_secs(2), sock.send(frame))
        .await
        .expect("write frame timeout")
        .expect("write frame");
}

async fn read_frame_matching<F>(sock: &UnixDatagram, timeout: Duration, mut pred: F) -> Vec<u8>
where
    F: FnMut(&[u8]) -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = vec![0u8; 65_536];
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(
            !rem.is_zero(),
            "timed out waiting for matching Ethernet frame"
        );
        let n = tokio::time::timeout(rem, sock.recv(&mut buf))
            .await
            .expect("timed out waiting for matching Ethernet frame")
            .expect("read Ethernet frame");
        if pred(&buf[..n]) {
            return buf[..n].to_vec();
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn raw_tcp_round_trip(
    sock: &UnixDatagram,
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    req: &[u8],
) -> Vec<u8> {
    let mut client_seq: u32 = 1000;
    write_frame(
        sock,
        &build_tcp_ethernet_frame(
            src_mac,
            dst_mac,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            client_seq,
            None,
            TcpControl::Syn,
            &[],
        ),
    )
    .await;

    let syn_ack = read_frame_matching(sock, Duration::from_secs(3), |frame| {
        extract_tcp(frame, dst_ip, src_ip, dst_port, src_port)
            .is_some_and(|(_, syn, ack, _, _)| syn && ack)
    })
    .await;
    let (srv_seq, _, _, _, _) =
        extract_tcp(&syn_ack, dst_ip, src_ip, dst_port, src_port).expect("extract SYN-ACK");
    client_seq = client_seq.wrapping_add(1);
    let mut server_seq = srv_seq.wrapping_add(1);

    write_frame(
        sock,
        &build_tcp_ethernet_frame(
            src_mac,
            dst_mac,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            client_seq,
            Some(server_seq),
            TcpControl::Psh,
            req,
        ),
    )
    .await;
    client_seq = client_seq.wrapping_add(u32::try_from(req.len()).expect("req fits u32"));

    let mut collected = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut buf = vec![0u8; 65_536];
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!rem.is_zero(), "timed out waiting for TCP FIN");
        let n = tokio::time::timeout(rem, sock.recv(&mut buf))
            .await
            .expect("read TCP frame timeout")
            .expect("read TCP frame");
        let Some((_, _, _, fin, payload)) =
            extract_tcp(&buf[..n], dst_ip, src_ip, dst_port, src_port)
        else {
            continue;
        };
        if !payload.is_empty() {
            collected.extend_from_slice(&payload);
            server_seq =
                server_seq.wrapping_add(u32::try_from(payload.len()).expect("payload fits u32"));
        }
        if fin {
            server_seq = server_seq.wrapping_add(1);
            write_frame(
                sock,
                &build_tcp_ethernet_frame(
                    src_mac,
                    dst_mac,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    client_seq,
                    Some(server_seq),
                    TcpControl::Fin,
                    &[],
                ),
            )
            .await;
            return collected;
        }
        if !payload.is_empty() {
            write_frame(
                sock,
                &build_tcp_ethernet_frame(
                    src_mac,
                    dst_mac,
                    src_ip,
                    dst_ip,
                    src_port,
                    dst_port,
                    client_seq,
                    Some(server_seq),
                    TcpControl::None,
                    &[],
                ),
            )
            .await;
        }
    }
}

fn build_dhcp_frame(
    msg_type: DhcpMessageType,
    mac: [u8; 6],
    xid: u32,
    client_ip: Ipv4Addr,
    requested_ip: Option<Ipv4Addr>,
    server_identifier: Option<Ipv4Addr>,
) -> Vec<u8> {
    let req = DhcpRepr {
        message_type: msg_type,
        transaction_id: xid,
        secs: 0,
        client_hardware_address: EthernetAddress(mac),
        client_ip,
        your_ip: Ipv4Address::UNSPECIFIED,
        server_ip: Ipv4Address::UNSPECIFIED,
        router: None,
        subnet_mask: None,
        relay_agent_ip: Ipv4Address::UNSPECIFIED,
        broadcast: true,
        requested_ip,
        client_identifier: None,
        server_identifier,
        parameter_request_list: None,
        dns_servers: None,
        max_size: None,
        lease_duration: None,
        renew_duration: None,
        rebind_duration: None,
        additional_options: &[],
    };
    let checksums = ChecksumCapabilities::default();
    let dhcp_len = req.buffer_len();
    let udp_repr = UdpRepr {
        src_port: DHCP_CLIENT_PORT,
        dst_port: DHCP_SERVER_PORT,
    };
    let ip_repr = Ipv4Repr {
        src_addr: Ipv4Addr::UNSPECIFIED,
        dst_addr: Ipv4Addr::BROADCAST,
        next_header: IpProtocol::Udp,
        payload_len: udp_repr.header_len() + dhcp_len,
        hop_limit: 64,
    };
    let mut frame =
        vec![0u8; EthernetFrame::<&[u8]>::buffer_len(ip_repr.buffer_len() + ip_repr.payload_len)];
    let mut eth = EthernetFrame::new_unchecked(&mut frame);
    eth.set_src_addr(EthernetAddress(mac));
    eth.set_dst_addr(EthernetAddress::BROADCAST);
    eth.set_ethertype(EthernetProtocol::Ipv4);
    let mut ip = Ipv4Packet::new_unchecked(eth.payload_mut());
    ip_repr.emit(&mut ip, &checksums);
    let mut udp = UdpPacket::new_unchecked(ip.payload_mut());
    udp_repr.emit(
        &mut udp,
        &Ipv4Addr::UNSPECIFIED.into(),
        &Ipv4Addr::BROADCAST.into(),
        dhcp_len,
        |payload| {
            let mut dhcp = DhcpPacket::new_unchecked(payload);
            let _ = req.emit(&mut dhcp);
        },
        &checksums,
    );
    frame
}

fn parse_dhcp_reply(frame: &[u8], want_xid: u32) -> Option<DhcpRepr<'static>> {
    let payload = extract_udp_payload(
        frame,
        GATEWAY_IP,
        Ipv4Addr::BROADCAST,
        DHCP_SERVER_PORT,
        DHCP_CLIENT_PORT,
    )?;
    let pkt = DhcpPacket::new_checked(&payload).ok()?;
    let parsed = DhcpRepr::parse(&pkt).ok()?;
    if parsed.transaction_id != want_xid {
        return None;
    }
    Some(DhcpRepr {
        message_type: parsed.message_type,
        transaction_id: parsed.transaction_id,
        secs: parsed.secs,
        client_hardware_address: parsed.client_hardware_address,
        client_ip: parsed.client_ip,
        your_ip: parsed.your_ip,
        server_ip: parsed.server_ip,
        router: parsed.router,
        subnet_mask: parsed.subnet_mask,
        relay_agent_ip: parsed.relay_agent_ip,
        broadcast: parsed.broadcast,
        requested_ip: parsed.requested_ip,
        client_identifier: None,
        server_identifier: parsed.server_identifier,
        parameter_request_list: None,
        dns_servers: parsed.dns_servers,
        max_size: parsed.max_size,
        lease_duration: parsed.lease_duration,
        renew_duration: parsed.renew_duration,
        rebind_duration: parsed.rebind_duration,
        additional_options: &[],
    })
}

fn parse_dns_a_ips(wire: &[u8], want_id: u16) -> Vec<Ipv4Addr> {
    let msg = hickory_proto::op::Message::from_bytes(wire).expect("decode DNS reply");
    assert_eq!(msg.metadata.id, want_id);
    assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
    msg.answers
        .iter()
        .filter_map(|rec| match rec.data {
            RData::A(a) => Some(a.0),
            _ => None,
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Real Guest-Side `smoltcp` Stack over `UnixDatagram` Socketpair
// ---------------------------------------------------------------------------

#[allow(clippy::struct_excessive_bools)]
struct GuestTcpShared {
    rx_buf: VecDeque<u8>,
    tx_buf: VecDeque<u8>,
    remote_eof: bool,
    local_eof: bool,
    closed: bool,
    connected: bool,
    rx_waker: Option<Waker>,
    tx_waker: Option<Waker>,
    connect_waker: Option<Waker>,
    notify: Arc<Notify>,
}

impl GuestTcpShared {
    fn new(notify: Arc<Notify>) -> Self {
        Self {
            rx_buf: VecDeque::with_capacity(8192),
            tx_buf: VecDeque::with_capacity(8192),
            remote_eof: false,
            local_eof: false,
            closed: false,
            connected: false,
            rx_waker: None,
            tx_waker: None,
            connect_waker: None,
            notify,
        }
    }

    fn wake_all(&mut self) {
        if let Some(w) = self.rx_waker.take() {
            w.wake();
        }
        if let Some(w) = self.tx_waker.take() {
            w.wake();
        }
        if let Some(w) = self.connect_waker.take() {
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
            let mut guard = self.shared.lock().expect("lock guest tcp");
            guard.local_eof = true;
            guard.closed = true;
            guard.wake_all();
            Arc::clone(&guard.notify)
        };
        notify.notify_one();
    }
}

impl AsyncRead for GuestTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let mut guard = self.shared.lock().expect("lock guest tcp");
        if !guard.rx_buf.is_empty() {
            let take = guard.rx_buf.len().min(buf.remaining());
            let (front, back) = guard.rx_buf.as_slices();
            let first = take.min(front.len());
            buf.put_slice(&front[..first]);
            if first < take {
                buf.put_slice(&back[..take - first]);
            }
            guard.rx_buf.drain(..take);
            let notify = Arc::clone(&guard.notify);
            drop(guard);
            notify.notify_one();
            return Poll::Ready(Ok(()));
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
        let mut guard = self.shared.lock().expect("lock guest tcp");
        if guard.closed || guard.local_eof {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "guest TCP closed",
            )));
        }
        let avail = (64 * 1024usize).saturating_sub(guard.tx_buf.len());
        if avail == 0 {
            guard.tx_waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        let n = buf.len().min(avail);
        guard.tx_buf.extend(&buf[..n]);
        let notify = Arc::clone(&guard.notify);
        drop(guard);
        notify.notify_one();
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let notify = {
            let mut guard = self.shared.lock().expect("lock guest tcp");
            guard.local_eof = true;
            Arc::clone(&guard.notify)
        };
        notify.notify_one();
        Poll::Ready(Ok(()))
    }
}

enum GuestCmd {
    ConnectTcp {
        dst_ip: Ipv4Addr,
        dst_port: u16,
        src_port: u16,
        shared: Arc<Mutex<GuestTcpShared>>,
    },
    UdpRoundTrip {
        dst_ip: Ipv4Addr,
        dst_port: u16,
        src_port: u16,
        payload: Vec<u8>,
        reply_tx: oneshot::Sender<Vec<u8>>,
    },
}

struct GuestTcpSlot {
    handle: smoltcp::iface::SocketHandle,
    shared: Arc<Mutex<GuestTcpShared>>,
    fin_sent: bool,
}

struct GuestUdpSlot {
    handle: smoltcp::iface::SocketHandle,
    reply_tx: Option<oneshot::Sender<Vec<u8>>>,
}

struct GuestSmoltcpStack {
    cmd_tx: tokio::sync::mpsc::UnboundedSender<GuestCmd>,
    notify: Arc<Notify>,
    next_port: Mutex<u16>,
    shutdown_tx: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl GuestSmoltcpStack {
    fn spawn(sock: UnixDatagram, guest_ip: Ipv4Addr, guest_mac: [u8; 6]) -> Self {
        let notify = Arc::new(Notify::new());
        let (cmd_tx, mut cmd_rx) = tokio::sync::mpsc::unbounded_channel::<GuestCmd>();
        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let notify_bg = Arc::clone(&notify);

        let task = tokio::spawn(async move {
            let start = Instant::now();
            let mut dev = TapDevice::new();
            let mut cfg = SmolConfig::new(HardwareAddress::Ethernet(EthernetAddress(guest_mac)));
            cfg.random_seed = 0x5152_5354;
            let mut iface = Interface::new(cfg, &mut dev, SmolInstant::from_millis(0));
            iface.update_ip_addrs(|addrs| {
                let _ = addrs.push(IpCidr::Ipv4(Ipv4Cidr::new(guest_ip, 24)));
            });
            let _ = iface.routes_mut().add_default_ipv4_route(GATEWAY_IP);

            let mut sockets = SocketSet::new(vec![]);
            let mut tcp_slots: Vec<GuestTcpSlot> = Vec::new();
            let mut udp_slots: Vec<GuestUdpSlot> = Vec::new();
            let mut rx_buf = vec![0u8; 65_536];

            loop {
                if *shutdown_rx.borrow() {
                    break;
                }
                while let Ok(cmd) = cmd_rx.try_recv() {
                    match cmd {
                        GuestCmd::ConnectTcp {
                            dst_ip,
                            dst_port,
                            src_port,
                            shared,
                        } => {
                            let rx_b = smol_tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
                            let tx_b = smol_tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
                            let mut sock_tcp = smol_tcp::Socket::new(rx_b, tx_b);
                            let remote = IpEndpoint::new(IpAddress::Ipv4(dst_ip), dst_port);
                            let _ = sock_tcp.connect(iface.context(), remote, src_port);
                            let handle = sockets.add(sock_tcp);
                            tcp_slots.push(GuestTcpSlot {
                                handle,
                                shared,
                                fin_sent: false,
                            });
                        }
                        GuestCmd::UdpRoundTrip {
                            dst_ip,
                            dst_port,
                            src_port,
                            payload,
                            reply_tx,
                        } => {
                            let rx_b = smol_udp::PacketBuffer::new(
                                vec![smol_udp::PacketMetadata::EMPTY; 16],
                                vec![0u8; 16 * 2048],
                            );
                            let tx_b = smol_udp::PacketBuffer::new(
                                vec![smol_udp::PacketMetadata::EMPTY; 16],
                                vec![0u8; 16 * 2048],
                            );
                            let mut sock_udp = smol_udp::Socket::new(rx_b, tx_b);
                            let _ = sock_udp.bind(src_port);
                            let meta = IpEndpoint::new(IpAddress::Ipv4(dst_ip), dst_port);
                            let _ = sock_udp.send_slice(&payload, meta);
                            let handle = sockets.add(sock_udp);
                            udp_slots.push(GuestUdpSlot {
                                handle,
                                reply_tx: Some(reply_tx),
                            });
                        }
                    }
                }

                let now_smol = SmolInstant::from_millis(
                    i64::try_from(start.elapsed().as_millis()).unwrap_or(i64::MAX),
                );
                iface.poll(now_smol, &mut dev, &mut sockets);

                for slot in &mut tcp_slots {
                    let s = sockets.get_mut::<smol_tcp::Socket>(slot.handle);
                    let mut g = slot.shared.lock().expect("lock guest tcp");
                    if !g.connected
                        && (matches!(
                            s.state(),
                            smol_tcp::State::Established
                                | smol_tcp::State::CloseWait
                                | smol_tcp::State::FinWait1
                                | smol_tcp::State::FinWait2
                                | smol_tcp::State::Closing
                                | smol_tcp::State::LastAck
                                | smol_tcp::State::TimeWait
                        ) || s.may_send()
                            || s.may_recv())
                    {
                        g.connected = true;
                        if let Some(w) = g.connect_waker.take() {
                            w.wake();
                        }
                    }
                    if s.state() == smol_tcp::State::Closed {
                        g.remote_eof = true;
                        g.wake_all();
                    }
                    if s.can_recv() {
                        let mut tmp = [0u8; 8192];
                        while s.can_recv() {
                            match s.recv_slice(&mut tmp) {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    g.rx_buf.extend(&tmp[..n]);
                                    if let Some(w) = g.rx_waker.take() {
                                        w.wake();
                                    }
                                }
                            }
                        }
                    }
                    if g.connected && !s.may_recv() && s.recv_queue() == 0 && !g.remote_eof {
                        g.remote_eof = true;
                        if let Some(w) = g.rx_waker.take() {
                            w.wake();
                        }
                    }
                    while !g.tx_buf.is_empty() && s.can_send() {
                        let (front, _) = g.tx_buf.as_slices();
                        match s.send_slice(front) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => {
                                g.tx_buf.drain(..n);
                                if let Some(w) = g.tx_waker.take() {
                                    w.wake();
                                }
                            }
                        }
                    }
                    if g.local_eof && g.tx_buf.is_empty() && !slot.fin_sent {
                        s.close();
                        slot.fin_sent = true;
                    }
                }

                udp_slots.retain_mut(|slot| {
                    let s = sockets.get_mut::<smol_udp::Socket>(slot.handle);
                    if let Ok((data, _meta)) = s.recv() {
                        if let Some(tx) = slot.reply_tx.take() {
                            let _ = tx.send(data.to_vec());
                        }
                        sockets.remove(slot.handle);
                        false
                    } else {
                        true
                    }
                });

                iface.poll(now_smol, &mut dev, &mut sockets);
                while let Some(frame) = dev.pop_tx() {
                    let _ = sock.send(&frame).await;
                }

                let sleep_dur =
                    iface
                        .poll_delay(now_smol, &sockets)
                        .map_or(Duration::from_millis(20), |d| {
                            Duration::from_millis(d.total_millis().max(1))
                                .min(Duration::from_millis(20))
                        });

                tokio::select! {
                    biased;
                    res = shutdown_rx.changed() => {
                        if res.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    () = notify_bg.notified() => {}
                    () = tokio::time::sleep(sleep_dur) => {}
                    res = sock.recv(&mut rx_buf) => {
                        if let Ok(n) = res {
                            if n >= 14 {
                                dev.push_rx(rx_buf[..n].to_vec());
                            }
                        } else {
                            break;
                        }
                    }
                }
            }
        });

        Self {
            cmd_tx,
            notify,
            next_port: Mutex::new(45_000),
            shutdown_tx,
            task: Some(task),
        }
    }

    fn alloc_port(&self) -> u16 {
        let mut p = self.next_port.lock().expect("lock port");
        let cur = *p;
        *p = p.wrapping_add(1);
        cur
    }

    async fn connect_tcp(&self, dst_ip: Ipv4Addr, dst_port: u16) -> GuestTcpStream {
        let src_port = self.alloc_port();
        let shared = Arc::new(Mutex::new(GuestTcpShared::new(Arc::clone(&self.notify))));
        self.cmd_tx
            .send(GuestCmd::ConnectTcp {
                dst_ip,
                dst_port,
                src_port,
                shared: Arc::clone(&shared),
            })
            .expect("send connect cmd");
        self.notify.notify_one();

        let wait_connected = std::future::poll_fn(|cx| {
            let mut g = shared.lock().expect("lock guest tcp");
            if g.connected || g.remote_eof {
                Poll::Ready(())
            } else {
                g.connect_waker = Some(cx.waker().clone());
                Poll::Pending
            }
        });
        tokio::time::timeout(Duration::from_secs(3), wait_connected)
            .await
            .expect("guest TCP connect timeout");

        GuestTcpStream { shared }
    }

    async fn udp_round_trip(&self, dst_ip: Ipv4Addr, dst_port: u16, payload: &[u8]) -> Vec<u8> {
        let src_port = self.alloc_port();
        self.udp_round_trip_from(src_port, dst_ip, dst_port, payload)
            .await
    }

    async fn udp_round_trip_from(
        &self,
        src_port: u16,
        dst_ip: Ipv4Addr,
        dst_port: u16,
        payload: &[u8],
    ) -> Vec<u8> {
        let (reply_tx, reply_rx) = oneshot::channel();
        self.cmd_tx
            .send(GuestCmd::UdpRoundTrip {
                dst_ip,
                dst_port,
                src_port,
                payload: payload.to_vec(),
                reply_tx,
            })
            .expect("send udp cmd");
        self.notify.notify_one();
        tokio::time::timeout(Duration::from_secs(3), reply_rx)
            .await
            .expect("guest UDP reply timeout")
            .expect("guest UDP channel dropped")
    }

    async fn shutdown(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.notify.notify_one();
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for GuestSmoltcpStack {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.notify.notify_one();
    }
}

// ---------------------------------------------------------------------------
// 1. Policy leases, revisions, and expiry timers
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_lease_extension_keeps_flow_but_expiry_closes_it() {
    let backend = NetBackend::new(Arc::new(PolicyStore::new()), NetOptions::default())
        .expect("create NetBackend");

    let mut grant = PolicySnapshot {
        revision: 1,
        mode: PolicyMode::AllowList,
        allowed_hosts: vec!["api.example.com".to_string()],
        expires_at_unix_ms: now_unix_ms() + 180,
        ..PolicySnapshot::default()
    };
    assert!(backend.apply_policy(grant.clone()).expect("apply rev 1"));

    let (closer, closed_flag, mut cancel_rx) = WatchFlagCloser::new();
    let _reg = backend
        .connections()
        .add_for_revision(1, closer)
        .expect("initial flow admitted");

    // Extend lease with same revision -> flow stays alive.
    grant.expires_at_unix_ms = now_unix_ms() + 650;
    assert!(backend.apply_policy(grant.clone()).expect("extend rev 1"));
    assert!(!closed_flag.load(Ordering::Acquire));
    assert!(!*cancel_rx.borrow());

    // Wait for wall-clock lease expiry.
    tokio::time::timeout(Duration::from_secs(2), async {
        while !*cancel_rx.borrow_and_update() {
            if cancel_rx.changed().await.is_err() {
                break;
            }
        }
    })
    .await
    .expect("expiry did not close flow");
    assert!(closed_flag.load(Ordering::Acquire));
    assert_eq!(backend.policies().current().mode, PolicyMode::DenyAll);

    // Late dial on expired revision must fail.
    let (late_closer, _, _) = WatchFlagCloser::new();
    assert!(backend
        .connections()
        .add_for_revision(1, late_closer)
        .is_none());

    // Re-applying expired revision with a new deadline returns LeaseExpired.
    grant.expires_at_unix_ms = now_unix_ms() + 60_000;
    assert_eq!(
        backend.apply_policy(grant.clone()),
        Err(NetError::LeaseExpired)
    );

    // Advancing revision reopens admission.
    grant.revision += 1;
    assert!(backend.apply_policy(grant).expect("apply rev 2"));
    let (fresh_closer, _, _) = WatchFlagCloser::new();
    assert!(backend
        .connections()
        .add_for_revision(2, fresh_closer)
        .is_some());

    backend.close_connections();
}

#[tokio::test]
async fn test_policy_dns_admission_and_mixed_address_rebinding() {
    let mock = MockHostLookup::new(vec![
        LookedUpAddr::from(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        LookedUpAddr::from(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    ]);
    let backend = NetBackend::new(
        Arc::new(PolicyStore::new()),
        NetOptions {
            host_lookup: Some(mock.clone()),
            ..NetOptions::default()
        },
    )
    .expect("create NetBackend");
    let resolver = backend.dns_resolver();

    assert!(resolver.lookup_ip_addr("api.example.com").await.is_err());
    assert_eq!(mock.call_count(), 0);

    backend
        .apply_policy(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            allowed_hosts: vec!["api.example.com".to_string()],
            ..PolicySnapshot::default()
        })
        .expect("apply allow_list");

    assert!(resolver.lookup_ip_addr("other.example.com").await.is_err());
    let name = Name::from_ascii("api.example.com.").expect("dns name");
    assert!(resolver
        .lookup_non_address(&name, "api.example.com", RecordType::TXT)
        .await
        .is_err());
    assert!(resolver.lookup_ip_addr("api.example.com").await.is_err());
    assert_eq!(mock.call_count(), 1);

    backend.close_connections();
}

#[tokio::test]
async fn test_revocation_closes_classifying_flow() {
    let backend = NetBackend::new(Arc::new(PolicyStore::new()), NetOptions::default())
        .expect("create NetBackend");
    backend
        .apply_policy(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            allowed_hosts: vec!["api.example.com".to_string()],
            ..PolicySnapshot::default()
        })
        .expect("apply rev 1");

    let (proxy_side, mut guest_side) = tokio::io::duplex(4096);
    let b = Arc::clone(&backend);
    let done = tokio::spawn(async move {
        b.forward_tcp(proxy_side, IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443)
            .await;
    });

    // Partial TLS record guarantees classification has begun before revocation.
    guest_side
        .write_all(&[0x16])
        .await
        .expect("write partial TLS");
    tokio::time::sleep(Duration::from_millis(20)).await;

    backend
        .apply_policy(PolicySnapshot {
            revision: 2,
            mode: PolicyMode::DenyAll,
            ..PolicySnapshot::default()
        })
        .expect("apply rev 2 deny_all");

    tokio::time::timeout(Duration::from_secs(1), done)
        .await
        .expect("revocation left classification alive")
        .expect("forward_tcp task panicked");

    backend.close_connections();
}

#[tokio::test]
async fn test_early_lease_timer_rearms_and_still_closes_the_flow() {
    let backend = NetBackend::new(Arc::new(PolicyStore::new()), NetOptions::default())
        .expect("create NetBackend");
    let deadline_ms = now_unix_ms() + 60_000;
    let deadline = UNIX_EPOCH + Duration::from_millis(deadline_ms);
    let grant = PolicySnapshot {
        revision: 1,
        mode: PolicyMode::AllowList,
        allowed_hosts: vec!["api.example.com".to_string()],
        expires_at_unix_ms: deadline_ms,
        ..PolicySnapshot::default()
    };
    assert!(backend.apply_policy(grant.clone()).expect("apply rev 1"));

    let (closer, closed_flag, _rx) = WatchFlagCloser::new();
    let _reg = backend
        .connections()
        .add_for_revision(1, closer)
        .expect("initial flow admitted");

    let original_id = backend.expiry_timer_id().expect("initial expiry timer");
    backend.pause_expiry_timer_thread();

    // Simulate the monotonic timer waking 1s early while wall clock is behind.
    backend.expire_lease(&grant, deadline - Duration::from_secs(1));
    let rearmed_id = backend
        .expiry_timer_id()
        .expect("early timer did not rearm");
    assert_ne!(rearmed_id, original_id);
    assert!(!closed_flag.load(Ordering::Acquire));

    backend.pause_expiry_timer_thread();
    backend.expire_lease(&grant, deadline);
    assert!(closed_flag.load(Ordering::Acquire));
    assert!(backend.expiry_timer_id().is_none());

    backend.close_connections();
    backend.expire_lease(&grant, deadline - Duration::from_secs(1));
    assert!(backend.expiry_timer_id().is_none());
}

#[tokio::test]
async fn test_policy_dns_subnet_allow_list() {
    let mock = MockHostLookup::new(vec![]);
    let backend = NetBackend::new(
        Arc::new(PolicyStore::new()),
        NetOptions {
            host_lookup: Some(mock.clone()),
            ..NetOptions::default()
        },
    )
    .expect("create NetBackend");
    let resolver = backend.dns_resolver();

    // 1. CIDR-only `allow_list` (no host allow rule) must NOT invoke host DNS for
    // unapproved hostnames — otherwise recursive lookup leaks encoded QNAMEs before
    // post-resolution CIDR filtering runs (VULN-23334).
    backend
        .apply_policy(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            subnets: SubnetSet::from_strings(&["10.0.0.0/8".into()], &["10.9.0.0/16".into()])
                .expect("subnets"),
            ..PolicySnapshot::default()
        })
        .expect("apply subnet allow_list");

    mock.set_addrs(vec![LookedUpAddr::from(IpAddr::V4(Ipv4Addr::new(
        10, 1, 2, 3,
    )))]);
    assert!(resolver
        .lookup_ip_addr("leak.attacker.example")
        .await
        .is_err());
    assert_eq!(
        mock.calls.load(Ordering::SeqCst),
        0,
        "CIDR-only allow_list must refuse unapproved hostnames before calling host DNS"
    );

    // 2. `deny_all` with `subnets.allow` must likewise refuse DNS recursion before lookup.
    backend
        .apply_policy(PolicySnapshot {
            revision: 2,
            mode: PolicyMode::DenyAll,
            subnets: SubnetSet::from_strings(&["10.0.0.0/8".into()], &[]).expect("subnets"),
            ..PolicySnapshot::default()
        })
        .expect("apply deny_all with subnets");
    assert!(resolver
        .lookup_ip_addr("leak.attacker.example")
        .await
        .is_err());
    assert_eq!(
        mock.calls.load(Ordering::SeqCst),
        0,
        "deny_all with subnets.allow must never invoke host DNS"
    );

    // 3. When a hostname IS explicitly authorized in `allow_list` alongside `subnets.allow`
    // and `subnets.deny`, DNS resolves the authorized hostname and enforces CIDR allow/deny
    // on the returned addresses.
    backend
        .apply_policy(PolicySnapshot {
            revision: 3,
            mode: PolicyMode::AllowList,
            allowed_hosts: vec!["*.corp.example".to_string()],
            subnets: SubnetSet::from_strings(&["10.0.0.0/8".into()], &["10.9.0.0/16".into()])
                .expect("subnets"),
            ..PolicySnapshot::default()
        })
        .expect("apply host + subnet allow_list");

    mock.set_addrs(vec![LookedUpAddr::from(IpAddr::V4(Ipv4Addr::new(
        10, 1, 2, 3,
    )))]);
    let ips = resolver
        .lookup_ip_addr("db.corp.example")
        .await
        .expect("host + subnet allowed lookup");
    assert_eq!(ips, vec![IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))]);

    // Unapproved hostname still rejected without invoking host DNS.
    let calls_before = mock.calls.load(Ordering::SeqCst);
    assert!(resolver
        .lookup_ip_addr("exfil.attacker.example")
        .await
        .is_err());
    assert_eq!(mock.calls.load(Ordering::SeqCst), calls_before);

    // Denied subnet or unpermitted private IP returned for authorized host is still rejected.
    for ips in [
        vec![Ipv4Addr::new(10, 9, 0, 1)],
        vec![Ipv4Addr::new(192, 168, 1, 5)],
        vec![Ipv4Addr::new(10, 1, 2, 3), Ipv4Addr::new(10, 9, 0, 1)],
    ] {
        mock.set_addrs(
            ips.into_iter()
                .map(|ip| LookedUpAddr::from(IpAddr::V4(ip)))
                .collect(),
        );
        assert!(resolver.lookup_ip_addr("db.corp.example").await.is_err());
    }

    backend.close_connections();
}

// ---------------------------------------------------------------------------
// 2. Socketpair net-fd framing, DHCP, server-speaks-first, SYN batch, and UDP
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_serve_net_fd_rejects_invalid_descriptors() {
    let backend = NetBackend::new(Arc::new(PolicyStore::new()), NetOptions::default())
        .expect("create NetBackend");

    // Reserved stdio descriptors 0, 1, 2 must be rejected (`#![forbid(unsafe_code)]`
    // guarantees negative or closed raw descriptors cannot be forged as `BorrowedFd`).
    assert!(validate_net_fd(std::io::stdin().as_fd()).is_err());
    assert!(validate_net_fd(std::io::stdout().as_fd()).is_err());
    assert!(validate_net_fd(std::io::stderr().as_fd()).is_err());

    // Pipe fd.
    let (pipe_r, _pipe_w) = std::io::pipe().expect("pipe");
    assert!(backend.serve_net_fd(pipe_r.into(), None).await.is_err());

    // SOCK_STREAM socketpair.
    let (stream_a, _stream_b) = StdUnixStream::pair().expect("unix stream pair");
    assert!(backend.serve_net_fd(stream_a.into(), None).await.is_err());

    // Unconnected AF_UNIX SOCK_DGRAM.
    let unbound = StdUnixDatagram::unbound().expect("unbound unix dgram");
    assert!(backend.serve_net_fd(unbound.into(), None).await.is_err());

    // AF_INET UDP socket.
    let inet_udp = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind inet udp");
    assert!(backend.serve_net_fd(inet_udp.into(), None).await.is_err());

    backend.close_connections();
}

#[test]
fn test_ensure_net_fd_buffers_raises_small_buffers() {
    let (a, _b) = StdUnixDatagram::pair().expect("socketpair");
    ensure_net_fd_buffers(a.as_fd());

    let snd_buf = rustix::net::sockopt::socket_send_buffer_size(a.as_fd()).expect("SO_SNDBUF");
    let rcv_buf = rustix::net::sockopt::socket_recv_buffer_size(a.as_fd()).expect("SO_RCVBUF");
    if cfg!(target_os = "macos") {
        assert!(
            snd_buf >= NET_FD_MIN_SEND_BUF,
            "SO_SNDBUF={snd_buf} < {NET_FD_MIN_SEND_BUF}"
        );
        assert!(
            rcv_buf >= NET_FD_MIN_RECV_BUF,
            "SO_RCVBUF={rcv_buf} < {NET_FD_MIN_RECV_BUF}"
        );
    } else {
        assert!(snd_buf > 0 && rcv_buf > 0);
    }
}

#[tokio::test]
async fn test_serve_net_fd_static_guest_arp_and_dns_without_dhcp() {
    let backend = NetBackend::new(Arc::new(PolicyStore::new()), NetOptions::default())
        .expect("create NetBackend");
    let (guest_sock, task) = start_serve_net_fd(&backend).await;

    // 1. ARP request for gateway 192.168.64.254.
    write_frame(
        &guest_sock,
        &build_arp_request_frame(STATIC_GUEST_MAC, STATIC_GUEST_IP, GATEWAY_IP),
    )
    .await;
    let gw_arp = read_frame_matching(&guest_sock, Duration::from_secs(2), |f| {
        parse_arp_reply_from(f, GATEWAY_IP).is_some()
    })
    .await;
    let gw_arp = parse_arp_reply_from(&gw_arp, GATEWAY_IP).expect("gw ARP");
    assert_eq!(gw_arp.dst_mac, STATIC_GUEST_MAC);
    assert_eq!(gw_arp.src_mac, GATEWAY_MAC);
    assert_eq!(gw_arp.sender_mac, GATEWAY_MAC);
    assert_eq!(gw_arp.target_ip, STATIC_GUEST_IP);

    // 2. ARP request for host VIP 192.168.64.1.
    write_frame(
        &guest_sock,
        &build_arp_request_frame(STATIC_GUEST_MAC, STATIC_GUEST_IP, HOST_IP),
    )
    .await;
    let host_arp = read_frame_matching(&guest_sock, Duration::from_secs(2), |f| {
        parse_arp_reply_from(f, HOST_IP).is_some()
    })
    .await;
    let host_arp_info = parse_arp_reply_from(&host_arp, HOST_IP).expect("host ARP");
    assert_eq!(host_arp_info.sender_mac, GATEWAY_MAC);

    // 3. Runt datagrams (< 14 bytes) are ignored safely.
    write_frame(&guest_sock, &[]).await;
    write_frame(&guest_sock, b"VFKT").await;

    // 4. UDP DNS queries for local zone A & AAAA records under default DenyAll.
    for (tx_id, name, want_ip) in [
        (0x1234u16, "gateway.containers.internal.", GATEWAY_IP),
        (0x5678u16, "host.containers.internal.", HOST_IP),
    ] {
        let query = build_query_bytes(tx_id, name, RecordType::A).expect("build DNS A");
        let src_port = 53_000 + (tx_id % 1000);
        write_frame(
            &guest_sock,
            &build_udp_ethernet_frame(
                STATIC_GUEST_MAC,
                GATEWAY_MAC,
                STATIC_GUEST_IP,
                GATEWAY_IP,
                src_port,
                53,
                &query,
            ),
        )
        .await;
        let reply_frame = read_frame_matching(&guest_sock, Duration::from_secs(2), |f| {
            extract_udp_payload(f, GATEWAY_IP, STATIC_GUEST_IP, 53, src_port)
                .is_some_and(|p| p.len() >= 12 && u16::from_be_bytes([p[0], p[1]]) == tx_id)
        })
        .await;
        let payload = extract_udp_payload(&reply_frame, GATEWAY_IP, STATIC_GUEST_IP, 53, src_port)
            .expect("udp payload");
        assert_eq!(parse_dns_a_ips(&payload, tx_id), vec![want_ip]);

        // AAAA returns NOERROR with 0 answers.
        let aaaa_id = tx_id + 1;
        let aaaa_q = build_query_bytes(aaaa_id, name, RecordType::AAAA).expect("build DNS AAAA");
        write_frame(
            &guest_sock,
            &build_udp_ethernet_frame(
                STATIC_GUEST_MAC,
                GATEWAY_MAC,
                STATIC_GUEST_IP,
                GATEWAY_IP,
                src_port + 1,
                53,
                &aaaa_q,
            ),
        )
        .await;
        let aaaa_frame = read_frame_matching(&guest_sock, Duration::from_secs(2), |f| {
            extract_udp_payload(f, GATEWAY_IP, STATIC_GUEST_IP, 53, src_port + 1)
                .is_some_and(|p| p.len() >= 12 && u16::from_be_bytes([p[0], p[1]]) == aaaa_id)
        })
        .await;
        let aaaa_payload =
            extract_udp_payload(&aaaa_frame, GATEWAY_IP, STATIC_GUEST_IP, 53, src_port + 1)
                .expect("aaaa payload");
        let parsed = hickory_proto::op::Message::from_bytes(&aaaa_payload).expect("decode AAAA");
        assert_eq!(parsed.metadata.response_code, ResponseCode::NoError);
        assert!(parsed.answers.is_empty());
    }

    // 5. ICMPv4 Echo Request to .254 and .1 succeeds; external IP is NOT spoofed.
    let ext_ip = Ipv4Addr::new(93, 184, 216, 34);
    write_frame(
        &guest_sock,
        &build_icmp_echo_request_frame(
            STATIC_GUEST_MAC,
            GATEWAY_MAC,
            STATIC_GUEST_IP,
            ext_ip,
            0x0c0d,
            9,
            b"ext-ping",
        ),
    )
    .await;

    write_frame(
        &guest_sock,
        &build_icmp_echo_request_frame(
            STATIC_GUEST_MAC,
            GATEWAY_MAC,
            STATIC_GUEST_IP,
            GATEWAY_IP,
            0x0a0b,
            1,
            b"net-fd-ping",
        ),
    )
    .await;
    let _gw_icmp = read_frame_matching(&guest_sock, Duration::from_secs(2), |f| {
        assert!(
            !is_icmp_echo_reply(f, ext_ip, STATIC_GUEST_IP, 0x0c0d, 9, b"ext-ping"),
            "external IP ICMP echo was spoofed"
        );
        is_icmp_echo_reply(f, GATEWAY_IP, STATIC_GUEST_IP, 0x0a0b, 1, b"net-fd-ping")
    })
    .await;

    write_frame(
        &guest_sock,
        &build_icmp_echo_request_frame(
            STATIC_GUEST_MAC,
            GATEWAY_MAC,
            STATIC_GUEST_IP,
            HOST_IP,
            0x0a0c,
            2,
            b"host-ping",
        ),
    )
    .await;
    let _host_icmp = read_frame_matching(&guest_sock, Duration::from_secs(2), |f| {
        assert!(
            !is_icmp_echo_reply(f, ext_ip, STATIC_GUEST_IP, 0x0c0d, 9, b"ext-ping"),
            "external IP ICMP echo was spoofed"
        );
        is_icmp_echo_reply(f, HOST_IP, STATIC_GUEST_IP, 0x0a0c, 2, b"host-ping")
    })
    .await;

    // 6. TCP :53 DNS with 2-byte length-prefixed framing via real guest `smoltcp` stack.
    let mut guest = GuestSmoltcpStack::spawn(guest_sock, STATIC_GUEST_IP, STATIC_GUEST_MAC);
    let mut tcp_dns = guest.connect_tcp(GATEWAY_IP, 53).await;
    let q_tcp = build_query_bytes(0x7777, "gateway.containers.internal.", RecordType::A)
        .expect("build TCP DNS");
    let len_bytes = u16::try_from(q_tcp.len()).expect("len u16").to_be_bytes();
    // Fragment the 2-byte length prefix and body to verify TCP :53 framing.
    tcp_dns
        .write_all(&len_bytes[..1])
        .await
        .expect("write len[0]");
    tcp_dns
        .write_all(&len_bytes[1..])
        .await
        .expect("write len[1]");
    tcp_dns
        .write_all(&q_tcp[..4])
        .await
        .expect("write body[..4]");
    tcp_dns
        .write_all(&q_tcp[4..])
        .await
        .expect("write body[4..]");
    tcp_dns.flush().await.expect("flush tcp dns");

    let mut rlen = [0u8; 2];
    tcp_dns
        .read_exact(&mut rlen)
        .await
        .expect("read tcp dns len");
    let mut rbuf = vec![0u8; usize::from(u16::from_be_bytes(rlen))];
    tcp_dns
        .read_exact(&mut rbuf)
        .await
        .expect("read tcp dns body");
    assert_eq!(parse_dns_a_ips(&rbuf, 0x7777), vec![GATEWAY_IP]);
    drop(tcp_dns);
    guest.shutdown().await;

    // 7. Clean shutdown.
    backend.close_connections();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("serve_net_fd shutdown timeout")
        .expect("serve_net_fd join")
        .expect("serve_net_fd returned error");
}

#[tokio::test]
async fn test_serve_net_fd_static_guest_tcp_host_service_without_dhcp() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind echo");
    let echo_port = listener.local_addr().expect("local addr").port();
    let srv_task = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.expect("accept");
        let mut buf = [0u8; 64];
        let n = conn.read(&mut buf).await.expect("read");
        let mut out = b"echo:".to_vec();
        out.extend_from_slice(&buf[..n]);
        conn.write_all(&out).await.expect("write");
        conn.shutdown().await.expect("shutdown");
    });

    let backend = NetBackend::new(
        Arc::new(PolicyStore::new()),
        NetOptions {
            host_tcp_ports: vec![echo_port],
            ..NetOptions::default()
        },
    )
    .expect("create NetBackend");
    let (guest_sock, task) = start_serve_net_fd(&backend).await;

    // Populate neighbor table with ARP only (zero DHCP).
    write_frame(
        &guest_sock,
        &build_arp_request_frame(STATIC_GUEST_MAC, STATIC_GUEST_IP, GATEWAY_IP),
    )
    .await;
    let _ = read_frame_matching(&guest_sock, Duration::from_secs(2), |f| {
        parse_arp_reply_from(f, GATEWAY_IP).is_some()
    })
    .await;

    let resp = raw_tcp_round_trip(
        &guest_sock,
        STATIC_GUEST_MAC,
        GATEWAY_MAC,
        STATIC_GUEST_IP,
        HOST_IP,
        41_001,
        echo_port,
        b"hello-static",
    )
    .await;
    assert_eq!(resp, b"echo:hello-static");
    srv_task.await.expect("echo server");

    backend.close_connections();
    let _ = task.await;
}

#[tokio::test]
async fn test_serve_net_fd_static_guest_stage_b_https_mitm_without_dhcp() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind http svc");
    let svc_port = listener.local_addr().expect("addr").port();
    let (hdr_tx, hdr_rx) = oneshot::channel::<String>();
    let svc_task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = stream.read(&mut tmp).await.expect("read req");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                break;
            }
        }
        let text = String::from_utf8_lossy(&buf);
        let auth = text
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("x-board-auth")
                    .then(|| v.trim().to_string())
            })
            .unwrap_or_default();
        let _ = hdr_tx.send(auth);
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nservice-ok",
            )
            .await
            .expect("write resp");
        stream.shutdown().await.expect("shutdown");
    });

    let authority = Arc::new(EgressAuthority::generate().expect("generate CA"));
    let backend = NetBackend::new(
        Arc::new(PolicyStore::new()),
        NetOptions {
            authority: Some(Arc::clone(&authority)),
            ..NetOptions::default()
        },
    )
    .expect("create NetBackend");
    backend
        .apply_services(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port: svc_port,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("apply services");

    let auth_token = "Bearer injected-over-net-fd";
    backend
        .apply_policy(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            expires_at_unix_ms: now_unix_ms() + 15 * 60_000,
            rules: vec![HostRule {
                host: "board.example.internal".to_string(),
                rules: vec![RequestRule::new(
                    Some(MatchCondition {
                        methods: Vec::new(),
                        path: Some(PathMatch::prefix("/api")),
                        query_string: Vec::new(),
                        headers: std::collections::BTreeMap::new(),
                    }),
                    vec![HeaderOp {
                        name: "X-Board-Auth".to_string(),
                        value: Some(auth_token.to_string()),
                    }],
                    None,
                )],
            }],
            ..PolicySnapshot::default()
        })
        .expect("apply policy");

    let (guest_sock, net_task) = start_serve_net_fd(&backend).await;
    let mut guest = GuestSmoltcpStack::spawn(guest_sock, STATIC_GUEST_IP, STATIC_GUEST_MAC);

    // 1. Resolve board.example.internal over UDP DNS to 192.168.64.254:53.
    let dns_q = build_query_bytes(0x4242, "board.example.internal.", RecordType::A)
        .expect("build service DNS query");
    let dns_resp = guest.udp_round_trip(GATEWAY_IP, 53, &dns_q).await;
    let ips = parse_dns_a_ips(&dns_resp, 0x4242);
    assert_eq!(ips.len(), 1);
    let service_vip = ips[0];

    // 2. Establish Stage B MITM HTTPS over TCP 443 to the resolved VIP via guest smoltcp.
    let tcp_stream = guest.connect_tcp(service_vip, 443).await;
    let roots = authority.root_cert_store().expect("root store");
    #[allow(deprecated)]
    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = TlsConnector::from(Arc::new(tls_cfg));
    let server_name = ServerName::try_from("board.example.internal").expect("server name");
    let mut tls_stream = connector
        .connect(server_name, tcp_stream)
        .await
        .expect("guest TLS handshake");

    tls_stream
        .write_all(
            b"GET /api/ping HTTP/1.1\r\nHost: board.example.internal\r\nConnection: close\r\n\r\n",
        )
        .await
        .expect("write HTTPS request");
    tls_stream.flush().await.expect("flush HTTPS");

    // Read HTTP response headers and Content-Length body (avoiding read_to_end EOF error if peer omits TLS close_notify).
    let mut raw_resp = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = tls_stream
            .read(&mut tmp)
            .await
            .expect("read HTTPS response");
        if n == 0 {
            break;
        }
        raw_resp.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw_resp.windows(4).position(|w| w == b"\r\n\r\n") {
            let body = &raw_resp[pos + 4..];
            if body.len() >= 10 {
                break;
            }
        }
    }
    let resp_str = String::from_utf8_lossy(&raw_resp);
    assert!(
        resp_str.starts_with("HTTP/1.1 200 OK\r\n"),
        "got: {resp_str}"
    );
    assert!(resp_str.ends_with("service-ok"), "got: {resp_str}");

    let observed_auth = tokio::time::timeout(Duration::from_secs(2), hdr_rx)
        .await
        .expect("header timeout")
        .expect("header channel");
    assert_eq!(observed_auth, auth_token);
    svc_task.await.expect("svc task");

    guest.shutdown().await;
    backend.close_connections();
    let _ = net_task.await;
}

#[tokio::test]
async fn test_serve_net_fd_dhcpv4_lease_assignment() {
    let backend = NetBackend::new(Arc::new(PolicyStore::new()), NetOptions::default())
        .expect("create NetBackend");
    let (guest_sock, task) = start_serve_net_fd(&backend).await;

    let xid1 = 0x1020_3040;
    let discover = build_dhcp_frame(
        DhcpMessageType::Discover,
        STATIC_GUEST_MAC,
        xid1,
        Ipv4Addr::UNSPECIFIED,
        None,
        None,
    );
    write_frame(&guest_sock, &discover).await;
    let offer_frame = read_frame_matching(&guest_sock, Duration::from_secs(2), |f| {
        parse_dhcp_reply(f, xid1).is_some()
    })
    .await;
    let offer = parse_dhcp_reply(&offer_frame, xid1).expect("DHCPOFFER");
    assert_eq!(offer.message_type, DhcpMessageType::Offer);
    assert_eq!(offer.your_ip, Ipv4Addr::new(192, 168, 64, 2));
    assert_eq!(offer.router, Some(GATEWAY_IP));
    assert_eq!(offer.server_identifier, Some(GATEWAY_IP));
    assert_eq!(offer.lease_duration, Some(DHCP_DEFAULT_LEASE_SECS));
    assert!(offer
        .dns_servers
        .is_some_and(|s| s.as_slice() == [GATEWAY_IP]));

    let request = build_dhcp_frame(
        DhcpMessageType::Request,
        STATIC_GUEST_MAC,
        xid1,
        Ipv4Addr::UNSPECIFIED,
        Some(Ipv4Addr::new(192, 168, 64, 2)),
        Some(GATEWAY_IP),
    );
    write_frame(&guest_sock, &request).await;
    let ack_frame = read_frame_matching(&guest_sock, Duration::from_secs(2), |f| {
        parse_dhcp_reply(f, xid1).is_some()
    })
    .await;
    let ack = parse_dhcp_reply(&ack_frame, xid1).expect("DHCPACK");
    assert_eq!(ack.message_type, DhcpMessageType::Ack);
    assert_eq!(ack.your_ip, Ipv4Addr::new(192, 168, 64, 2));
    assert_eq!(ack.router, Some(GATEWAY_IP));
    assert!(ack
        .dns_servers
        .is_some_and(|s| s.as_slice() == [GATEWAY_IP]));

    // Second client MAC receives 192.168.64.3.
    let xid2 = 0x5566_7788;
    write_frame(
        &guest_sock,
        &build_dhcp_frame(
            DhcpMessageType::Discover,
            ALT_GUEST_MAC,
            xid2,
            Ipv4Addr::UNSPECIFIED,
            None,
            None,
        ),
    )
    .await;
    let second_offer_frame = read_frame_matching(&guest_sock, Duration::from_secs(2), |f| {
        parse_dhcp_reply(f, xid2).is_some()
    })
    .await;
    let offer2 = parse_dhcp_reply(&second_offer_frame, xid2).expect("second DHCPOFFER");
    assert_eq!(offer2.your_ip, Ipv4Addr::new(192, 168, 64, 3));

    backend.close_connections();
    let _ = task.await;
}

#[tokio::test]
async fn test_serve_net_fd_server_speaks_first_tcp_banner_under_allow_all() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind banner");
    let banner_port = listener.local_addr().expect("addr").port();
    let srv_task = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.expect("accept");
        conn.write_all(b"220 banner-first\r\n")
            .await
            .expect("write banner");
        conn.flush().await.expect("flush banner");
        let mut ack = [0u8; 4];
        conn.read_exact(&mut ack).await.expect("read client ack");
        assert_eq!(&ack, b"QUIT");
        conn.shutdown().await.expect("shutdown");
    });

    let backend = NetBackend::new(
        Arc::new(PolicyStore::new()),
        NetOptions {
            host_tcp_ports: vec![banner_port],
            ..NetOptions::default()
        },
    )
    .expect("create NetBackend");
    backend
        .apply_policy(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowAll,
            ..PolicySnapshot::default()
        })
        .expect("apply allow_all");

    let (guest_sock, net_task) = start_serve_net_fd(&backend).await;
    let mut guest = GuestSmoltcpStack::spawn(guest_sock, STATIC_GUEST_IP, STATIC_GUEST_MAC);

    // Guest sends zero payload bytes after SYN/ACK; server must send banner immediately.
    let mut stream = guest.connect_tcp(HOST_IP, banner_port).await;
    let mut banner = [0u8; 18];
    tokio::time::timeout(Duration::from_secs(2), stream.read_exact(&mut banner))
        .await
        .expect("server-speaks-first banner timed out")
        .expect("read banner");
    assert_eq!(&banner, b"220 banner-first\r\n");

    stream.write_all(b"QUIT").await.expect("write QUIT");
    stream.shutdown().await.expect("shutdown guest");
    srv_task.await.expect("banner server");

    guest.shutdown().await;
    backend.close_connections();
    let _ = net_task.await;
}

#[tokio::test]
async fn test_serve_net_fd_concurrent_syn_batching() {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let echo_port = listener.local_addr().expect("addr").port();
    let count = 8usize;
    let srv_task = tokio::spawn(async move {
        let mut handles = Vec::with_capacity(count);
        for _ in 0..count {
            let (mut conn, _) = listener.accept().await.expect("accept");
            handles.push(tokio::spawn(async move {
                let mut buf = [0u8; 32];
                let n = conn.read(&mut buf).await.expect("read");
                conn.write_all(&buf[..n]).await.expect("write");
                conn.shutdown().await.expect("shutdown");
            }));
        }
        for h in handles {
            h.await.expect("echo task");
        }
    });

    let backend = NetBackend::new(
        Arc::new(PolicyStore::new()),
        NetOptions {
            host_tcp_ports: vec![echo_port],
            ..NetOptions::default()
        },
    )
    .expect("create NetBackend");
    let (guest_sock, net_task) = start_serve_net_fd(&backend).await;

    // Prime ARP first.
    write_frame(
        &guest_sock,
        &build_arp_request_frame(STATIC_GUEST_MAC, STATIC_GUEST_IP, GATEWAY_IP),
    )
    .await;
    let _ = read_frame_matching(&guest_sock, Duration::from_secs(2), |f| {
        parse_arp_reply_from(f, GATEWAY_IP).is_some()
    })
    .await;

    // Send 8 SYNs to the SAME (HOST_IP, echo_port) in a single burst before draining replies.
    let base_port = 42_100u16;
    for i in 0..count {
        let src_port = base_port + u16::try_from(i).expect("port offset");
        write_frame(
            &guest_sock,
            &build_tcp_ethernet_frame(
                STATIC_GUEST_MAC,
                GATEWAY_MAC,
                STATIC_GUEST_IP,
                HOST_IP,
                src_port,
                echo_port,
                1000,
                None,
                TcpControl::Syn,
                &[],
            ),
        )
        .await;
    }

    // Read all 8 SYN-ACKs and send payload + collect echo for each.
    let mut seen = vec![false; count];
    let mut server_seqs = vec![0u32; count];
    let mut remaining = count;
    let mut buf = vec![0u8; 65_536];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(4);
    while remaining > 0 {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!rem.is_zero(), "timed out collecting batch SYN-ACKs");
        let n = tokio::time::timeout(rem, guest_sock.recv(&mut buf))
            .await
            .expect("recv timeout")
            .expect("recv");
        for i in 0..count {
            let src_port = base_port + u16::try_from(i).expect("port");
            if let Some((srv_seq, syn, ack, _, _)) =
                extract_tcp(&buf[..n], HOST_IP, STATIC_GUEST_IP, echo_port, src_port)
            {
                if syn && ack && !seen[i] {
                    seen[i] = true;
                    server_seqs[i] = srv_seq.wrapping_add(1);
                    remaining -= 1;
                }
            }
        }
    }

    let mut echo_got = vec![Vec::new(); count];
    let mut fin_done = vec![false; count];
    for (i, &srv_seq) in server_seqs.iter().enumerate() {
        let src_port = base_port + u16::try_from(i).expect("port");
        let payload = format!("ping-{i}");
        write_frame(
            &guest_sock,
            &build_tcp_ethernet_frame(
                STATIC_GUEST_MAC,
                GATEWAY_MAC,
                STATIC_GUEST_IP,
                HOST_IP,
                src_port,
                echo_port,
                1001,
                Some(srv_seq),
                TcpControl::Psh,
                payload.as_bytes(),
            ),
        )
        .await;
    }

    let mut fin_rem = count;
    while fin_rem > 0 {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!rem.is_zero(), "timed out waiting for batch echo payloads");
        let n = tokio::time::timeout(rem, guest_sock.recv(&mut buf))
            .await
            .expect("recv timeout")
            .expect("recv");
        for i in 0..count {
            if fin_done[i] {
                continue;
            }
            let src_port = base_port + u16::try_from(i).expect("port");
            if let Some((_, _, _, fin, payload)) =
                extract_tcp(&buf[..n], HOST_IP, STATIC_GUEST_IP, echo_port, src_port)
            {
                if !payload.is_empty() {
                    echo_got[i].extend_from_slice(&payload);
                    server_seqs[i] =
                        server_seqs[i].wrapping_add(u32::try_from(payload.len()).expect("len u32"));
                }
                if fin {
                    fin_done[i] = true;
                    fin_rem -= 1;
                    let client_seq = 1001 + u32::try_from(format!("ping-{i}").len()).expect("len");
                    write_frame(
                        &guest_sock,
                        &build_tcp_ethernet_frame(
                            STATIC_GUEST_MAC,
                            GATEWAY_MAC,
                            STATIC_GUEST_IP,
                            HOST_IP,
                            src_port,
                            echo_port,
                            client_seq,
                            Some(server_seqs[i].wrapping_add(1)),
                            TcpControl::Fin,
                            &[],
                        ),
                    )
                    .await;
                }
            }
        }
    }

    for (i, got) in echo_got.iter().enumerate() {
        assert_eq!(got, format!("ping-{i}").as_bytes());
    }
    srv_task.await.expect("server batch");
    backend.close_connections();
    let _ = net_task.await;
}

#[tokio::test]
async fn test_serve_net_fd_allow_all_udp_forwarding_and_idle_reap() {
    assert_eq!(UDP_IDLE_TIMEOUT, Duration::from_secs(90));

    let udp_srv = TokioUdpSocket::bind("127.0.0.1:0")
        .await
        .expect("bind udp echo");
    let udp_port = udp_srv.local_addr().expect("addr").port();
    let (peer_tx, mut peer_rx) = tokio::sync::mpsc::unbounded_channel::<SocketAddr>();
    let srv_task = tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp_srv.recv_from(&mut buf).await {
            let _ = peer_tx.send(peer);
            let mut reply = b"udp:".to_vec();
            reply.extend_from_slice(&buf[..n]);
            let _ = udp_srv.send_to(&reply, peer).await;
        }
    });

    let backend = NetBackend::new(Arc::new(PolicyStore::new()), NetOptions::default())
        .expect("create NetBackend");
    backend
        .apply_policy(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowAll,
            subnets: SubnetSet::from_strings(&["192.168.64.1/32".into()], &[]).expect("subnets"),
            ..PolicySnapshot::default()
        })
        .expect("apply allow_all + 192.168.64.1/32");

    let (guest_sock, net_task) = start_serve_net_fd(&backend).await;
    let mut guest = GuestSmoltcpStack::spawn(guest_sock, STATIC_GUEST_IP, STATIC_GUEST_MAC);

    // 1. 192.168.64.1 -> 127.0.0.1 UDP forwarding under AllowAll + subnets.allow.
    let reply1 = guest
        .udp_round_trip_from(46_001, HOST_IP, udp_port, b"one")
        .await;
    assert_eq!(reply1, b"udp:one");
    let peer1 = tokio::time::timeout(Duration::from_secs(1), peer_rx.recv())
        .await
        .expect("peer1 timeout")
        .expect("peer1");

    // 2. Deny 127.0.0.0/8 -> revokes active flow and drops UDP forwarding to 192.168.64.1.
    backend
        .apply_policy(PolicySnapshot {
            revision: 2,
            mode: PolicyMode::AllowAll,
            subnets: SubnetSet::from_strings(&["192.168.64.1/32".into()], &["127.0.0.0/8".into()])
                .expect("subnets"),
            ..PolicySnapshot::default()
        })
        .expect("apply subnet deny 127/8");
    assert!(allows_direct_target(&backend.policies().current(), IpAddr::V4(HOST_IP)).is_none());

    // 3. Re-allow without 127/8 deny; new flow must allocate a fresh host UDP socket.
    backend
        .apply_policy(PolicySnapshot {
            revision: 3,
            mode: PolicyMode::AllowAll,
            subnets: SubnetSet::from_strings(&["192.168.64.1/32".into()], &[]).expect("subnets"),
            ..PolicySnapshot::default()
        })
        .expect("re-apply allow_all");
    let reply2 = guest
        .udp_round_trip_from(46_001, HOST_IP, udp_port, b"two")
        .await;
    assert_eq!(reply2, b"udp:two");
    let peer2 = tokio::time::timeout(Duration::from_secs(1), peer_rx.recv())
        .await
        .expect("peer2 timeout")
        .expect("peer2");
    assert_ne!(peer1.port(), peer2.port());

    // 4. Switching to DenyAll retires active UDP flow and drops further guest UDP datagrams.
    backend
        .apply_policy(PolicySnapshot {
            revision: 4,
            mode: PolicyMode::DenyAll,
            ..PolicySnapshot::default()
        })
        .expect("apply deny_all");
    guest.shutdown().await;

    let (guest_sock2, _rx_unused) = {
        // Re-verify via raw frame on a fresh DenyAll socketpair that non-DNS/DHCP UDP is dropped.
        let b2 = NetBackend::new(Arc::new(PolicyStore::new()), NetOptions::default())
            .expect("create deny_all NetBackend");
        let (gs, nt) = start_serve_net_fd(&b2).await;
        write_frame(
            &gs,
            &build_udp_ethernet_frame(
                STATIC_GUEST_MAC,
                GATEWAY_MAC,
                STATIC_GUEST_IP,
                HOST_IP,
                46_002,
                udp_port,
                b"blocked",
            ),
        )
        .await;
        assert!(
            tokio::time::timeout(Duration::from_millis(80), peer_rx.recv())
                .await
                .is_err(),
            "DenyAll forwarded UDP packet"
        );
        b2.close_connections();
        let _ = nt.await;
        (gs, ())
    };
    drop(guest_sock2);

    backend.close_connections();
    let _ = net_task.await;
    srv_task.abort();
}

// ---------------------------------------------------------------------------
// 3. Network stack forwarding, DNS, ARP, ICMP, and subnet filtering
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_proxy_bidirectional_waits_for_both_directions() {
    let policies = Arc::new(PolicyStore::new());
    policies
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowAll,
            ..PolicySnapshot::default()
        })
        .expect("apply allow_all");
    let conns = Arc::new(guest_sandbox_net::egress::ConnectionRegistry::new());
    conns.revoke(1);

    let (server_side, mut remote_view) = tokio::io::duplex(4096);
    let slot = Arc::new(Mutex::new(Some(Box::new(server_side) as BoxedAsyncStream)));
    let dialer: guest_sandbox_net::egress::CustomDialerFn = Arc::new(move |_ctx, _host, _port| {
        let s = slot.lock().expect("lock").take().expect("single dial");
        Box::pin(async move { Ok(s) })
    });

    let snap = policies.current();
    let mut proxy = EgressProxy::new(policies, None, conns).expect("proxy");
    proxy.use_dialer(dialer);

    let (mut guest_client, guest_proxy) = tokio::io::duplex(4096);
    let plan = plan_flow(
        &snap,
        FlowClass::Unclassified,
        "",
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        80,
    );
    assert_eq!(plan.step, Step::PassthroughTcp);

    let task = tokio::spawn(async move { passthrough_tcp(&proxy, guest_proxy, &plan).await });

    guest_client.write_all(b"request").await.expect("write req");
    guest_client.shutdown().await.expect("guest shutdown write");

    let mut req_buf = [0u8; 7];
    remote_view
        .read_exact(&mut req_buf)
        .await
        .expect("read req");
    assert_eq!(&req_buf, b"request");

    // Response direction is still open -> passthrough_tcp must NOT have returned.
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert!(
        !task.is_finished(),
        "proxy returned before response finished"
    );

    remote_view
        .write_all(b"response")
        .await
        .expect("write resp");
    remote_view.shutdown().await.expect("remote shutdown");

    tokio::time::timeout(Duration::from_secs(1), task)
        .await
        .expect("proxy did not return after both directions finished")
        .expect("join")
        .expect("passthrough_tcp ok");

    let mut resp_buf = Vec::new();
    guest_client
        .read_to_end(&mut resp_buf)
        .await
        .expect("read resp");
    assert_eq!(resp_buf, b"response");
}

#[test]
fn test_host_gateway_uses_port_gated_loopback() {
    let backend = NetBackend::new(
        Arc::new(PolicyStore::new()),
        NetOptions {
            host_tcp_ports: vec![9000],
            ..NetOptions::default()
        },
    )
    .expect("create NetBackend");

    assert!(backend.allows_host_tcp_port(9000));
    assert!(!backend.allows_host_tcp_port(9001));

    assert!(NetBackend::new(
        Arc::new(PolicyStore::new()),
        NetOptions {
            host_tcp_ports: vec![0],
            ..NetOptions::default()
        }
    )
    .is_err());
}

#[tokio::test]
async fn test_restrictive_host_gateway_forwards_only_registered_tcp_ports() {
    for snapshot in [
        PolicySnapshot {
            revision: 1,
            mode: PolicyMode::DenyAll,
            ..PolicySnapshot::default()
        },
        PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            allowed_hosts: vec!["example.com".to_string()],
            ..PolicySnapshot::default()
        },
    ] {
        let allowed = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind allowed");
        let blocked = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind blocked");
        let allowed_port = allowed.local_addr().expect("addr").port();
        let blocked_port = blocked.local_addr().expect("addr").port();

        let backend = NetBackend::new(
            Arc::new(PolicyStore::new()),
            NetOptions {
                host_tcp_ports: vec![allowed_port],
                ..NetOptions::default()
            },
        )
        .expect("create NetBackend");
        backend.apply_policy(snapshot).expect("apply policy");

        let (guest_proxy, mut guest) = tokio::io::duplex(4096);
        let b = Arc::clone(&backend);
        let fwd_task = tokio::spawn(async move {
            b.forward_tcp(guest_proxy, IpAddr::V4(HOST_IP), allowed_port)
                .await;
        });

        let (mut server, _) = tokio::time::timeout(Duration::from_secs(1), allowed.accept())
            .await
            .expect("accept timeout")
            .expect("accept");
        guest.write_all(b"request").await.expect("write req");
        let mut req_buf = [0u8; 7];
        server.read_exact(&mut req_buf).await.expect("read req");
        assert_eq!(&req_buf, b"request");
        server.write_all(b"response").await.expect("write resp");
        server.shutdown().await.expect("server shutdown");
        let mut resp_buf = [0u8; 8];
        guest.read_exact(&mut resp_buf).await.expect("read resp");
        assert_eq!(&resp_buf, b"response");
        drop(guest);
        drop(server);
        tokio::time::timeout(Duration::from_secs(1), fwd_task)
            .await
            .expect("registered host TCP proxy did not stop")
            .expect("join");

        // Unregistered port closes immediately without dialing blocked listener.
        let (blocked_proxy, mut blocked_guest) = tokio::io::duplex(4096);
        let b2 = Arc::clone(&backend);
        tokio::spawn(async move {
            b2.forward_tcp(blocked_proxy, IpAddr::V4(HOST_IP), blocked_port)
                .await;
        });
        let mut one = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(1), blocked_guest.read(&mut one))
            .await
            .expect("blocked read timeout")
            .expect("blocked read");
        assert_eq!(n, 0, "unregistered host TCP flow was not closed");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), blocked.accept())
                .await
                .is_err(),
            "unregistered host TCP port received a connection"
        );

        backend.close_connections();
    }
}

#[tokio::test]
async fn test_proxy_request_preserves_upgrade_semantics() {
    let policies = Arc::new(PolicyStore::new());
    policies
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowAll,
            ..PolicySnapshot::default()
        })
        .expect("apply allow_all");
    let conns = Arc::new(guest_sandbox_net::egress::ConnectionRegistry::new());
    conns.revoke(1);

    let (server_side, mut remote_view) = tokio::io::duplex(4096);
    let slot = Arc::new(Mutex::new(Some(Box::new(server_side) as BoxedAsyncStream)));
    let dialer: guest_sandbox_net::egress::CustomDialerFn = Arc::new(move |_ctx, _host, _port| {
        let s = slot.lock().expect("lock").take().expect("single dial");
        Box::pin(async move { Ok(s) })
    });

    let snap = policies.current();
    let mut proxy = EgressProxy::new(policies, None, conns).expect("proxy");
    proxy.use_dialer(dialer);

    let (mut guest_client, mut guest_proxy) = tokio::io::duplex(4096);
    guest_client
        .write_all(
            b"GET /socket HTTP/1.1\r\nHost: ws.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nProxy-Connection: keep-alive\r\n\r\n",
        )
        .await
        .expect("write upgrade req");

    let classification = classify(&mut guest_proxy).await.expect("classify HTTP");
    let plan = plan_flow(
        &snap,
        classification.class,
        &classification.host,
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        80,
    );
    assert_eq!(plan.step, Step::PassthroughTcp);

    let proxy_task =
        tokio::spawn(
            async move { passthrough_http(&proxy, guest_proxy, classification, &plan).await },
        );

    // Upstream reads forwarded request head and checks Upgrade preserved & Proxy-Connection stripped.
    let mut head_buf = Vec::new();
    let mut tmp = [0u8; 512];
    while !head_buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = remote_view.read(&mut tmp).await.expect("read up head");
        assert!(n > 0);
        head_buf.extend_from_slice(&tmp[..n]);
    }
    let head_str = String::from_utf8_lossy(&head_buf);
    assert!(
        head_str.contains("Connection: Upgrade\r\n"),
        "got: {head_str}"
    );
    assert!(
        head_str.contains("Upgrade: websocket\r\n"),
        "got: {head_str}"
    );
    assert!(
        !head_str.to_ascii_lowercase().contains("proxy-connection"),
        "proxy-only header not removed: {head_str}"
    );

    remote_view
        .write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
        .await
        .expect("write 101");

    // Read 101 response on guest, then exchange WebSocket frames bidirectionally.
    let mut g_buf = vec![0u8; 256];
    let n = guest_client.read(&mut g_buf).await.expect("read 101");
    assert!(String::from_utf8_lossy(&g_buf[..n]).starts_with("HTTP/1.1 101 Switching Protocols"));

    guest_client.write_all(b"ws-ping").await.expect("ws-ping");
    let mut ping_buf = [0u8; 7];
    remote_view
        .read_exact(&mut ping_buf)
        .await
        .expect("read ws-ping");
    assert_eq!(&ping_buf, b"ws-ping");

    remote_view.write_all(b"ws-pong").await.expect("ws-pong");
    let mut reply_buf = [0u8; 7];
    guest_client
        .read_exact(&mut reply_buf)
        .await
        .expect("read ws-pong");
    assert_eq!(&reply_buf, b"ws-pong");

    drop(guest_client);
    drop(remote_view);
    tokio::time::timeout(Duration::from_secs(1), proxy_task)
        .await
        .expect("upgrade proxy exit timeout")
        .expect("join")
        .expect("passthrough_http ok");
}

#[tokio::test]
async fn test_allow_all_enforces_subnet_deny_on_tcp_and_host_gateway() {
    let allowed = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind allowed");
    let blocked = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind blocked");
    let allowed_port = allowed.local_addr().expect("addr").port();
    let blocked_port = blocked.local_addr().expect("addr").port();

    let backend = NetBackend::new(
        Arc::new(PolicyStore::new()),
        NetOptions {
            host_tcp_ports: vec![allowed_port],
            ..NetOptions::default()
        },
    )
    .expect("create NetBackend");
    backend
        .apply_policy(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowAll,
            subnets: SubnetSet::from_strings(&[], &["127.0.0.0/8".into(), "10.0.0.0/8".into()])
                .expect("subnets"),
            ..PolicySnapshot::default()
        })
        .expect("apply allow_all + subnet deny");

    for (name, ip) in [
        ("direct-loopback", HOST_LOOPBACK_IP),
        ("unregistered-host-gateway", HOST_IP),
    ] {
        let (guest_proxy, guest) = tokio::io::duplex(1024);
        let b = Arc::clone(&backend);
        let done = tokio::spawn(async move {
            b.forward_tcp(guest_proxy, IpAddr::V4(ip), blocked_port)
                .await;
        });
        tokio::time::timeout(Duration::from_secs(1), done)
            .await
            .unwrap_or_else(|_| panic!("denied target {name} was not rejected immediately"))
            .expect("join");
        drop(guest);
        assert!(
            tokio::time::timeout(Duration::from_millis(50), blocked.accept())
                .await
                .is_err(),
            "denied target {name} reached blocked listener"
        );
    }

    // Registered host TCP port remains reachable even when 127.0.0.0/8 is in subnets.deny.
    let (guest_proxy, mut guest) = tokio::io::duplex(4096);
    let b = Arc::clone(&backend);
    let fwd_task = tokio::spawn(async move {
        b.forward_tcp(guest_proxy, IpAddr::V4(HOST_IP), allowed_port)
            .await;
    });
    let (mut server, _) = tokio::time::timeout(Duration::from_secs(1), allowed.accept())
        .await
        .expect("accept timeout")
        .expect("accept");
    guest.write_all(b"request").await.expect("write req");
    let mut req_buf = [0u8; 7];
    server.read_exact(&mut req_buf).await.expect("read req");
    assert_eq!(&req_buf, b"request");
    server.write_all(b"response").await.expect("write resp");
    server.shutdown().await.expect("shutdown");
    let mut resp_buf = [0u8; 8];
    guest.read_exact(&mut resp_buf).await.expect("read resp");
    assert_eq!(&resp_buf, b"response");
    drop(guest);
    drop(server);
    tokio::time::timeout(Duration::from_secs(1), fwd_task)
        .await
        .expect("registered host TCP proxy did not stop")
        .expect("join");

    backend.close_connections();
}

#[test]
fn test_allow_all_enforces_subnet_deny_on_direct_targets() {
    let store = PolicyStore::new();
    store
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowAll,
            subnets: SubnetSet::from_strings(&[], &["10.0.0.0/8".into(), "127.0.0.0/8".into()])
                .expect("subnets"),
            ..PolicySnapshot::default()
        })
        .expect("apply");
    let snap = store.current();

    assert!(allows_direct_target(&snap, IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))).is_none());
    assert!(allows_direct_target(&snap, IpAddr::V4(HOST_IP)).is_none());
    assert_eq!(
        allows_direct_target(&snap, IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))),
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
    );
}

#[test]
fn test_filtered_endpoint_subnet_deny_allows_and_drops_packets() {
    let store = Arc::new(PolicyStore::new());
    store
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowAll,
            subnets: SubnetSet::from_strings(&[], &["10.0.0.0/8".into(), "fd00::/8".into()])
                .expect("subnets"),
            ..PolicySnapshot::default()
        })
        .expect("apply");
    let endpoint = FilteredEndpoint::new(store, None);

    let make_ipv4_frame = |dst: Ipv4Addr| -> Vec<u8> {
        let ip_repr = Ipv4Repr {
            src_addr: STATIC_GUEST_IP,
            dst_addr: dst,
            next_header: IpProtocol::Icmp,
            payload_len: 0,
            hop_limit: 64,
        };
        let mut frame = vec![0u8; EthernetFrame::<&[u8]>::buffer_len(ip_repr.buffer_len())];
        let mut eth = EthernetFrame::new_unchecked(&mut frame);
        eth.set_src_addr(EthernetAddress(STATIC_GUEST_MAC));
        eth.set_dst_addr(EthernetAddress(GATEWAY_MAC));
        eth.set_ethertype(EthernetProtocol::Ipv4);
        ip_repr.emit(
            &mut Ipv4Packet::new_unchecked(eth.payload_mut()),
            &ChecksumCapabilities::default(),
        );
        frame
    };

    let make_ipv6_frame = |dst: Ipv6Addr| -> Vec<u8> {
        let mut frame = vec![0u8; 14 + 40];
        let mut eth = EthernetFrame::new_unchecked(&mut frame);
        eth.set_src_addr(EthernetAddress(STATIC_GUEST_MAC));
        eth.set_dst_addr(EthernetAddress(GATEWAY_MAC));
        eth.set_ethertype(EthernetProtocol::Ipv6);
        let p = eth.payload_mut();
        p[0] = 0x60; // IPv6 version 6
        p[6] = 58; // ICMPv6
        p[7] = 64; // hop limit
        p[8..24].copy_from_slice(&"2001:db8::2".parse::<Ipv6Addr>().expect("src6").octets());
        p[24..40].copy_from_slice(&dst.octets());
        frame
    };

    assert!(!endpoint.allows_ethernet_frame(&make_ipv4_frame(Ipv4Addr::new(10, 2, 3, 4))));
    assert!(endpoint.allows_ethernet_frame(&make_ipv4_frame(Ipv4Addr::new(198, 51, 100, 10))));
    assert!(endpoint.allows_ethernet_frame(&make_ipv4_frame(GATEWAY_IP)));
    // IPv6 EtherType frames are always dropped at L2 because smoltcp::Interface only handles IPv4/ARP.
    assert!(!endpoint.allows_ethernet_frame(&make_ipv6_frame("fd12::1".parse().expect("fd12"))));
    assert!(!endpoint.allows_ethernet_frame(&make_ipv6_frame("2001:db8::1".parse().expect("2001"))));
    assert!(!endpoint.allows_ipv6_subnets(&make_ipv6_frame("fd12::1".parse().expect("fd12"))[14..]));
    assert!(
        endpoint.allows_ipv6_subnets(&make_ipv6_frame("2001:db8::1".parse().expect("2001"))[14..])
    );
}

#[test]
fn test_allow_all_blocks_link_local_and_broadcast_targets() {
    let allow_all = PolicySnapshot {
        revision: 1,
        mode: PolicyMode::AllowAll,
        ..PolicySnapshot::default()
    };
    for dest in [
        IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        IpAddr::V4(Ipv4Addr::BROADCAST),
        "fe80::1".parse::<IpAddr>().expect("fe80"),
    ] {
        assert!(
            allows_direct_target(&allow_all, dest).is_none(),
            "{dest} was allowed under allow_all"
        );
    }

    let permitted = PolicySnapshot {
        revision: 2,
        mode: PolicyMode::AllowAll,
        subnets: SubnetSet::from_strings(&["169.254.0.0/16".into()], &[]).expect("subnets"),
        ..PolicySnapshot::default()
    };
    assert_eq!(
        allows_direct_target(&permitted, IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))),
        Some(IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)))
    );
}

// ---------------------------------------------------------------------------
// 4. Local `.internal` service routing and teardown
// ---------------------------------------------------------------------------

#[tokio::test]
async fn test_service_dns_requires_exact_rule_and_never_falls_back_to_host_dns() {
    let mock = MockHostLookup::new(vec![LookedUpAddr::from(IpAddr::V4(Ipv4Addr::new(
        93, 184, 216, 34,
    )))]);
    let backend = NetBackend::new(
        Arc::new(PolicyStore::new()),
        NetOptions {
            host_lookup: Some(mock.clone()),
            ..NetOptions::default()
        },
    )
    .expect("create NetBackend");
    let resolver = backend.dns_resolver();

    backend
        .apply_services(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port: 41_000,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("apply services");

    // 1. Under deny_all: refused, zero host DNS lookup.
    assert!(resolver
        .lookup_ip_addr("board.example.internal")
        .await
        .is_err());
    assert_eq!(mock.call_count(), 0);

    // 2. Under wildcard allow_list without exact rule: refused, zero host DNS lookup.
    backend
        .apply_policy(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            rules: vec![
                HostRule {
                    host: "*".to_string(),
                    rules: Vec::new(),
                },
                HostRule {
                    host: "*.internal".to_string(),
                    rules: Vec::new(),
                },
            ],
            ..PolicySnapshot::default()
        })
        .expect("apply wildcard allow_list");
    assert!(resolver
        .lookup_ip_addr("board.example.internal.")
        .await
        .is_err());
    assert_eq!(mock.call_count(), 0);

    // 3. Under allow_all: refused, zero host DNS lookup (and non-A/AAAA refused).
    backend
        .apply_policy(PolicySnapshot {
            revision: 2,
            mode: PolicyMode::AllowAll,
            ..PolicySnapshot::default()
        })
        .expect("apply allow_all");
    assert!(resolver
        .lookup_ip_addr("board.example.internal")
        .await
        .is_err());
    let svc_name = Name::from_ascii("board.example.internal.").expect("dns name");
    assert!(resolver
        .lookup_non_address(&svc_name, "board.example.internal", RecordType::TXT)
        .await
        .is_err());
    assert_eq!(mock.call_count(), 0);

    // 4. Exact host rule with request rule + live lease resolves to VIP without host DNS.
    backend
        .apply_policy(PolicySnapshot {
            revision: 3,
            mode: PolicyMode::AllowList,
            expires_at_unix_ms: now_unix_ms() + 60_000,
            rules: vec![HostRule {
                host: "board.example.internal".to_string(),
                rules: vec![RequestRule::new(
                    Some(MatchCondition {
                        methods: Vec::new(),
                        path: Some(PathMatch::prefix("/api/board")),
                        query_string: Vec::new(),
                        headers: std::collections::BTreeMap::new(),
                    }),
                    vec![HeaderOp {
                        name: "authorization".to_string(),
                        value: Some("Bearer s".to_string()),
                    }],
                    None,
                )],
            }],
            ..PolicySnapshot::default()
        })
        .expect("apply exact service rule");
    let addrs = resolver
        .lookup_ip_addr("board.example.internal.")
        .await
        .expect("service resolves");
    assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(198, 19, 254, 1))]);
    assert_eq!(mock.call_count(), 0);

    // 5. After clearing services, resolution fails with zero host DNS lookup.
    backend.apply_services(&[]).expect("clear services");
    assert!(resolver
        .lookup_ip_addr("board.example.internal")
        .await
        .is_err());
    assert!(resolver
        .lookup_ip_addr("never-registered.internal")
        .await
        .is_err());
    assert_eq!(mock.call_count(), 0);

    backend.close_connections();
}

#[tokio::test]
async fn test_absent_internal_names_and_service_vips_fail_closed_preserving_containers_internal() {
    let mock = MockHostLookup::new(vec![LookedUpAddr::from(IpAddr::V4(Ipv4Addr::new(
        93, 184, 216, 34,
    )))]);
    let backend = NetBackend::new(
        Arc::new(PolicyStore::new()),
        NetOptions {
            host_lookup: Some(mock.clone()),
            ..NetOptions::default()
        },
    )
    .expect("create NetBackend");
    let resolver = backend.dns_resolver();
    let dns_server = DnsServer::new(resolver.clone());

    backend
        .apply_policy(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowAll,
            subnets: SubnetSet::from_strings(&["198.18.0.0/15".into()], &[]).expect("subnets"),
            ..PolicySnapshot::default()
        })
        .expect("apply allow_all + 198.18/15");

    assert!(resolver.lookup_ip_addr("absent.internal").await.is_err());
    let absent_name = Name::from_ascii("absent.internal.").expect("dns name");
    assert!(resolver
        .lookup_non_address(&absent_name, "absent.internal", RecordType::TXT)
        .await
        .is_err());
    let board_name = Name::from_ascii("board.example.internal.").expect("dns name");
    assert!(resolver
        .lookup_non_address(&board_name, "board.example.internal", RecordType::CNAME)
        .await
        .is_err());
    assert_eq!(mock.call_count(), 0);

    // Direct targets in 198.19.254.0/24 are never admitted even under AllowAll + 198.18/15 allow.
    let vip = IpAddr::V4(Ipv4Addr::new(198, 19, 254, 1));
    assert!(allows_direct_target(&backend.policies().current(), vip).is_none());

    let (guest_proxy, mut guest) = tokio::io::duplex(1024);
    let b = Arc::clone(&backend);
    tokio::spawn(async move {
        b.forward_tcp(guest_proxy, vip, 443).await;
    });
    let mut one = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(1), guest.read(&mut one))
        .await
        .expect("vip read timeout")
        .expect("vip read");
    assert_eq!(n, 0);

    // Legacy containers.internal. zone remains served locally and is not blocked as a service host.
    let gw_q = build_query_bytes(1, "gateway.containers.internal.", RecordType::A).expect("query");
    let gw_resp = dns_server
        .handle_udp_query(&gw_q)
        .await
        .expect("containers.internal reply");
    assert_eq!(parse_dns_a_ips(&gw_resp, 1), vec![GATEWAY_IP]);
    assert_eq!(mock.call_count(), 0);

    let addrs = resolver
        .lookup_ip_addr("host.containers.internal")
        .await
        .expect("containers.internal bypasses reserved service block");
    assert_eq!(addrs, vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]);
    assert_eq!(mock.call_count(), 1);

    backend.close_connections();
}

#[test]
fn test_filtered_endpoint_exempts_service_vip_tcp_only() {
    let policies = Arc::new(PolicyStore::new());
    policies
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            allowed_hosts: vec!["board.example.internal".to_string()],
            subnets: SubnetSet::from_strings(&[], &["198.18.0.0/15".into()]).expect("subnets"),
            ..PolicySnapshot::default()
        })
        .expect("apply policy");
    let services = Arc::new(ServiceStore::new());
    services
        .apply(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port: 41_000,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("apply services");
    let route = services.by_host("board.example.internal").expect("route");
    let vip = match route.virtual_ip {
        IpAddr::V4(v4) => v4,
        IpAddr::V6(_) => panic!("expected IPv4 VIP"),
    };
    let endpoint = FilteredEndpoint::new(policies, Some(services));

    let make_ipv4 = |dst: Ipv4Addr, proto: IpProtocol| -> Vec<u8> {
        let payload_len = match proto {
            IpProtocol::Tcp => 20,
            IpProtocol::Udp => 8,
            _ => 0,
        };
        let ip_repr = Ipv4Repr {
            src_addr: STATIC_GUEST_IP,
            dst_addr: dst,
            next_header: proto,
            payload_len,
            hop_limit: 64,
        };
        let mut frame =
            vec![0u8; EthernetFrame::<&[u8]>::buffer_len(ip_repr.buffer_len() + payload_len)];
        let mut eth = EthernetFrame::new_unchecked(&mut frame);
        eth.set_src_addr(EthernetAddress(STATIC_GUEST_MAC));
        eth.set_dst_addr(EthernetAddress(GATEWAY_MAC));
        eth.set_ethertype(EthernetProtocol::Ipv4);
        ip_repr.emit(
            &mut Ipv4Packet::new_unchecked(eth.payload_mut()),
            &ChecksumCapabilities::default(),
        );
        frame
    };

    assert!(endpoint.allows_ethernet_frame(&make_ipv4(vip, IpProtocol::Tcp)));
    assert!(!endpoint.allows_ethernet_frame(&make_ipv4(vip, IpProtocol::Udp)));
    assert!(!endpoint
        .allows_ethernet_frame(&make_ipv4(Ipv4Addr::new(198, 19, 254, 99), IpProtocol::Tcp)));
}

#[test]
fn test_backend_apply_services_retires_only_affected_flows() {
    let backend = NetBackend::new(Arc::new(PolicyStore::new()), NetOptions::default())
        .expect("create NetBackend");
    backend
        .apply_services(&[
            ServiceSpec {
                host: "board.example.internal".to_string(),
                loopback_port: 41_001,
                protocol: "http".to_string(),
                server_certificate: String::new(),
            },
            ServiceSpec {
                host: "other.example.internal".to_string(),
                loopback_port: 41_099,
                protocol: "http".to_string(),
                server_certificate: String::new(),
            },
        ])
        .expect("apply services");

    let services = backend.services().expect("services store");
    let route_board = services.by_host("board.example.internal").expect("board");
    let route_other = services.by_host("other.example.internal").expect("other");

    let key_board = guest_sandbox_net::egress::ServiceKey {
        host: route_board.host.clone(),
        loopback_port: route_board.loopback_port,
        generation: route_board.generation,
    };
    let key_other = guest_sandbox_net::egress::ServiceKey {
        host: route_other.host.clone(),
        loopback_port: route_other.loopback_port,
        generation: route_other.generation,
    };

    let (board_hook, board_closed, _) = WatchFlagCloser::new();
    let _reg_board = backend
        .service_conns()
        .add_if_active(
            key_board.clone(),
            || {
                services.matches(
                    &key_board.host,
                    key_board.loopback_port,
                    key_board.generation,
                )
            },
            board_hook,
        )
        .expect("track board conn");

    let (other_hook, other_closed, _) = WatchFlagCloser::new();
    let _reg_other = backend
        .service_conns()
        .add_if_active(
            key_other.clone(),
            || {
                services.matches(
                    &key_other.host,
                    key_other.loopback_port,
                    key_other.generation,
                )
            },
            other_hook,
        )
        .expect("track other conn");

    // Idempotent re-apply must NOT close either flow.
    let changed = backend
        .apply_services(&[
            ServiceSpec {
                host: "board.example.internal".to_string(),
                loopback_port: 41_001,
                protocol: "http".to_string(),
                server_certificate: String::new(),
            },
            ServiceSpec {
                host: "other.example.internal".to_string(),
                loopback_port: 41_099,
                protocol: "http".to_string(),
                server_certificate: String::new(),
            },
        ])
        .expect("idempotent apply");
    assert!(!changed);
    assert!(!board_closed.load(Ordering::Acquire));
    assert!(!other_closed.load(Ordering::Acquire));

    // Retargeting board.example.internal retires ONLY board's flow synchronously.
    let changed = backend
        .apply_services(&[
            ServiceSpec {
                host: "board.example.internal".to_string(),
                loopback_port: 41_002,
                protocol: "http".to_string(),
                server_certificate: String::new(),
            },
            ServiceSpec {
                host: "other.example.internal".to_string(),
                loopback_port: 41_099,
                protocol: "http".to_string(),
                server_certificate: String::new(),
            },
        ])
        .expect("retarget board");
    assert!(changed);
    assert!(board_closed.load(Ordering::Acquire));
    assert!(!other_closed.load(Ordering::Acquire));

    backend.close_connections();
}

#[tokio::test]
async fn test_close_connections_revokes_service_dns_and_rejects_revival() {
    let mock = MockHostLookup::new(vec![LookedUpAddr::from(IpAddr::V4(Ipv4Addr::new(
        93, 184, 216, 34,
    )))]);
    let backend = NetBackend::new(
        Arc::new(PolicyStore::new()),
        NetOptions {
            host_lookup: Some(mock.clone()),
            ..NetOptions::default()
        },
    )
    .expect("create NetBackend");
    let resolver = backend.dns_resolver();

    backend
        .apply_services(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port: 41_005,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("apply services");

    let mut grant = PolicySnapshot {
        revision: 1,
        mode: PolicyMode::AllowList,
        expires_at_unix_ms: now_unix_ms() + 45 * 60_000,
        rules: vec![
            HostRule {
                host: "api.example.com".to_string(),
                rules: Vec::new(),
            },
            HostRule {
                host: "board.example.internal".to_string(),
                rules: vec![RequestRule::new(
                    Some(MatchCondition {
                        methods: Vec::new(),
                        path: Some(PathMatch::prefix("/api/board")),
                        query_string: Vec::new(),
                        headers: std::collections::BTreeMap::new(),
                    }),
                    vec![HeaderOp {
                        name: "authorization".to_string(),
                        value: Some("Bearer synthetic-board-secret".to_string()),
                    }],
                    None,
                )],
            },
        ],
        ..PolicySnapshot::default()
    };
    backend.apply_policy(grant.clone()).expect("apply policy");

    let services = backend.services().expect("services store");
    let route = services.by_host("board.example.internal").expect("route");
    let addrs = resolver
        .lookup_ip_addr("board.example.internal")
        .await
        .expect("resolve board VIP");
    assert_eq!(addrs, vec![route.virtual_ip]);

    let key = guest_sandbox_net::egress::ServiceKey {
        host: route.host.clone(),
        loopback_port: route.loopback_port,
        generation: route.generation,
    };
    let (svc_hook, svc_closed, _) = WatchFlagCloser::new();
    let _reg_svc = backend
        .service_conns()
        .add_if_active(
            key.clone(),
            || services.matches(&key.host, key.loopback_port, key.generation),
            svc_hook,
        )
        .expect("track service conn");

    let (ext_hook, ext_closed, _) = WatchFlagCloser::new();
    let _reg_ext = backend
        .connections()
        .add_for_revision(1, ext_hook)
        .expect("track external conn");

    // Normal lease renewal preserves both service and external connections.
    grant.expires_at_unix_ms = now_unix_ms() + 50 * 60_000;
    backend.apply_policy(grant.clone()).expect("renew lease");
    assert!(!svc_closed.load(Ordering::Acquire));
    assert!(!ext_closed.load(Ordering::Acquire));

    // Owner loss retires everything permanently.
    backend.close_connections();
    assert!(svc_closed.load(Ordering::Acquire));
    assert!(ext_closed.load(Ordering::Acquire));

    assert!(resolver
        .lookup_ip_addr("board.example.internal")
        .await
        .is_err());
    assert!(resolver.lookup_ip_addr("api.example.com").await.is_err());
    assert_eq!(mock.call_count(), 0);
    assert!(services.summary().is_empty());
    assert_eq!(backend.policies().current().mode, PolicyMode::DenyAll);

    assert_eq!(
        backend.apply_services(&[ServiceSpec {
            host: "board.example.internal".to_string(),
            loopback_port: 41_005,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }]),
        Err(NetError::ServicesRevoked)
    );
    grant.revision = 2;
    assert_eq!(backend.apply_policy(grant), Err(NetError::AuthorityRevoked));

    // Second close_connections call is idempotent.
    backend.close_connections();
}
