//! Gate 2 empirical challenger regression tests for `crates/guest-sandbox-net`.

#![cfg(unix)]
#![allow(missing_docs, clippy::too_many_lines)]

use guest_sandbox_core::runtime::NetworkManager;
use guest_sandbox_core::{
    HostRule as CoreHostRule, NetworkPolicy, NetworkPolicyMode, SandboxId, SetNetworkPolicyRequest,
    SubnetPolicy,
};
use guest_sandbox_net::egress::{
    classify, passthrough_http, plan_flow, plan_flow_with_scb, ClassifyError, ConnectionRegistry,
    EgressAuthority, EgressProxy, EgressTimeouts, ScbHybridConnections, ServiceConnections, Step,
};
use guest_sandbox_net::error::NetError;
use guest_sandbox_net::network::dhcp::DhcpServer;
use guest_sandbox_net::network::{
    allocate_network_socketpair, build_query_bytes, GATEWAY_IP, GATEWAY_MAC, HOST_IP,
};
use guest_sandbox_net::policy::{
    HeaderOp, HostRule, MatchCondition, PathMatch, PolicyMode, PolicySnapshot, PolicyStore,
    RequestRule, ServiceSpec, ServiceStore, SubnetSet,
};
use guest_sandbox_net::{
    NetBackend, NetOptions, SmoltcpNetworkConfig, SmoltcpNetworkManager, SmoltcpNetworkSession,
};
use guest_sandbox_scb::proxy::BoxedAsyncStream;
use guest_sandbox_scb::{GrantStore, ScbProxy};
use hickory_proto::op::{Message, ResponseCode};
use hickory_proto::rr::RecordType;
use hickory_proto::serialize::binary::BinDecodable;
use rcgen::{
    BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256,
};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use serde_json::json;
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    ArpOperation, ArpPacket, ArpRepr, EthernetAddress, EthernetFrame, EthernetProtocol, IpProtocol,
    Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, UdpPacket, UdpRepr,
};
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::net::UnixDatagram as StdUnixDatagram;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UnixDatagram};
use tokio::sync::oneshot;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const GUEST_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 64, 2);

fn now_unix_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_millis(),
    )
    .expect("unix ms fits u64")
}

fn open_net_fd_pair() -> (std::os::fd::OwnedFd, UnixDatagram) {
    let (server_fd, guest_fd) = allocate_network_socketpair().expect("allocate socketpair");
    let std_guest = StdUnixDatagram::from(guest_fd);
    std_guest
        .set_nonblocking(true)
        .expect("set guest nonblocking");
    let guest_sock = UnixDatagram::from_std(std_guest).expect("wrap guest UnixDatagram");
    (server_fd, guest_sock)
}

async fn start_backend(
    backend: &Arc<NetBackend>,
) -> (
    UnixDatagram,
    tokio::task::JoinHandle<guest_sandbox_net::NetResult<()>>,
) {
    let (server_fd, guest_sock) = open_net_fd_pair();
    let (ready_tx, ready_rx) = oneshot::channel();
    let b = Arc::clone(backend);
    let h = tokio::spawn(async move { b.serve_net_fd(server_fd, Some(ready_tx)).await });
    tokio::time::timeout(Duration::from_secs(2), ready_rx)
        .await
        .expect("backend ready timeout")
        .expect("backend ready channel");
    (guest_sock, h)
}

async fn populate_arp(sock: &UnixDatagram) {
    let repr = ArpRepr::EthernetIpv4 {
        operation: ArpOperation::Request,
        source_hardware_addr: EthernetAddress(GUEST_MAC),
        source_protocol_addr: GUEST_IP,
        target_hardware_addr: EthernetAddress([0; 6]),
        target_protocol_addr: GATEWAY_IP,
    };
    let mut frame = vec![0u8; EthernetFrame::<&[u8]>::buffer_len(repr.buffer_len())];
    let mut eth = EthernetFrame::new_unchecked(&mut frame);
    eth.set_src_addr(EthernetAddress(GUEST_MAC));
    eth.set_dst_addr(EthernetAddress::BROADCAST);
    eth.set_ethertype(EthernetProtocol::Arp);
    repr.emit(&mut ArpPacket::new_unchecked(eth.payload_mut()));
    sock.send(&frame).await.expect("send ARP request");
    let mut buf = vec![0u8; 2048];
    let _ = tokio::time::timeout(Duration::from_secs(1), sock.recv(&mut buf)).await;
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_frame(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: Option<u32>,
    control: TcpControl,
    payload: &[u8],
) -> Vec<u8> {
    let checksums = ChecksumCapabilities::default();
    let tcp_repr = TcpRepr {
        src_port,
        dst_port,
        control,
        seq_number: smoltcp::wire::TcpSeqNumber(i32::from_ne_bytes(seq.to_ne_bytes())),
        ack_number: ack.map(|a| smoltcp::wire::TcpSeqNumber(i32::from_ne_bytes(a.to_ne_bytes()))),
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
    eth.set_src_addr(EthernetAddress(GUEST_MAC));
    eth.set_dst_addr(EthernetAddress(GATEWAY_MAC));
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
) -> Option<(u32, bool, bool, bool, bool, Vec<u8>)> {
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
    let hdr_len = usize::from(tcp.header_len());
    let syn = tcp.syn();
    let ack = tcp.ack();
    let fin = tcp.fin();
    let rst = tcp.rst();
    let payload = tcp.into_inner().get(hdr_len..)?.to_vec();
    Some((seq, syn, ack, fin, rst, payload))
}

async fn read_tcp_matching<F>(
    sock: &UnixDatagram,
    timeout: Duration,
    mut pred: F,
) -> Option<Vec<u8>>
where
    F: FnMut(&[u8]) -> bool,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let mut buf = vec![0u8; 65_536];
    loop {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return None;
        }
        let Ok(Ok(n)) = tokio::time::timeout(rem, sock.recv(&mut buf)).await else {
            return None;
        };
        if pred(&buf[..n]) {
            return Some(buf[..n].to_vec());
        }
    }
}

fn build_ipv4_fragment(
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    proto: IpProtocol,
    ident: u16,
    frag_offset_units_of_8: u16,
    more_frags: bool,
    payload: &[u8],
) -> Vec<u8> {
    let total_ip_len = 20 + payload.len();
    let mut frame = vec![0u8; 14 + total_ip_len];
    {
        let mut eth = EthernetFrame::new_unchecked(&mut frame);
        eth.set_src_addr(EthernetAddress(GUEST_MAC));
        eth.set_dst_addr(EthernetAddress(GATEWAY_MAC));
        eth.set_ethertype(EthernetProtocol::Ipv4);

        let ip_buf = eth.payload_mut();
        ip_buf[0] = 0x45;
        ip_buf[1] = 0;
        ip_buf[2..4].copy_from_slice(
            &u16::try_from(total_ip_len)
                .expect("ip len fits")
                .to_be_bytes(),
        );
        ip_buf[4..6].copy_from_slice(&ident.to_be_bytes());
        let flags_frag =
            (if more_frags { 0x2000u16 } else { 0 }) | (frag_offset_units_of_8 & 0x1FFF);
        ip_buf[6..8].copy_from_slice(&flags_frag.to_be_bytes());
        ip_buf[8] = 64;
        ip_buf[9] = proto.into();
        ip_buf[10..12].copy_from_slice(&[0, 0]);
        ip_buf[12..16].copy_from_slice(&src_ip.octets());
        ip_buf[16..20].copy_from_slice(&dst_ip.octets());
        ip_buf[20..].copy_from_slice(payload);

        let mut pkt = Ipv4Packet::new_unchecked(ip_buf);
        pkt.fill_checksum();
    }
    frame
}

fn make_upstream_tls(host: &str) -> (Arc<rustls::ServerConfig>, rustls::RootCertStore) {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("ca key");
    let ca_cert = ca_params.self_signed(&ca_key).expect("self-signed ca");
    let issuer = rcgen::Issuer::new(ca_params, ca_key);

    let leaf_params = CertificateParams::new(vec![host.to_string()]).expect("leaf params");
    let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).expect("leaf key");
    let leaf_cert = leaf_params
        .signed_by(&leaf_key, &issuer)
        .expect("sign leaf");

    let mut roots = rustls::RootCertStore::empty();
    roots.add(ca_cert.der().clone()).expect("add ca root");

    #[allow(deprecated)]
    let srv_cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf_cert.der().clone(), ca_cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
    .expect("server config");
    (Arc::new(srv_cfg), roots)
}

fn guest_connector(authority: &EgressAuthority) -> TlsConnector {
    let roots = authority.root_cert_store().expect("root cert store");
    #[allow(deprecated)]
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("tls versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    TlsConnector::from(Arc::new(cfg))
}

async fn setup_mitm_with_raw_upstream(
    raw_resp: &'static [u8],
) -> (
    Arc<EgressAuthority>,
    Arc<PolicyStore>,
    EgressProxy,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let (srv_cfg, roots) = make_upstream_tls("api.example.com");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream tls");
    let addr = listener.local_addr().expect("local addr");
    let seen_requests = Arc::new(Mutex::new(Vec::new()));
    let seen_bg = Arc::clone(&seen_requests);
    let srv_task = tokio::spawn(async move {
        let acc = TlsAcceptor::from(srv_cfg);
        while let Ok((tcp, _)) = listener.accept().await {
            let acc = acc.clone();
            let seen_bg = Arc::clone(&seen_bg);
            tokio::spawn(async move {
                let Ok(mut tls) = acc.accept(tcp).await else {
                    return;
                };
                let mut buf = vec![0u8; 8192];
                let n = tls.read(&mut buf).await.unwrap_or(0);
                seen_bg
                    .lock()
                    .expect("seen lock")
                    .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                let _ = tls.write_all(raw_resp).await;
                let _ = tls.flush().await;
                let _ = tls.shutdown().await;
            });
        }
    });

    let authority = Arc::new(EgressAuthority::generate().expect("generate authority"));
    let store = Arc::new(PolicyStore::new());
    store
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            expires_at_unix_ms: now_unix_ms() + 60_000,
            rules: vec![HostRule {
                host: "api.example.com".to_string(),
                rules: vec![RequestRule::new(
                    None,
                    vec![HeaderOp {
                        name: "X-Injected".to_string(),
                        value: Some("top-secret-token".to_string()),
                    }],
                    None,
                )],
            }],
            ..PolicySnapshot::default()
        })
        .expect("apply policy");
    let conns = Arc::new(ConnectionRegistry::new());
    let mut proxy = EgressProxy::with_roots(
        Arc::clone(&store),
        Some(Arc::clone(&authority)),
        conns,
        roots,
    )
    .expect("egress proxy");
    proxy.use_dialer(Arc::new(move |_ctx, _h, _p| {
        Box::pin(async move {
            let tcp = TcpStream::connect(addr)
                .await
                .map_err(|e| NetError::Backend(e.to_string()))?;
            Ok(Box::new(tcp) as BoxedAsyncStream)
        })
    }));
    (authority, store, proxy, seen_requests, srv_task)
}

async fn run_mitm_raw_req(
    authority: &EgressAuthority,
    store: &PolicyStore,
    proxy: &EgressProxy,
    raw_req: &[u8],
) -> Vec<u8> {
    let (client, mut proxy_side) = tokio::io::duplex(256 * 1024);
    let connector = guest_connector(authority);
    let snap = store.current();
    let p = proxy.clone();
    let proxy_task = tokio::spawn(async move {
        let class = classify(&mut proxy_side).await.expect("classify");
        let plan = plan_flow(&snap, class.class, &class.host, None, 443);
        p.execute(proxy_side, class, &plan).await
    });

    let mut tls = connector
        .connect(
            ServerName::try_from("api.example.com").expect("server name"),
            client,
        )
        .await
        .expect("guest tls connect");
    tls.write_all(raw_req).await.expect("write raw req");
    tls.flush().await.expect("flush raw req");
    let _ = tls.shutdown().await;
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    let _ = proxy_task.await;
    out
}

// ===========================================================================
// Regression 1: Bad-checksum SYN flood does not exhaust MAX_LISTEN_BACKLOG
// ===========================================================================
#[tokio::test]
async fn regression_bad_checksum_syn_flood_does_not_exhaust_listen_backlog() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind host service");
    let host_port = listener.local_addr().expect("local addr").port();
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            tokio::spawn(async move {
                let _ = s.write_all(b"OK").await;
            });
        }
    });

    let backend = NetBackend::new(
        Arc::new(PolicyStore::new()),
        NetOptions {
            host_tcp_ports: vec![host_port],
            ..NetOptions::default()
        },
    )
    .expect("create NetBackend");
    let (guest_sock, _reactor) = start_backend(&backend).await;
    populate_arp(&guest_sock).await;

    for i in 0..130u16 {
        let mut frame = build_tcp_frame(
            GUEST_IP,
            HOST_IP,
            30_000 + i,
            20_000 + i,
            1000,
            None,
            TcpControl::Syn,
            &[],
        );
        frame[50] ^= 0xFF;
        frame[51] ^= 0xFF;
        guest_sock.send(&frame).await.expect("send bad-csum SYN");
        if i % 16 == 15 {
            tokio::task::yield_now().await;
        }
    }
    tokio::time::sleep(Duration::from_millis(120)).await;

    let valid_syn = build_tcp_frame(
        GUEST_IP,
        HOST_IP,
        45_000,
        host_port,
        1000,
        None,
        TcpControl::Syn,
        &[],
    );
    guest_sock.send(&valid_syn).await.expect("send valid SYN");

    let syn_ack = read_tcp_matching(&guest_sock, Duration::from_secs(1), |f| {
        extract_tcp(f, HOST_IP, GUEST_IP, host_port, 45_000)
            .is_some_and(|(_, syn, ack, _, _, _)| syn && ack)
    })
    .await;
    assert!(
        syn_ack.is_some(),
        "valid SYN after 130 bad-checksum SYNs must succeed"
    );

    backend.close_connections();
    srv.abort();
}

// ===========================================================================
// Regression 2: 130 valid SYNs + 130 RSTs to distinct ports reap Listen sockets
// ===========================================================================
#[tokio::test]
async fn regression_syn_plus_rst_distinct_ports_reap_listen_sockets() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind host service");
    let host_port = listener.local_addr().expect("local addr").port();

    let backend = NetBackend::new(
        Arc::new(PolicyStore::new()),
        NetOptions {
            host_tcp_ports: vec![host_port],
            ..NetOptions::default()
        },
    )
    .expect("create NetBackend");
    let (guest_sock, _reactor) = start_backend(&backend).await;
    populate_arp(&guest_sock).await;

    for i in 0..130u16 {
        let syn = build_tcp_frame(
            GUEST_IP,
            HOST_IP,
            31_000 + i,
            21_000 + i,
            1000,
            None,
            TcpControl::Syn,
            &[],
        );
        guest_sock.send(&syn).await.expect("send SYN");
        if i % 16 == 15 {
            tokio::task::yield_now().await;
        }
    }
    tokio::time::sleep(Duration::from_millis(80)).await;

    for i in 0..130u16 {
        let rst = build_tcp_frame(
            GUEST_IP,
            HOST_IP,
            31_000 + i,
            21_000 + i,
            1001,
            None,
            TcpControl::Rst,
            &[],
        );
        guest_sock.send(&rst).await.expect("send RST");
        if i % 16 == 15 {
            tokio::task::yield_now().await;
        }
    }
    tokio::time::sleep(Duration::from_millis(120)).await;

    let valid_syn = build_tcp_frame(
        GUEST_IP,
        HOST_IP,
        46_000,
        host_port,
        1000,
        None,
        TcpControl::Syn,
        &[],
    );
    guest_sock.send(&valid_syn).await.expect("send valid SYN");

    let syn_ack = read_tcp_matching(&guest_sock, Duration::from_secs(1), |f| {
        extract_tcp(f, HOST_IP, GUEST_IP, host_port, 46_000)
            .is_some_and(|(_, syn, ack, _, _, _)| syn && ack)
    })
    .await;
    assert!(
        syn_ack.is_some(),
        "valid SYN after 130 SYN+RST pairs on distinct ports must succeed"
    );

    backend.close_connections();
}

// ===========================================================================
// Regression 3: Concurrent apply_policy calls serialize with 0 RevisionConflict
// ===========================================================================
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn regression_concurrent_apply_policy_monotonic_no_conflict() {
    let dir = tempdir().expect("tempdir");
    let mgr = Arc::new(SmoltcpNetworkManager::new(SmoltcpNetworkConfig::default()));
    let handle = Arc::new(
        mgr.start(SandboxId::new(), dir.path(), None)
            .expect("start session"),
    );

    let mut threads = Vec::new();
    for i in 0..8 {
        let mgr = Arc::clone(&mgr);
        let handle = Arc::clone(&handle);
        threads.push(std::thread::spawn(move || {
            let mut req = SetNetworkPolicyRequest::from_policy(NetworkPolicy {
                mode: NetworkPolicyMode::AllowList,
                rules: vec![CoreHostRule {
                    host: format!("host-{i}.example.com"),
                    rules: Vec::new(),
                }],
                subnets: SubnetPolicy::default(),
            });
            req.expires_at_unix_ms = Some(now_unix_ms() + 60_000);
            mgr.apply_policy(&handle, &req)
        }));
    }

    for t in threads {
        t.join()
            .expect("join thread")
            .expect("concurrent apply_policy must succeed without RevisionConflict");
    }

    let diag = handle.runtime_diagnostics().expect("runtime_diagnostics");
    let session = handle
        .downcast_ref::<SmoltcpNetworkSession>()
        .expect("downcast SmoltcpNetworkSession");
    let backend_rev = session.backend().policies().current().revision;
    assert_eq!(diag.policy_revision, 8);
    assert_eq!(backend_rev, 8);

    mgr.stop(&handle).expect("stop session");
}

// ===========================================================================
// Regression 4: MITM rejects CONNECT & mismatched absolute-form URI; Stage A rejects mismatch
// ===========================================================================
#[tokio::test]
async fn regression_mitm_and_stage_a_reject_connect_and_mismatched_absolute_uri() {
    let (authority, store, proxy, seen, srv_task) =
        setup_mitm_with_raw_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;

    // 4a. CONNECT inside TLS MITM -> 403 Forbidden, never reaches upstream.
    let out_connect = run_mitm_raw_req(
        &authority,
        &store,
        &proxy,
        b"CONNECT evil.com:443 HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
    )
    .await;
    assert!(
        String::from_utf8_lossy(&out_connect).starts_with("HTTP/1.1 403"),
        "CONNECT in TLS MITM must return 403, got {:?}",
        String::from_utf8_lossy(&out_connect)
    );

    // 4b. Mismatched absolute-form URI inside TLS MITM -> 403 Forbidden, never reaches upstream.
    let out_abs = run_mitm_raw_req(
        &authority,
        &store,
        &proxy,
        b"GET https://evil.com/steal HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
    )
    .await;
    assert!(
        String::from_utf8_lossy(&out_abs).starts_with("HTTP/1.1 403"),
        "mismatched absolute-form URI in TLS MITM must return 403, got {:?}",
        String::from_utf8_lossy(&out_abs)
    );
    assert!(
        seen.lock().expect("seen lock").is_empty(),
        "rejected CONNECT / mismatched absolute URI must never dial upstream"
    );

    // 4c. Stage A HTTP rejects mismatched absolute-form URI authority.
    let mut raw_stage_a =
        &b"GET http://evil.com/steal HTTP/1.1\r\nHost: allowed.example.com\r\n\r\n"[..];
    let err = classify(&mut raw_stage_a)
        .await
        .expect_err("Stage A HTTP must reject mismatched absolute URI authority");
    assert_eq!(err, ClassifyError::HttpUnparseable);

    srv_task.abort();
}

// ===========================================================================
// Regression 5: Framing smuggling guards (Content-Length: +5, upstream CL + TE)
// ===========================================================================
#[tokio::test]
async fn regression_framing_smuggling_content_length_plus_and_upstream_cl_te() {
    // 5a. MITM rejects Content-Length: +5 with 400 Bad Request.
    let (authority, store, proxy, seen, srv_task) =
        setup_mitm_with_raw_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let out_plus = run_mitm_raw_req(
        &authority,
        &store,
        &proxy,
        b"POST /x HTTP/1.1\r\nHost: api.example.com\r\nContent-Length: +5\r\n\r\nhello",
    )
    .await;
    assert!(
        String::from_utf8_lossy(&out_plus).starts_with("HTTP/1.1 400"),
        "Content-Length: +5 in MITM must return 400, got {:?}",
        String::from_utf8_lossy(&out_plus)
    );
    assert!(seen.lock().expect("seen lock").is_empty());
    srv_task.abort();

    // 5b. Passthrough HTTP rejects Content-Length: +5 with InvalidInput.
    let up_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind passthrough upstream");
    let up_addr = up_listener.local_addr().expect("local addr");
    let up_task = tokio::spawn(async move {
        if let Ok((mut s, _)) = up_listener.accept().await {
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await;
        }
    });
    let pt_store = Arc::new(PolicyStore::new());
    pt_store
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            rules: vec![HostRule {
                host: "pt.example.com".to_string(),
                rules: Vec::new(),
            }],
            ..PolicySnapshot::default()
        })
        .expect("apply pt policy");
    let mut pt_proxy = EgressProxy::new(
        Arc::clone(&pt_store),
        None,
        Arc::new(ConnectionRegistry::new()),
    )
    .expect("pt proxy");
    pt_proxy.use_dialer(Arc::new(move |_ctx, _h, _p| {
        Box::pin(async move {
            let tcp = TcpStream::connect(up_addr)
                .await
                .map_err(|e| NetError::Backend(e.to_string()))?;
            Ok(Box::new(tcp) as BoxedAsyncStream)
        })
    }));
    let (mut guest_pt, mut proxy_pt) = tokio::io::duplex(64 * 1024);
    guest_pt
        .write_all(b"POST /x HTTP/1.1\r\nHost: pt.example.com\r\nContent-Length: +5\r\n\r\nhello")
        .await
        .expect("write pt req");
    let class = classify(&mut proxy_pt).await.expect("classify pt");
    let plan = plan_flow(&pt_store.current(), class.class, &class.host, None, 80);
    let pt_err = passthrough_http(&pt_proxy, proxy_pt, class, &plan)
        .await
        .expect_err("passthrough_http must reject Content-Length: +5");
    assert!(matches!(pt_err, NetError::InvalidInput(_)));
    up_task.abort();

    // 5c. Upstream response with Transfer-Encoding: chunked + Content-Length strips Content-Length.
    let (auth2, store2, proxy2, _, srv2) = setup_mitm_with_raw_upstream(
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n2\r\nok\r\n0\r\n\r\n",
    )
    .await;
    let out_cl_te = run_mitm_raw_req(
        &auth2,
        &store2,
        &proxy2,
        b"GET /both HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
    )
    .await;
    let resp_str = String::from_utf8_lossy(&out_cl_te);
    let head = resp_str.split("\r\n\r\n").next().unwrap_or("");
    let head_lower = head.to_ascii_lowercase();
    assert!(head_lower.contains("transfer-encoding: chunked"));
    assert!(
        !head_lower.contains("content-length"),
        "MITM must strip Content-Length when relaying Transfer-Encoding: chunked, got head={head:?}"
    );
    srv2.abort();
}

// ===========================================================================
// Regression 6: Truncated upstream body after 200 OK does NOT inject 502 into body
// ===========================================================================
#[tokio::test]
async fn regression_truncated_upstream_body_does_not_inject_502_after_headers() {
    let (authority, store, proxy, _seen, srv_task) =
        setup_mitm_with_raw_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhello").await;

    let out = run_mitm_raw_req(
        &authority,
        &store,
        &proxy,
        b"GET /truncated HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
    )
    .await;
    let resp_str = String::from_utf8_lossy(&out);
    assert!(resp_str.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(
        !resp_str.contains("502 Bad Gateway"),
        "truncated upstream body must not append 502 Bad Gateway after 200 OK headers: {resp_str:?}"
    );
    srv_task.abort();
}

// ===========================================================================
// Regression 7: IPv4 fragment 2+ is not hijacked by DhcpServer or L4 inspection
// ===========================================================================
#[tokio::test]
async fn regression_ipv4_fragment_2_not_hijacked_by_dhcp_or_l4() {
    let frag2_dhcp_bait = build_ipv4_fragment(
        GUEST_IP,
        GATEWAY_IP,
        IpProtocol::Udp,
        0x5555,
        3,
        false,
        &[0xAA, 0xBB, 0x00, 0x43, 0x00, 0x08, 0x00, 0x00],
    );
    assert!(
        !DhcpServer::is_dhcp_request_frame(&frag2_dhcp_bait),
        "DhcpServer::is_dhcp_request_frame must ignore IPv4 fragment 2+ (frag_offset > 0)"
    );

    // End-to-end fragmented IPv4 UDP DNS query to 192.168.64.254:53 where frag2 has
    // length-compatible bytes at offset 4..6 and non-53 bytes at offset 2..4.
    let backend = NetBackend::new(Arc::new(PolicyStore::new()), NetOptions::default())
        .expect("create NetBackend");
    let (guest_sock, _reactor) = start_backend(&backend).await;
    populate_arp(&guest_sock).await;

    let dns_query = build_query_bytes(0xBEEF, "gateway.containers.internal.", RecordType::A)
        .expect("dns query");
    let udp_repr = UdpRepr {
        src_port: 53000,
        dst_port: 53,
    };
    let mut full_udp = vec![0u8; udp_repr.header_len() + dns_query.len()];
    let mut udp_pkt = UdpPacket::new_unchecked(&mut full_udp);
    udp_repr.emit(
        &mut udp_pkt,
        &GUEST_IP.into(),
        &GATEWAY_IP.into(),
        dns_query.len(),
        |dst| dst.copy_from_slice(&dns_query),
        &ChecksumCapabilities::default(),
    );

    let split = 24;
    let frag1 = build_ipv4_fragment(
        GUEST_IP,
        GATEWAY_IP,
        IpProtocol::Udp,
        0x4242,
        0,
        true,
        &full_udp[..split],
    );
    let frag2 = build_ipv4_fragment(
        GUEST_IP,
        GATEWAY_IP,
        IpProtocol::Udp,
        0x4242,
        3,
        false,
        &full_udp[split..],
    );
    guest_sock.send(&frag1).await.expect("send frag1");
    guest_sock.send(&frag2).await.expect("send frag2");

    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let mut buf = vec![0u8; 4096];
    let mut got_dns = false;
    while tokio::time::Instant::now() < deadline {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let Ok(Ok(n)) = tokio::time::timeout(rem, guest_sock.recv(&mut buf)).await else {
            break;
        };
        if let Ok(eth) = EthernetFrame::new_checked(&buf[..n]) {
            if eth.ethertype() == EthernetProtocol::Ipv4 {
                if let Ok(ip) = Ipv4Packet::new_checked(eth.payload()) {
                    if ip.next_header() == IpProtocol::Udp && ip.src_addr() == GATEWAY_IP {
                        if let Ok(udp) = UdpPacket::new_checked(ip.payload()) {
                            if udp.src_port() == 53 && udp.dst_port() == 53000 {
                                let msg = Message::from_bytes(udp.payload()).expect("dns reply");
                                assert_eq!(msg.metadata.id, 0xBEEF);
                                assert_eq!(msg.metadata.response_code, ResponseCode::NoError);
                                got_dns = true;
                                break;
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(got_dns, "fragmented IPv4 UDP DNS query must succeed");
    backend.close_connections();
}

// ===========================================================================
// Regression 8: Plaintext HTTP AllowList + has_scb_state (subnet & host passthrough + SCB refusal)
// ===========================================================================
#[tokio::test]
async fn regression_plaintext_http_allow_list_with_scb_state_dials_pinned_plan_and_refuses_grants()
{
    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream http");
    let upstream_addr = upstream_listener.local_addr().expect("local addr");
    let srv_task = tokio::spawn(async move {
        while let Ok((mut conn, _)) = upstream_listener.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let _ = conn.read(&mut buf).await;
                let _ = conn
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
                let _ = conn.flush().await;
            });
        }
    });

    let store = Arc::new(PolicyStore::new());
    let conns = Arc::new(ConnectionRegistry::new());
    let grant_store = GrantStore::new();
    grant_store
        .set_grants_json(&[json!({
            "spec_version": "0.1",
            "grant_id": "g-plain-test",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "api",
                "credentials": [{ "id": "t", "placements": [{ "kind": "authorization", "scheme": "bearer" }] }],
                "endpoints": [{ "host": "scb.example.com", "port": 80 }]
            },
            "bindings": {
                "t": {
                    "placeholder": "scb_ph_v1_plain_aaaaaaaaaaaaaaaaaaaa",
                    "secret": { "kind": "inline", "value": "secret-plain-val" }
                }
            }
        })])
        .expect("set grants");

    let authority = Arc::new(EgressAuthority::generate().expect("generate authority"));
    let scb_proxy = Arc::new(ScbProxy::new(
        grant_store.clone(),
        Arc::clone(authority.scb_ca()),
        Arc::new(
            guest_sandbox_scb::TcpUpstreamDialer::with_roots(rustls::RootCertStore::empty())
                .expect("scb dialer"),
        ),
    ));
    let mut proxy = EgressProxy::new(
        Arc::clone(&store),
        Some(Arc::clone(&authority)),
        Arc::clone(&conns),
    )
    .expect("egress proxy");
    proxy.use_scb(
        scb_proxy,
        Arc::new(ScbHybridConnections::new()),
        Arc::new(AtomicBool::new(true)),
    );

    let dialed_hosts: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let dialed_bg = Arc::clone(&dialed_hosts);
    proxy.use_dialer(Arc::new(move |_ctx, host, _port| {
        dialed_bg.lock().expect("dialed lock").push(host);
        Box::pin(async move {
            let tcp = TcpStream::connect(upstream_addr)
                .await
                .map_err(|e| NetError::Backend(e.to_string()))?;
            Ok(Box::new(tcp) as BoxedAsyncStream)
        })
    }));

    // 8a. REASON_SUBNET_ALLOWED: Host: evil.example.com must dial pinned admitted IP 10.20.30.40,
    //     NOT evil.example.com, and must close with Connection: close (preventing keep-alive smuggling).
    store
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            subnets: SubnetSet::from_strings(&["10.20.30.0/24".into()], &[]).expect("subnets"),
            ..PolicySnapshot::default()
        })
        .expect("apply subnet policy");
    let snap1 = store.current();
    let (mut g1, mut p1) = tokio::io::duplex(64 * 1024);
    g1.write_all(b"GET /ok HTTP/1.1\r\nHost: evil.example.com\r\n\r\n")
        .await
        .expect("write req1");
    let c1 = classify(&mut p1).await.expect("classify1");
    let dst1: IpAddr = "10.20.30.40".parse().expect("ip");
    let plan1 = plan_flow_with_scb(
        &snap1,
        None,
        Some((&grant_store, true)),
        c1.class,
        &c1.host,
        Some(dst1),
        80,
    );
    assert_eq!(plan1.step, Step::PassthroughTcp);
    assert_eq!(plan1.dial_host, "10.20.30.40");
    let exec1 = tokio::spawn({
        let proxy = proxy.clone();
        async move { proxy.execute(p1, c1, &plan1).await }
    });
    let mut r1 = Vec::new();
    g1.read_to_end(&mut r1).await.expect("read r1");
    exec1.await.expect("join1").expect("exec1 ok");
    let r1_str = String::from_utf8_lossy(&r1);
    assert!(r1_str.starts_with("HTTP/1.1 200 OK"));
    assert!(r1_str.to_ascii_lowercase().contains("connection: close"));
    assert_eq!(
        dialed_hosts.lock().expect("dialed lock").as_slice(),
        &["10.20.30.40"]
    );

    // 8b. REASON_HOST_PASSTHROUGH: dials allowed.example.com and strips keep-alive.
    dialed_hosts.lock().expect("dialed lock").clear();
    store
        .apply(PolicySnapshot {
            revision: 2,
            mode: PolicyMode::AllowList,
            rules: vec![HostRule {
                host: "allowed.example.com".to_string(),
                rules: Vec::new(),
            }],
            ..PolicySnapshot::default()
        })
        .expect("apply host policy");
    let snap2 = store.current();
    let (mut g2, mut p2) = tokio::io::duplex(64 * 1024);
    g2.write_all(b"GET /ok HTTP/1.1\r\nHost: allowed.example.com\r\n\r\n")
        .await
        .expect("write req2");
    let c2 = classify(&mut p2).await.expect("classify2");
    let plan2 = plan_flow_with_scb(
        &snap2,
        None,
        Some((&grant_store, true)),
        c2.class,
        &c2.host,
        None,
        80,
    );
    assert_eq!(plan2.step, Step::PassthroughTcp);
    assert_eq!(plan2.dial_host, "allowed.example.com");
    let exec2 = tokio::spawn({
        let proxy = proxy.clone();
        async move { proxy.execute(p2, c2, &plan2).await }
    });
    let mut r2 = Vec::new();
    g2.read_to_end(&mut r2).await.expect("read r2");
    exec2.await.expect("join2").expect("exec2 ok");
    assert!(String::from_utf8_lossy(&r2).starts_with("HTTP/1.1 200 OK"));
    assert_eq!(
        dialed_hosts.lock().expect("dialed lock").as_slice(),
        &["allowed.example.com"]
    );

    // 8c. Placeholder sent over plaintext HTTP under AllowList -> 403 scb_plaintext_refused without dialing.
    dialed_hosts.lock().expect("dialed lock").clear();
    store
        .apply(PolicySnapshot {
            revision: 3,
            mode: PolicyMode::AllowList,
            rules: vec![HostRule {
                host: "scb.example.com".to_string(),
                rules: Vec::new(),
            }],
            ..PolicySnapshot::default()
        })
        .expect("apply scb host policy");
    let snap3 = store.current();
    let (mut g3, mut p3) = tokio::io::duplex(64 * 1024);
    g3.write_all(
        b"GET /v1 HTTP/1.1\r\nHost: scb.example.com\r\nAuthorization: Bearer scb_ph_v1_plain_aaaaaaaaaaaaaaaaaaaa\r\n\r\n",
    )
    .await
    .expect("write req3");
    let c3 = classify(&mut p3).await.expect("classify3");
    let plan3 = plan_flow_with_scb(
        &snap3,
        None,
        Some((&grant_store, true)),
        c3.class,
        &c3.host,
        None,
        80,
    );
    let exec3 = tokio::spawn({
        let proxy = proxy.clone();
        async move { proxy.execute(p3, c3, &plan3).await }
    });
    let mut r3 = Vec::new();
    g3.read_to_end(&mut r3).await.expect("read r3");
    exec3.await.expect("join3").expect("exec3 ok");
    let r3_str = String::from_utf8_lossy(&r3);
    assert!(r3_str.starts_with("HTTP/1.1 403"));
    assert!(r3_str.contains("scb_plaintext_refused"));
    assert!(dialed_hosts.lock().expect("dialed lock").is_empty());

    srv_task.abort();
}

// ===========================================================================
// Regression 9: MitmTurn::Upgrade (101) terminates immediately on service retirement & grant revocation
// ===========================================================================
#[tokio::test]
async fn regression_mitm_upgrade_101_terminates_on_service_retire_and_grant_revoke() {
    // 9a. Local .internal service 101 Switching Protocols upgrade terminated by apply_services(&[]).
    let ws_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ws service");
    let ws_port = ws_listener.local_addr().expect("local addr").port();
    let ws_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = ws_listener.accept().await {
            let mut buf = vec![0u8; 4096];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                )
                .await;
            let _ = s.flush().await;
            // Echo frames until closed.
            let mut echo = [0u8; 64];
            while let Ok(n) = s.read(&mut echo).await {
                if n == 0 {
                    break;
                }
                if s.write_all(&echo[..n]).await.is_err() {
                    break;
                }
            }
        }
    });

    let authority = Arc::new(EgressAuthority::generate().expect("generate authority"));
    let policies = Arc::new(PolicyStore::new());
    let services = Arc::new(ServiceStore::new());
    let conns = Arc::new(ConnectionRegistry::new());
    let svc_conns = Arc::new(ServiceConnections::new());

    services
        .apply(&[ServiceSpec {
            host: "ws.example.internal".to_string(),
            loopback_port: ws_port,
            protocol: "http".to_string(),
            server_certificate: String::new(),
        }])
        .expect("apply service");
    let svc_route = services.by_host("ws.example.internal").expect("svc route");
    policies
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            rules: vec![HostRule {
                host: "ws.example.internal".to_string(),
                rules: vec![RequestRule::new(
                    Some(MatchCondition {
                        methods: vec!["GET".to_string()],
                        path: Some(PathMatch::prefix("/ws")),
                        query_string: Vec::new(),
                        headers: std::collections::BTreeMap::new(),
                    }),
                    Vec::new(),
                    None,
                )],
            }],
            ..PolicySnapshot::default()
        })
        .expect("apply policy");

    let mut proxy = EgressProxy::new(
        Arc::clone(&policies),
        Some(Arc::clone(&authority)),
        Arc::clone(&conns),
    )
    .expect("proxy");
    proxy.use_services(Arc::clone(&services), Arc::clone(&svc_conns));

    let (client, mut proxy_side) = tokio::io::duplex(64 * 1024);
    let snap = policies.current();
    let svc_snap = services.current();
    let proxy_task = tokio::spawn({
        let proxy = proxy.clone();
        async move {
            let class = classify(&mut proxy_side).await.expect("classify");
            let plan = guest_sandbox_net::egress::plan_flow_with_services(
                &snap,
                Some(&svc_snap),
                class.class,
                &class.host,
                Some(svc_route.virtual_ip),
                443,
            );
            assert_eq!(plan.step, Step::InterceptTls);
            proxy.execute(proxy_side, class, &plan).await
        }
    });

    let mut tls = guest_connector(&authority)
        .connect(
            ServerName::try_from("ws.example.internal").expect("sni"),
            client,
        )
        .await
        .expect("guest tls");
    tls.write_all(
        b"GET /ws HTTP/1.1\r\nHost: ws.example.internal\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .await
    .expect("write upgrade");
    let mut head = [0u8; 256];
    let n = tls.read(&mut head).await.expect("read 101");
    assert!(String::from_utf8_lossy(&head[..n]).starts_with("HTTP/1.1 101"));

    // Verify upgraded stream echoes before retirement.
    tls.write_all(b"ping").await.expect("write ping");
    let mut pong = [0u8; 4];
    tls.read_exact(&mut pong).await.expect("read pong");
    assert_eq!(&pong, b"ping");

    // Retire the service -> upgraded stream must terminate immediately!
    let (removed, _) = services.apply(&[]).expect("clear services");
    for r in removed {
        svc_conns.retire(&guest_sandbox_net::egress::ServiceKey {
            host: r.host,
            loopback_port: r.loopback_port,
            generation: r.generation,
        });
    }
    tokio::time::timeout(Duration::from_secs(1), proxy_task)
        .await
        .expect("service upgrade must terminate immediately on retire")
        .expect("join")
        .expect("proxy ok");
    let mut eof_buf = [0u8; 16];
    let n_eof = tokio::time::timeout(Duration::from_secs(1), tls.read(&mut eof_buf))
        .await
        .expect("guest read EOF timeout")
        .unwrap_or(0);
    assert_eq!(n_eof, 0);
    ws_srv.abort();

    // 9b. Hybrid SCB grant 101 Switching Protocols upgrade terminated on revoke_grant.
    let (up_cfg, up_roots) = make_upstream_tls("api.example.com");
    let up_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind tls upgrade");
    let up_addr = up_listener.local_addr().expect("local addr");
    let up_srv = tokio::spawn(async move {
        let acc = TlsAcceptor::from(up_cfg);
        if let Ok((tcp, _)) = up_listener.accept().await {
            if let Ok(mut s) = acc.accept(tcp).await {
                let mut buf = vec![0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                    )
                    .await;
                let _ = s.flush().await;
                let mut echo = [0u8; 64];
                while let Ok(n) = s.read(&mut echo).await {
                    if n == 0 || s.write_all(&echo[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
    });

    let auth2 = Arc::new(EgressAuthority::generate().expect("auth2"));
    let dir = tempdir().expect("tempdir");
    let mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig::default());
    let handle = mgr
        .start(SandboxId::new(), dir.path(), None)
        .expect("start mgr");
    let session = handle
        .downcast_ref::<SmoltcpNetworkSession>()
        .expect("session");
    session
        .set_grants_json(&[json!({
            "spec_version": "0.1",
            "grant_id": "g-ws-hybrid",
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
                    "placeholder": "scb_ph_v1_wshybrid_aaaaaaaaaaaaaaaaaa",
                    "secret": { "kind": "inline", "value": "secret-ws-hybrid" }
                }
            }
        })])
        .expect("set grants");

    // Use EgressProxy with hybrid_conns + scb_proxy wired to our up_addr.
    let pol2 = Arc::new(PolicyStore::new());
    pol2.apply(PolicySnapshot {
        revision: 1,
        mode: PolicyMode::AllowList,
        expires_at_unix_ms: now_unix_ms() + 60_000,
        rules: vec![HostRule {
            host: "api.example.com".to_string(),
            rules: vec![RequestRule::new(
                None,
                vec![HeaderOp {
                    name: "X-Rule".to_string(),
                    value: Some("active".to_string()),
                }],
                None,
            )],
        }],
        ..PolicySnapshot::default()
    })
    .expect("apply pol2");
    let hybrid_conns = Arc::new(ScbHybridConnections::new());
    let mut hybrid_proxy = EgressProxy::with_roots(
        Arc::clone(&pol2),
        Some(Arc::clone(&auth2)),
        Arc::new(ConnectionRegistry::new()),
        up_roots,
    )
    .expect("hybrid_proxy");
    hybrid_proxy.use_scb(
        Arc::new(ScbProxy::new(
            session.grant_store().clone(),
            Arc::clone(auth2.scb_ca()),
            Arc::new(
                guest_sandbox_scb::TcpUpstreamDialer::with_roots(rustls::RootCertStore::empty())
                    .expect("dialer"),
            ),
        )),
        Arc::clone(&hybrid_conns),
        Arc::new(AtomicBool::new(true)),
    );
    hybrid_proxy.use_dialer(Arc::new(move |_ctx, _h, _p| {
        Box::pin(async move {
            let tcp = TcpStream::connect(up_addr)
                .await
                .map_err(|e| NetError::Backend(e.to_string()))?;
            Ok(Box::new(tcp) as BoxedAsyncStream)
        })
    }));

    let (client2, mut proxy_side2) = tokio::io::duplex(64 * 1024);
    let snap2 = pol2.current();
    let hybrid_proxy_task = tokio::spawn({
        let hybrid_proxy = hybrid_proxy.clone();
        let gs = session.grant_store().clone();
        async move {
            let class = classify(&mut proxy_side2).await.expect("classify2");
            let plan = plan_flow_with_scb(
                &snap2,
                None,
                Some((&gs, true)),
                class.class,
                &class.host,
                None,
                443,
            );
            assert_eq!(plan.step, Step::InterceptTls);
            assert!(!plan.scb_intercept);
            hybrid_proxy.execute(proxy_side2, class, &plan).await
        }
    });

    let mut tls2 = guest_connector(&auth2)
        .connect(
            ServerName::try_from("api.example.com").expect("sni"),
            client2,
        )
        .await
        .expect("guest tls2");
    tls2.write_all(
        b"GET /ws HTTP/1.1\r\nHost: api.example.com\r\nAuthorization: Bearer scb_ph_v1_wshybrid_aaaaaaaaaaaaaaaaaa\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .await
    .expect("write hybrid upgrade");
    let mut head2 = [0u8; 256];
    let n2 = tls2.read(&mut head2).await.expect("read 101");
    assert!(String::from_utf8_lossy(&head2[..n2]).starts_with("HTTP/1.1 101"));

    tls2.write_all(b"hi").await.expect("write hi");
    let mut ho = [0u8; 2];
    tls2.read_exact(&mut ho).await.expect("read hi");
    assert_eq!(&ho, b"hi");

    // Revoke grant on session and retire hybrid_conns -> upgraded stream must terminate immediately!
    assert!(session.revoke_grant("g-ws-hybrid").expect("revoke_grant"));
    hybrid_conns
        .retire_and_wait(&["g-ws-hybrid".to_string()])
        .await;
    tokio::time::timeout(Duration::from_secs(1), hybrid_proxy_task)
        .await
        .expect("hybrid upgrade must terminate immediately on grant revoke")
        .expect("join")
        .expect("hybrid_proxy ok");

    mgr.stop(&handle).expect("stop mgr");
    up_srv.abort();
}

// ===========================================================================
// Regression 10: SmoltcpNetworkConfig custom short timeouts are honored
// ===========================================================================
#[tokio::test]
async fn regression_custom_short_timeouts_are_honored() {
    let dir = tempdir().expect("tempdir");
    let short_dial = Duration::from_millis(120);
    let short_header = Duration::from_millis(120);
    let mgr = SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
        dial_timeout: short_dial,
        upstream_header_timeout: short_header,
        read_timeout: Duration::from_millis(150),
        handshake_timeout: Duration::from_millis(150),
        request_read_timeout: Duration::from_millis(200),
        ..SmoltcpNetworkConfig::default()
    });
    let handle = mgr
        .start(SandboxId::new(), dir.path(), None)
        .expect("start mgr");
    let session = handle
        .downcast_ref::<SmoltcpNetworkSession>()
        .expect("session");
    assert_eq!(
        session.backend().proxy().timeouts(),
        EgressTimeouts {
            dial_timeout: short_dial,
            read_timeout: Duration::from_millis(150),
            handshake_timeout: Duration::from_millis(150),
            upstream_header_timeout: short_header,
            request_read_timeout: Duration::from_millis(200),
        }
    );
    mgr.stop(&handle).expect("stop mgr");

    // Behavioral check: upstream stalls for 2s before sending headers; MITM with 120ms
    // upstream_header_timeout must return 502 Bad Gateway well within 1s (not 30s!).
    let (srv_cfg, roots) = make_upstream_tls("slow.example.com");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind slow upstream");
    let addr = listener.local_addr().expect("local addr");
    let srv_task = tokio::spawn(async move {
        let acc = TlsAcceptor::from(srv_cfg);
        if let Ok((tcp, _)) = listener.accept().await {
            if let Ok(mut tls) = acc.accept(tcp).await {
                let mut buf = [0u8; 1024];
                let _ = tls.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    });

    let authority = Arc::new(EgressAuthority::generate().expect("generate authority"));
    let store = Arc::new(PolicyStore::new());
    store
        .apply(PolicySnapshot {
            revision: 1,
            mode: PolicyMode::AllowList,
            expires_at_unix_ms: now_unix_ms() + 60_000,
            rules: vec![HostRule {
                host: "slow.example.com".to_string(),
                rules: vec![RequestRule::new(
                    None,
                    vec![HeaderOp {
                        name: "X-Inspect".to_string(),
                        value: Some("1".to_string()),
                    }],
                    None,
                )],
            }],
            ..PolicySnapshot::default()
        })
        .expect("apply slow policy");

    let backend = NetBackend::new(
        Arc::clone(&store),
        NetOptions {
            authority: Some(Arc::clone(&authority)),
            roots: Some(roots),
            timeouts: EgressTimeouts {
                dial_timeout: short_dial,
                upstream_header_timeout: short_header,
                ..EgressTimeouts::default()
            },
            custom_dialer: Some(Arc::new(move |_ctx, _h, _p| {
                Box::pin(async move {
                    let tcp = TcpStream::connect(addr)
                        .await
                        .map_err(|e| NetError::Backend(e.to_string()))?;
                    Ok(Box::new(tcp) as BoxedAsyncStream)
                })
            })),
            ..NetOptions::default()
        },
    )
    .expect("create NetBackend");

    let start = Instant::now();
    let (client, mut proxy_side) = tokio::io::duplex(64 * 1024);
    let snap = store.current();
    let proxy = Arc::clone(backend.proxy());
    let proxy_task = tokio::spawn(async move {
        let class = classify(&mut proxy_side).await.expect("classify");
        let plan = plan_flow(&snap, class.class, &class.host, None, 443);
        proxy.execute(proxy_side, class, &plan).await
    });

    let mut tls = guest_connector(&authority)
        .connect(
            ServerName::try_from("slow.example.com").expect("sni"),
            client,
        )
        .await
        .expect("guest tls");
    tls.write_all(b"GET /slow HTTP/1.1\r\nHost: slow.example.com\r\n\r\n")
        .await
        .expect("write req");
    let mut out = Vec::new();
    let _ = tls.read_to_end(&mut out).await;
    let elapsed = start.elapsed();
    let _ = proxy_task.await;
    assert!(
        String::from_utf8_lossy(&out).starts_with("HTTP/1.1 502"),
        "expected 502 on short upstream_header_timeout, got {:?}",
        String::from_utf8_lossy(&out)
    );
    assert!(
        elapsed < Duration::from_secs(1),
        "expected 120ms upstream_header_timeout, took {elapsed:?}"
    );
    srv_task.abort();
}

// ===========================================================================
// Regression 11: Scoped MITM credentials reject matrix dot-segments,
// malformed percent-escapes, duplicate match.headers (incl. obs-text),
// and Connection-nominated hop-by-hop stripping of match.headers (#82).
// ===========================================================================
#[tokio::test]
async fn regression_mitm_scoped_path_and_header_smuggling_rejected() {
    let (authority, store, proxy, seen, srv_task) =
        setup_mitm_with_raw_upstream(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;

    let mut match_headers = std::collections::BTreeMap::new();
    match_headers.insert("X-Scope".to_string(), "allowed".to_string());

    store
        .apply(PolicySnapshot {
            revision: 2,
            mode: PolicyMode::AllowList,
            expires_at_unix_ms: now_unix_ms() + 60_000,
            rules: vec![HostRule {
                host: "api.example.com".to_string(),
                rules: vec![
                    RequestRule::new(
                        Some(MatchCondition {
                            path: Some(PathMatch::prefix("/repos/")),
                            ..MatchCondition::default()
                        }),
                        vec![HeaderOp {
                            name: "Authorization".to_string(),
                            value: Some("Bearer scoped-path-secret".to_string()),
                        }],
                        None,
                    ),
                    RequestRule::new(
                        Some(MatchCondition {
                            headers: match_headers,
                            ..MatchCondition::default()
                        }),
                        vec![HeaderOp {
                            name: "Authorization".to_string(),
                            value: Some("Bearer scoped-header-secret".to_string()),
                        }],
                        None,
                    ),
                ],
            }],
            ..PolicySnapshot::default()
        })
        .expect("apply scoped MITM policy");

    // 1. Matrix dot-segment and malformed percent-escape paths -> 403, never forwarded upstream.
    for raw_req in [
        &b"GET /repos/..;/user HTTP/1.1\r\nHost: api.example.com\r\n\r\n"[..],
        &b"GET /repos/..%3bx=1/user HTTP/1.1\r\nHost: api.example.com\r\n\r\n"[..],
        &b"GET /repos/a%3fb HTTP/1.1\r\nHost: api.example.com\r\n\r\n"[..],
        &b"GET /repos/a%ZZ HTTP/1.1\r\nHost: api.example.com\r\n\r\n"[..],
    ] {
        let resp = run_mitm_raw_req(&authority, &store, &proxy, raw_req).await;
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 403"),
            "expected 403 for {:?}, got {:?}",
            String::from_utf8_lossy(raw_req),
            String::from_utf8_lossy(&resp)
        );
    }

    // 2. Duplicate match.headers (ASCII + obs-text) and Connection-nominated stripping -> 400.
    for raw_req in [
        &b"GET /v1/data HTTP/1.1\r\nHost: api.example.com\r\nX-Scope: allowed\r\nX-Scope: forbidden\r\n\r\n"[..],
        "GET /v1/data HTTP/1.1\r\nHost: api.example.com\r\nX-Scope: caf\u{00e9}\r\nX-Scope: allowed\r\n\r\n"
            .as_bytes(),
        &b"GET /v1/data HTTP/1.1\r\nHost: api.example.com\r\nX-Scope: allowed\r\nConnection: X-Scope\r\n\r\n"[..],
    ] {
        let resp = run_mitm_raw_req(&authority, &store, &proxy, raw_req).await;
        assert!(
            String::from_utf8_lossy(&resp).starts_with("HTTP/1.1 400"),
            "expected 400 for {:?}, got {:?}",
            String::from_utf8_lossy(raw_req),
            String::from_utf8_lossy(&resp)
        );
    }

    assert!(
        seen.lock().expect("seen lock").is_empty(),
        "rejected smuggling requests must never reach upstream: {:?}",
        *seen.lock().expect("seen lock")
    );

    // 3. Ordinary non-dot matrix path segment still matches and receives its credential.
    let resp_ok_path = run_mitm_raw_req(
        &authority,
        &store,
        &proxy,
        b"GET /repos/items;sort=asc/1 HTTP/1.1\r\nHost: api.example.com\r\n\r\n",
    )
    .await;
    assert!(
        String::from_utf8_lossy(&resp_ok_path).starts_with("HTTP/1.1 200"),
        "expected 200 for non-dot matrix segment, got {:?}",
        String::from_utf8_lossy(&resp_ok_path)
    );

    // 4. Clean single scoped header with normal Connection: close matches and forwards intact.
    let resp_ok_hdr = run_mitm_raw_req(
        &authority,
        &store,
        &proxy,
        b"GET /v1/data HTTP/1.1\r\nHost: api.example.com\r\nX-Scope: allowed\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        String::from_utf8_lossy(&resp_ok_hdr).starts_with("HTTP/1.1 200"),
        "expected 200 for valid scoped header, got {:?}",
        String::from_utf8_lossy(&resp_ok_hdr)
    );

    let forwarded = seen.lock().expect("seen lock").clone();
    assert_eq!(forwarded.len(), 2);
    assert!(forwarded[0].contains("GET /repos/items;sort=asc/1 HTTP/1.1"));
    assert!(forwarded[0].contains("Authorization: Bearer scoped-path-secret"));
    assert!(forwarded[1].contains("X-Scope: allowed"));
    assert!(forwarded[1].contains("Authorization: Bearer scoped-header-secret"));

    srv_task.abort();
}
