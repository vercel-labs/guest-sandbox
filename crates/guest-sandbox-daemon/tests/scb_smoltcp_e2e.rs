//! In-process `SmoltcpNetworkManager` + `ManagedSandboxProvider` + `DaemonState`
//! end-to-end integration test exercising zero-helper pure-Rust networking,
//! direct `embedded_scb_proxy` binding, `0600` CA persistence outside `runtime_dir`,
//! Stage B credential substitution, and fail-closed grant revocation.

#![cfg(unix)]

use axum::{
    body::Body,
    http::{Request, StatusCode},
    response::Response,
    Router,
};
use guest_sandbox_core::{
    runtime::{
        copy_base_image, AgentHealth, AgentResult, DefaultAgent, DiskBootMode, EgressTrustPaths,
        FilesystemDiskManager, ManagedSandboxProvider, ProcessHandle, ProcessSpawner, ProcessSpec,
        RuntimeComponents, RuntimeConfig, SandboxAgent, SystemClock, DISK_IMAGE_FILE,
    },
    CommandId, CommandInfo, CommandWait, CreateCommandRequest, CreateSnapshotRequest,
    ReadFileRequest, ReadFileResponse, SandboxId, SandboxProvider as _, SandboxResult,
    SnapshotInfo, WriteFilesRequest, WriteFilesResponse,
};
use guest_sandbox_daemon::{api_router, DaemonState};
use guest_sandbox_net::error::NetError;
use guest_sandbox_net::{SmoltcpNetworkConfig, SmoltcpNetworkManager};
use guest_sandbox_scb::{
    proxy::BoxedAsyncStream, CertAuthority, EnvSecretSource, SecretResolverRegistry,
};
use rustls::pki_types::{pem::PemObject as _, CertificateDer, ServerName};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    fs,
    net::SocketAddr,
    os::fd::OwnedFd,
    os::unix::fs::PermissionsExt,
    os::unix::net::UnixDatagram,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tower::ServiceExt;

const RESPONSE_BODY_LIMIT: usize = 1024 * 1024;
const GUEST_MAC: [u8; 6] = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
const GUEST_IP: [u8; 4] = [192, 168, 64, 2];
const GATEWAY_IP: [u8; 4] = [192, 168, 64, 254];
const REMOTE_IP: [u8; 4] = [93, 184, 216, 34];

async fn send(app: &Router, method: &str, uri: &str, body: Option<Value>) -> Response {
    let mut builder = Request::builder().method(method).uri(uri);
    if body.is_some() {
        builder = builder.header("content-type", "application/json");
    }
    let request = builder
        .body(match body {
            Some(value) => Body::from(value.to_string()),
            None => Body::empty(),
        })
        .expect("request should build");
    app.clone()
        .oneshot(request)
        .await
        .expect("router should respond")
}

async fn json_body(response: Response) -> Value {
    let bytes = axum::body::to_bytes(response.into_body(), RESPONSE_BODY_LIMIT)
        .await
        .expect("body should read");
    serde_json::from_slice(&bytes).expect("body should be JSON")
}

struct TestTrustAgent {
    inner: DefaultAgent,
    installed_ca: Arc<Mutex<Option<String>>>,
}

impl SandboxAgent for TestTrustAgent {
    fn register(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.inner.register(sandbox_id)
    }

    fn unregister(&self, sandbox_id: SandboxId) -> SandboxResult<()> {
        self.inner.unregister(sandbox_id)
    }

    fn install_broker_trust(
        &self,
        _sandbox_id: SandboxId,
        certificate: String,
    ) -> AgentResult<Option<EgressTrustPaths>> {
        *self.installed_ca.lock().unwrap() = Some(certificate);
        Ok(None)
    }

    fn create_command(
        &self,
        sandbox_id: SandboxId,
        request: CreateCommandRequest,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.inner.create_command(sandbox_id, request, now_unix_ms)
    }

    fn get_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        wait: CommandWait,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.inner
            .get_command(sandbox_id, command_id, wait, now_unix_ms)
    }

    fn cancel_command(
        &self,
        sandbox_id: SandboxId,
        command_id: CommandId,
        now_unix_ms: u64,
    ) -> AgentResult<CommandInfo> {
        self.inner
            .cancel_command(sandbox_id, command_id, now_unix_ms)
    }

    fn write_files(
        &self,
        sandbox_id: SandboxId,
        request: WriteFilesRequest,
    ) -> AgentResult<WriteFilesResponse> {
        self.inner.write_files(sandbox_id, request)
    }

    fn read_file(
        &self,
        sandbox_id: SandboxId,
        request: ReadFileRequest,
    ) -> AgentResult<ReadFileResponse> {
        self.inner.read_file(sandbox_id, request)
    }

    fn create_snapshot(
        &self,
        sandbox_id: SandboxId,
        request: CreateSnapshotRequest,
        now_unix_ms: u64,
    ) -> AgentResult<SnapshotInfo> {
        self.inner.create_snapshot(sandbox_id, request, now_unix_ms)
    }

    fn set_egress_trust(
        &self,
        sandbox_id: SandboxId,
        paths: Option<EgressTrustPaths>,
    ) -> SandboxResult<()> {
        self.inner.set_egress_trust(sandbox_id, paths)
    }

    fn probe_health(&self, sandbox_id: SandboxId) -> AgentHealth {
        self.inner.probe_health(sandbox_id)
    }
}

struct CapturedGuestNet {
    vm_fd: Option<OwnedFd>,
    runtime_dir: PathBuf,
}

struct CapturingProcessSpawner {
    captured: Arc<Mutex<Option<CapturedGuestNet>>>,
}

impl ProcessSpawner for CapturingProcessSpawner {
    fn start(&self, spec: &ProcessSpec) -> SandboxResult<ProcessHandle> {
        if spec.disk_boot_mode == DiskBootMode::CloneFromBase {
            let dest = spec.disk_path.join(DISK_IMAGE_FILE);
            copy_base_image(&spec.source_image_path, &dest)?;
        }
        let vm_fd = spec.take_vm_net_fd()?;
        *self.captured.lock().unwrap() = Some(CapturedGuestNet {
            vm_fd,
            runtime_dir: spec.disk_path.clone(),
        });
        Ok(ProcessHandle::from_static(
            spec.sandbox_id,
            format!("stub-{}", spec.sandbox_id),
            None,
            None,
        ))
    }

    fn stop(&self, _handle: &ProcessHandle) -> SandboxResult<()> {
        Ok(())
    }
}

async fn start_mock_tls_upstream(
    host: &str,
) -> (
    SocketAddr,
    CertAuthority,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let upstream_ca = CertAuthority::generate().unwrap();
    let server_cfg = upstream_ca.server_config_for_host(host).unwrap();
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let recorded_auths = Arc::new(Mutex::new(Vec::new()));
    let recorded_clone = Arc::clone(&recorded_auths);

    let handle = tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let acceptor = acceptor.clone();
            let recorded = Arc::clone(&recorded_clone);
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut reader = BufReader::new(tls);
                let mut line = String::new();
                if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                    return;
                }
                let mut auth = String::new();
                loop {
                    let mut hdr = String::new();
                    if reader.read_line(&mut hdr).await.unwrap_or(0) == 0 {
                        return;
                    }
                    if hdr == "\r\n" || hdr == "\n" {
                        break;
                    }
                    if let Some((k, v)) = hdr.split_once(':') {
                        if k.eq_ignore_ascii_case("authorization") {
                            auth = v.trim().to_owned();
                        }
                    }
                }
                recorded.lock().unwrap().push(auth);
                let _ = reader
                    .get_mut()
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = reader.get_mut().shutdown().await;
            });
        }
    });

    (addr, upstream_ca, recorded_auths, handle)
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(&last) = chunks.remainder().first() {
        sum += u32::from(last) << 8;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).expect("folded 16-bit internet checksum")
}

fn tcp_checksum(src_ip: [u8; 4], dst_ip: [u8; 4], tcp_segment: &[u8]) -> u16 {
    let seg_len = u16::try_from(tcp_segment.len()).expect("TCP segment fits u16");
    let mut pseudo = Vec::with_capacity(12 + tcp_segment.len());
    pseudo.extend_from_slice(&src_ip);
    pseudo.extend_from_slice(&dst_ip);
    pseudo.push(0);
    pseudo.push(6);
    pseudo.extend_from_slice(&seg_len.to_be_bytes());
    pseudo.extend_from_slice(tcp_segment);
    internet_checksum(&pseudo)
}

fn build_arp_request(src_mac: [u8; 6], src_ip: [u8; 4], target_ip: [u8; 4]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(42);
    frame.extend_from_slice(&[0xff; 6]);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&0x0806u16.to_be_bytes());
    frame.extend_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.push(6);
    frame.push(4);
    frame.extend_from_slice(&1u16.to_be_bytes());
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&src_ip);
    frame.extend_from_slice(&[0u8; 6]);
    frame.extend_from_slice(&target_ip);
    frame
}

fn parse_arp_reply(frame: &[u8], expected_ip: [u8; 4]) -> Option<[u8; 6]> {
    if frame.len() < 42 || u16::from_be_bytes([frame[12], frame[13]]) != 0x0806 {
        return None;
    }
    if u16::from_be_bytes([frame[20], frame[21]]) != 2 || frame[28..32] != expected_ip {
        return None;
    }
    let mut mac = [0u8; 6];
    mac.copy_from_slice(&frame[22..28]);
    Some(mac)
}

#[allow(clippy::too_many_arguments)]
fn build_tcp_frame(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let ip_total_len = u16::try_from(20 + 20 + payload.len()).expect("IP packet fits u16");
    let mut frame = Vec::with_capacity(14 + ip_total_len as usize);
    frame.extend_from_slice(&dst_mac);
    frame.extend_from_slice(&src_mac);
    frame.extend_from_slice(&0x0800u16.to_be_bytes());

    let ip_start = frame.len();
    frame.extend_from_slice(&[0x45, 0x00]);
    frame.extend_from_slice(&ip_total_len.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 6, 0x00, 0x00]);
    frame.extend_from_slice(&src_ip);
    frame.extend_from_slice(&dst_ip);
    let ip_sum = internet_checksum(&frame[ip_start..ip_start + 20]);
    frame[ip_start + 10..ip_start + 12].copy_from_slice(&ip_sum.to_be_bytes());

    let tcp_start = frame.len();
    frame.extend_from_slice(&src_port.to_be_bytes());
    frame.extend_from_slice(&dst_port.to_be_bytes());
    frame.extend_from_slice(&seq.to_be_bytes());
    frame.extend_from_slice(&ack.to_be_bytes());
    frame.push(0x50);
    frame.push(flags);
    frame.extend_from_slice(&65535u16.to_be_bytes());
    frame.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    frame.extend_from_slice(payload);
    let tcp_sum = tcp_checksum(src_ip, dst_ip, &frame[tcp_start..]);
    frame[tcp_start + 16..tcp_start + 18].copy_from_slice(&tcp_sum.to_be_bytes());

    frame
}

struct ParsedTcp<'a> {
    flags: u8,
    seq: u32,
    payload: &'a [u8],
}

fn parse_tcp_frame(
    frame: &[u8],
    expected_src_ip: [u8; 4],
    expected_dst_ip: [u8; 4],
    expected_src_port: u16,
    expected_dst_port: u16,
) -> Option<ParsedTcp<'_>> {
    if frame.len() < 14 + 20 + 20 || u16::from_be_bytes([frame[12], frame[13]]) != 0x0800 {
        return None;
    }
    let ip = &frame[14..];
    let ihl = ((ip[0] & 0x0f) as usize) * 4;
    if ihl < 20 || ip.len() < ihl + 20 {
        return None;
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    if total_len < ihl + 20 || total_len > ip.len() {
        return None;
    }
    if ip[9] != 6 || ip[12..16] != expected_src_ip || ip[16..20] != expected_dst_ip {
        return None;
    }
    let tcp = &ip[ihl..total_len];
    if u16::from_be_bytes([tcp[0], tcp[1]]) != expected_src_port
        || u16::from_be_bytes([tcp[2], tcp[3]]) != expected_dst_port
    {
        return None;
    }
    let data_offset = ((tcp[12] >> 4) as usize) * 4;
    if data_offset < 20 || tcp.len() < data_offset {
        return None;
    }
    Some(ParsedTcp {
        flags: tcp[13],
        seq: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        payload: &tcp[data_offset..],
    })
}

fn dgram_send(sock: &UnixDatagram, data: &[u8]) -> std::io::Result<()> {
    sock.send(data).map(|_| ())
}

fn dgram_recv_timeout(
    sock: &UnixDatagram,
    buf: &mut [u8],
    timeout_ms: u64,
) -> std::io::Result<usize> {
    sock.set_read_timeout(Some(Duration::from_millis(timeout_ms)))?;
    sock.recv(buf)
}

#[allow(clippy::too_many_lines)]
fn spawn_guest_tcp_over_net_fd(
    vm_fd: OwnedFd,
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
) -> (tokio::io::DuplexStream, std::thread::JoinHandle<()>) {
    let (app_stream, bridge_stream) = tokio::io::duplex(64 * 1024);
    let handle = std::thread::spawn(move || {
        let vm_sock = UnixDatagram::from(vm_fd);
        let mut buf = vec![0u8; 4096];

        dgram_send(
            &vm_sock,
            &build_arp_request(GUEST_MAC, GUEST_IP, GATEWAY_IP),
        )
        .expect("send ARP request");
        let gateway_mac = loop {
            let n = dgram_recv_timeout(&vm_sock, &mut buf, 5000).expect("recv ARP reply");
            if let Some(mac) = parse_arp_reply(&buf[..n], GATEWAY_IP) {
                break mac;
            }
        };

        let mut client_seq: u32 = 10_000;
        let syn = build_tcp_frame(
            GUEST_MAC,
            gateway_mac,
            GUEST_IP,
            dst_ip,
            src_port,
            dst_port,
            client_seq,
            0,
            0x02,
            &[],
        );
        dgram_send(&vm_sock, &syn).expect("send SYN");
        client_seq = client_seq.wrapping_add(1);

        let mut server_ack = loop {
            let n = dgram_recv_timeout(&vm_sock, &mut buf, 5000).expect("recv SYN-ACK");
            if let Some(pkt) = parse_tcp_frame(&buf[..n], dst_ip, GUEST_IP, dst_port, src_port) {
                if pkt.flags & 0x12 == 0x12 {
                    break pkt.seq.wrapping_add(1);
                }
            }
        };
        let ack = build_tcp_frame(
            GUEST_MAC,
            gateway_mac,
            GUEST_IP,
            dst_ip,
            src_port,
            dst_port,
            client_seq,
            server_ack,
            0x10,
            &[],
        );
        dgram_send(&vm_sock, &ack).expect("send ACK");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let (mut br_read, mut br_write) = tokio::io::split(bridge_stream);
            let mut out_buf = [0u8; 1200];
            let mut peer_closed = false;
            let mut app_closed = false;
            while !(peer_closed && app_closed) {
                if !app_closed {
                    match tokio::time::timeout(Duration::from_millis(5), br_read.read(&mut out_buf))
                        .await
                    {
                        Ok(Ok(0)) => {
                            app_closed = true;
                            let fin = build_tcp_frame(
                                GUEST_MAC,
                                gateway_mac,
                                GUEST_IP,
                                dst_ip,
                                src_port,
                                dst_port,
                                client_seq,
                                server_ack,
                                0x11,
                                &[],
                            );
                            let _ = dgram_send(&vm_sock, &fin);
                            client_seq = client_seq.wrapping_add(1);
                        }
                        Ok(Ok(n)) => {
                            let seg = build_tcp_frame(
                                GUEST_MAC,
                                gateway_mac,
                                GUEST_IP,
                                dst_ip,
                                src_port,
                                dst_port,
                                client_seq,
                                server_ack,
                                0x18,
                                &out_buf[..n],
                            );
                            dgram_send(&vm_sock, &seg).expect("send PSH-ACK");
                            client_seq = client_seq.wrapping_add(u32::try_from(n).unwrap());
                        }
                        Ok(Err(_)) => break,
                        Err(_) => {}
                    }
                }

                loop {
                    match dgram_recv_timeout(&vm_sock, &mut buf, 5) {
                        Ok(n) => {
                            if let Some(pkt) =
                                parse_tcp_frame(&buf[..n], dst_ip, GUEST_IP, dst_port, src_port)
                            {
                                if pkt.flags & 0x04 != 0 {
                                    peer_closed = true;
                                    app_closed = true;
                                    break;
                                }
                                let mut advance: u32 = 0;
                                if !pkt.payload.is_empty() && pkt.seq == server_ack {
                                    let _ = br_write.write_all(pkt.payload).await;
                                    let _ = br_write.flush().await;
                                    advance = u32::try_from(pkt.payload.len()).unwrap();
                                }
                                if pkt.flags & 0x01 != 0 {
                                    peer_closed = true;
                                    advance = advance.saturating_add(1);
                                }
                                if advance > 0 {
                                    server_ack = server_ack.wrapping_add(advance);
                                    let ack_pkt = build_tcp_frame(
                                        GUEST_MAC,
                                        gateway_mac,
                                        GUEST_IP,
                                        dst_ip,
                                        src_port,
                                        dst_port,
                                        client_seq,
                                        server_ack,
                                        0x10,
                                        &[],
                                    );
                                    let _ = dgram_send(&vm_sock, &ack_pkt);
                                }
                            }
                        }
                        Err(e)
                            if matches!(
                                e.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) =>
                        {
                            break
                        }
                        Err(_) => {
                            peer_closed = true;
                            app_closed = true;
                            break;
                        }
                    }
                }
            }
            let _ = br_write.shutdown().await;
        });
    });
    (app_stream, handle)
}

async fn guest_https_request(
    vm_fd: &OwnedFd,
    connector: &TlsConnector,
    src_port: u16,
    host: &str,
    path: &str,
    placeholder: &str,
) -> String {
    let cloned_fd = vm_fd.try_clone().expect("clone vm_fd");
    let (guest_stream, tcp_bridge) =
        spawn_guest_tcp_over_net_fd(cloned_fd, REMOTE_IP, src_port, 443);
    let sni = ServerName::try_from(host.to_owned()).unwrap();
    let mut tls = connector
        .connect(sni, guest_stream)
        .await
        .expect("guest TLS handshake through in-process smoltcp must succeed");

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {placeholder}\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes()).await.unwrap();
    let mut resp_bytes = Vec::new();
    tls.read_to_end(&mut resp_bytes).await.unwrap();
    drop(tls);
    let _ = tcp_bridge.join();
    String::from_utf8_lossy(&resp_bytes).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(clippy::too_many_lines)]
async fn in_process_smoltcp_daemon_scb_substitution_and_revocation_e2e() {
    let root = tempfile::tempdir().unwrap();
    let base_image = root.path().join("base.ext4");
    fs::write(&base_image, b"base-ext4-image").unwrap();
    let sandboxes_root = root.path().join("sandboxes");

    let (upstream_addr, upstream_ca, recorded_auths, upstream_task) =
        start_mock_tls_upstream("api.example.test").await;
    let upstream_roots = upstream_ca.root_cert_store().unwrap();

    let real_secret = "smoltcp_inproc_e2e_real_secret_never_leaked_42";
    let mut secret_registry = SecretResolverRegistry::new();
    let mut env_vars = BTreeMap::new();
    env_vars.insert("SCB_SMOLTCP_E2E_TOKEN".to_string(), real_secret.to_string());
    secret_registry.register(Arc::new(EnvSecretSource::from_map(env_vars)));

    let captured = Arc::new(Mutex::new(None));
    let config = RuntimeConfig {
        root_dir: sandboxes_root.clone(),
        default_root_dir: sandboxes_root.clone(),
        base_image_path: base_image,
        network_backend_name: "smoltcp".to_string(),
        ..RuntimeConfig::default()
    };

    let network = Arc::new(
        SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
            persist_per_sandbox_ca_keypair: true,
            ..SmoltcpNetworkConfig::default()
        })
        .with_upstream_roots(upstream_roots)
        .with_custom_dialer(Arc::new(move |_ctx, _host, _port| {
            Box::pin(async move {
                let tcp = TcpStream::connect(upstream_addr)
                    .await
                    .map_err(|err| NetError::Backend(err.to_string()))?;
                Ok(Box::new(tcp) as BoxedAsyncStream)
            })
        })),
    );

    let installed_ca = Arc::new(Mutex::new(None));
    let components = RuntimeComponents {
        disk: Arc::new(FilesystemDiskManager::new(&sandboxes_root, &sandboxes_root)),
        network,
        process: Arc::new(CapturingProcessSpawner {
            captured: Arc::clone(&captured),
        }),
        agent: Arc::new(TestTrustAgent {
            inner: DefaultAgent::default(),
            installed_ca: Arc::clone(&installed_ca),
        }),
        routes: Arc::new(guest_sandbox_core::runtime::LocalRouteAllocator::new(
            "127.0.0.1".to_string(),
        )),
        proxy: Arc::new(guest_sandbox_core::runtime::FakePortProxy::default()),
        clock: Arc::new(SystemClock),
        images: None,
    };

    let provider = ManagedSandboxProvider::with_components(config, components);
    let state =
        DaemonState::new(provider.clone()).with_secret_resolver_registry(Arc::new(secret_registry));
    let app = api_router(state.clone());

    // 1. Create sandbox -> starts in-process SmoltcpNetworkManager with 0600 CA keypair.
    let created = send(
        &app,
        "POST",
        "/v2/sandboxes",
        Some(json!({
            "name": "smoltcp-e2e",
            "networkPolicy": {
                "mode": "allow-list",
                "allow": {
                    "api.example.test": []
                }
            }
        })),
    )
    .await;
    let created_status = created.status();
    let created_json = json_body(created).await;
    assert_eq!(
        created_status,
        StatusCode::CREATED,
        "created body: {created_json}"
    );
    let sandbox_id: SandboxId = created_json["session"]["id"]
        .as_str()
        .unwrap()
        .parse()
        .unwrap();

    // Direct embedded ScbProxy binding must be available in-process without an external proxy or Unix socket.
    assert!(
        provider
            .embedded_scb_proxy(sandbox_id)
            .await
            .expect("embedded proxy lookup")
            .is_some(),
        "SmoltcpNetworkManager must expose embedded ScbProxy directly"
    );

    let captured_net = captured.lock().unwrap().take().expect("captured guest net");
    let vm_fd = captured_net
        .vm_fd
        .expect("vm_net_fd from SmoltcpNetworkManager");
    let ca_pem_path = captured_net.runtime_dir.join("egress-ca.pem");
    assert!(
        ca_pem_path.is_file(),
        "SmoltcpNetworkManager must publish public CA PEM at {}",
        ca_pem_path.display()
    );
    let ca_keypair_path = sandboxes_root
        .join("egress-ca-keypairs")
        .join(format!("{sandbox_id}.pem"));
    let keypair_meta = fs::symlink_metadata(&ca_keypair_path).unwrap();
    assert_eq!(keypair_meta.permissions().mode() & 0o077, 0);
    assert_eq!(
        provider.egress_ca_keypair_path(sandbox_id).await.unwrap(),
        Some(ca_keypair_path.clone())
    );

    // 2. PUT AuthoringGrant (env:// ref) -> attaches directly to embedded ScbProxy.
    let put_resp = send(
        &app,
        "PUT",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        Some(json!([{
            "spec_version": "0.1",
            "grant_id": "gr-smoltcp-e2e",
            "expires_at": null,
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "smoltcp-e2e-profile",
                "credentials": [{
                    "id": "token",
                    "env": ["API_TOKEN"],
                    "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                }],
                "endpoints": [{
                    "host": "api.example.test",
                    "port": 443,
                    "rules": [{ "action": "allow", "methods": ["GET"], "paths": ["/v1/**"] }]
                }]
            },
            "bindings": {
                "token": {
                    "secret": { "kind": "ref", "uri": "env://SCB_SMOLTCP_E2E_TOKEN" }
                }
            }
        }])),
    )
    .await;
    let put_status = put_resp.status();
    let put_json = json_body(put_resp).await;
    assert_eq!(put_status, StatusCode::OK, "PUT grants failed: {put_json}");
    let placeholder = put_json["env"]["API_TOKEN"].as_str().unwrap().to_owned();
    assert!(placeholder.starts_with("scb_ph_v1_"));
    assert_ne!(placeholder, real_secret);
    assert!(!put_json.to_string().contains(real_secret));

    let get_resp = send(
        &app,
        "GET",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants"),
        None,
    )
    .await;
    assert_eq!(get_resp.status(), StatusCode::OK);
    let get_json = json_body(get_resp).await;
    assert!(!get_json.to_string().contains(real_secret));

    // 3. Drive Ethernet/ARP/IPv4/TCP + TLS over vm_fd -> embedded smoltcp -> embedded ScbProxy -> upstream.
    let ca_pem_bytes = fs::read(&ca_pem_path).unwrap();
    let ca_pem_str = std::str::from_utf8(&ca_pem_bytes).unwrap();
    if let Some(installed) = installed_ca.lock().unwrap().as_deref() {
        assert_eq!(installed, ca_pem_str);
    }
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(&ca_pem_bytes).flatten() {
        roots.add(cert).unwrap();
    }
    #[allow(deprecated)]
    let client_cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));

    let resp_str = guest_https_request(
        &vm_fd,
        &connector,
        43_001,
        "api.example.test",
        "/v1/data",
        &placeholder,
    )
    .await;
    assert!(resp_str.contains("200 OK"), "{resp_str}");
    assert!(!resp_str.contains(real_secret));

    let auths = recorded_auths.lock().unwrap().clone();
    assert_eq!(auths, vec![format!("Bearer {real_secret}")]);

    // 4. DELETE grant -> subsequent request using revoked placeholder returns 403 scb_grant_revoked.
    let del_grant = send(
        &app,
        "DELETE",
        &format!("/v1/local/sandboxes/{sandbox_id}/grants/gr-smoltcp-e2e"),
        None,
    )
    .await;
    assert_eq!(del_grant.status(), StatusCode::OK);
    let del_json = json_body(del_grant).await;
    assert_eq!(del_json["revoked"], true);

    let revoked_resp = guest_https_request(
        &vm_fd,
        &connector,
        43_002,
        "api.example.test",
        "/v1/data",
        &placeholder,
    )
    .await;
    assert!(revoked_resp.contains("403"), "{revoked_resp}");
    assert!(revoked_resp.contains("scb_grant_revoked"), "{revoked_resp}");
    assert!(!revoked_resp.contains(real_secret));
    // Upstream must NOT receive a second request after revocation.
    assert_eq!(recorded_auths.lock().unwrap().len(), 1);

    // Persisted disk metadata must remain 100% secret-free.
    for entry in fs::read_dir(&captured_net.runtime_dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) == Some("json") {
            let text = fs::read_to_string(&path).unwrap();
            assert!(
                !text.contains(real_secret),
                "secret leaked in {}",
                path.display()
            );
        }
    }

    drop(vm_fd);
    let del_sbx = send(&app, "DELETE", &format!("/v2/sandboxes/{sandbox_id}"), None).await;
    assert_eq!(del_sbx.status(), StatusCode::OK);
    assert!(
        !ca_keypair_path.exists(),
        "CA keypair must be cleaned up on sandbox delete"
    );

    drop(state);
    upstream_task.abort();
}
