//! Live Linux Firecracker KVM end-to-end qualification test (RFC 0013 Phase 2).
//!
//! Exercises the real `LinuxProvider` (`SandboxProvider`), `FirecrackerSpawner`,
//! `SmoltcpNetworkManager` (`VsockFrames` on `vsock.sock_1025`), Stage B TLS MITM
//! and `ScbProxy` secret substitution, `AgentPortProxy` (`CONNECT 1024\n` mux),
//! multi-pause `persistent: "processes"` (`Diff` snapshot + `SEEK_DATA` overlay),
//! and two-pass `vsock.sock_1026` OCI unpacking (`FirecrackerUnpackVmRunner`) on
//! real `/dev/kvm`.
//!
//! Run on a Linux host with `/dev/kvm` and cached runtime artifacts (`local-sandbox runtime pull`):
//! ```sh
//! cargo test -p local-sandbox-linux --test kvm_e2e -- --ignored --nocapture
//! ```

#![cfg(target_os = "linux")]

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use flate2::{write::GzEncoder, Compression};
use hickory_proto::rr::{Name, Record, RecordType};
use local_sandbox_core::{
    runtime::{ManagedSandboxProvider, NetworkManager, ProcessSpawner, RuntimeComponents},
    CommandInfo, CommandStatus, CommandWait, CreateCommandRequest, CreateSandboxRequest,
    CreateSandboxRouteRequest, FileWrite, HostRule, NetworkPolicy, NetworkPolicyMode,
    ReadFileRequest, SandboxFeature, SandboxId, SandboxProvider, SandboxResources,
    SandboxRouteProtocol, SandboxStatus, SetNetworkPolicyRequest, SubnetPolicy,
    UpdateRoutesRequest, WriteFilesRequest,
};
use local_sandbox_linux::{
    check_linux_host_readiness, host_native_architecture, probe_firecracker_version,
    validate_ext4_disk_image, FirecrackerSpawner, FirecrackerUnpackVmRunner, LinuxConfig,
    LinuxProvider, OciImageConfig, OciLayerInput, UnpackVmRequest, UnpackVmRunner, VmStateManifest,
    ACTIVE_BASE_MEM_FILE, CHECKPOINT_DISK_FILE, VM_STATE_MANIFEST_FILE,
};
use local_sandbox_net::{
    error::{NetError, NetResult},
    network::dns::{HostLookup, LookedUpAddr},
    SmoltcpNetworkConfig, SmoltcpNetworkManager, SmoltcpTransportMode, DEFAULT_VSOCK_FRAMES_PORT,
};
use local_sandbox_scb::{proxy::BoxedAsyncStream, CertAuthority};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs,
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    pin::Pin,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
};
use tokio_rustls::TlsAcceptor;

fn decode_utf8(base64_text: &str) -> String {
    let bytes = BASE64.decode(base64_text).expect("valid base64 output");
    String::from_utf8_lossy(&bytes).into_owned()
}

async fn run_sh<P: SandboxProvider>(
    provider: &P,
    sandbox_id: SandboxId,
    script: &str,
) -> CommandInfo {
    let cmd = provider
        .create_command(
            sandbox_id,
            CreateCommandRequest {
                argv: vec!["/bin/sh".to_string(), "-c".to_string(), script.to_string()],
                ..CreateCommandRequest::default()
            },
        )
        .await
        .expect("command should start");
    provider
        .get_command(
            sandbox_id,
            cmd.id,
            CommandWait {
                wait: true,
                timeout_ms: Some(30_000),
            },
        )
        .await
        .expect("command should finish")
}

fn assert_sh_ok(info: &CommandInfo, context: &str) -> String {
    let stdout = decode_utf8(&info.output.stdout_base64);
    let stderr = decode_utf8(&info.output.stderr_base64);
    assert_eq!(
        info.status,
        CommandStatus::Exited,
        "{context}: unexpected status {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        info.status
    );
    assert_eq!(
        info.exit_code,
        Some(0),
        "{context}: non-zero exit {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        info.exit_code
    );
    stdout
}

fn current_firecracker_pids(vmm_binary: &Path) -> BTreeSet<u32> {
    let vmm_str = vmm_binary.to_string_lossy();
    let vmm_name = vmm_binary
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("firecracker");
    let mut pids = BTreeSet::new();
    let Ok(entries) = fs::read_dir("/proc") else {
        return pids;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(cmdline) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        let Some(argv0_bytes) = cmdline.split(|&b| b == 0).next() else {
            continue;
        };
        let argv0 = String::from_utf8_lossy(argv0_bytes);
        if argv0 == vmm_str.as_ref()
            || argv0 == vmm_name
            || argv0.ends_with(&format!("/{vmm_name}"))
        {
            pids.insert(pid);
        }
    }
    pids
}

fn assert_no_leaked_firecracker_processes(
    vmm_binary: &Path,
    baseline_pids: &BTreeSet<u32>,
    observed_pids: &BTreeSet<u32>,
) {
    // Allow brief kernel reap settling for recently terminated children.
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let current = current_firecracker_pids(vmm_binary);
        let leaked: Vec<u32> = current.difference(baseline_pids).copied().collect();
        if leaked.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "lingering Firecracker processes launched during test: {leaked:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !observed_pids.is_empty(),
        "expected to observe at least one live Firecracker PID during E2E test"
    );
    for &pid in observed_pids {
        assert!(
            local_sandbox_core::runtime::unix_process_definitely_dead(pid),
            "observed Firecracker PID {pid} is still alive after cleanup"
        );
    }
}

/// Start a simple host loopback HTTP/1.1 server on `127.0.0.1:0` so guest
/// commands can verify `host.containers.internal:<port>` connectivity over
/// `eth0` -> `vsock.sock_1025` -> `smoltcp`.
async fn start_host_http_echo_server() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind host HTTP echo server");
    let port = listener.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0_u8; 4096];
                let n = stream.read(&mut buf).await.unwrap_or(0);
                if n == 0 {
                    return;
                }
                let req_line = String::from_utf8_lossy(&buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let body = format!("host-echo:{req_line}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
                let _ = stream.shutdown().await;
            });
        }
    });
    (port, handle)
}

/// Perform a simple HTTP/1.1 GET against `http://host:port<path>` and return the response body.
async fn http_get_body(
    base_url: &str,
    path: &str,
    attempt_timeout: Duration,
) -> Result<String, String> {
    let host_port = base_url
        .strip_prefix("http://")
        .ok_or_else(|| format!("expected http:// route URL, got {base_url}"))?;
    let mut stream = tokio::time::timeout(attempt_timeout, TcpStream::connect(host_port))
        .await
        .map_err(|_| {
            format!(
                "connect {host_port} timed out after {}ms",
                attempt_timeout.as_millis()
            )
        })?
        .map_err(|e| format!("connect {host_port}: {e}"))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n");
    tokio::time::timeout(attempt_timeout, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| {
            format!(
                "write {host_port} timed out after {}ms",
                attempt_timeout.as_millis()
            )
        })?
        .map_err(|e| format!("write {host_port}: {e}"))?;
    let mut resp = Vec::new();
    let read_deadline = Instant::now() + attempt_timeout;
    let mut chunk = [0_u8; 4096];
    loop {
        let left = read_deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(format!(
                "read {host_port} timed out after {}ms (received {} bytes: {:?})",
                attempt_timeout.as_millis(),
                resp.len(),
                String::from_utf8_lossy(&resp)
            ));
        }
        match tokio::time::timeout(left, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => resp.extend_from_slice(&chunk[..n]),
            Ok(Err(e)) => {
                return Err(format!(
                    "read {host_port}: {e} (after {} bytes: {:?})",
                    resp.len(),
                    String::from_utf8_lossy(&resp)
                ));
            }
            Err(_) => {
                return Err(format!(
                    "read {host_port} timed out after {}ms (received {} bytes: {:?})",
                    attempt_timeout.as_millis(),
                    resp.len(),
                    String::from_utf8_lossy(&resp)
                ));
            }
        }
    }
    let text = String::from_utf8_lossy(&resp).into_owned();
    let (headers, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| format!("malformed HTTP response from {host_port}: {text:?}"))?;
    if !headers.starts_with("HTTP/1.1 200") && !headers.starts_with("HTTP/1.0 200") {
        return Err(format!("non-200 HTTP response from {host_port}: {headers}"));
    }
    Ok(body.to_string())
}

async fn wait_for_http_json(
    base_url: &str,
    path: &str,
    timeout: Duration,
    sandbox_dir: &Path,
) -> Value {
    let deadline = Instant::now() + timeout;
    let mut attempt = 0_u32;
    loop {
        attempt += 1;
        let remaining = deadline.saturating_duration_since(Instant::now());
        let attempt_timeout = remaining.min(Duration::from_secs(3));
        let last_err = if attempt_timeout.is_zero() {
            "overall deadline reached".to_string()
        } else {
            match http_get_body(base_url, path, attempt_timeout).await {
                Ok(body) => match serde_json::from_str::<Value>(&body) {
                    Ok(parsed) => return parsed,
                    Err(err) => format!("invalid JSON body ({err}): {body:?}"),
                },
                Err(err) => err,
            }
        };
        eprintln!("wait_for_http_json attempt={attempt} {base_url}{path} -> {last_err}");
        if Instant::now() >= deadline {
            let console = fs::read_to_string(sandbox_dir.join("console.log"))
                .unwrap_or_else(|e| format!("<unreadable console.log: {e}>"));
            let tail: Vec<&str> = console.lines().rev().take(60).collect();
            let tail_joined = tail.into_iter().rev().collect::<Vec<_>>().join("\n");
            panic!(
                "timed out waiting for HTTP JSON at {base_url}{path}: {last_err}\n--- guest console.log (last 60 lines) ---\n{tail_joined}"
            );
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Start a local mock TLS upstream server signed by `upstream_ca` that records
/// every received `Authorization` header and replies `200 OK`.
async fn start_mock_tls_upstream(
    host: &str,
) -> (
    SocketAddr,
    CertAuthority,
    Arc<Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let upstream_ca = CertAuthority::generate().expect("generate mock upstream CA");
    let server_cfg = upstream_ca
        .server_config_for_host(host)
        .expect("server config for mock host");
    let acceptor = TlsAcceptor::from(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind mock TLS upstream");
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
                let mut req_line = String::new();
                if reader.read_line(&mut req_line).await.unwrap_or(0) == 0 {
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
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nConnection: close\r\n\r\nscb-ok-200",
                    )
                    .await;
                let _ = reader.get_mut().shutdown().await;
            });
        }
    });

    (addr, upstream_ca, recorded_auths, handle)
}

struct StaticHostLookup {
    host: String,
    ip: Ipv4Addr,
}

impl HostLookup for StaticHostLookup {
    fn lookup_ip<'a>(
        &'a self,
        host: &'a str,
    ) -> Pin<Box<dyn Future<Output = NetResult<Vec<LookedUpAddr>>> + Send + 'a>> {
        let matched = host.trim_end_matches('.').eq_ignore_ascii_case(&self.host);
        let ip = self.ip;
        Box::pin(async move {
            if matched {
                Ok(vec![LookedUpAddr::from(IpAddr::V4(ip))])
            } else {
                Ok(Vec::new())
            }
        })
    }

    fn lookup_records<'a>(
        &'a self,
        _name: &'a Name,
        _record_type: RecordType,
    ) -> Pin<Box<dyn Future<Output = NetResult<Vec<Record>>> + Send + 'a>> {
        Box::pin(async move { Ok(Vec::new()) })
    }
}

fn write_tar_gz(path: &Path, entries: &[(&str, &[u8])]) {
    let file = fs::File::create(path).expect("create tar.gz");
    let gz = GzEncoder::new(file, Compression::fast());
    let mut builder = tar::Builder::new(gz);
    for &(entry_path, contents) in entries {
        let mut header = tar::Header::new_gnu();
        header.set_size(contents.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, entry_path, contents)
            .expect("append tar entry");
    }
    let gz = builder.into_inner().expect("finish tar");
    gz.finish().expect("finish gzip");
}

fn verify_sparse_checkpoint(sandbox_dir: &Path, expected_logical_min: u64) -> VmStateManifest {
    let manifest_path = sandbox_dir.join(VM_STATE_MANIFEST_FILE);
    assert!(
        manifest_path.is_file(),
        "expected saved VM state manifest at {}",
        manifest_path.display()
    );
    let manifest: VmStateManifest =
        serde_json::from_slice(&fs::read(&manifest_path).expect("read vm-state.json"))
            .expect("parse vm-state.json");
    assert_eq!(manifest.version, 1);

    let mem_path = sandbox_dir.join(&manifest.mem_path);
    let state_path = sandbox_dir.join(&manifest.state_path);
    let disk_path = sandbox_dir.join(&manifest.disk_path);
    assert!(state_path.is_file(), "missing {}", state_path.display());
    assert!(mem_path.is_file(), "missing {}", mem_path.display());
    assert!(disk_path.is_file(), "missing {}", disk_path.display());
    assert_eq!(
        fs::metadata(&disk_path).unwrap().permissions().mode() & 0o777,
        0o400,
        "checkpoint disk.img must be immutable 0400"
    );

    let mem_meta = fs::metadata(&mem_path).expect("stat checkpoint vm.mem");
    let logical_bytes = mem_meta.len();
    let allocated_bytes = mem_meta.blocks() * 512;
    let allocated_mib = allocated_bytes / (1024 * 1024);
    let logical_mib = logical_bytes / (1024 * 1024);
    let pct = (allocated_bytes.saturating_mul(100)) / logical_bytes.max(1);
    eprintln!(
        "Checkpoint {} vm.mem: allocated={allocated_mib} MiB ({allocated_bytes} B) / logical={logical_mib} MiB ({pct}%)",
        manifest.mem_path,
    );
    assert!(
        logical_bytes >= expected_logical_min,
        "expected logical vm.mem >= {expected_logical_min}, got {logical_bytes}"
    );
    assert!(
        allocated_bytes < logical_bytes / 2,
        "expected sparse Diff vm.mem allocation << logical RAM (allocated={allocated_bytes}, logical={logical_bytes})"
    );
    manifest
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Linux /dev/kvm and cached Firecracker/kernel/node24 runtime artifacts"]
#[allow(clippy::too_many_lines)]
async fn live_firecracker_kvm_e2e_qualification() {
    let defaults = LinuxConfig::default();
    let vmm_binary = defaults.vmm_binary.clone();
    let kernel_path = defaults.kernel_path.clone();
    let initrd_path = defaults.initrd_path.clone();
    let base_image_path = defaults.base_image_path.clone();

    for (label, path) in [
        ("firecracker binary", &vmm_binary),
        ("kernel", &kernel_path),
        ("initrd", &initrd_path),
        ("base ext4 image", &base_image_path),
    ] {
        assert!(
            path.is_file(),
            "missing cached {label} at {} — run `local-sandbox runtime pull` first",
            path.display()
        );
    }

    let work = tempfile::Builder::new()
        .prefix("lsb-kvm-e2e-")
        .tempdir()
        .expect("create temp workspace");
    let sandboxes_root = work.path().join("sandboxes");
    fs::create_dir_all(&sandboxes_root).expect("create sandboxes root");

    let readiness = check_linux_host_readiness(&sandboxes_root);
    assert!(
        readiness.is_ready(),
        "Linux KVM host is not ready: {}",
        readiness.readiness_error_message()
    );
    let fc_version = probe_firecracker_version(&vmm_binary).expect("probe firecracker --version");
    eprintln!("Firecracker version: {fc_version}");

    let baseline_fc_pids = current_firecracker_pids(&vmm_binary);
    let mut observed_fc_pids = BTreeSet::new();

    // Local host loopback HTTP echo server for eth0 -> vsock.sock_1025 -> smoltcp checks.
    let (host_echo_port, host_echo_task) = start_host_http_echo_server().await;

    // -------------------------------------------------------------------------
    // 1. Cold boot + exec + files + capabilities (real LinuxProvider)
    // -------------------------------------------------------------------------
    let provider = LinuxProvider::open(LinuxConfig {
        root_dir: sandboxes_root.clone(),
        vmm_binary: vmm_binary.clone(),
        kernel_path: kernel_path.clone(),
        initrd_path: initrd_path.clone(),
        base_image_path: base_image_path.clone(),
        images_dir: work.path().join("images"),
        credential_broker: true,
        host_service_tcp_ports: vec![host_echo_port],
        ..LinuxConfig::default()
    })
    .expect("LinuxProvider::open should succeed");

    let caps = provider.capabilities().await.expect("capabilities");
    assert_eq!(caps.provider, "kvm-firecracker");
    assert!(caps.features.contains(&SandboxFeature::Snapshots));
    assert!(caps.features.contains(&SandboxFeature::ProcessPersistence));

    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            persist_processes: true,
            resources: Some(SandboxResources {
                vcpus: Some(2),
                memory_mib: Some(2048),
                disk_mib: None,
            }),
            ..CreateSandboxRequest::default()
        })
        .await
        .expect("create_sandbox should cold-boot Firecracker VM");
    assert_eq!(sandbox.status, SandboxStatus::Running);
    observed_fc_pids.extend(
        current_firecracker_pids(&vmm_binary)
            .difference(&baseline_fc_pids)
            .copied(),
    );
    eprintln!("Cold-booted persistent sandbox: {}", sandbox.id);

    // Run `uname -m`, `node --version`, and `ip -o -4 addr show eth0`.
    let inspect = run_sh(
        &provider,
        sandbox.id,
        r#"
set -eu
echo "ARCH=$(uname -m)"
echo "NODE=$(node --version)"
echo "ETH0=$(ip -o -4 addr show eth0)"
"#,
    )
    .await;
    let inspect_out = assert_sh_ok(&inspect, "cold-boot guest inspect");
    eprintln!("Guest inspect:\n{inspect_out}");
    assert!(inspect_out.contains("NODE=v24."), "{inspect_out}");
    assert!(inspect_out.contains("192.168.64.2/24"), "{inspect_out}");

    // Write and read back a file via guest-agent RPC.
    let marker_path = "/tmp/kvm-e2e-marker.txt";
    let marker_body = "hello-from-firecracker-kvm-e2e\n";
    provider
        .write_files(
            sandbox.id,
            WriteFilesRequest {
                files: vec![FileWrite {
                    path: marker_path.to_string(),
                    contents_base64: BASE64.encode(marker_body),
                    mode: Some(0o644),
                }],
            },
        )
        .await
        .expect("write_files");
    let read_back = provider
        .read_file(
            sandbox.id,
            ReadFileRequest {
                path: marker_path.to_string(),
            },
        )
        .await
        .expect("read_file");
    assert_eq!(read_back.content, marker_body.as_bytes());

    // -------------------------------------------------------------------------
    // 2. Port forwarding (`AgentPortProxy` over `CONNECT 1024\n` mux)
    //    AND detached background stateful Node server for multi-pause persistence!
    // -------------------------------------------------------------------------
    let server_js = r#"
const http = require("http");
const fs = require("fs");
let hits = 0;
let note = "initial";
fs.writeFileSync("/tmp/bg.pid", String(process.pid));
const srv = http.createServer((req, res) => {
  const url = new URL(req.url, "http://127.0.0.1");
  hits += 1;
  if (url.pathname === "/bump") {
    note = url.searchParams.get("note") || note;
  }
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ pid: process.pid, hits, note }));
});
srv.listen(8080, "127.0.0.1", () => {
  fs.writeFileSync("/tmp/bg.ready", "1");
});
"#;
    provider
        .write_files(
            sandbox.id,
            WriteFilesRequest {
                files: vec![FileWrite {
                    path: "/tmp/bg-server.js".to_string(),
                    contents_base64: BASE64.encode(server_js),
                    mode: Some(0o644),
                }],
            },
        )
        .await
        .expect("write bg-server.js");

    let bg_cmd = provider
        .create_command(
            sandbox.id,
            CreateCommandRequest {
                argv: vec!["node".to_string(), "/tmp/bg-server.js".to_string()],
                detached: true,
                ..CreateCommandRequest::default()
            },
        )
        .await
        .expect("start detached Node HTTP server");
    eprintln!("Started detached guest HTTP server cmd={}", bg_cmd.id);

    let routed = provider
        .update_routes(
            sandbox.id,
            UpdateRoutesRequest {
                routes: vec![CreateSandboxRouteRequest {
                    name: "web".to_string(),
                    protocol: SandboxRouteProtocol::Http,
                    target_port: 8080,
                }],
            },
        )
        .await
        .expect("update_routes");
    let route_url = routed
        .routes
        .iter()
        .find(|r| r.name == "web")
        .expect("web route must exist")
        .url
        .clone();
    eprintln!("Exposed guest port 8080 via host route: {route_url}");

    let sandbox_dir = sandboxes_root.join(sandbox.id.to_string());
    let initial_state =
        wait_for_http_json(&route_url, "/state", Duration::from_secs(15), &sandbox_dir).await;
    eprintln!("Initial guest HTTP response: {initial_state}");
    let bg_pid = initial_state["pid"]
        .as_u64()
        .expect("numeric pid from guest server");
    assert_eq!(initial_state["hits"], 1);
    assert_eq!(initial_state["note"], "initial");

    // -------------------------------------------------------------------------
    // 3a. NetworkPolicy + loopback host service over eth0 -> vsock.sock_1025 -> smoltcp
    // -------------------------------------------------------------------------
    provider
        .set_network_policy(
            sandbox.id,
            SetNetworkPolicyRequest::from_policy(NetworkPolicy::deny_all()),
        )
        .await
        .expect("set deny_all network policy");
    let eth0_check = run_sh(
        &provider,
        sandbox.id,
        &format!(
            "node -e \"fetch('http://host.containers.internal:{host_echo_port}/ping-cold').then(r => r.text()).then(t => console.log(t))\""
        ),
    )
    .await;
    let eth0_out = assert_sh_ok(
        &eth0_check,
        "eth0 -> host.containers.internal under deny_all",
    );
    assert!(
        eth0_out.contains("host-echo:GET /ping-cold HTTP/1.1"),
        "unexpected host echo output: {eth0_out}"
    );
    assert!(
        provider
            .egress_ca_keypair_path(sandbox.id)
            .await
            .expect("egress_ca_keypair_path")
            .is_some(),
        "persistent sandbox must persist egress CA keypair"
    );

    // -------------------------------------------------------------------------
    // 4. Multi-pause `persistent: "processes"` (2 full pause -> resume cycles!)
    // -------------------------------------------------------------------------
    let expected_logical_min = 2048_u64 * 1024 * 1024;

    // --- 1st pause (cold-boot sparse Diff snapshot) ---
    let stopped1 = provider
        .stop_sandbox(sandbox.id)
        .await
        .expect("1st stop_sandbox (cold-boot sparse Diff)");
    assert_eq!(stopped1.status, SandboxStatus::Stopped);
    let manifest1 = verify_sparse_checkpoint(&sandbox_dir, expected_logical_min);
    assert!(
        !sandbox_dir.join(ACTIVE_BASE_MEM_FILE).exists(),
        "active-base.mem must not remain after 1st pause"
    );

    // --- 1st resume (restore from checkpoint #1) ---
    let resumed1 = provider
        .resume_sandbox(sandbox.id)
        .await
        .expect("1st resume_sandbox");
    assert_eq!(resumed1.status, SandboxStatus::Running);
    observed_fc_pids.extend(
        current_firecracker_pids(&vmm_binary)
            .difference(&baseline_fc_pids)
            .copied(),
    );
    assert!(
        sandbox_dir.join(ACTIVE_BASE_MEM_FILE).is_file(),
        "restored Firecracker VM must retain active-base.mem while running"
    );
    let route_url_1 = resumed1
        .routes
        .iter()
        .find(|r| r.name == "web")
        .expect("web route after 1st resume")
        .url
        .clone();

    // Verify bg_pid survived 1st restore, eth0 still works, and mutate BOTH disk and in-memory state!
    let verify1 = run_sh(
        &provider,
        sandbox.id,
        &format!(
            r#"
set -eu
kill -0 {bg_pid}
echo "post-resume-1-disk-marker" > /tmp/after-resume-1.txt
node -e "fetch('http://host.containers.internal:{host_echo_port}/ping-resume-1').then(r => r.text()).then(t => console.log(t))"
"#
        ),
    )
    .await;
    let verify1_out = assert_sh_ok(&verify1, "post-1st-resume liveness and eth0");
    assert!(
        verify1_out.contains("host-echo:GET /ping-resume-1 HTTP/1.1"),
        "{verify1_out}"
    );

    let bumped_state = wait_for_http_json(
        &route_url_1,
        "/bump?note=after-resume-1",
        Duration::from_secs(15),
        &sandbox_dir,
    )
    .await;
    eprintln!("Post-1st-resume bumped guest state: {bumped_state}");
    assert_eq!(bumped_state["pid"], bg_pid);
    assert_eq!(bumped_state["hits"], 2);
    assert_eq!(bumped_state["note"], "after-resume-1");

    // --- 2nd pause (SEEK_DATA overlay of 2nd Diff onto active-base.mem!) ---
    let stopped2 = provider
        .stop_sandbox(sandbox.id)
        .await
        .expect("2nd stop_sandbox (SEEK_DATA Diff overlay)");
    assert_eq!(stopped2.status, SandboxStatus::Stopped);
    let manifest2 = verify_sparse_checkpoint(&sandbox_dir, expected_logical_min);
    assert_ne!(
        manifest1.mem_path, manifest2.mem_path,
        "2nd pause must commit a new checkpoint directory"
    );
    assert!(
        !sandbox_dir.join(ACTIVE_BASE_MEM_FILE).exists(),
        "2nd pause must clean up old active-base.mem after stopping paused VM"
    );

    // --- 2nd resume (restore from overlaid checkpoint #2) ---
    let resumed2 = provider
        .resume_sandbox(sandbox.id)
        .await
        .expect("2nd resume_sandbox");
    assert_eq!(resumed2.status, SandboxStatus::Running);
    observed_fc_pids.extend(
        current_firecracker_pids(&vmm_binary)
            .difference(&baseline_fc_pids)
            .copied(),
    );
    let route_url_2 = resumed2
        .routes
        .iter()
        .find(|r| r.name == "web")
        .expect("web route after 2nd resume")
        .url
        .clone();

    // Verify bg_pid is STILL alive, post-1st-restore disk file survived, AND eth0 still works!
    let verify2 = run_sh(
        &provider,
        sandbox.id,
        &format!(
            r#"
set -eu
kill -0 {bg_pid}
cat /tmp/after-resume-1.txt
node -e "fetch('http://host.containers.internal:{host_echo_port}/ping-resume-2').then(r => r.text()).then(t => console.log(t))"
"#
        ),
    )
    .await;
    let verify2_out = assert_sh_ok(&verify2, "post-2nd-resume liveness, disk, and eth0");
    assert!(
        verify2_out.contains("post-resume-1-disk-marker"),
        "{verify2_out}"
    );
    assert!(
        verify2_out.contains("host-echo:GET /ping-resume-2 HTTP/1.1"),
        "{verify2_out}"
    );

    // Verify post-1st-restore in-memory RAM mutation survived 2nd pause SEEK_DATA overlay!
    let final_state = wait_for_http_json(
        &route_url_2,
        "/state",
        Duration::from_secs(15),
        &sandbox_dir,
    )
    .await;
    eprintln!("Post-2nd-resume guest state: {final_state}");
    assert_eq!(final_state["pid"], bg_pid);
    assert_eq!(final_state["hits"], 3);
    assert_eq!(final_state["note"], "after-resume-1");

    // Cleanly delete primary sandbox.
    let deleted = provider
        .delete_sandbox(sandbox.id)
        .await
        .expect("delete_sandbox");
    assert_eq!(deleted.status, SandboxStatus::Stopped);

    // -------------------------------------------------------------------------
    // 3b. Stage B TLS MITM + SCB grant substitution over eth0 -> vsock.sock_1025 -> smoltcp
    // -------------------------------------------------------------------------
    let scb_host = "scb-e2e.example.test";
    let (upstream_addr, upstream_ca, recorded_auths, upstream_task) =
        start_mock_tls_upstream(scb_host).await;
    let scb_root = work.path().join("scb-sandboxes");
    fs::create_dir_all(&scb_root).expect("create scb sandboxes root");

    let scb_config = LinuxConfig {
        root_dir: scb_root.clone(),
        vmm_binary: vmm_binary.clone(),
        kernel_path: kernel_path.clone(),
        initrd_path: initrd_path.clone(),
        base_image_path: base_image_path.clone(),
        images_dir: work.path().join("scb-images"),
        credential_broker: true,
        ..LinuxConfig::default()
    };
    let scb_runtime_config = scb_config.to_runtime_config();
    let scb_network: Arc<dyn NetworkManager> = Arc::new(
        SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
            transport: SmoltcpTransportMode::VsockFrames {
                port: DEFAULT_VSOCK_FRAMES_PORT,
            },
            ..SmoltcpNetworkConfig::default()
        })
        .with_host_lookup(Arc::new(StaticHostLookup {
            host: scb_host.to_string(),
            ip: Ipv4Addr::new(93, 184, 216, 34),
        }))
        .with_upstream_roots(upstream_ca.root_cert_store().expect("upstream root store"))
        .with_custom_dialer(Arc::new(move |_ctx, _host, _port| {
            Box::pin(async move {
                let tcp = TcpStream::connect(upstream_addr)
                    .await
                    .map_err(|err| NetError::Backend(err.to_string()))?;
                Ok(Box::new(tcp) as BoxedAsyncStream)
            })
        })),
    );
    let scb_process: Arc<dyn ProcessSpawner> = Arc::new(
        FirecrackerSpawner::new(vmm_binary.clone(), kernel_path.clone(), initrd_path.clone())
            .with_architecture(host_native_architecture()),
    );
    let scb_components =
        RuntimeComponents::from_config(&scb_runtime_config, scb_network, scb_process);
    let scb_provider = ManagedSandboxProvider::with_components(scb_runtime_config, scb_components);

    let scb_sandbox = scb_provider
        .create_sandbox(CreateSandboxRequest {
            resources: Some(SandboxResources {
                vcpus: Some(1),
                memory_mib: Some(512),
                disk_mib: None,
            }),
            network_policy: Some(NetworkPolicy {
                mode: NetworkPolicyMode::AllowList,
                rules: vec![HostRule {
                    host: scb_host.to_string(),
                    rules: Vec::new(),
                }],
                subnets: SubnetPolicy::default(),
            }),
            ..CreateSandboxRequest::default()
        })
        .await
        .expect("create SCB test sandbox");
    observed_fc_pids.extend(
        current_firecracker_pids(&vmm_binary)
            .difference(&baseline_fc_pids)
            .copied(),
    );

    let scb_proxy = scb_provider
        .embedded_scb_proxy(scb_sandbox.id)
        .await
        .expect("embedded_scb_proxy")
        .expect("SmoltcpNetworkManager must expose ScbProxy");
    let placeholder = "scb_ph_v1_kvm_e2e_placeholder_token";
    let real_secret = "kvm_e2e_real_upstream_secret_value_99";
    scb_proxy
        .set_grants_json(&[json!({
            "spec_version": "0.1",
            "grant_id": "gr-kvm-e2e",
            "expires_at": null,
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "kvm-e2e-profile",
                "credentials": [{
                    "id": "tok",
                    "placements": [{ "kind": "authorization", "scheme": "bearer" }]
                }],
                "endpoints": [{
                    "host": scb_host,
                    "port": 443,
                    "rules": [{ "action": "allow", "methods": ["GET"], "paths": ["/v1/**"] }]
                }]
            },
            "bindings": {
                "tok": {
                    "placeholder": placeholder,
                    "secret": { "kind": "inline", "value": real_secret }
                }
            }
        })])
        .await
        .expect("install SCB placeholder grant");

    // Guest Node.js makes a verified HTTPS call (trusting the sandbox CA installed
    // via NODE_EXTRA_CA_CERTS) sending ONLY the placeholder token.
    let scb_fetch = run_sh(
        &scb_provider,
        scb_sandbox.id,
        &format!(
            "node -e \"fetch('https://{scb_host}/v1/secret', {{ headers: {{ Authorization: 'Bearer {placeholder}' }} }}).then(async r => {{ if (!r.ok) process.exit(2); console.log(await r.text()); }})\""
        ),
    )
    .await;
    let scb_out = assert_sh_ok(&scb_fetch, "guest HTTPS Stage B TLS MITM + SCB fetch");
    assert_eq!(scb_out.trim(), "scb-ok-200");

    let seen_auths = recorded_auths.lock().unwrap().clone();
    assert_eq!(
        seen_auths,
        vec![format!("Bearer {real_secret}")],
        "upstream must receive the substituted real secret, never the placeholder"
    );

    scb_provider
        .delete_sandbox(scb_sandbox.id)
        .await
        .expect("delete SCB sandbox");
    upstream_task.abort();
    host_echo_task.abort();

    // -------------------------------------------------------------------------
    // 5. Two-pass `vsock.sock_1026` OCI unpacker (`FirecrackerUnpackVmRunner`)
    // -------------------------------------------------------------------------
    let layer1_path = work.path().join("layer1.tar.gz");
    let layer2_path = work.path().join("layer2.tar.gz");
    write_tar_gz(
        &layer1_path,
        &[
            ("etc/hello.txt", b"hello-layer-1\n"),
            ("etc/delete-me.txt", b"should-be-whited-out\n"),
        ],
    );
    write_tar_gz(
        &layer2_path,
        &[
            ("etc/.wh.delete-me.txt", b""),
            ("etc/layer2.txt", b"hello-layer-2\n"),
        ],
    );

    let unpacked_disk = work.path().join("unpacked-two-layer.ext4");
    let runner = FirecrackerUnpackVmRunner::new(vmm_binary.clone(), kernel_path, initrd_path)
        .with_architecture(host_native_architecture());
    let mut unpack_req = UnpackVmRequest::new(
        vec![
            OciLayerInput::auto(layer1_path),
            OciLayerInput::auto(layer2_path),
        ],
        unpacked_disk.clone(),
    );
    unpack_req.disk_size_mib = 128;
    unpack_req.label = Some("kvm-e2e-unpack".to_string());
    unpack_req.oci_config = Some(OciImageConfig {
        user: None,
        working_dir: Some("/".to_string()),
        env: vec!["KVM_E2E_UNPACK=1".to_string()],
    });

    let unpack_report = runner
        .unpack(unpack_req)
        .expect("FirecrackerUnpackVmRunner two-pass vsock unpack should succeed");
    eprintln!("Two-pass unpack report: {unpack_report:?}");
    assert_eq!(unpack_report.layers_applied, 2);
    assert!(unpack_report.entries_extracted >= 2);
    validate_ext4_disk_image(&unpacked_disk).expect("unpacked image must have valid ext4 magic");

    let unpacked_meta = fs::metadata(&unpacked_disk).expect("stat unpacked ext4");
    assert_eq!(unpacked_meta.len(), 128 * 1024 * 1024);
    assert!(
        unpacked_meta.blocks() * 512 < unpacked_meta.len() / 2,
        "unpacked ext4 image should remain sparse"
    );

    // Confirm checkpoint disk constant reference stays consistent with layout.
    assert!(manifest2.disk_path.ends_with(CHECKPOINT_DISK_FILE));

    // -------------------------------------------------------------------------
    // 6. Verify zero leaked Firecracker processes
    // -------------------------------------------------------------------------
    assert_no_leaked_firecracker_processes(&vmm_binary, &baseline_fc_pids, &observed_fc_pids);
    eprintln!("All RFC 0013 Phase 2 live KVM E2E checks passed with zero leaked processes!");
}
