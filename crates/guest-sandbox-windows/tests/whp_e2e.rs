//! Live Windows Hypervisor Platform (`OpenVMM`) end-to-end qualification test (RFC 0014 Phase 1).
//!
//! Exercises the real `WindowsProvider` (`SandboxProvider`), `OpenvmmSpawner`
//! (atomic Job Object + `STARTUPINFOEXW`), `SmoltcpNetworkManager` (`VsockFrames`
//! in a short decoupled owner-only socket directory `<root>\<12hex>\v_1025`),
//! Stage B TLS MITM and `ScbProxy` secret substitution, `AgentPortProxy`
//! (`CONNECT 1024\n` mux), `persistent: true` cold stop/start disk persistence,
//! fail-closed `persistent: "processes"` rejection, two-pass `v_1026` OCI
//! unpacking (`OpenvmmUnpackVmRunner`), NTFS sparse allocation, and zero leaked
//! `openvmm.exe` processes on a real Windows WHP host.
//!
//! Run on a Windows `x86_64` host with WHP enabled and cached runtime artifacts
//! (`guest-sandbox runtime pull`):
//! ```powershell
//! cargo test -p guest-sandbox-windows --test whp_e2e -- --ignored --nocapture
//! ```

#![cfg(target_os = "windows")]

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use flate2::{write::GzEncoder, Compression};
use guest_sandbox_core::{
    runtime::{ManagedSandboxProvider, NetworkManager, ProcessSpawner, RuntimeComponents},
    CommandInfo, CommandStatus, CommandWait, CreateCommandRequest, CreateSandboxRequest,
    CreateSandboxRouteRequest, FileWrite, HostRule, NetworkPolicy, NetworkPolicyMode,
    ReadFileRequest, SandboxError, SandboxFeature, SandboxId, SandboxProvider, SandboxResources,
    SandboxRouteProtocol, SandboxStatus, SetNetworkPolicyRequest, SubnetPolicy,
    UpdateSandboxRequest, WriteFilesRequest,
};
use guest_sandbox_net::{
    error::{NetError, NetResult},
    network::dns::{HostLookup, LookedUpAddr},
    SmoltcpNetworkConfig, SmoltcpNetworkManager, SmoltcpTransportMode, DEFAULT_VSOCK_FRAMES_PORT,
};
use guest_sandbox_oci::{OciClientConfig, RuntimeComponent, RuntimeInstallPaths, RuntimeInstaller};
use guest_sandbox_scb::{proxy::BoxedAsyncStream, CertAuthority};
use guest_sandbox_windows::{
    check_windows_host_readiness, default_images_dir, default_runtime_dir,
    default_short_socket_root_dir, host_native_architecture, probe_openvmm_version,
    validate_ext4_disk_image, OciImageConfig, OciLayerInput, OpenvmmSpawner, OpenvmmUnpackVmRunner,
    UnpackVmRequest, UnpackVmRunner, WindowsConfig, WindowsProvider, DEFAULT_BASE_IMAGE_FILENAME,
    ENV_VMM_BINARY,
};
use hickory_proto::rr::{Name, Record, RecordType};
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs,
    future::Future,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    pin::Pin,
    process::Command,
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

fn resolve_openvmm_binary() -> PathBuf {
    if let Some(env_path) = std::env::var_os(ENV_VMM_BINARY).filter(|v| !v.is_empty()) {
        let p = PathBuf::from(env_path);
        assert!(
            p.is_file(),
            "{ENV_VMM_BINARY} does not exist: {}",
            p.display()
        );
        return p;
    }
    let installer = RuntimeInstaller::with_embedded_lock(
        RuntimeInstallPaths {
            runtime_dir: default_runtime_dir(),
            images_dir: default_images_dir(),
            default_image_filename: DEFAULT_BASE_IMAGE_FILENAME.to_string(),
        },
        OciClientConfig::default(),
    )
    .expect("load embedded runtime-lock.json");
    let statuses = installer.status().expect("inspect runtime cache status");
    statuses
        .into_iter()
        .find(|s| s.component == RuntimeComponent::Openvmm && s.path.is_file())
        .map(|s| s.path)
        .expect(
            "missing cached immutable openvmm.exe — run `guest-sandbox runtime pull` or set GUEST_SANDBOX_VMM_BINARY",
        )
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

fn current_openvmm_pids() -> BTreeSet<u32> {
    let mut pids = BTreeSet::new();
    let Ok(output) = Command::new("tasklist")
        .args(["/FI", "IMAGENAME eq openvmm.exe", "/FO", "CSV", "/NH"])
        .output()
    else {
        return pids;
    };
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let cols: Vec<&str> = line.split("\",\"").collect();
        if cols.len() >= 2 {
            let pid_str = cols[1].trim_matches('"').trim();
            if let Ok(pid) = pid_str.parse::<u32>() {
                pids.insert(pid);
            }
        }
    }
    pids
}

fn assert_no_leaked_openvmm_processes(
    baseline_pids: &BTreeSet<u32>,
    observed_pids: &BTreeSet<u32>,
) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let current = current_openvmm_pids();
        let leaked: Vec<u32> = current.difference(baseline_pids).copied().collect();
        if leaked.is_empty() {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "lingering openvmm.exe processes launched during test: {leaked:?}"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        !observed_pids.is_empty(),
        "expected to observe at least one live openvmm.exe PID during E2E test"
    );
    for &pid in observed_pids {
        assert!(
            guest_sandbox_win32::process_definitely_dead(pid),
            "observed openvmm.exe PID {pid} is still alive after cleanup"
        );
    }
}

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
    loop {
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "requires Windows x86_64 with WHP enabled and cached OpenVMM/kernel/node24 runtime artifacts"]
#[allow(clippy::too_many_lines)]
async fn live_openvmm_whp_e2e_qualification() {
    let defaults = WindowsConfig::default();
    let vmm_binary = resolve_openvmm_binary();
    let kernel_path = defaults.kernel_path.clone();
    let initrd_path = defaults.initrd_path.clone();
    let base_image_path = defaults.base_image_path.clone();

    for (label, path) in [
        ("openvmm binary", &vmm_binary),
        ("kernel", &kernel_path),
        ("initrd", &initrd_path),
        ("base ext4 image", &base_image_path),
    ] {
        assert!(
            path.is_file(),
            "missing cached {label} at {} — run `guest-sandbox runtime pull` first",
            path.display()
        );
    }

    let work = tempfile::Builder::new()
        .prefix("gsb-whp-e2e-")
        .tempdir()
        .expect("create temp workspace");
    let sandboxes_root = work.path().join("sandboxes");
    fs::create_dir_all(&sandboxes_root).expect("create sandboxes root");

    let readiness = check_windows_host_readiness(&sandboxes_root);
    assert!(
        readiness.is_ready(),
        "Windows WHP host is not ready: {}",
        readiness.readiness_error_message()
    );
    let openvmm_version = probe_openvmm_version(&vmm_binary).expect("probe openvmm --version");
    eprintln!("OpenVMM version: {openvmm_version}");

    let baseline_pids = current_openvmm_pids();
    let mut observed_pids = BTreeSet::new();

    let (host_echo_port, host_echo_task) = start_host_http_echo_server().await;

    // -------------------------------------------------------------------------
    // 1. Capabilities + fail-closed `persistent: "processes"` rejection
    // -------------------------------------------------------------------------
    let provider = WindowsProvider::open(WindowsConfig {
        root_dir: sandboxes_root.clone(),
        vmm_binary: vmm_binary.clone(),
        kernel_path: kernel_path.clone(),
        initrd_path: initrd_path.clone(),
        base_image_path: base_image_path.clone(),
        images_dir: work.path().join("images"),
        socket_root_dir: default_short_socket_root_dir(),
        credential_broker: true,
        host_service_tcp_ports: vec![host_echo_port],
        ..WindowsConfig::default()
    })
    .expect("WindowsProvider::open should succeed");

    let caps = provider.capabilities().await.expect("capabilities");
    assert_eq!(caps.provider, "whp-openvmm");
    assert!(caps.features.contains(&SandboxFeature::Snapshots));
    assert!(caps.features.contains(&SandboxFeature::ServiceRegistration));
    assert!(
        !caps.features.contains(&SandboxFeature::ProcessPersistence),
        "Windows Phase 1 must omit ProcessPersistence"
    );

    let unsupported = provider
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            persist_processes: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .expect_err("persistent: \"processes\" must fail closed on Windows Phase 1");
    assert!(
        matches!(unsupported, SandboxError::Unsupported { .. }),
        "expected SandboxError::Unsupported, got {unsupported:?}"
    );

    // -------------------------------------------------------------------------
    // 2. Cold boot `node24` (`persistent: true`) + exec + file I/O
    // -------------------------------------------------------------------------
    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            persistent: true,
            persist_processes: false,
            resources: Some(SandboxResources {
                vcpus: Some(2),
                memory_mib: Some(1024),
                disk_mib: None,
            }),
            ..CreateSandboxRequest::default()
        })
        .await
        .expect("create_sandbox should cold-boot OpenVMM microVM");
    assert_eq!(sandbox.status, SandboxStatus::Running);
    observed_pids.extend(current_openvmm_pids().difference(&baseline_pids).copied());
    eprintln!("Cold-booted persistent Windows WHP sandbox: {}", sandbox.id);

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
    assert!(inspect_out.contains("ARCH=x86_64"), "{inspect_out}");
    assert!(inspect_out.contains("NODE=v24."), "{inspect_out}");
    assert!(inspect_out.contains("192.168.64.2/24"), "{inspect_out}");

    let marker_path = "/vercel/workspace/whp-e2e-persist.txt";
    let marker_body = "persisted-across-cold-stop-start-on-windows-whp\n";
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
    // 3. Port forwarding (`AgentPortProxy` over `CONNECT 1024\n` mux)
    // -------------------------------------------------------------------------
    let server_js = r#"
const http = require("http");
let hits = 0;
const srv = http.createServer((req, res) => {
  hits += 1;
  const payload = JSON.stringify({ pid: process.pid, hits, path: req.url });
  res.writeHead(200, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(payload),
    "connection": "close",
  });
  res.end(payload);
});
srv.listen(8080, "127.0.0.1");
"#;
    provider
        .write_files(
            sandbox.id,
            WriteFilesRequest {
                files: vec![FileWrite {
                    path: "/tmp/http-server.js".to_string(),
                    contents_base64: BASE64.encode(server_js),
                    mode: Some(0o644),
                }],
            },
        )
        .await
        .expect("write http-server.js");
    let _bg = provider
        .create_command(
            sandbox.id,
            CreateCommandRequest {
                argv: vec!["node".to_string(), "/tmp/http-server.js".to_string()],
                detached: true,
                ..CreateCommandRequest::default()
            },
        )
        .await
        .expect("start detached Node HTTP server");

    let routed = provider
        .update_sandbox(
            sandbox.id,
            UpdateSandboxRequest {
                routes: Some(vec![CreateSandboxRouteRequest {
                    name: "web".to_string(),
                    protocol: SandboxRouteProtocol::Http,
                    target_port: 8080,
                }]),
                ..UpdateSandboxRequest::default()
            },
        )
        .await
        .expect("update_sandbox routes");
    let route_url = routed
        .routes
        .iter()
        .find(|r| r.name == "web")
        .expect("web route must exist")
        .url
        .clone();
    let sandbox_dir = sandboxes_root.join(sandbox.id.to_string());
    let http_json =
        wait_for_http_json(&route_url, "/hello", Duration::from_secs(15), &sandbox_dir).await;
    eprintln!("Guest HTTP route response: {http_json}");
    assert_eq!(http_json["hits"], 1);
    assert_eq!(http_json["path"], "/hello");

    // -------------------------------------------------------------------------
    // 4. `eth0 -> v_1025 -> smoltcp` host loopback service under deny_all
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
            "node -e \"fetch('http://host.containers.internal:{host_echo_port}/ping-whp').then(r => r.text()).then(t => console.log(t))\""
        ),
    )
    .await;
    let eth0_out = assert_sh_ok(
        &eth0_check,
        "eth0 -> host.containers.internal under deny_all",
    );
    assert!(
        eth0_out.contains("host-echo:GET /ping-whp HTTP/1.1"),
        "unexpected host echo output: {eth0_out}"
    );
    // `egress_ca_keypair_path` is only persisted for `persistent: "processes"` (RAM snapshot
    // restore); cold-boot `persistent: true` generates a fresh ephemeral CA per boot.
    assert!(
        !sandboxes_root
            .join("egress-ca-keypairs")
            .join(format!("{}.pem", sandbox.id))
            .exists(),
        "cold-boot persistent: true sandbox uses a fresh ephemeral egress CA per boot"
    );

    // -------------------------------------------------------------------------
    // 5. `persistent: true` cold stop + cold start disk persistence
    // -------------------------------------------------------------------------
    let stopped = provider
        .stop_sandbox(sandbox.id)
        .await
        .expect("stop_sandbox (cold stop)");
    assert_eq!(stopped.status, SandboxStatus::Stopped);

    let resumed = provider
        .resume_sandbox(sandbox.id)
        .await
        .expect("resume_sandbox (cold start with existing disk)");
    assert_eq!(resumed.status, SandboxStatus::Running);
    observed_pids.extend(current_openvmm_pids().difference(&baseline_pids).copied());

    let after_resume = provider
        .read_file(
            sandbox.id,
            ReadFileRequest {
                path: marker_path.to_string(),
            },
        )
        .await
        .expect("read persisted file after cold stop/start");
    assert_eq!(after_resume.content, marker_body.as_bytes());

    let eth0_after_resume = run_sh(
        &provider,
        sandbox.id,
        &format!(
            "node -e \"fetch('http://host.containers.internal:{host_echo_port}/ping-after-resume').then(r => r.text()).then(t => console.log(t))\""
        ),
    )
    .await;
    let eth0_after_out = assert_sh_ok(&eth0_after_resume, "eth0 after cold stop/start");
    assert!(
        eth0_after_out.contains("host-echo:GET /ping-after-resume HTTP/1.1"),
        "{eth0_after_out}"
    );

    let deleted = provider
        .delete_sandbox(sandbox.id)
        .await
        .expect("delete_sandbox");
    assert_eq!(deleted.status, SandboxStatus::Stopped);

    // -------------------------------------------------------------------------
    // 6. Stage B TLS MITM + SCB grant substitution over `eth0 -> v_1025 -> smoltcp`
    // -------------------------------------------------------------------------
    let scb_host = "scb-whp-e2e.example.test";
    let (upstream_addr, upstream_ca, recorded_auths, upstream_task) =
        start_mock_tls_upstream(scb_host).await;
    let scb_root = work.path().join("scb-sandboxes");
    fs::create_dir_all(&scb_root).expect("create scb sandboxes root");

    let scb_config = WindowsConfig {
        root_dir: scb_root.clone(),
        vmm_binary: vmm_binary.clone(),
        kernel_path: kernel_path.clone(),
        initrd_path: initrd_path.clone(),
        base_image_path: base_image_path.clone(),
        images_dir: work.path().join("scb-images"),
        socket_root_dir: default_short_socket_root_dir(),
        credential_broker: true,
        ..WindowsConfig::default()
    };
    let scb_runtime_config = scb_config.to_runtime_config();
    let scb_network: Arc<dyn NetworkManager> = Arc::new(
        SmoltcpNetworkManager::new(SmoltcpNetworkConfig {
            transport: SmoltcpTransportMode::vsock_frames_in_dir(
                DEFAULT_VSOCK_FRAMES_PORT,
                scb_config.socket_root_dir.clone(),
            ),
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
    let scb_process: Arc<dyn ProcessSpawner> = Arc::new(OpenvmmSpawner::new(
        vmm_binary.clone(),
        kernel_path.clone(),
        initrd_path.clone(),
    ));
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
    observed_pids.extend(current_openvmm_pids().difference(&baseline_pids).copied());

    let scb_proxy = scb_provider
        .embedded_scb_proxy(scb_sandbox.id)
        .await
        .expect("embedded_scb_proxy")
        .expect("SmoltcpNetworkManager must expose ScbProxy");
    let placeholder = "scb_ph_v1_whp_e2e_placeholder_token";
    let real_secret = "whp_e2e_real_upstream_secret_value_42";
    scb_proxy
        .set_grants_json(&[json!({
            "spec_version": "0.1",
            "grant_id": "gr-whp-e2e",
            "expires_at": "2099-01-01T00:00:00Z",
            "mode": "placeholder",
            "profile": {
                "spec_version": "0.1",
                "id": "whp-e2e-profile",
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
    // 7. Two-pass `v_1026` OCI unpacker (`OpenvmmUnpackVmRunner`) + NTFS sparse check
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
    let runner = OpenvmmUnpackVmRunner::new(vmm_binary, kernel_path, initrd_path)
        .with_architecture(host_native_architecture())
        .with_socket_root_dir(default_short_socket_root_dir());
    let mut unpack_req = UnpackVmRequest::new(
        vec![
            OciLayerInput::auto(layer1_path),
            OciLayerInput::auto(layer2_path),
        ],
        unpacked_disk.clone(),
    );
    unpack_req.disk_size_mib = 128;
    unpack_req.label = Some("whp-e2e-unpack".to_string());
    unpack_req.oci_config = Some(OciImageConfig {
        user: None,
        working_dir: Some("/".to_string()),
        env: vec!["WHP_E2E_UNPACK=1".to_string()],
    });

    let unpack_report = runner
        .unpack(unpack_req)
        .expect("OpenvmmUnpackVmRunner two-pass vsock unpack should succeed");
    eprintln!("Two-pass unpack report: {unpack_report:?}");
    assert_eq!(unpack_report.layers_applied, 2);
    assert!(unpack_report.entries_extracted >= 2);
    validate_ext4_disk_image(&unpacked_disk).expect("unpacked image must have valid ext4 magic");

    let logical_bytes = fs::metadata(&unpacked_disk)
        .expect("stat unpacked ext4")
        .len();
    assert_eq!(logical_bytes, 128 * 1024 * 1024);
    let allocated_bytes =
        guest_sandbox_win32::allocated_size_for_path(&unpacked_disk).expect("allocated size");
    eprintln!(
        "Unpacked ext4 sparse check: allocated={allocated_bytes} B / logical={logical_bytes} B"
    );
    assert!(
        allocated_bytes < logical_bytes / 2,
        "unpacked ext4 image should remain sparse on NTFS/ReFS (allocated={allocated_bytes}, logical={logical_bytes})"
    );

    // -------------------------------------------------------------------------
    // 8. Verify zero leaked `openvmm.exe` processes
    // -------------------------------------------------------------------------
    assert_no_leaked_openvmm_processes(&baseline_pids, &observed_pids);
    eprintln!(
        "All RFC 0014 Phase 1 live Windows WHP E2E checks passed with zero leaked processes!"
    );
}
