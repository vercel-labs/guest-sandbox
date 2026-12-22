//! Live macOS `Virtualization.framework` end-to-end integration test.
//!
//! Gated on `GUEST_SANDBOX_LIVE_VZ_TESTS=1` so CI without kernel/initrd/runner
//! artifacts passes cleanly while local Apple Silicon runs exercise the full
//! RFC 0011 stack end-to-end:
//! - `probe_vz_runner` & `query_vz_capabilities`
//! - Air-gapped microVM OCI-to-ext4 unpacker (`unpack_oci_layers`)
//! - Live `VzProvider` sandbox boot (`Kata 6.18` + `initrd` + `guest-sandbox-vz`
//!   + in-process `guest-sandbox-net` `smoltcp` stack)
//! - Command execution, cgroup v2 isolation, OOM score protection, DNS over
//!   socketpair, Rosetta `binfmt_misc`, file write/read, disk snapshots, and
//!   leak-free process teardown.
//!
//! Run with:
//! ```sh
//! GUEST_SANDBOX_LIVE_VZ_TESTS=1 \
//! GUEST_SANDBOX_VZ_RUNNER=/path/to/guest-sandbox-vz \
//! GUEST_SANDBOX_KERNEL=/path/to/vmlinux-arm64 \
//! GUEST_SANDBOX_INITRD=/path/to/initrd-arm64.cpio.gz \
//! GUEST_SANDBOX_TEST_OCI_LAYER=/path/to/alpine-minirootfs.tar.gz \
//! cargo test -p guest-sandbox-vz --test macos_lifecycle -- --nocapture
//! ```

#![cfg(target_os = "macos")]

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use guest_sandbox_core::{
    CommandStatus, CommandWait, CreateCommandRequest, CreateSandboxRequest, CreateSnapshotRequest,
    FileWrite, ReadFileRequest, SandboxArchitecture, SandboxProvider, SandboxStatus,
    WriteFilesRequest,
};
use guest_sandbox_vz::{
    probe_vz_runner, query_vz_capabilities, unpack_oci_layers, validate_ext4_disk_image,
    OciImageConfig, OciLayerInput, UnpackOciRequest, VzConfig, VzProvider, ENV_INITRD, ENV_KERNEL,
    ENV_VZ_RUNNER, VZ_RUNNER_PROTOCOL_VERSION,
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};

const ENV_LIVE_TESTS: &str = "GUEST_SANDBOX_LIVE_VZ_TESTS";
const ENV_TEST_OCI_LAYER: &str = "GUEST_SANDBOX_TEST_OCI_LAYER";

fn required_env_path(key: &str) -> PathBuf {
    let val = std::env::var_os(key).unwrap_or_else(|| {
        panic!("{key} must be set when {ENV_LIVE_TESTS}=1");
    });
    let path = PathBuf::from(val);
    assert!(
        path.is_file(),
        "{key} does not point to an existing file: {}",
        path.display()
    );
    path
}

fn decode_utf8(base64_text: &str) -> String {
    let bytes = BASE64.decode(base64_text).expect("valid base64 output");
    String::from_utf8(bytes).expect("valid UTF-8 output")
}

async fn run_sh(
    provider: &VzProvider,
    sandbox_id: guest_sandbox_core::SandboxId,
    script: &str,
) -> guest_sandbox_core::CommandInfo {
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

fn current_vz_runner_pids(vz_runner_path: &Path) -> std::collections::BTreeSet<u32> {
    let output = Command::new("ps")
        .args(["-axo", "pid=,command="])
        .output()
        .expect("ps should succeed");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let runner_str = vz_runner_path.display().to_string();
    let runner_name = vz_runner_path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("guest-sandbox-vz");
    stdout
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let (pid_str, cmd) = trimmed.split_once(char::is_whitespace)?;
            let pid: u32 = pid_str.parse().ok()?;
            let cmd = cmd.trim();
            let first_token = cmd.split_whitespace().next()?;
            if cmd == runner_str
                || cmd.starts_with(&format!("{runner_str} "))
                || first_token.ends_with(&format!("/{runner_name}"))
                || first_token == runner_name
            {
                Some(pid)
            } else {
                None
            }
        })
        .collect()
}

fn assert_no_leaked_processes(
    vz_runner_path: &Path,
    baseline_vz_pids: &std::collections::BTreeSet<u32>,
    observed_vz_pids: &std::collections::BTreeSet<u32>,
) {
    let current_vz_pids = current_vz_runner_pids(vz_runner_path);
    let leaked_vz: Vec<u32> = current_vz_pids
        .difference(baseline_vz_pids)
        .copied()
        .collect();
    assert!(
        leaked_vz.is_empty(),
        "lingering guest-sandbox-vz runner processes launched during test: {leaked_vz:?}"
    );
    assert!(
        !observed_vz_pids.is_empty(),
        "expected to observe at least one guest-sandbox-vz runner pid during live test"
    );
    for &pid in observed_vz_pids {
        assert!(
            guest_sandbox_core::runtime::unix_process_definitely_dead(pid),
            "observed guest-sandbox-vz runner pid {pid} is still alive after cleanup"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
#[allow(clippy::too_many_lines)]
async fn live_vz_unpack_boot_inspect_snapshot_and_cleanup() {
    if std::env::var(ENV_LIVE_TESTS).as_deref() != Ok("1") {
        eprintln!("{ENV_LIVE_TESTS}!=1; skipping live macOS VZ end-to-end test");
        return;
    }

    let vz_runner = required_env_path(ENV_VZ_RUNNER);
    let kernel = required_env_path(ENV_KERNEL);
    let initrd = required_env_path(ENV_INITRD);
    let oci_layer = required_env_path(ENV_TEST_OCI_LAYER);

    let baseline_vz_pids = current_vz_runner_pids(&vz_runner);
    let mut observed_vz_pids = std::collections::BTreeSet::new();

    // 1. Probe guest-sandbox-vz build metadata and host capabilities.
    let vz_build = probe_vz_runner(&vz_runner).expect("probe guest-sandbox-vz");
    assert!(!vz_build.version.is_empty());
    let vz_caps = query_vz_capabilities(&vz_runner).expect("query guest-sandbox-vz capabilities");
    assert_eq!(vz_caps.protocol_version, VZ_RUNNER_PROTOCOL_VERSION);
    assert_eq!(vz_caps.arch, "arm64");
    eprintln!("VZ capabilities: {vz_caps:?}");

    // 2. Unpack OCI layer into a pure ext4 disk inside an air-gapped microVM.
    let work = tempfile::Builder::new()
        .prefix("lsb-vz-live-")
        .tempdir()
        .expect("create temp workspace");
    let unpacked_disk = work.path().join("alpine.ext4");
    let mut unpack_req = UnpackOciRequest::new(
        vz_runner.clone(),
        kernel.clone(),
        initrd.clone(),
        vec![OciLayerInput::auto(oci_layer)],
        unpacked_disk.clone(),
    );
    unpack_req.disk_size_mib = 256;
    unpack_req.label = Some("vz-live-test".to_string());
    unpack_req.oci_config = Some(OciImageConfig {
        user: None,
        working_dir: Some("/vercel/sandbox".to_string()),
        env: vec![
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            "OCI_UNPACK_TEST=from_track4".to_string(),
        ],
    });
    let unpack_report = unpack_oci_layers(unpack_req).expect("air-gapped OCI unpack should pass");
    eprintln!("Unpack report: {unpack_report:?}");
    assert_eq!(unpack_report.layers_applied, 1);
    assert!(unpack_report.entries_extracted > 50);
    validate_ext4_disk_image(&unpacked_disk).expect("unpacked image must pass ext4 validation");

    // 3. Boot a live VzProvider sandbox using the unpacked ext4 disk.
    let sandboxes_root = work.path().join("sandboxes");
    let provider = VzProvider::open(VzConfig {
        root_dir: sandboxes_root.clone(),
        vz_runner_binary: vz_runner.clone(),
        kernel_path: kernel,
        initrd_path: initrd,
        base_image_path: unpacked_disk,
        rosetta: true,
        ..VzConfig::default()
    })
    .expect("open VzProvider");

    let sandbox = provider
        .create_sandbox(CreateSandboxRequest {
            architecture: Some(SandboxArchitecture::Arm64),
            ..CreateSandboxRequest::default()
        })
        .await
        .expect("VzProvider should boot VM and answer guest-agent Ping");
    assert_eq!(sandbox.status, SandboxStatus::Running);
    observed_vz_pids.extend(
        current_vz_runner_pids(&vz_runner)
            .difference(&baseline_vz_pids)
            .copied(),
    );
    eprintln!("Booted sandbox: {}", sandbox.id);

    // 5. Inspect PID 1 cgroup v2 isolation, OOM score adj, OCI config, DNS, and Rosetta.
    let inspect = run_sh(
        &provider,
        sandbox.id,
        r#"
set -eu
echo "PID1_CGROUP=$(cat /proc/1/cgroup)"
echo "SELF_CGROUP=$(cat /proc/self/cgroup)"
echo "WORKLOADS_PROCS=$(tr '\n' ',' < /sys/fs/cgroup/workloads/cgroup.procs || true)"
echo "PID1_OOM=$(cat /proc/1/oom_score_adj)"
echo "SELF_OOM=$(cat /proc/self/oom_score_adj)"
echo "PWD=$(pwd)"
echo "OCI_UNPACK_TEST=${OCI_UNPACK_TEST:-MISSING}"
echo "AGENT_IN_RUN=$(test -x /run/guest-sandbox/guest-agent && echo YES || echo NO)"
echo "RESOLV_LINK=$(test -L /etc/resolv.conf && echo SYMLINK || echo REGULAR)"
echo "RESOLV_CONTENT=$(cat /etc/resolv.conf)"
echo "ROSETTA_BINFMT=$(head -n 1 /proc/sys/fs/binfmt_misc/rosetta 2>/dev/null || echo NONE)"
echo "DNS_GATEWAY=$(nslookup gateway.containers.internal 192.168.64.254 2>&1 | grep -E '192\.168\.64\.254' | tail -n 1 || echo FAILED)"
echo "DNS_HOST=$(nslookup host.containers.internal 192.168.64.254 2>&1 | grep -E '192\.168\.64\.1' | tail -n 1 || echo FAILED)"
"#,
    )
    .await;
    assert_eq!(inspect.status, CommandStatus::Exited);
    let stdout = decode_utf8(&inspect.output.stdout_base64);
    let stderr = decode_utf8(&inspect.output.stderr_base64);
    assert_eq!(
        inspect.exit_code,
        Some(0),
        "guest inspection script failed:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    let kv: BTreeMap<String, String> = stdout
        .lines()
        .filter_map(|line| {
            line.split_once('=')
                .map(|(k, v)| (k.to_string(), v.to_string()))
        })
        .collect();
    assert_eq!(
        kv.get("PID1_CGROUP").map(String::as_str),
        Some("0::/guest-agent")
    );
    assert!(
        kv.get("SELF_CGROUP")
            .is_some_and(|v| v.starts_with("0::/workloads/cmd-")),
        "unexpected SELF_CGROUP: {kv:?}"
    );
    assert_eq!(kv.get("WORKLOADS_PROCS").map(String::as_str), Some(""));
    assert_eq!(kv.get("PID1_OOM").map(String::as_str), Some("-900"));
    assert_eq!(kv.get("SELF_OOM").map(String::as_str), Some("0"));
    assert_eq!(kv.get("PWD").map(String::as_str), Some("/vercel/sandbox"));
    assert_eq!(
        kv.get("OCI_UNPACK_TEST").map(String::as_str),
        Some("from_track4")
    );
    assert_eq!(kv.get("AGENT_IN_RUN").map(String::as_str), Some("YES"));
    assert_eq!(kv.get("RESOLV_LINK").map(String::as_str), Some("REGULAR"));
    assert_eq!(
        kv.get("RESOLV_CONTENT").map(String::as_str),
        Some("nameserver 192.168.64.254")
    );
    if vz_caps.rosetta_available {
        assert_eq!(
            kv.get("ROSETTA_BINFMT").map(String::as_str),
            Some("enabled")
        );
    }
    assert!(
        kv.get("DNS_GATEWAY")
            .is_some_and(|v| v.contains("192.168.64.254")),
        "DNS gateway resolution failed: {kv:?}"
    );
    assert!(
        kv.get("DNS_HOST")
            .is_some_and(|v| v.contains("192.168.64.1")),
        "DNS host resolution failed: {kv:?}"
    );

    // 6. Write and read back a file via guest-agent RPC.
    let marker_path = "/vercel/sandbox/track4-marker.txt";
    let marker_body = "hello-from-guest-sandbox-vz\n";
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
        .expect("write_files should succeed");
    let read_back = provider
        .read_file(
            sandbox.id,
            ReadFileRequest {
                path: marker_path.to_string(),
            },
        )
        .await
        .expect("read_file should succeed");
    assert_eq!(read_back.content, marker_body.as_bytes());

    // 7. Create a snapshot, delete source VM, restore into a new sandbox, verify marker survived.
    let snapshot = provider
        .create_snapshot(
            sandbox.id,
            CreateSnapshotRequest {
                label: Some("track4-live-snap".to_string()),
                ..CreateSnapshotRequest::default()
            },
        )
        .await
        .expect("create_snapshot should succeed");
    let deleted_src = provider
        .delete_sandbox(sandbox.id)
        .await
        .expect("delete source sandbox");
    assert_eq!(deleted_src.status, SandboxStatus::Stopped);

    let restored = provider
        .create_sandbox(CreateSandboxRequest {
            architecture: Some(SandboxArchitecture::Arm64),
            snapshot_id: Some(snapshot.id),
            persistent: true,
            ..CreateSandboxRequest::default()
        })
        .await
        .expect("restored sandbox should boot from snapshot");
    observed_vz_pids.extend(
        current_vz_runner_pids(&vz_runner)
            .difference(&baseline_vz_pids)
            .copied(),
    );
    assert_ne!(restored.id, sandbox.id);
    let restored_read = provider
        .read_file(
            restored.id,
            ReadFileRequest {
                path: marker_path.to_string(),
            },
        )
        .await
        .expect("read_file from restored snapshot");
    assert_eq!(restored_read.content, marker_body.as_bytes());

    // 8. Stop and resume the persistent sandbox (ExistingDisk mode, zero efi-vars), then delete.
    let stopped = provider
        .stop_sandbox(restored.id)
        .await
        .expect("stop restored persistent sandbox");
    assert_eq!(stopped.status, SandboxStatus::Stopped);

    let resumed = provider
        .resume_sandbox(restored.id)
        .await
        .expect("resume persistent sandbox via ExistingDisk");
    observed_vz_pids.extend(
        current_vz_runner_pids(&vz_runner)
            .difference(&baseline_vz_pids)
            .copied(),
    );
    assert_eq!(resumed.status, SandboxStatus::Running);
    let resumed_read = provider
        .read_file(
            restored.id,
            ReadFileRequest {
                path: marker_path.to_string(),
            },
        )
        .await
        .expect("read_file after resume");
    assert_eq!(resumed_read.content, marker_body.as_bytes());

    provider
        .delete_sandbox(restored.id)
        .await
        .expect("delete restored sandbox");

    tokio::time::sleep(Duration::from_millis(250)).await;
    assert_no_leaked_processes(&vz_runner, &baseline_vz_pids, &observed_vz_pids);
}
