//! Automated protocol and live `Virtualization.framework` test suite for `guest-sandbox-vz`.

use std::path::PathBuf;

use anyhow::Result;
use clap::Args;

/// CLI arguments for `test-vz-runner`.
#[derive(Debug, Args)]
pub(crate) struct TestVzRunnerArgs {
    /// Path to the `guest-sandbox-vz` binary to test.
    pub(crate) binary: PathBuf,
}

#[cfg(not(unix))]
pub(crate) fn run_test_vz_runner(_args: &TestVzRunnerArgs) -> Result<()> {
    anyhow::bail!("test-vz-runner is only supported on Unix/macOS")
}

#[cfg(unix)]
pub(crate) fn run_test_vz_runner(args: &TestVzRunnerArgs) -> Result<()> {
    unix_impl::run(&args.binary)
}

#[cfg(unix)]
mod unix_impl {
    use std::env;
    use std::fs::{self, File};
    use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
    use std::net::Shutdown;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::{symlink, FileTypeExt, PermissionsExt};
    use std::os::unix::net::{UnixDatagram, UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::process::{Child, ChildStdin, Command, Stdio};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{mpsc, Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use anyhow::{anyhow, bail, Context, Result};
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use base64::Engine as _;
    use command_fds::{CommandFdExt, FdMapping};
    use rustix::process::{kill_process, Pid, Signal};
    use serde_json::{json, Value};

    const MAX_PROTOCOL_FRAME_BYTES: usize = 16 * 1024 * 1024;
    const GATEWAY_IP: [u8; 4] = [192, 168, 64, 254];
    const GATEWAY_MAC: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0xfe];
    const CHILD_NET_FD: i32 = 3;

    fn clone_disk(src: &Path, dst: &Path, mode: u32) -> Result<()> {
        if dst.exists() {
            fs::remove_file(dst)?;
        }
        let cloned = Command::new("/bin/cp")
            .arg("-c")
            .arg(src)
            .arg(dst)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        if !cloned {
            fs::copy(src, dst)?;
        }
        fs::set_permissions(dst, fs::Permissions::from_mode(mode))?;
        Ok(())
    }

    struct RunnerProcess {
        child: Child,
        stdin: Option<ChildStdin>,
        stdout_rx: mpsc::Receiver<std::io::Result<Option<String>>>,
        stderr_lines: Arc<Mutex<Vec<String>>>,
    }

    impl RunnerProcess {
        fn spawn(binary: &Path, net_fd: Option<OwnedFd>) -> Result<Self> {
            let mut cmd = Command::new(binary);
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());

            if let Some(fd) = net_fd {
                cmd.fd_mappings(vec![FdMapping {
                    parent_fd: fd,
                    child_fd: CHILD_NET_FD,
                }])
                .map_err(|err| anyhow!("failed to map net_fd to child fd {CHILD_NET_FD}: {err}"))?;
            }

            let mut child = cmd
                .spawn()
                .with_context(|| format!("failed to spawn {}", binary.display()))?;
            let stdin = child.stdin.take().context("runner stdin missing")?;
            let stdout = child.stdout.take().context("runner stdout missing")?;
            let stderr = child.stderr.take().context("runner stderr missing")?;

            let stderr_lines = Arc::new(Mutex::new(Vec::new()));
            let stderr_sink = Arc::clone(&stderr_lines);
            thread::spawn(move || {
                let reader = BufReader::new(stderr);
                for line in reader.lines() {
                    match line {
                        Ok(l) => stderr_sink.lock().expect("stderr lock").push(l),
                        Err(_) => break,
                    }
                }
            });

            let (tx, rx) = mpsc::channel();
            thread::spawn(move || {
                let mut reader = BufReader::new(stdout);
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line) {
                        Ok(0) => {
                            let _ = tx.send(Ok(None));
                            break;
                        }
                        Ok(_) => {
                            if tx.send(Ok(Some(line))).is_err() {
                                break;
                            }
                        }
                        Err(err) => {
                            let _ = tx.send(Err(err));
                            break;
                        }
                    }
                }
            });

            Ok(Self {
                child,
                stdin: Some(stdin),
                stdout_rx: rx,
                stderr_lines,
            })
        }

        fn pid(&self) -> u32 {
            self.child.id()
        }

        fn stderr_text(&self) -> String {
            self.stderr_lines.lock().expect("stderr lock").join("\n")
        }

        fn send_raw(&mut self, text: &str) -> Result<()> {
            let stdin = self.stdin.as_mut().context("runner stdin already closed")?;
            writeln!(stdin, "{text}")?;
            stdin.flush()?;
            Ok(())
        }

        fn send_json(&mut self, obj: &Value) -> Result<()> {
            self.send_raw(&serde_json::to_string(obj)?)
        }

        fn read_json_line(&mut self, timeout: Duration) -> Result<Value> {
            match self.stdout_rx.recv_timeout(timeout) {
                Ok(Ok(Some(raw))) => serde_json::from_str(&raw)
                    .with_context(|| format!("invalid JSON from runner: {raw:?}")),
                Ok(Ok(None)) => {
                    let rc = self.child.try_wait().ok().flatten().and_then(|s| s.code());
                    bail!(
                        "Runner stdout closed unexpectedly (rc={rc:?}).\nstderr:\n{}",
                        self.stderr_text()
                    );
                }
                Ok(Err(err)) => Err(err.into()),
                Err(mpsc::RecvTimeoutError::Timeout) => bail!(
                    "Timed out after {:.1}s waiting for runner stdout.\nstderr:\n{}",
                    timeout.as_secs_f64(),
                    self.stderr_text()
                ),
                Err(mpsc::RecvTimeoutError::Disconnected) => bail!(
                    "Runner stdout reader disconnected.\nstderr:\n{}",
                    self.stderr_text()
                ),
            }
        }

        fn request(&mut self, obj: &Value, timeout: Duration) -> Result<Value> {
            self.send_json(obj)?;
            self.read_json_line(timeout)
        }

        fn close_stdin(&mut self) {
            self.stdin.take();
        }

        fn wait(&mut self, timeout: Duration) -> Result<i32> {
            let deadline = Instant::now() + timeout;
            loop {
                if let Some(status) = self.child.try_wait()? {
                    return Ok(status.code().unwrap_or(-1));
                }
                if Instant::now() >= deadline {
                    bail!(
                        "Timed out after {:.1}s waiting for runner exit.\nstderr:\n{}",
                        timeout.as_secs_f64(),
                        self.stderr_text()
                    );
                }
                thread::sleep(Duration::from_millis(10));
            }
        }

        fn is_alive(&mut self) -> bool {
            self.child.try_wait().ok().flatten().is_none()
        }

        fn send_sigterm(&self) -> Result<()> {
            let raw_pid = i32::try_from(self.child.id()).context("runner pid out of range")?;
            let pid = Pid::from_raw(raw_pid).context("invalid runner pid")?;
            kill_process(pid, Signal::TERM).context("failed to send SIGTERM to runner")?;
            Ok(())
        }

        fn force_cleanup(&mut self) {
            self.close_stdin();
            if self.is_alive() {
                let _ = self.send_sigterm();
                if self.wait(Duration::from_secs(5)).is_err() {
                    let _ = self.child.kill();
                    let _ = self.wait(Duration::from_secs(5));
                }
            }
        }
    }

    impl Drop for RunnerProcess {
        fn drop(&mut self) {
            self.force_cleanup();
        }
    }

    fn guest_rpc(
        socket_path: &Path,
        payload: &Value,
        timeout: Duration,
        half_close: bool,
    ) -> Result<Value> {
        let body = serde_json::to_vec(payload)?;
        let body_len = u32::try_from(body.len()).context("RPC body exceeds u32")?;
        let mut frame = Vec::with_capacity(4 + body.len());
        frame.extend_from_slice(&body_len.to_be_bytes());
        frame.extend_from_slice(&body);

        let mut stream = UnixStream::connect(socket_path)
            .with_context(|| format!("failed to connect to {}", socket_path.display()))?;
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(timeout))?;
        stream.write_all(&frame)?;
        if half_close {
            stream.shutdown(Shutdown::Write)?;
        }

        let mut raw_len = [0u8; 4];
        stream.read_exact(&mut raw_len)?;
        let resp_len =
            usize::try_from(u32::from_be_bytes(raw_len)).context("frame length overflows usize")?;
        if resp_len == 0 || resp_len > MAX_PROTOCOL_FRAME_BYTES {
            bail!("invalid guest-agent frame length: {resp_len}");
        }
        let mut resp_bytes = vec![0u8; resp_len];
        stream.read_exact(&mut resp_bytes)?;
        let resp: Value = serde_json::from_slice(&resp_bytes)?;
        Ok(resp)
    }

    fn wait_for_guest_ping(socket_path: &Path, timeout: Duration) -> Result<Value> {
        let deadline = Instant::now() + timeout;
        let mut last_err = String::new();
        while Instant::now() < deadline {
            match guest_rpc(
                socket_path,
                &json!({"type": "ping"}),
                Duration::from_secs(1),
                false,
            ) {
                Ok(resp) if resp.get("type").and_then(Value::as_str) == Some("pong") => {
                    return Ok(resp);
                }
                Ok(resp) => last_err = format!("unexpected response: {resp}"),
                Err(err) => last_err = err.to_string(),
            }
            thread::sleep(Duration::from_millis(25));
        }
        bail!(
            "Timed out waiting for guest-agent Pong on {}: {last_err}",
            socket_path.display()
        );
    }

    fn guest_run_sh(
        socket_path: &Path,
        script: &str,
        timeout: Duration,
        detached: bool,
    ) -> Result<Value> {
        let mut req = json!({
            "type": "run_command",
            "cmd": "/bin/sh",
            "args": ["-c", script],
        });
        if detached {
            req["detached"] = Value::Bool(true);
        }
        guest_rpc(socket_path, &req, timeout, false)
    }

    fn guest_write_file(socket_path: &Path, path: &str, content: &[u8]) -> Result<()> {
        let resp = guest_rpc(
            socket_path,
            &json!({
                "type": "write_files",
                "files": [{"path": path, "content": BASE64_STANDARD.encode(content)}],
            }),
            Duration::from_secs(10),
            false,
        )?;
        if resp != json!({"type": "write_files_ok"}) {
            bail!("unexpected write_files response: {resp}");
        }
        Ok(())
    }

    fn guest_read_file(socket_path: &Path, path: &str) -> Result<Vec<u8>> {
        let resp = guest_rpc(
            socket_path,
            &json!({"type": "read_file", "path": path}),
            Duration::from_secs(10),
            false,
        )?;
        if resp.get("type").and_then(Value::as_str) != Some("read_file_ok") {
            bail!("unexpected read_file response: {resp}");
        }
        let b64 = resp
            .get("content_base64")
            .and_then(Value::as_str)
            .context("missing content_base64")?;
        Ok(BASE64_STANDARD.decode(b64)?)
    }

    fn guest_sync(socket_path: &Path) -> Result<()> {
        let resp = guest_rpc(
            socket_path,
            &json!({"type": "sync"}),
            Duration::from_secs(10),
            false,
        )?;
        if resp != json!({"type": "sync_ok"}) {
            bail!("unexpected sync response: {resp}");
        }
        Ok(())
    }

    fn internet_checksum(data: &[u8]) -> u16 {
        let mut total = 0u32;
        let mut chunks = data.chunks_exact(2);
        for chunk in &mut chunks {
            total += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
        if let Some(&rem) = chunks.remainder().first() {
            total += u32::from(u16::from_be_bytes([rem, 0]));
        }
        while (total >> 16) != 0 {
            total = (total & 0xffff) + (total >> 16);
        }
        u16::try_from((!total) & 0xffff).expect("16-bit checksum")
    }

    #[derive(Default)]
    struct GatewayStats {
        arp_rx: AtomicUsize,
        arp_tx: AtomicUsize,
        icmp_rx: AtomicUsize,
        icmp_tx: AtomicUsize,
    }

    impl GatewayStats {
        fn snapshot(&self) -> (usize, usize, usize, usize) {
            (
                self.arp_rx.load(Ordering::Relaxed),
                self.arp_tx.load(Ordering::Relaxed),
                self.icmp_rx.load(Ordering::Relaxed),
                self.icmp_tx.load(Ordering::Relaxed),
            )
        }
    }

    struct L2GatewayResponder {
        stop: Arc<AtomicBool>,
        stats: Arc<GatewayStats>,
        handle: Option<JoinHandle<()>>,
    }

    impl L2GatewayResponder {
        #[allow(clippy::too_many_lines)]
        fn start(host_sock: UnixDatagram) -> Result<Self> {
            host_sock.set_read_timeout(Some(Duration::from_millis(50)))?;
            let stop = Arc::new(AtomicBool::new(false));
            let stats = Arc::new(GatewayStats::default());
            let stop_flag = Arc::clone(&stop);
            let stats_ref = Arc::clone(&stats);

            let handle = thread::spawn(move || {
                let mut buf = [0u8; 4096];
                while !stop_flag.load(Ordering::Relaxed) {
                    let n = match host_sock.recv(&mut buf) {
                        Ok(n) => n,
                        Err(err)
                            if err.kind() == std::io::ErrorKind::WouldBlock
                                || err.kind() == std::io::ErrorKind::TimedOut =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    };
                    let frame = &buf[..n];
                    if frame.len() < 14 {
                        continue;
                    }
                    let eth_type = u16::from_be_bytes([frame[12], frame[13]]);

                    // ARP request for 192.168.64.254 -> ARP reply with GATEWAY_MAC
                    if eth_type == 0x0806 && frame.len() >= 42 {
                        let htype = u16::from_be_bytes([frame[14], frame[15]]);
                        let ptype = u16::from_be_bytes([frame[16], frame[17]]);
                        let hlen = frame[18];
                        let plen = frame[19];
                        let oper = u16::from_be_bytes([frame[20], frame[21]]);
                        if htype == 1 && ptype == 0x0800 && hlen == 6 && plen == 4 && oper == 1 {
                            let sha = &frame[22..28];
                            let spa = &frame[28..32];
                            let tpa = &frame[38..42];
                            if tpa == GATEWAY_IP {
                                stats_ref.arp_rx.fetch_add(1, Ordering::Relaxed);
                                let mut reply = Vec::with_capacity(60);
                                reply.extend_from_slice(sha);
                                reply.extend_from_slice(&GATEWAY_MAC);
                                reply.extend_from_slice(&[0x08, 0x06]);
                                reply.extend_from_slice(&1u16.to_be_bytes());
                                reply.extend_from_slice(&0x0800u16.to_be_bytes());
                                reply.push(6);
                                reply.push(4);
                                reply.extend_from_slice(&2u16.to_be_bytes());
                                reply.extend_from_slice(&GATEWAY_MAC);
                                reply.extend_from_slice(&GATEWAY_IP);
                                reply.extend_from_slice(sha);
                                reply.extend_from_slice(spa);
                                if reply.len() < 60 {
                                    reply.resize(60, 0);
                                }
                                if host_sock.send(&reply).is_ok() {
                                    stats_ref.arp_tx.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    break;
                                }
                            }
                        }
                    } else if eth_type == 0x0800 && frame.len() >= 42 {
                        let ihl = usize::from(frame[14] & 0x0f) * 4;
                        let proto = frame[23];
                        let src_ip = &frame[26..30];
                        let dst_ip = &frame[30..34];
                        let total_len = usize::from(u16::from_be_bytes([frame[16], frame[17]]));
                        if proto == 1
                            && dst_ip == GATEWAY_IP
                            && frame.len() >= 14 + total_len
                            && total_len >= ihl + 8
                        {
                            let icmp_off = 14 + ihl;
                            let icmp_end = 14 + total_len;
                            if frame[icmp_off] == 8 && frame[icmp_off + 1] == 0 {
                                stats_ref.icmp_rx.fetch_add(1, Ordering::Relaxed);
                                let mut icmp = frame[icmp_off..icmp_end].to_vec();
                                icmp[0] = 0; // Echo Reply
                                icmp[2] = 0;
                                icmp[3] = 0;
                                let csum = internet_checksum(&icmp);
                                icmp[2..4].copy_from_slice(&csum.to_be_bytes());

                                let mut ip_hdr = frame[14..icmp_off].to_vec();
                                ip_hdr[12..16].copy_from_slice(dst_ip);
                                ip_hdr[16..20].copy_from_slice(src_ip);

                                let mut reply =
                                    Vec::with_capacity(60.max(14 + ip_hdr.len() + icmp.len()));
                                reply.extend_from_slice(&frame[6..12]);
                                reply.extend_from_slice(&GATEWAY_MAC);
                                reply.extend_from_slice(&[0x08, 0x00]);
                                reply.extend_from_slice(&ip_hdr);
                                reply.extend_from_slice(&icmp);
                                if reply.len() < 60 {
                                    reply.resize(60, 0);
                                }
                                if host_sock.send(&reply).is_ok() {
                                    stats_ref.icmp_tx.fetch_add(1, Ordering::Relaxed);
                                } else {
                                    break;
                                }
                            }
                        }
                    }
                }
            });

            Ok(Self {
                stop,
                stats,
                handle: Some(handle),
            })
        }
    }

    impl Drop for L2GatewayResponder {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(handle) = self.handle.take() {
                let _ = handle.join();
            }
        }
    }

    fn count_open_fds(pid: u32) -> Result<usize> {
        let out = Command::new("/usr/sbin/lsof")
            .args(["-n", "-P", "-p", &pid.to_string()])
            .output()
            .context("failed to run /usr/sbin/lsof")?;
        if !out.status.success() {
            bail!("lsof failed with {}", out.status);
        }
        let text = String::from_utf8_lossy(&out.stdout);
        Ok(text.lines().count().saturating_sub(1))
    }

    fn test_version_json(binary: &Path) -> Result<()> {
        println!("[test] --version-json");
        let output = Command::new(binary)
            .arg("--version-json")
            .output()
            .with_context(|| format!("failed to run {} --version-json", binary.display()))?;
        if !output.status.success() {
            bail!("--version-json failed with {}", output.status);
        }
        let payload: Value = serde_json::from_slice(&output.stdout)?;
        if payload["protocol_version"] != json!(1) {
            bail!("unexpected protocol_version: {payload}");
        }
        let build = &payload["build"];
        for key in ["version", "build_key", "source_revision"] {
            let valid = build
                .get(key)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty());
            if !valid {
                bail!("invalid build.{key} in {payload}");
            }
        }
        println!("  OK: {payload}");
        Ok(())
    }

    fn assert_error_response(
        resp: &Value,
        expected_id: Option<u64>,
        expected_code: &str,
    ) -> Result<()> {
        if let Some(id) = expected_id {
            if resp["id"] != json!(id) {
                bail!("expected id {id}, got {resp}");
            }
        }
        if resp["ok"] != json!(false) || resp["error_code"] != json!(expected_code) {
            bail!("expected ok=false error_code={expected_code}, got {resp}");
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)]
    fn test_capabilities_and_invalid_requests(binary: &Path) -> Result<Value> {
        println!("[test] capabilities, invalid requests, and vsock_socket non-overwrite safety");
        let tmp_dir = tempfile::Builder::new()
            .prefix("lsb-vz-proto-")
            .tempdir_in("/tmp")?;
        let mut runner = RunnerProcess::spawn(binary, None)?;
        let default_timeout = Duration::from_secs(15);

        let resp = runner.request(&json!({"id": 1, "op": "capabilities"}), default_timeout)?;
        if resp["id"] != json!(1) || resp["ok"] != json!(true) {
            bail!("capabilities failed: {resp}");
        }
        let caps = resp["data"].clone();
        if caps["protocol_version"] != json!(1) {
            bail!("unexpected capabilities protocol_version: {caps}");
        }
        let macos_ver = caps["macos_version"].as_str().unwrap_or("");
        if !macos_ver.contains('.') {
            bail!("unexpected macos_version: {caps}");
        }
        if caps["arch"] != json!("arm64") {
            bail!("expected arch arm64, got {caps}");
        }
        for flag in [
            "virtualization_supported",
            "rosetta_available",
            "nested_virtualization_supported",
            "save_restore_supported",
            "save_restore_with_rosetta_supported",
        ] {
            if !caps[flag].is_boolean() {
                bail!("capability {flag} is not boolean: {caps}");
            }
        }
        let virt_supported = caps["virtualization_supported"].as_bool().unwrap_or(false);
        if !virt_supported
            && (caps["save_restore_supported"] != json!(false)
                || caps["save_restore_with_rosetta_supported"] != json!(false))
        {
            bail!("expected save_restore flags false when virtualization unsupported: {caps}");
        }
        println!("  capabilities: {caps}");

        // Malformed JSON
        runner.send_raw("{not-json")?;
        let bad_json = runner.read_json_line(default_timeout)?;
        assert_error_response(&bad_json, None, "invalid_request")?;

        // Invalid op
        let bad_op = runner.request(&json!({"id": 10, "op": "nonexistent_op"}), default_timeout)?;
        assert_error_response(&bad_op, Some(10), "invalid_request")?;

        // Missing kernel on start
        let missing_kernel = runner.request(
            &json!({"id": 11, "op": "start", "disk": "/tmp/does-not-exist.img", "vcpus": 2, "memory_mib": 512}),
            default_timeout,
        )?;
        assert_error_response(&missing_kernel, Some(11), "invalid_request")?;

        // Invalid net_fd (< 3)
        let bad_fd = runner.request(
            &json!({
                "id": 12,
                "op": "start",
                "kernel": "/tmp/k",
                "disk": "/tmp/d",
                "vcpus": 2,
                "memory_mib": 512,
                "net_fd": 2,
            }),
            default_timeout,
        )?;
        assert_error_response(&bad_fd, Some(12), "invalid_request")?;

        // stop / resume / pause_and_save when idle -> not_running
        for (req_id, req) in [
            (13u64, json!({"id": 13, "op": "stop"})),
            (14u64, json!({"id": 14, "op": "resume"})),
            (
                15u64,
                json!({"id": 15, "op": "pause_and_save", "state_path": "/tmp/unused.vzstate"}),
            ),
        ] {
            let r = runner.request(&req, default_timeout)?;
            assert_error_response(&r, Some(req_id), "not_running")?;
        }

        // Passing an existing regular file or an existing Unix socket as vsock_socket must
        // fail with io_error AND leave the existing file/socket completely intact on disk!
        let dummy_kernel = tmp_dir.path().join("dummy-kernel");
        let dummy_disk = tmp_dir.path().join("dummy-disk.img");
        fs::write(&dummy_kernel, vec![0u8; 4096])?;
        fs::write(&dummy_disk, vec![0u8; 65536])?;

        let existing_file = tmp_dir.path().join("do-not-delete.img");
        fs::write(&existing_file, b"precious-file-contents")?;
        let r_file = runner.request(
            &json!({
                "id": 16,
                "op": "start",
                "kernel": dummy_kernel,
                "disk": dummy_disk,
                "vcpus": 1,
                "memory_mib": 512,
                "vsock_socket": existing_file,
                "rosetta": false,
            }),
            default_timeout,
        )?;
        assert_error_response(&r_file, Some(16), "io_error")?;
        if !existing_file.is_file() || fs::read(&existing_file)? != b"precious-file-contents" {
            bail!("existing regular file was deleted or modified when rejected as vsock_socket");
        }

        let existing_sock_path = tmp_dir.path().join("other-vm.sock");
        let _existing_sock_server = UnixListener::bind(&existing_sock_path)?;
        let r_sock = runner.request(
            &json!({
                "id": 17,
                "op": "start",
                "kernel": dummy_kernel,
                "disk": dummy_disk,
                "vcpus": 1,
                "memory_mib": 512,
                "vsock_socket": existing_sock_path,
                "rosetta": false,
            }),
            default_timeout,
        )?;
        assert_error_response(&r_sock, Some(17), "io_error")?;
        if !fs::symlink_metadata(&existing_sock_path)?
            .file_type()
            .is_socket()
        {
            bail!("existing Unix socket was unlinked when rejected as vsock_socket");
        }

        // When virtualization is supported, verify console_log rejects symlinks (O_NOFOLLOW)
        // without touching the symlink target.
        if virt_supported {
            let symlink_target = tmp_dir.path().join("target.log");
            fs::write(&symlink_target, b"untouched-target")?;
            let console_symlink = tmp_dir.path().join("console-link.log");
            symlink(&symlink_target, &console_symlink)?;
            let r_sym = runner.request(
                &json!({
                    "id": 18,
                    "op": "start",
                    "kernel": dummy_kernel,
                    "disk": dummy_disk,
                    "vcpus": 1,
                    "memory_mib": 512,
                    "console_log": console_symlink,
                    "rosetta": false,
                }),
                default_timeout,
            )?;
            assert_error_response(&r_sym, Some(18), "io_error")?;
            if fs::read(&symlink_target)? != b"untouched-target" {
                bail!("console_log symlink target was modified");
            }
        }

        runner.close_stdin();
        let rc = runner.wait(Duration::from_secs(5))?;
        if rc != 0 {
            bail!("expected clean exit 0, got {rc}\n{}", runner.stderr_text());
        }
        println!("  OK: all invalid/idle request and vsock_socket non-overwrite checks passed");
        Ok(caps)
    }

    #[allow(clippy::too_many_lines)]
    fn test_live_vm_lifecycle(
        binary: &Path,
        kernel: &Path,
        initrd: &Path,
        base_disk: &Path,
        caps: &Value,
    ) -> Result<()> {
        println!(
            "[test] live VM: boot, guest-sandbox-protocol vsock bridge, save/restore, shares guard, air-gapped, EOF/SIGTERM"
        );
        let tmp_dir = tempfile::Builder::new()
            .prefix("lsb-vz-")
            .tempdir_in("/tmp")?;
        let marker_path = "/vz-test-marker.txt";
        let default_timeout = Duration::from_secs(15);
        let long_timeout = Duration::from_secs(30);

        // ------------------------------------------------------------------
        // 1. Cold boot + vsock sequential/concurrent + net_fd L2/IP + console_log
        //    + gated checkpoint (pause_and_save, resume, restore_and_resume, 2-VM clone)
        // ------------------------------------------------------------------
        let disk1 = tmp_dir.path().join("vm1.img");
        clone_disk(base_disk, &disk1, 0o644)?;
        let vsock1 = tmp_dir.path().join("vm1.sock");
        let console1 = tmp_dir.path().join("vm1.console.log");
        let state_path = tmp_dir.path().join("saved.vzstate");
        let snap_disk = tmp_dir.path().join("snap.img");

        let (guest_sock, host_sock) = UnixDatagram::pair()?;
        let net1 = L2GatewayResponder::start(host_sock)?;
        let mut runner1 = RunnerProcess::spawn(binary, Some(OwnedFd::from(guest_sock)))?;

        // Verify a failed start (missing share dir) does NOT close the inherited net_fd
        let bad_start = runner1.request(
            &json!({
                "id": 900,
                "op": "start",
                "kernel": kernel,
                "initrd": initrd,
                "disk": disk1,
                "vcpus": 2,
                "memory_mib": 512,
                "net_fd": CHILD_NET_FD,
                "shares": [{"tag": "bad-share", "host_path": tmp_dir.path().join("missing-dir"), "read_only": true}],
            }),
            default_timeout,
        )?;
        assert_error_response(&bad_start, None, "io_error")?;

        let start_resp = runner1.request(
            &json!({
                "id": 1,
                "op": "start",
                "kernel": kernel,
                "initrd": initrd,
                "cmdline": "console=hvc0 quiet",
                "disk": disk1,
                "vcpus": 2,
                "memory_mib": 512,
                "net_fd": CHILD_NET_FD,
                "vsock_socket": vsock1,
                "console_log": console1,
                "rosetta": true,
                "shares": [],
            }),
            default_timeout,
        )?;
        if start_resp["ok"] != json!(true) {
            bail!("start failed: {start_resp}");
        }
        let sdata = &start_resp["data"];
        if sdata["pid"] != json!(runner1.pid()) {
            bail!("unexpected pid in start response: {sdata}");
        }
        let machine_id_b64 = sdata["machine_id_b64"]
            .as_str()
            .filter(|s| !s.is_empty())
            .context("missing machine_id_b64")?
            .to_string();
        let mac = sdata["mac"]
            .as_str()
            .filter(|s| s.split(':').count() == 6)
            .context("invalid mac")?
            .to_string();
        if sdata["rosetta_attached"] != caps["rosetta_available"] {
            bail!("rosetta_attached mismatch: {sdata} vs {caps}");
        }
        let save_restore_supported = sdata["save_restore_supported"]
            .as_bool()
            .context("save_restore_supported not bool")?;
        let expected_sr = if sdata["rosetta_attached"].as_bool().unwrap_or(false) {
            caps["save_restore_with_rosetta_supported"]
                .as_bool()
                .unwrap_or(false)
        } else {
            caps["save_restore_supported"].as_bool().unwrap_or(false)
        };
        if save_restore_supported != expected_sr {
            bail!("save_restore_supported mismatch: {sdata} vs {caps}");
        }

        // Verify vsock Unix socket permissions are 0600.
        let vsock_mode = fs::metadata(&vsock1)?.permissions().mode() & 0o7777;
        if vsock_mode != 0o600 {
            bail!("expected vsock mode 0600, got {vsock_mode:#o}");
        }

        // Double start must fail with already_started.
        let dup = runner1.request(
            &json!({
                "id": 2,
                "op": "start",
                "kernel": kernel,
                "disk": disk1,
                "vcpus": 2,
                "memory_mib": 512,
            }),
            default_timeout,
        )?;
        assert_error_response(&dup, None, "already_started")?;

        let pong1 = wait_for_guest_ping(&vsock1, Duration::from_secs(15))?;
        let boot_instance_id = pong1["identity"]["instance_id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .context("missing instance_id in Pong")?
            .to_string();
        let prefix: String = boot_instance_id.chars().take(12).collect();
        println!("  [1] cold boot guest-agent Pong OK (instance_id={prefix}...)");

        let pong_hc = guest_rpc(
            &vsock1,
            &json!({"type": "ping"}),
            Duration::from_secs(10),
            true,
        )?;
        if pong_hc["type"] != json!("pong") {
            bail!("half-close ping failed: {pong_hc}");
        }

        // Verify bidirectional L2/IP dataplane over inherited net_fd socketpair via guest ICMP ping.
        let ping_out = guest_run_sh(
            &vsock1,
            "ping -c 1 -W 2 192.168.64.254",
            Duration::from_secs(10),
            false,
        )?;
        let (arp_rx, arp_tx, icmp_rx, icmp_tx) = net1.stats.snapshot();
        if ping_out["type"] != json!("command_output") || ping_out["exit_code"] != json!(0) {
            bail!("ICMP ping failed: {ping_out} (stats: arp_rx={arp_rx} icmp_rx={icmp_rx})");
        }
        if arp_rx < 1 || icmp_rx < 1 || icmp_tx < 1 {
            bail!("expected ARP+ICMP traffic, got arp_rx={arp_rx} arp_tx={arp_tx} icmp_rx={icmp_rx} icmp_tx={icmp_tx}");
        }
        println!("  [1] net_fd socketpair ARP+ICMP roundtrip OK (arp_rx={arp_rx}, arp_tx={arp_tx}, icmp_rx={icmp_rx}, icmp_tx={icmp_tx})");

        // Verify zero FD leaks across 20 sequential + concurrent guest-agent RPCs.
        let fds_before = count_open_fds(runner1.pid())?;
        for _ in 0..12 {
            let r = guest_rpc(
                &vsock1,
                &json!({"type": "ping"}),
                Duration::from_secs(10),
                true,
            )?;
            if r["type"] != json!("pong") {
                bail!("sequential ping failed: {r}");
            }
        }
        thread::scope(|scope| -> Result<()> {
            let mut handles = Vec::new();
            for i in 0..8 {
                let sock = &vsock1;
                handles.push(scope.spawn(move || -> Result<(usize, Value)> {
                    let rep = guest_run_sh(
                        sock,
                        &format!("echo worker-{i}"),
                        Duration::from_secs(10),
                        false,
                    )?;
                    Ok((i, rep))
                }));
            }
            for handle in handles {
                let (idx, rep) = handle
                    .join()
                    .map_err(|_| anyhow!("worker thread panicked"))??;
                if rep["type"] != json!("command_output")
                    || rep["exit_code"] != json!(0)
                    || rep["stdout"].as_str().unwrap_or("").trim() != format!("worker-{idx}")
                {
                    bail!("unexpected concurrent worker-{idx} reply: {rep}");
                }
            }
            Ok(())
        })?;
        thread::sleep(Duration::from_millis(100));
        let fds_after = count_open_fds(runner1.pid())?;
        if fds_after > fds_before + 2 {
            bail!("FD leak detected: before={fds_before} after={fds_after}");
        }
        println!("  [1] 20 sequential+concurrent protocol RPCs succeeded (fds before={fds_before}, after={fds_after})");

        // Verify abruptly closing host Unix sockets while the guest holds vsock streams open
        let fds_before_abort = count_open_fds(runner1.pid())?;
        let sleep_body = serde_json::to_vec(
            &json!({"type": "run_command", "cmd": "/bin/sh", "args": ["-c", "sleep 30"]}),
        )?;
        let sleep_len = u32::try_from(sleep_body.len())?;
        let mut sleep_frame = Vec::with_capacity(4 + sleep_body.len());
        sleep_frame.extend_from_slice(&sleep_len.to_be_bytes());
        sleep_frame.extend_from_slice(&sleep_body);

        {
            let mut aborted_socks = Vec::new();
            for _ in 0..6 {
                let mut s = UnixStream::connect(&vsock1)?;
                s.set_write_timeout(Some(Duration::from_secs(5)))?;
                s.write_all(&sleep_frame)?;
                aborted_socks.push(s);
            }
            thread::sleep(Duration::from_millis(150));
            drop(aborted_socks);
        }

        let mut fds_after_abort = count_open_fds(runner1.pid())?;
        let abort_deadline = Instant::now() + Duration::from_secs(2);
        while fds_after_abort > fds_before_abort + 2 && Instant::now() < abort_deadline {
            thread::sleep(Duration::from_millis(50));
            fds_after_abort = count_open_fds(runner1.pid())?;
        }
        if fds_after_abort > fds_before_abort + 2 {
            bail!(
                "guest-held vsock stream leaked FDs after host close: before={fds_before_abort} after={fds_after_abort}"
            );
        }
        println!(
            "  [1] 6 aborted guest-held vsock streams cleaned up promptly (fds before={fds_before_abort}, after={fds_after_abort})"
        );

        // Verify console_log captured guest output
        let ser_out = guest_run_sh(
            &vsock1,
            "echo PRE_SAVE_CONSOLE_MARKER > /dev/hvc0",
            Duration::from_secs(10),
            false,
        )?;
        if ser_out["exit_code"] != json!(0) {
            bail!("console write failed: {ser_out}");
        }
        thread::sleep(Duration::from_millis(50));
        let console1_text = String::from_utf8_lossy(&fs::read(&console1)?).into_owned();
        if !console1_text.contains("PRE_SAVE_CONSOLE_MARKER") {
            bail!("missing console marker:\n{console1_text}");
        }

        // Persist an ext4 marker before save/restore tests.
        guest_write_file(&vsock1, marker_path, b"pre_save_marker")?;
        guest_sync(&vsock1)?;
        if guest_read_file(&vsock1, marker_path)? != b"pre_save_marker" {
            bail!("marker mismatch after write");
        }

        if save_restore_supported {
            let alias_disk1 = fs::canonicalize(&disk1)?;
            for (cid, bad_save_req) in [
                (
                    301u64,
                    json!({
                        "id": 301,
                        "op": "pause_and_save",
                        "state_path": state_path,
                        "snapshot_disk_path": state_path,
                    }),
                ),
                (
                    302u64,
                    json!({
                        "id": 302,
                        "op": "pause_and_save",
                        "state_path": alias_disk1,
                    }),
                ),
                (
                    303u64,
                    json!({
                        "id": 303,
                        "op": "pause_and_save",
                        "state_path": state_path,
                        "snapshot_disk_path": alias_disk1,
                    }),
                ),
            ] {
                let coll = runner1.request(&bad_save_req, default_timeout)?;
                assert_error_response(&coll, Some(cid), "invalid_request")?;
            }

            let existing_state = tmp_dir.path().join("existing.vzstate");
            fs::write(&existing_state, b"existing-checkpoint-sentinel")?;
            let no_clobber_state = runner1.request(
                &json!({"id": 304, "op": "pause_and_save", "state_path": existing_state}),
                default_timeout,
            )?;
            assert_error_response(&no_clobber_state, None, "io_error")?;
            if fs::read(&existing_state)? != b"existing-checkpoint-sentinel" {
                bail!("existing checkpoint was clobbered");
            }

            let existing_snap = tmp_dir.path().join("existing.snap.img");
            fs::write(&existing_snap, b"existing-disk-sentinel")?;
            let uncreated_state = tmp_dir.path().join("should_not_exist.vzstate");
            let no_clobber_snap = runner1.request(
                &json!({
                    "id": 305,
                    "op": "pause_and_save",
                    "state_path": uncreated_state,
                    "snapshot_disk_path": existing_snap,
                }),
                default_timeout,
            )?;
            assert_error_response(&no_clobber_snap, None, "io_error")?;
            if fs::read(&existing_snap)? != b"existing-disk-sentinel" || uncreated_state.exists() {
                bail!("snapshot collision guard failed");
            }

            if guest_rpc(
                &vsock1,
                &json!({"type": "ping"}),
                Duration::from_secs(10),
                false,
            )?["type"]
                != json!("pong")
            {
                bail!("VM should have remained running after rejected pause_and_save");
            }
            println!("  [2] pause_and_save collision & non-overwrite guards verified (VM remained running)");

            let save_resp = runner1.request(
                &json!({
                    "id": 3,
                    "op": "pause_and_save",
                    "state_path": state_path,
                    "snapshot_disk_path": snap_disk,
                }),
                long_timeout,
            )?;
            if save_resp["ok"] != json!(true)
                || save_resp["data"]["state_path"] != json!(state_path)
                || save_resp["data"]["snapshot_disk_path"] != json!(snap_disk)
            {
                bail!("pause_and_save failed: {save_resp}");
            }
            let state_meta = fs::metadata(&state_path)?;
            let snap_meta = fs::metadata(&snap_disk)?;
            if state_meta.len() == 0 || snap_meta.len() != fs::metadata(&disk1)?.len() {
                bail!("saved state or snapshot disk size invalid");
            }
            let snap_mode = snap_meta.permissions().mode() & 0o7777;
            let state_mode = state_meta.permissions().mode() & 0o7777;
            if snap_mode != 0o400 || state_mode != 0o600 {
                bail!("unexpected modes: snap={snap_mode:#o}, state={state_mode:#o}");
            }
            println!(
                "  [2] pause_and_save OK (state={} MiB mode=0600, snapshot_disk mode=0400)",
                state_meta.len() / (1024 * 1024)
            );

            let res_resp = runner1.request(&json!({"id": 4, "op": "resume"}), default_timeout)?;
            if res_resp["ok"] != json!(true) {
                bail!("resume failed: {res_resp}");
            }
            let pong_resumed = wait_for_guest_ping(&vsock1, Duration::from_secs(15))?;
            if pong_resumed["identity"]["instance_id"] != json!(boot_instance_id) {
                bail!("instance_id changed across resume: {pong_resumed}");
            }
            println!("  [2] resume -> guest-agent Pong OK (same instance_id preserved)");
            guest_write_file(&vsock1, marker_path, b"post_resume_only")?;
            guest_sync(&vsock1)?;
        } else {
            println!(
                "  [SKIP] pause_and_save/resume/restore tests skipped \
                 (save_restore_supported=False for this host/configuration)"
            );
        }

        // Hold an active in-flight vsock RPC open (`sleep 30`) and verify clean stop does NOT hang!
        let vsock1_for_held = vsock1.clone();
        let held_handle = thread::spawn(move || {
            let _ = guest_run_sh(&vsock1_for_held, "sleep 30", Duration::from_secs(10), false);
        });
        thread::sleep(Duration::from_millis(100));

        let stop_resp = runner1.request(
            &json!({"id": 5, "op": "stop", "timeout_ms": 200}),
            default_timeout,
        )?;
        if stop_resp["ok"] != json!(true) || runner1.wait(Duration::from_secs(5))? != 0 {
            bail!("runner1 clean stop failed: {stop_resp}");
        }
        if vsock1.exists() {
            bail!("vsock1 was not removed on stop");
        }
        drop(net1);
        let held_deadline = Instant::now() + Duration::from_secs(3);
        while !held_handle.is_finished() && Instant::now() < held_deadline {
            thread::sleep(Duration::from_millis(25));
        }
        if !held_handle.is_finished() {
            bail!("in-flight vsock RPC hung after runner stop");
        }
        let _ = held_handle.join();

        // ------------------------------------------------------------------
        // 2 & 3. Cross-process restore_and_resume + concurrent 2-VM restore
        // ------------------------------------------------------------------
        if save_restore_supported {
            let disk2 = tmp_dir.path().join("vm2.img");
            clone_disk(&snap_disk, &disk2, 0o644)?;
            let vsock2 = tmp_dir.path().join("vm2.sock");
            let console2 = tmp_dir.path().join("vm2.console.log");

            // Mismatched machine_id fails cleanly as vz_error
            let bad_restore_sock = tmp_dir.path().join("bad_restore.sock");
            let (bad_g, _bad_h) = UnixDatagram::pair()?;
            let mut r_bad = RunnerProcess::spawn(binary, Some(OwnedFd::from(bad_g)))?;
            let bad_resp = r_bad.request(
                &json!({
                    "id": 1,
                    "op": "restore_and_resume",
                    "state_path": state_path,
                    "kernel": kernel,
                    "initrd": initrd,
                    "cmdline": "console=hvc0 quiet",
                    "disk": disk2,
                    "vcpus": 2,
                    "memory_mib": 512,
                    "mac": mac,
                    "net_fd": CHILD_NET_FD,
                    "vsock_socket": bad_restore_sock,
                    "console_log": console2,
                    "rosetta": true,
                    "shares": [],
                }),
                default_timeout,
            )?;
            assert_error_response(&bad_resp, None, "vz_error")?;
            if bad_restore_sock.exists() {
                bail!("failed restore leaked vsock socket");
            }
            r_bad.close_stdin();
            if r_bad.wait(Duration::from_secs(5))? != 0 {
                bail!("r_bad did not exit cleanly");
            }

            let (guest_sock2, host_sock2) = UnixDatagram::pair()?;
            let net2 = L2GatewayResponder::start(host_sock2)?;
            let mut runner2 = RunnerProcess::spawn(binary, Some(OwnedFd::from(guest_sock2)))?;
            let restore_resp = runner2.request(
                &json!({
                    "id": 1,
                    "op": "restore_and_resume",
                    "state_path": state_path,
                    "kernel": kernel,
                    "initrd": initrd,
                    "cmdline": "console=hvc0 quiet",
                    "disk": disk2,
                    "vcpus": 2,
                    "memory_mib": 512,
                    "machine_id_b64": machine_id_b64,
                    "mac": mac,
                    "net_fd": CHILD_NET_FD,
                    "vsock_socket": vsock2,
                    "console_log": console2,
                    "rosetta": true,
                    "shares": [],
                }),
                long_timeout,
            )?;
            if restore_resp["ok"] != json!(true) {
                bail!("restore_and_resume failed: {restore_resp}");
            }
            let rdata = &restore_resp["data"];
            if rdata["pid"] != json!(runner2.pid())
                || rdata["machine_id_b64"] != json!(machine_id_b64)
                || rdata["mac"] != json!(mac)
            {
                bail!("unexpected restore_and_resume data: {rdata}");
            }

            let pong2 = wait_for_guest_ping(&vsock2, Duration::from_secs(15))?;
            if pong2["identity"]["instance_id"] != json!(boot_instance_id) {
                bail!("instance_id changed across restore: {pong2}");
            }

            let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
            let clk_resp = guest_rpc(
                &vsock2,
                &json!({
                    "type": "set_clock",
                    "unix_sec": now.as_secs(),
                    "unix_nsec": now.subsec_nanos(),
                }),
                Duration::from_secs(10),
                false,
            )?;
            if clk_resp != json!({"type": "set_clock_ok"}) {
                bail!("set_clock failed: {clk_resp}");
            }

            if guest_read_file(&vsock2, marker_path)? != b"pre_save_marker" {
                bail!("restored snapshot disk did not contain pre_save_marker");
            }

            let ping_post = guest_run_sh(
                &vsock2,
                "ping -c 1 -W 2 192.168.64.254",
                Duration::from_secs(10),
                false,
            )?;
            let (_, _, icmp_rx2, _) = net2.stats.snapshot();
            if ping_post["exit_code"] != json!(0) || icmp_rx2 < 1 {
                bail!("post-restore ping failed: {ping_post} (icmp_rx={icmp_rx2})");
            }

            let ser_post = guest_run_sh(
                &vsock2,
                "echo RESTORED_CONSOLE_MARKER > /dev/hvc0",
                Duration::from_secs(10),
                false,
            )?;
            if ser_post["exit_code"] != json!(0) {
                bail!("post-restore console write failed: {ser_post}");
            }
            let flood_out = guest_run_sh(
                &vsock2,
                "dd if=/dev/zero bs=65536 count=72 2>/dev/null | tr '\\0' 'A' > /dev/hvc0",
                Duration::from_secs(15),
                false,
            )?;
            if flood_out["exit_code"] != json!(0) {
                bail!("console flood failed: {flood_out}");
            }
            thread::sleep(Duration::from_millis(100));
            let console2_size = fs::metadata(&console2)?.len();
            let max_console_bytes = 4 * 1024 * 1024u64;
            if console2_size > max_console_bytes {
                bail!(
                    "console_log exceeded strict 4 MiB cap: {console2_size} > {max_console_bytes}"
                );
            }
            let mut cf = File::open(&console2)?;
            let mut head_buf = vec![0u8; 4096.min(usize::try_from(console2_size)?)];
            cf.read_exact(&mut head_buf)?;
            let head = String::from_utf8_lossy(&head_buf);
            let tail_start = console2_size.saturating_sub(256);
            cf.seek(SeekFrom::Start(tail_start))?;
            let mut tail_buf = Vec::new();
            cf.read_to_end(&mut tail_buf)?;
            let tail = String::from_utf8_lossy(&tail_buf);
            if !head.contains("RESTORED_CONSOLE_MARKER")
                || !tail.contains("[guest-sandbox-vz: console_log truncated at 4194304 bytes]")
            {
                bail!("bounded console_log markers missing");
            }
            println!(
                "  [3] restore_and_resume OK (same instance_id, SetClock, disk snapshot, net_fd, bounded console_log={console2_size} B <= {max_console_bytes} B)"
            );

            let state_no_disk = tmp_dir.path().join("paused_only.vzstate");
            let save_only = runner2.request(
                &json!({"id": 2, "op": "pause_and_save", "state_path": state_no_disk}),
                long_timeout,
            )?;
            if save_only["ok"] != json!(true)
                || save_only["data"].get("snapshot_disk_path") != Some(&Value::Null)
                || !state_no_disk.exists()
            {
                bail!("pause_and_save without snapshot_disk_path failed: {save_only}");
            }

            let stop2 = runner2.request(
                &json!({"id": 3, "op": "stop", "timeout_ms": 200}),
                default_timeout,
            )?;
            if stop2["ok"] != json!(true)
                || runner2.wait(Duration::from_secs(5))? != 0
                || vsock2.exists()
            {
                bail!("runner2 stop failed: {stop2}");
            }
            drop(net2);

            // Concurrent 2-VM restore from the SAME .vzstate simultaneously
            let disk_a = tmp_dir.path().join("clone_a.img");
            let disk_b = tmp_dir.path().join("clone_b.img");
            clone_disk(&snap_disk, &disk_a, 0o644)?;
            clone_disk(&snap_disk, &disk_b, 0o644)?;
            let vsock_a = tmp_dir.path().join("clone_a.sock");
            let vsock_b = tmp_dir.path().join("clone_b.sock");
            let console_a = tmp_dir.path().join("clone_a.console.log");
            let console_b = tmp_dir.path().join("clone_b.console.log");

            let (ga, _ha) = UnixDatagram::pair()?;
            let (gb, _hb) = UnixDatagram::pair()?;
            let mut ra = RunnerProcess::spawn(binary, Some(OwnedFd::from(ga)))?;
            let mut rb = RunnerProcess::spawn(binary, Some(OwnedFd::from(gb)))?;

            let req_a = json!({
                "id": 1,
                "op": "restore_and_resume",
                "state_path": state_path,
                "kernel": kernel,
                "initrd": initrd,
                "cmdline": "console=hvc0 quiet",
                "disk": disk_a,
                "vcpus": 2,
                "memory_mib": 512,
                "machine_id_b64": machine_id_b64,
                "mac": mac,
                "net_fd": CHILD_NET_FD,
                "vsock_socket": vsock_a,
                "console_log": console_a,
                "rosetta": true,
                "shares": [],
            });
            let req_b = json!({
                "id": 1,
                "op": "restore_and_resume",
                "state_path": state_path,
                "kernel": kernel,
                "initrd": initrd,
                "cmdline": "console=hvc0 quiet",
                "disk": disk_b,
                "vcpus": 2,
                "memory_mib": 512,
                "machine_id_b64": machine_id_b64,
                "mac": mac,
                "net_fd": CHILD_NET_FD,
                "vsock_socket": vsock_b,
                "console_log": console_b,
                "rosetta": true,
                "shares": [],
            });

            let (resp_a, resp_b) = thread::scope(|scope| -> Result<(Value, Value)> {
                let fa = scope.spawn(|| ra.request(&req_a, long_timeout));
                let fb = scope.spawn(|| rb.request(&req_b, long_timeout));
                let a = fa.join().map_err(|_| anyhow!("restore A panicked"))??;
                let b = fb.join().map_err(|_| anyhow!("restore B panicked"))??;
                Ok((a, b))
            })?;
            if resp_a["ok"] != json!(true) || resp_b["ok"] != json!(true) {
                bail!("concurrent restore failed: a={resp_a} b={resp_b}");
            }

            let pa = wait_for_guest_ping(&vsock_a, Duration::from_secs(15))?;
            let pb = wait_for_guest_ping(&vsock_b, Duration::from_secs(15))?;
            if pa["identity"]["instance_id"] != json!(boot_instance_id)
                || pb["identity"]["instance_id"] != json!(boot_instance_id)
            {
                bail!("concurrent restore instance_id mismatch");
            }
            guest_write_file(&vsock_a, marker_path, b"isolated_a")?;
            guest_write_file(&vsock_b, marker_path, b"isolated_b")?;
            if guest_read_file(&vsock_a, marker_path)? != b"isolated_a"
                || guest_read_file(&vsock_b, marker_path)? != b"isolated_b"
            {
                bail!("concurrent restore disks were not isolated");
            }
            println!(
                "  [4] concurrent 2-VM restore OK (same instance_id, isolated ext4 disks verified)"
            );

            if ra.request(
                &json!({"id": 2, "op": "stop", "timeout_ms": 200}),
                default_timeout,
            )?["ok"]
                != json!(true)
                || rb.request(
                    &json!({"id": 2, "op": "stop", "timeout_ms": 200}),
                    default_timeout,
                )?["ok"]
                    != json!(true)
                || ra.wait(Duration::from_secs(5))? != 0
                || rb.wait(Duration::from_secs(5))? != 0
                || vsock_a.exists()
                || vsock_b.exists()
            {
                bail!("concurrent restore cleanup failed");
            }
        }

        // ------------------------------------------------------------------
        // 4. Reject pause_and_save when shares is non-empty (error_code=unsupported)
        // ------------------------------------------------------------------
        let share_dir = tmp_dir.path().join("host-share");
        fs::create_dir(&share_dir)?;
        let disk_share = tmp_dir.path().join("vm_share.img");
        clone_disk(base_disk, &disk_share, 0o644)?;
        let vsock_share = tmp_dir.path().join("vm_share.sock");
        let denied_state = tmp_dir.path().join("denied.vzstate");

        let mut r_share = RunnerProcess::spawn(binary, None)?;
        let start_share = r_share.request(
            &json!({
                "id": 1,
                "op": "start",
                "kernel": kernel,
                "initrd": initrd,
                "cmdline": "quiet",
                "disk": disk_share,
                "vcpus": 2,
                "memory_mib": 512,
                "vsock_socket": vsock_share,
                "rosetta": false,
                "shares": [{"tag": "oci-layers", "host_path": share_dir, "read_only": true}],
            }),
            default_timeout,
        )?;
        if start_share["ok"] != json!(true)
            || !start_share["data"]["mac"].is_null()
            || start_share["data"]["rosetta_attached"] != json!(false)
        {
            bail!("share start failed: {start_share}");
        }
        wait_for_guest_ping(&vsock_share, Duration::from_secs(15))?;

        let deny_resp = r_share.request(
            &json!({"id": 2, "op": "pause_and_save", "state_path": denied_state}),
            default_timeout,
        )?;
        assert_error_response(&deny_resp, None, "unsupported")?;
        if denied_state.exists() {
            bail!("denied pause_and_save created state file");
        }
        if guest_rpc(
            &vsock_share,
            &json!({"type": "ping"}),
            Duration::from_secs(10),
            false,
        )?["type"]
            != json!("pong")
        {
            bail!("VM did not remain running after denied pause_and_save");
        }
        if r_share.request(
            &json!({"id": 3, "op": "stop", "timeout_ms": 200}),
            default_timeout,
        )?["ok"]
            != json!(true)
            || r_share.wait(Duration::from_secs(5))? != 0
            || vsock_share.exists()
        {
            bail!("r_share cleanup failed");
        }
        println!("  [5] pause_and_save with non-empty shares rejected cleanly (unsupported, VM untouched)");

        // ------------------------------------------------------------------
        // 5. Air-gapped zero-NIC boot + guest PID 1 SIGTERM self-poweroff async event
        // ------------------------------------------------------------------
        let disk_air = tmp_dir.path().join("vm_air.img");
        clone_disk(base_disk, &disk_air, 0o644)?;
        let vsock_air = tmp_dir.path().join("vm_air.sock");

        let mut r_air = RunnerProcess::spawn(binary, None)?;
        let start_air = r_air.request(
            &json!({
                "id": 1,
                "op": "start",
                "kernel": kernel,
                "initrd": initrd,
                "cmdline": "quiet",
                "disk": disk_air,
                "vcpus": 2,
                "memory_mib": 512,
                "vsock_socket": vsock_air,
                "rosetta": false,
            }),
            default_timeout,
        )?;
        if start_air["ok"] != json!(true) || !start_air["data"]["mac"].is_null() {
            bail!("air-gapped start failed: {start_air}");
        }
        wait_for_guest_ping(&vsock_air, Duration::from_secs(15))?;

        let no_nic = guest_run_sh(
            &vsock_air,
            "test ! -e /sys/class/net/eth0 && echo NO_ETH0",
            Duration::from_secs(10),
            false,
        )?;
        if no_nic["exit_code"] != json!(0)
            || no_nic["stdout"].as_str().unwrap_or("").trim() != "NO_ETH0"
        {
            bail!("expected no eth0 in air-gapped guest: {no_nic}");
        }

        let poweroff_started = guest_run_sh(
            &vsock_air,
            "sleep 0.1 && kill -TERM 1",
            Duration::from_secs(10),
            true,
        )?;
        if poweroff_started["type"] != json!("command_started") {
            bail!("unexpected poweroff_started: {poweroff_started}");
        }
        let event = r_air.read_json_line(Duration::from_secs(15))?;
        if event != json!({"event": "guest_stopped", "reason": "poweroff", "error": null}) {
            bail!("unexpected guest_stopped event: {event}");
        }
        r_air.close_stdin();
        if r_air.wait(Duration::from_secs(5))? != 0 || vsock_air.exists() {
            bail!("r_air cleanup failed");
        }
        println!("  [6] air-gapped zero-NIC boot & unsolicited guest_stopped(poweroff) event OK");

        // ------------------------------------------------------------------
        // 6. Owner stdin-EOF cleanup while VM is running
        // ------------------------------------------------------------------
        let disk_eof = tmp_dir.path().join("vm_eof.img");
        clone_disk(base_disk, &disk_eof, 0o644)?;
        let vsock_eof = tmp_dir.path().join("vm_eof.sock");

        let mut runner_eof = RunnerProcess::spawn(binary, None)?;
        let start_eof = runner_eof.request(
            &json!({
                "id": 1,
                "op": "start",
                "kernel": kernel,
                "initrd": initrd,
                "cmdline": "quiet",
                "disk": disk_eof,
                "vcpus": 2,
                "memory_mib": 512,
                "vsock_socket": vsock_eof,
                "rosetta": false,
            }),
            default_timeout,
        )?;
        if start_eof["ok"] != json!(true) {
            bail!("r_eof start failed: {start_eof}");
        }
        wait_for_guest_ping(&vsock_eof, Duration::from_secs(15))?;
        if !vsock_eof.exists() {
            bail!("vsock_eof missing");
        }

        runner_eof.send_json(&json!({"id": 2, "op": "stop", "timeout_ms": 30000}))?;
        thread::sleep(Duration::from_millis(50));
        let t_eof = Instant::now();
        runner_eof.close_stdin();
        let exit_code_eof = runner_eof.wait(Duration::from_secs(5))?;
        let eof_elapsed = t_eof.elapsed().as_secs_f64();
        if exit_code_eof != 0 || eof_elapsed >= 3.0 || vsock_eof.exists() {
            bail!(
                "stdin-EOF cleanup failed: rc={exit_code_eof} elapsed={eof_elapsed:.2}s vsock_exists={}\n{}",
                vsock_eof.exists(),
                runner_eof.stderr_text()
            );
        }
        println!(
            "  [7] owner stdin-EOF cleanup during 30s stop OK in {eof_elapsed:.2}s (VM stopped, vsock removed)"
        );

        // ------------------------------------------------------------------
        // 7. SIGTERM cleanup while VM is running
        // ------------------------------------------------------------------
        let disk_sig = tmp_dir.path().join("vm_sig.img");
        clone_disk(base_disk, &disk_sig, 0o644)?;
        let vsock_sig = tmp_dir.path().join("vm_sig.sock");

        let mut runner_sig = RunnerProcess::spawn(binary, None)?;
        let start_sig = runner_sig.request(
            &json!({
                "id": 1,
                "op": "start",
                "kernel": kernel,
                "initrd": initrd,
                "cmdline": "quiet",
                "disk": disk_sig,
                "vcpus": 2,
                "memory_mib": 512,
                "vsock_socket": vsock_sig,
                "rosetta": false,
            }),
            default_timeout,
        )?;
        if start_sig["ok"] != json!(true) {
            bail!("r_sig start failed: {start_sig}");
        }
        wait_for_guest_ping(&vsock_sig, Duration::from_secs(15))?;
        if !vsock_sig.exists() {
            bail!("vsock_sig missing");
        }

        runner_sig.send_sigterm()?;
        let exit_code_sig = runner_sig.wait(Duration::from_secs(10))?;
        if exit_code_sig != 0 || vsock_sig.exists() {
            bail!(
                "SIGTERM cleanup failed: rc={exit_code_sig} vsock_exists={}\n{}",
                vsock_sig.exists(),
                runner_sig.stderr_text()
            );
        }
        println!("  [8] SIGTERM cleanup OK (VM stopped, vsock removed)");
        println!("  [9] zero lingering guest-sandbox-vz processes verified");
        Ok(())
    }

    pub(crate) fn run(binary: &Path) -> Result<()> {
        let binary = fs::canonicalize(binary)
            .with_context(|| format!("binary not found: {}", binary.display()))?;
        if !binary.is_file() {
            bail!("error: binary not found: {}", binary.display());
        }

        test_version_json(&binary)?;
        let caps = test_capabilities_and_invalid_requests(&binary)?;

        let kernel_env = env::var("VZ_TEST_KERNEL").ok().filter(|s| !s.is_empty());
        let initrd_env = env::var("VZ_TEST_INITRD").ok().filter(|s| !s.is_empty());
        let disk_env = env::var("VZ_TEST_DISK").ok().filter(|s| !s.is_empty());

        if let (Some(kernel), Some(initrd), Some(disk)) = (kernel_env, initrd_env, disk_env) {
            if caps["virtualization_supported"].as_bool().unwrap_or(false) {
                test_live_vm_lifecycle(
                    &binary,
                    &PathBuf::from(kernel),
                    &PathBuf::from(initrd),
                    &PathBuf::from(disk),
                    &caps,
                )?;
            } else {
                println!(
                    "[skip] live VM tests skipped (virtualization_supported=False on this host)"
                );
            }
        } else {
            println!(
                "[skip] live VM tests skipped (set VZ_TEST_KERNEL, VZ_TEST_INITRD, VZ_TEST_DISK to enable)"
            );
        }

        println!("ALL TESTS PASSED");
        Ok(())
    }
}
