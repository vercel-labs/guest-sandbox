#!/usr/bin/env python3
"""Automated protocol and live Virtualization.framework tests for local-sandbox-vz.

Live VM tests speak the repository's length-prefixed JSON `local-sandbox-protocol`
against `local-sandbox-guest-agent` (initrd built with `scripts/build-initrd.sh`),
a direct-boot arm64 Linux kernel (e.g. Kata `vmlinux-arm64`), and a plain ext4
root filesystem image.
"""

import base64
import concurrent.futures
import ctypes
import json
import os
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Optional

LIBSYSTEM = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
LIBSYSTEM.clonefile.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_uint32]
LIBSYSTEM.clonefile.restype = ctypes.c_int

MAX_PROTOCOL_FRAME_BYTES = 16 * 1024 * 1024
GATEWAY_IP = socket.inet_aton("192.168.64.254")
GATEWAY_MAC = b"\x02\x00\x00\x00\x00\xfe"


def clone_disk(src: Path, dst: Path, mode: int = 0o644) -> None:
    if dst.exists():
        dst.unlink()
    rc = LIBSYSTEM.clonefile(str(src).encode(), str(dst).encode(), 0)
    if rc != 0:
        shutil.copyfile(src, dst)
    os.chmod(dst, mode)


class RunnerProcess:
    """Supervises one local-sandbox-vz child process with tracked cleanup."""

    def __init__(self, binary: Path, pass_fds: tuple[int, ...] = ()) -> None:
        self.proc = subprocess.Popen(
            [str(binary)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            pass_fds=pass_fds,
            bufsize=0,
        )
        assert self.proc.stdin is not None
        assert self.proc.stdout is not None
        assert self.proc.stderr is not None
        self._stderr_lines: list[str] = []
        self._stderr_thread = threading.Thread(target=self._drain_stderr, daemon=True)
        self._stderr_thread.start()

    def _drain_stderr(self) -> None:
        assert self.proc.stderr is not None
        for raw in iter(self.proc.stderr.readline, b""):
            self._stderr_lines.append(raw.decode("utf-8", errors="replace").rstrip())

    @property
    def stderr_text(self) -> str:
        return "\n".join(self._stderr_lines)

    def send_raw(self, text: str) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write((text + "\n").encode("utf-8"))
        self.proc.stdin.flush()

    def send_json(self, obj: dict[str, Any]) -> None:
        self.send_raw(json.dumps(obj))

    def read_json_line(self, timeout: float = 15.0) -> dict[str, Any]:
        assert self.proc.stdout is not None
        result: list[Optional[bytes]] = [None]
        err: list[Optional[BaseException]] = [None]

        def _read() -> None:
            try:
                assert self.proc.stdout is not None
                result[0] = self.proc.stdout.readline()
            except BaseException as exc:  # pragma: no cover
                err[0] = exc

        t = threading.Thread(target=_read, daemon=True)
        t.start()
        t.join(timeout)
        if t.is_alive():
            raise TimeoutError(
                f"Timed out after {timeout}s waiting for runner stdout.\nstderr:\n{self.stderr_text}"
            )
        if err[0] is not None:
            raise err[0]
        raw = result[0]
        if not raw:
            raise EOFError(
                f"Runner stdout closed unexpectedly (rc={self.proc.poll()}).\nstderr:\n{self.stderr_text}"
            )
        return json.loads(raw.decode("utf-8"))

    def request(self, obj: dict[str, Any], timeout: float = 15.0) -> dict[str, Any]:
        self.send_json(obj)
        return self.read_json_line(timeout=timeout)

    def close_stdin(self) -> None:
        if self.proc.stdin and not self.proc.stdin.closed:
            self.proc.stdin.close()

    def wait(self, timeout: float = 10.0) -> int:
        return self.proc.wait(timeout=timeout)

    def force_cleanup(self) -> None:
        try:
            self.close_stdin()
        except OSError:
            pass
        if self.proc.poll() is None:
            try:
                self.proc.terminate()
                self.proc.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=5.0)


def _recv_exact(sock: socket.socket, length: int) -> bytes:
    buf = bytearray()
    while len(buf) < length:
        chunk = sock.recv(length - len(buf))
        if not chunk:
            raise EOFError(f"unexpected EOF after {len(buf)}/{length} bytes")
        buf.extend(chunk)
    return bytes(buf)


def guest_rpc(
    socket_path: Path,
    payload: dict[str, Any],
    timeout: float = 10.0,
    half_close: bool = False,
) -> dict[str, Any]:
    """Send one length-prefixed JSON `local-sandbox-protocol` request over vsock_socket."""
    body = json.dumps(payload).encode("utf-8")
    frame = struct.pack(">I", len(body)) + body
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect(str(socket_path))
        s.sendall(frame)
        if half_close:
            s.shutdown(socket.SHUT_WR)
        raw_len = _recv_exact(s, 4)
        (resp_len,) = struct.unpack(">I", raw_len)
        if resp_len == 0 or resp_len > MAX_PROTOCOL_FRAME_BYTES:
            raise ValueError(f"invalid guest-agent frame length: {resp_len}")
        resp_bytes = _recv_exact(s, resp_len)
        return json.loads(resp_bytes.decode("utf-8"))


def wait_for_guest_ping(socket_path: Path, timeout: float = 15.0) -> dict[str, Any]:
    deadline = time.monotonic() + timeout
    last_err: Optional[str] = None
    while time.monotonic() < deadline:
        try:
            resp = guest_rpc(socket_path, {"type": "ping"}, timeout=1.0)
            if resp.get("type") == "pong":
                return resp
            last_err = f"unexpected response: {resp!r}"
        except (OSError, EOFError, ValueError) as exc:
            last_err = str(exc)
        time.sleep(0.025)
    raise AssertionError(f"Timed out waiting for guest-agent Pong on {socket_path}: {last_err}")


def guest_run_sh(socket_path: Path, script: str, timeout: float = 10.0, detached: bool = False) -> dict[str, Any]:
    req: dict[str, Any] = {
        "type": "run_command",
        "cmd": "/bin/sh",
        "args": ["-c", script],
    }
    if detached:
        req["detached"] = True
    return guest_rpc(socket_path, req, timeout=timeout)


def guest_write_file(socket_path: Path, path: str, content: bytes) -> None:
    resp = guest_rpc(
        socket_path,
        {
            "type": "write_files",
            "files": [{"path": path, "content": base64.b64encode(content).decode("ascii")}],
        },
    )
    assert resp == {"type": "write_files_ok"}, resp


def guest_read_file(socket_path: Path, path: str) -> bytes:
    resp = guest_rpc(socket_path, {"type": "read_file", "path": path})
    assert resp.get("type") == "read_file_ok", resp
    return base64.b64decode(resp["content_base64"])


def guest_sync(socket_path: Path) -> None:
    resp = guest_rpc(socket_path, {"type": "sync"})
    assert resp == {"type": "sync_ok"}, resp


def make_dgram_pair() -> tuple[socket.socket, socket.socket]:
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    os.set_inheritable(a.fileno(), True)
    return a, b


def _internet_checksum(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def start_l2_gateway_responder(
    host_sock: socket.socket,
) -> tuple[threading.Event, threading.Thread, dict[str, int]]:
    """Minimal ARP + ICMP Echo responder for 192.168.64.254 over a raw Ethernet socketpair."""
    stop_evt = threading.Event()
    stats = {"arp_rx": 0, "arp_tx": 0, "icmp_rx": 0, "icmp_tx": 0}

    def _loop() -> None:
        host_sock.settimeout(0.05)
        while not stop_evt.is_set():
            try:
                frame = host_sock.recv(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(frame) < 14:
                continue
            eth_type = (frame[12] << 8) | frame[13]

            # ARP request for 192.168.64.254 -> ARP reply with GATEWAY_MAC
            if eth_type == 0x0806 and len(frame) >= 42:
                htype, ptype, hlen, plen, oper = struct.unpack(">HHBBH", frame[14:22])
                if htype == 1 and ptype == 0x0800 and hlen == 6 and plen == 4 and oper == 1:
                    sha = frame[22:28]
                    spa = frame[28:32]
                    tpa = frame[38:42]
                    if tpa == GATEWAY_IP:
                        stats["arp_rx"] += 1
                        reply = (
                            sha
                            + GATEWAY_MAC
                            + b"\x08\x06"
                            + struct.pack(">HHBBH", 1, 0x0800, 6, 4, 2)
                            + GATEWAY_MAC
                            + GATEWAY_IP
                            + sha
                            + spa
                        )
                        if len(reply) < 60:
                            reply += b"\x00" * (60 - len(reply))
                        try:
                            host_sock.send(reply)
                            stats["arp_tx"] += 1
                        except OSError:
                            break

            # IPv4 ICMP Echo Request to 192.168.64.254 -> ICMP Echo Reply
            elif eth_type == 0x0800 and len(frame) >= 42:
                ihl = (frame[14] & 0x0F) * 4
                proto = frame[23]
                src_ip = frame[26:30]
                dst_ip = frame[30:34]
                total_len = (frame[16] << 8) | frame[17]
                if proto == 1 and dst_ip == GATEWAY_IP and len(frame) >= 14 + total_len and total_len >= ihl + 8:
                    icmp_off = 14 + ihl
                    icmp_end = 14 + total_len
                    if frame[icmp_off] == 8 and frame[icmp_off + 1] == 0:
                        stats["icmp_rx"] += 1
                        icmp = bytearray(frame[icmp_off:icmp_end])
                        icmp[0] = 0  # Echo Reply
                        icmp[2] = 0
                        icmp[3] = 0
                        csum = _internet_checksum(bytes(icmp))
                        icmp[2] = (csum >> 8) & 0xFF
                        icmp[3] = csum & 0xFF

                        # Swapping IPv4 src/dst leaves the IPv4 header checksum invariant.
                        ip_hdr = bytearray(frame[14:icmp_off])
                        ip_hdr[12:16] = dst_ip
                        ip_hdr[16:20] = src_ip
                        reply = frame[6:12] + GATEWAY_MAC + b"\x08\x00" + bytes(ip_hdr) + bytes(icmp)
                        if len(reply) < 60:
                            reply += b"\x00" * (60 - len(reply))
                        try:
                            host_sock.send(reply)
                            stats["icmp_tx"] += 1
                        except OSError:
                            break

    t = threading.Thread(target=_loop, daemon=True)
    t.start()
    return stop_evt, t, stats


def count_open_fds(pid: int) -> int:
    out = subprocess.check_output(["/usr/sbin/lsof", "-n", "-P", "-p", str(pid)], text=True)
    return max(0, len(out.splitlines()) - 1)


def test_version_json(binary: Path) -> None:
    print("[test] --version-json")
    out = subprocess.check_output([str(binary), "--version-json"], text=True)
    payload = json.loads(out)
    assert payload["protocol_version"] == 1, payload
    build = payload["build"]
    for key in ("version", "build_key", "source_revision"):
        assert isinstance(build[key], str) and len(build[key]) > 0, payload
    print(f"  OK: {payload}")


def test_capabilities_and_invalid_requests(binary: Path) -> dict[str, Any]:
    print("[test] capabilities, invalid requests, and vsock_socket non-overwrite safety")
    tmp_dir = Path(tempfile.mkdtemp(prefix="lsb-vz-proto-", dir="/tmp"))
    runner = RunnerProcess(binary)
    existing_sock_server: Optional[socket.socket] = None
    try:
        resp = runner.request({"id": 1, "op": "capabilities"})
        assert resp["id"] == 1 and resp["ok"] is True, resp
        caps = resp["data"]
        assert caps["protocol_version"] == 1, caps
        assert isinstance(caps["macos_version"], str) and "." in caps["macos_version"], caps
        assert caps["arch"] == "arm64", caps
        for flag in (
            "virtualization_supported",
            "rosetta_available",
            "nested_virtualization_supported",
            "save_restore_supported",
            "save_restore_with_rosetta_supported",
        ):
            assert isinstance(caps[flag], bool), (flag, caps)
        if not caps["virtualization_supported"]:
            assert caps["save_restore_supported"] is False, caps
            assert caps["save_restore_with_rosetta_supported"] is False, caps
        print(f"  capabilities: {caps}")

        # Malformed JSON
        runner.send_raw("{not-json")
        bad_json = runner.read_json_line()
        assert bad_json["ok"] is False and bad_json["error_code"] == "invalid_request", bad_json

        # Invalid op
        bad_op = runner.request({"id": 10, "op": "nonexistent_op"})
        assert bad_op["id"] == 10 and bad_op["ok"] is False and bad_op["error_code"] == "invalid_request", bad_op

        # Missing kernel on start
        missing_kernel = runner.request(
            {"id": 11, "op": "start", "disk": "/tmp/does-not-exist.img", "vcpus": 2, "memory_mib": 512}
        )
        assert (
            missing_kernel["id"] == 11
            and missing_kernel["ok"] is False
            and missing_kernel["error_code"] == "invalid_request"
        ), missing_kernel

        # Invalid net_fd (< 3)
        bad_fd = runner.request(
            {
                "id": 12,
                "op": "start",
                "kernel": "/tmp/k",
                "disk": "/tmp/d",
                "vcpus": 2,
                "memory_mib": 512,
                "net_fd": 2,
            }
        )
        assert bad_fd["id"] == 12 and bad_fd["ok"] is False and bad_fd["error_code"] == "invalid_request", bad_fd

        # stop / resume / pause_and_save when idle -> not_running
        for req_id, req in (
            (13, {"id": 13, "op": "stop"}),
            (14, {"id": 14, "op": "resume"}),
            (15, {"id": 15, "op": "pause_and_save", "state_path": "/tmp/unused.vzstate"}),
        ):
            r = runner.request(req)
            assert r["id"] == req_id and r["ok"] is False and r["error_code"] == "not_running", r

        # Passing an existing regular file or an existing Unix socket as vsock_socket must
        # fail with io_error AND leave the existing file/socket completely intact on disk!
        dummy_kernel = tmp_dir / "dummy-kernel"
        dummy_disk = tmp_dir / "dummy-disk.img"
        dummy_kernel.write_bytes(b"\x00" * 4096)
        dummy_disk.write_bytes(b"\x00" * 65536)

        existing_file = tmp_dir / "do-not-delete.img"
        existing_file.write_bytes(b"precious-file-contents")
        r_file = runner.request(
            {
                "id": 16,
                "op": "start",
                "kernel": str(dummy_kernel),
                "disk": str(dummy_disk),
                "vcpus": 1,
                "memory_mib": 512,
                "vsock_socket": str(existing_file),
                "rosetta": False,
            }
        )
        assert r_file["id"] == 16 and r_file["ok"] is False and r_file["error_code"] == "io_error", r_file
        assert existing_file.is_file() and existing_file.read_bytes() == b"precious-file-contents", (
            "existing regular file was deleted or modified when rejected as vsock_socket"
        )

        existing_sock_path = tmp_dir / "other-vm.sock"
        existing_sock_server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        existing_sock_server.bind(str(existing_sock_path))
        existing_sock_server.listen(1)
        r_sock = runner.request(
            {
                "id": 17,
                "op": "start",
                "kernel": str(dummy_kernel),
                "disk": str(dummy_disk),
                "vcpus": 1,
                "memory_mib": 512,
                "vsock_socket": str(existing_sock_path),
                "rosetta": False,
            }
        )
        assert r_sock["id"] == 17 and r_sock["ok"] is False and r_sock["error_code"] == "io_error", r_sock
        assert stat.S_ISSOCK(os.lstat(existing_sock_path).st_mode), (
            "existing Unix socket was unlinked when rejected as vsock_socket"
        )

        # When virtualization is supported, verify console_log rejects symlinks (O_NOFOLLOW)
        # without touching the symlink target.
        if caps["virtualization_supported"]:
            symlink_target = tmp_dir / "target.log"
            symlink_target.write_bytes(b"untouched-target")
            console_symlink = tmp_dir / "console-link.log"
            console_symlink.symlink_to(symlink_target)
            r_sym = runner.request(
                {
                    "id": 18,
                    "op": "start",
                    "kernel": str(dummy_kernel),
                    "disk": str(dummy_disk),
                    "vcpus": 1,
                    "memory_mib": 512,
                    "console_log": str(console_symlink),
                    "rosetta": False,
                }
            )
            assert r_sym["id"] == 18 and r_sym["ok"] is False and r_sym["error_code"] == "io_error", r_sym
            assert symlink_target.read_bytes() == b"untouched-target"

        runner.close_stdin()
        rc = runner.wait(timeout=5.0)
        assert rc == 0, f"expected clean exit 0, got {rc}\n{runner.stderr_text}"
        print("  OK: all invalid/idle request and vsock_socket non-overwrite checks passed")
        return caps
    finally:
        if existing_sock_server is not None:
            existing_sock_server.close()
        runner.force_cleanup()
        shutil.rmtree(tmp_dir, ignore_errors=True)


def test_live_vm_lifecycle(
    binary: Path,
    kernel: Path,
    initrd: Path,
    base_disk: Path,
    caps: dict[str, Any],
) -> None:
    print("[test] live VM: boot, local-sandbox-protocol vsock bridge, save/restore, shares guard, air-gapped, EOF/SIGTERM")
    # Use a short temp dir under /tmp so Unix socket paths stay well below 104 bytes.
    tmp_dir = Path(tempfile.mkdtemp(prefix="lsb-vz-", dir="/tmp"))
    runners: list[RunnerProcess] = []
    marker_path = "/vz-test-marker.txt"
    try:
        # ------------------------------------------------------------------
        # 1. Cold boot + vsock sequential/concurrent + net_fd L2/IP + console_log
        #    + gated checkpoint (pause_and_save, resume, restore_and_resume, 2-VM clone)
        # ------------------------------------------------------------------
        disk1 = tmp_dir / "vm1.img"
        clone_disk(base_disk, disk1)
        vsock1 = tmp_dir / "vm1.sock"
        console1 = tmp_dir / "vm1.console.log"
        state_path = tmp_dir / "saved.vzstate"
        snap_disk = tmp_dir / "snap.img"

        guest_sock, host_sock = make_dgram_pair()
        net1_stop, net1_thread, net1_stats = start_l2_gateway_responder(host_sock)
        runner1 = RunnerProcess(binary, pass_fds=(guest_sock.fileno(),))
        runners.append(runner1)
        machine_id_b64 = ""
        mac = ""
        save_restore_supported = False
        boot_instance_id: Optional[str] = None
        try:
            # Verify a failed start (missing share dir) does NOT close the inherited net_fd
            # so a subsequent start with the same net_fd succeeds cleanly.
            bad_start = runner1.request(
                {
                    "id": 900,
                    "op": "start",
                    "kernel": str(kernel),
                    "initrd": str(initrd),
                    "disk": str(disk1),
                    "vcpus": 2,
                    "memory_mib": 512,
                    "net_fd": guest_sock.fileno(),
                    "shares": [{"tag": "bad-share", "host_path": str(tmp_dir / "missing-dir"), "read_only": True}],
                }
            )
            assert bad_start["ok"] is False and bad_start["error_code"] == "io_error", bad_start

            start_resp = runner1.request(
                {
                    "id": 1,
                    "op": "start",
                    "kernel": str(kernel),
                    "initrd": str(initrd),
                    "cmdline": "console=hvc0 quiet",
                    "disk": str(disk1),
                    "vcpus": 2,
                    "memory_mib": 512,
                    "net_fd": guest_sock.fileno(),
                    "vsock_socket": str(vsock1),
                    "console_log": str(console1),
                    "rosetta": True,
                    "shares": [],
                }
            )
            guest_sock.close()
            assert start_resp["ok"] is True, start_resp
            sdata = start_resp["data"]
            assert sdata["pid"] == runner1.proc.pid, sdata
            assert isinstance(sdata["machine_id_b64"], str) and len(sdata["machine_id_b64"]) > 0, sdata
            assert isinstance(sdata["mac"], str) and len(sdata["mac"].split(":")) == 6, sdata
            assert sdata["rosetta_attached"] == caps["rosetta_available"], sdata
            assert isinstance(sdata["save_restore_supported"], bool), sdata
            expected_sr = (
                caps["save_restore_with_rosetta_supported"]
                if sdata["rosetta_attached"]
                else caps["save_restore_supported"]
            )
            assert sdata["save_restore_supported"] == expected_sr, (sdata, caps)

            machine_id_b64 = sdata["machine_id_b64"]
            mac = sdata["mac"]
            save_restore_supported = sdata["save_restore_supported"]

            # Verify vsock Unix socket permissions are 0600.
            vsock_mode = stat.S_IMODE(os.stat(vsock1).st_mode)
            assert vsock_mode == 0o600, f"expected 0600, got {oct(vsock_mode)}"

            # Double start must fail with already_started.
            dup = runner1.request(
                {
                    "id": 2,
                    "op": "start",
                    "kernel": str(kernel),
                    "disk": str(disk1),
                    "vcpus": 2,
                    "memory_mib": 512,
                }
            )
            assert dup["ok"] is False and dup["error_code"] == "already_started", dup

            # Wait for guest-agent Pong and verify protocol v4 identity + half-close framing.
            pong1 = wait_for_guest_ping(vsock1)
            identity = pong1.get("identity") or {}
            boot_instance_id = identity.get("instance_id")
            assert isinstance(boot_instance_id, str) and len(boot_instance_id) > 0, pong1
            print(f"  [1] cold boot guest-agent Pong OK (instance_id={boot_instance_id[:12]}...)")

            pong_hc = guest_rpc(vsock1, {"type": "ping"}, half_close=True)
            assert pong_hc.get("type") == "pong", pong_hc

            # Verify bidirectional L2/IP dataplane over inherited net_fd socketpair via guest ICMP ping.
            ping_out = guest_run_sh(vsock1, "ping -c 1 -W 2 192.168.64.254")
            assert ping_out.get("type") == "command_output" and ping_out.get("exit_code") == 0, (
                ping_out,
                net1_stats,
            )
            assert net1_stats["arp_rx"] >= 1 and net1_stats["icmp_rx"] >= 1 and net1_stats["icmp_tx"] >= 1, net1_stats
            print(f"  [1] net_fd socketpair ARP+ICMP roundtrip OK ({net1_stats})")

            # Verify zero FD leaks across 20 sequential + concurrent guest-agent RPCs.
            fds_before = count_open_fds(runner1.proc.pid)
            for _ in range(12):
                r = guest_rpc(vsock1, {"type": "ping"}, half_close=True)
                assert r.get("type") == "pong", r
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
                futs = [
                    pool.submit(guest_run_sh, vsock1, f"echo worker-{i}")
                    for i in range(8)
                ]
                replies = [f.result() for f in futs]
            assert len(replies) == 8, replies
            for idx, rep in enumerate(replies):
                assert rep.get("type") == "command_output" and rep.get("exit_code") == 0, rep
                assert rep.get("stdout", "").strip() == f"worker-{idx}", rep
            time.sleep(0.1)
            fds_after = count_open_fds(runner1.proc.pid)
            assert fds_after <= fds_before + 2, f"FD leak detected: before={fds_before} after={fds_after}"
            print(
                f"  [1] 20 sequential+concurrent protocol RPCs succeeded (fds before={fds_before}, after={fds_after})"
            )

            # Verify abruptly closing host Unix sockets while the guest holds vsock streams open
            # tears down bridge threads & FDs promptly without leaking.
            fds_before_abort = count_open_fds(runner1.proc.pid)
            aborted_socks: list[socket.socket] = []
            sleep_body = json.dumps({"type": "run_command", "cmd": "/bin/sh", "args": ["-c", "sleep 30"]}).encode(
                "utf-8"
            )
            sleep_frame = struct.pack(">I", len(sleep_body)) + sleep_body
            for _ in range(6):
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.settimeout(5.0)
                s.connect(str(vsock1))
                s.sendall(sleep_frame)
                aborted_socks.append(s)
            time.sleep(0.15)
            for s in aborted_socks:
                s.close()

            fds_after_abort = count_open_fds(runner1.proc.pid)
            abort_deadline = time.monotonic() + 2.0
            while fds_after_abort > fds_before_abort + 2 and time.monotonic() < abort_deadline:
                time.sleep(0.05)
                fds_after_abort = count_open_fds(runner1.proc.pid)
            assert fds_after_abort <= fds_before_abort + 2, (
                f"guest-held vsock stream leaked FDs after host close: before={fds_before_abort} after={fds_after_abort}"
            )
            print(
                f"  [1] 6 aborted guest-held vsock streams cleaned up promptly "
                f"(fds before={fds_before_abort}, after={fds_after_abort})"
            )

            # Verify console_log captured guest output (write an explicit marker to /dev/hvc0).
            ser_out = guest_run_sh(vsock1, "echo PRE_SAVE_CONSOLE_MARKER > /dev/hvc0")
            assert ser_out.get("exit_code") == 0, ser_out
            time.sleep(0.05)
            console1_text = console1.read_text(encoding="utf-8", errors="replace")
            assert "PRE_SAVE_CONSOLE_MARKER" in console1_text, f"missing console marker:\n{console1_text}"

            # Persist an ext4 marker before save/restore tests.
            guest_write_file(vsock1, marker_path, b"pre_save_marker")
            guest_sync(vsock1)
            assert guest_read_file(vsock1, marker_path) == b"pre_save_marker"

            if save_restore_supported:
                # Verify destination collision checks reject invalid_request BEFORE pausing VM.
                alias_disk1 = Path(os.path.realpath(disk1))
                for cid, bad_save_req in (
                    (
                        301,
                        {
                            "id": 301,
                            "op": "pause_and_save",
                            "state_path": str(state_path),
                            "snapshot_disk_path": str(state_path),
                        },
                    ),
                    (
                        302,
                        {
                            "id": 302,
                            "op": "pause_and_save",
                            "state_path": str(alias_disk1),
                        },
                    ),
                    (
                        303,
                        {
                            "id": 303,
                            "op": "pause_and_save",
                            "state_path": str(state_path),
                            "snapshot_disk_path": str(alias_disk1),
                        },
                    ),
                ):
                    coll = runner1.request(bad_save_req)
                    assert coll["id"] == cid and coll["ok"] is False and coll["error_code"] == "invalid_request", coll

                # Verify existing checkpoints are never overwritten (and VM stays running!).
                existing_state = tmp_dir / "existing.vzstate"
                existing_state.write_bytes(b"existing-checkpoint-sentinel")
                no_clobber_state = runner1.request(
                    {
                        "id": 304,
                        "op": "pause_and_save",
                        "state_path": str(existing_state),
                    }
                )
                assert no_clobber_state["ok"] is False and no_clobber_state["error_code"] == "io_error", (
                    no_clobber_state
                )
                assert existing_state.read_bytes() == b"existing-checkpoint-sentinel"

                existing_snap = tmp_dir / "existing.snap.img"
                existing_snap.write_bytes(b"existing-disk-sentinel")
                uncreated_state = tmp_dir / "should_not_exist.vzstate"
                no_clobber_snap = runner1.request(
                    {
                        "id": 305,
                        "op": "pause_and_save",
                        "state_path": str(uncreated_state),
                        "snapshot_disk_path": str(existing_snap),
                    }
                )
                assert no_clobber_snap["ok"] is False and no_clobber_snap["error_code"] == "io_error", no_clobber_snap
                assert existing_snap.read_bytes() == b"existing-disk-sentinel"
                assert not uncreated_state.exists(), "partial state_path must not be published on snapshot collision"

                # Confirm VM was never paused by any of the rejected pause_and_save attempts.
                assert guest_rpc(vsock1, {"type": "ping"}).get("type") == "pong"
                print("  [2] pause_and_save collision & non-overwrite guards verified (VM remained running)")

                # Pause and save with owner-read-only snapshot_disk_path.
                save_resp = runner1.request(
                    {
                        "id": 3,
                        "op": "pause_and_save",
                        "state_path": str(state_path),
                        "snapshot_disk_path": str(snap_disk),
                    },
                    timeout=30.0,
                )
                assert save_resp["ok"] is True, save_resp
                assert save_resp["data"]["state_path"] == str(state_path), save_resp
                assert save_resp["data"]["snapshot_disk_path"] == str(snap_disk), save_resp
                assert state_path.exists() and state_path.stat().st_size > 0
                assert snap_disk.exists() and snap_disk.stat().st_size == disk1.stat().st_size

                snap_mode = stat.S_IMODE(os.stat(snap_disk).st_mode)
                assert snap_mode == 0o400, f"expected snapshot disk mode 0400, got {oct(snap_mode)}"
                state_mode = stat.S_IMODE(os.stat(state_path).st_mode)
                assert state_mode == 0o600, f"expected state file mode 0600, got {oct(state_mode)}"
                print(
                    f"  [2] pause_and_save OK (state={state_path.stat().st_size // (1024 * 1024)} MiB mode=0600, "
                    f"snapshot_disk mode=0400)"
                )

                # Resume original VM and verify vsock still works + mutating disk1 does NOT affect snap_disk.
                res_resp = runner1.request({"id": 4, "op": "resume"})
                assert res_resp["ok"] is True, res_resp
                pong_resumed = wait_for_guest_ping(vsock1)
                assert (pong_resumed.get("identity") or {}).get("instance_id") == boot_instance_id, pong_resumed
                print("  [2] resume -> guest-agent Pong OK (same instance_id preserved)")
                guest_write_file(vsock1, marker_path, b"post_resume_only")
                guest_sync(vsock1)
            else:
                print(
                    "  [SKIP] pause_and_save/resume/restore tests skipped "
                    "(save_restore_supported=False for this host/configuration)"
                )

            # Hold an active in-flight vsock RPC open (`sleep 30`) and verify clean stop does NOT hang!
            held_err: list[Optional[BaseException]] = [None]

            def _held_call() -> None:
                try:
                    guest_run_sh(vsock1, "sleep 30", timeout=10.0)
                except BaseException as exc:
                    held_err[0] = exc

            held_thread = threading.Thread(target=_held_call, daemon=True)
            held_thread.start()
            time.sleep(0.1)

            stop_resp = runner1.request({"id": 5, "op": "stop", "timeout_ms": 200})
            assert stop_resp["ok"] is True, stop_resp
            assert runner1.wait(timeout=5.0) == 0
            assert not vsock1.exists(), "vsock1 was not removed on stop"
            held_thread.join(timeout=3.0)
            assert not held_thread.is_alive(), "in-flight vsock RPC hung after runner stop"
        finally:
            net1_stop.set()
            guest_sock.close()
            host_sock.close()
            net1_thread.join(timeout=1.0)

        # ------------------------------------------------------------------
        # 2 & 3. Cross-process restore_and_resume + concurrent 2-VM restore
        #        (gated on save_restore_supported)
        # ------------------------------------------------------------------
        if save_restore_supported:
            disk2 = tmp_dir / "vm2.img"
            clone_disk(snap_disk, disk2, mode=0o644)
            vsock2 = tmp_dir / "vm2.sock"
            console2 = tmp_dir / "vm2.console.log"

            guest_sock2, host_sock2 = make_dgram_pair()
            net2_stop, net2_thread, net2_stats = start_l2_gateway_responder(host_sock2)
            runner2 = RunnerProcess(binary, pass_fds=(guest_sock2.fileno(),))
            runners.append(runner2)
            try:
                # First test mismatched machine_id (omitted -> fresh random ID) fails cleanly as vz_error
                # and leaves no stale vsock socket or broken runner state.
                bad_restore_sock = tmp_dir / "bad_restore.sock"
                bad_g, bad_h = make_dgram_pair()
                r_bad = RunnerProcess(binary, pass_fds=(bad_g.fileno(),))
                runners.append(r_bad)
                try:
                    bad_resp = r_bad.request(
                        {
                            "id": 1,
                            "op": "restore_and_resume",
                            "state_path": str(state_path),
                            "kernel": str(kernel),
                            "initrd": str(initrd),
                            "cmdline": "console=hvc0 quiet",
                            "disk": str(disk2),
                            "vcpus": 2,
                            "memory_mib": 512,
                            "mac": mac,
                            "net_fd": bad_g.fileno(),
                            "vsock_socket": str(bad_restore_sock),
                            "console_log": str(console2),
                            "rosetta": True,
                            "shares": [],
                        },
                        timeout=15.0,
                    )
                    bad_g.close()
                    assert bad_resp["ok"] is False and bad_resp["error_code"] == "vz_error", bad_resp
                    assert not bad_restore_sock.exists(), "failed restore leaked vsock socket"
                    r_bad.close_stdin()
                    assert r_bad.wait(timeout=5.0) == 0
                finally:
                    bad_g.close()
                    bad_h.close()

                restore_resp = runner2.request(
                    {
                        "id": 1,
                        "op": "restore_and_resume",
                        "state_path": str(state_path),
                        "kernel": str(kernel),
                        "initrd": str(initrd),
                        "cmdline": "console=hvc0 quiet",
                        "disk": str(disk2),
                        "vcpus": 2,
                        "memory_mib": 512,
                        "machine_id_b64": machine_id_b64,
                        "mac": mac,
                        "net_fd": guest_sock2.fileno(),
                        "vsock_socket": str(vsock2),
                        "console_log": str(console2),
                        "rosetta": True,
                        "shares": [],
                    },
                    timeout=30.0,
                )
                guest_sock2.close()
                assert restore_resp["ok"] is True, restore_resp
                rdata = restore_resp["data"]
                assert rdata["pid"] == runner2.proc.pid, rdata
                assert rdata["machine_id_b64"] == machine_id_b64, rdata
                assert rdata["mac"] == mac, rdata

                pong2 = wait_for_guest_ping(vsock2)
                assert (pong2.get("identity") or {}).get("instance_id") == boot_instance_id, pong2

                # Exercise post-restore SetClock RPC.
                now_ns = time.time_ns()
                clk_resp = guest_rpc(
                    vsock2,
                    {
                        "type": "set_clock",
                        "unix_sec": now_ns // 1_000_000_000,
                        "unix_nsec": now_ns % 1_000_000_000,
                    },
                )
                assert clk_resp == {"type": "set_clock_ok"}, clk_resp

                # Verify snapshot disk consistency (must read pre_save_marker, NOT post_resume_only).
                assert guest_read_file(vsock2, marker_path) == b"pre_save_marker"

                # Verify brand-new net_fd socketpair works immediately after restore.
                ping_post = guest_run_sh(vsock2, "ping -c 1 -W 2 192.168.64.254")
                assert ping_post.get("exit_code") == 0 and net2_stats["icmp_rx"] >= 1, (ping_post, net2_stats)

                # Verify brand-new console_log captures post-restore console output and enforces the 4 MiB disk cap
                # without stalling the guest.
                ser_post = guest_run_sh(vsock2, "echo RESTORED_CONSOLE_MARKER > /dev/hvc0")
                assert ser_post.get("exit_code") == 0, ser_post
                flood_out = guest_run_sh(
                    vsock2,
                    "dd if=/dev/zero bs=65536 count=72 2>/dev/null | tr '\\0' 'A' > /dev/hvc0",
                    timeout=15.0,
                )
                assert flood_out.get("exit_code") == 0, flood_out
                time.sleep(0.1)
                console2_size = console2.stat().st_size
                max_console_bytes = 4 * 1024 * 1024
                assert console2_size <= max_console_bytes, (
                    f"console_log exceeded strict 4 MiB cap: {console2_size} bytes > {max_console_bytes}"
                )
                with open(console2, "rb") as cf:
                    head = cf.read(4096).decode("utf-8", errors="replace")
                    cf.seek(max(0, console2_size - 256))
                    tail = cf.read(256).decode("utf-8", errors="replace")
                assert "RESTORED_CONSOLE_MARKER" in head, head
                assert "[local-sandbox-vz: console_log truncated at 4194304 bytes]" in tail, tail
                print(
                    f"  [3] restore_and_resume OK (same instance_id, SetClock, disk snapshot, net_fd, "
                    f"bounded console_log={console2_size} B <= {max_console_bytes} B)"
                )

                # Also test pause_and_save WITHOUT snapshot_disk_path (must emit explicit null)
                # followed by stop directly from the paused state!
                state_no_disk = tmp_dir / "paused_only.vzstate"
                save_only = runner2.request(
                    {"id": 2, "op": "pause_and_save", "state_path": str(state_no_disk)},
                    timeout=30.0,
                )
                assert save_only["ok"] is True, save_only
                assert "snapshot_disk_path" in save_only["data"] and save_only["data"]["snapshot_disk_path"] is None, (
                    save_only
                )
                assert state_no_disk.exists()

                stop2 = runner2.request({"id": 3, "op": "stop", "timeout_ms": 200})
                assert stop2["ok"] is True, stop2
                assert runner2.wait(timeout=5.0) == 0
                assert not vsock2.exists()
            finally:
                net2_stop.set()
                guest_sock2.close()
                host_sock2.close()
                net2_thread.join(timeout=1.0)

            # Concurrent 2-VM restore from the SAME .vzstate simultaneously
            disk_a = tmp_dir / "clone_a.img"
            disk_b = tmp_dir / "clone_b.img"
            clone_disk(snap_disk, disk_a, mode=0o644)
            clone_disk(snap_disk, disk_b, mode=0o644)
            vsock_a = tmp_dir / "clone_a.sock"
            vsock_b = tmp_dir / "clone_b.sock"
            console_a = tmp_dir / "clone_a.console.log"
            console_b = tmp_dir / "clone_b.console.log"

            ga, ha = make_dgram_pair()
            gb, hb = make_dgram_pair()
            ra = RunnerProcess(binary, pass_fds=(ga.fileno(),))
            rb = RunnerProcess(binary, pass_fds=(gb.fileno(),))
            runners.extend([ra, rb])
            try:
                def _do_restore(
                    r: RunnerProcess,
                    g: socket.socket,
                    disk_p: Path,
                    vsock_p: Path,
                    console_p: Path,
                ) -> dict[str, Any]:
                    resp = r.request(
                        {
                            "id": 1,
                            "op": "restore_and_resume",
                            "state_path": str(state_path),
                            "kernel": str(kernel),
                            "initrd": str(initrd),
                            "cmdline": "console=hvc0 quiet",
                            "disk": str(disk_p),
                            "vcpus": 2,
                            "memory_mib": 512,
                            "machine_id_b64": machine_id_b64,
                            "mac": mac,
                            "net_fd": g.fileno(),
                            "vsock_socket": str(vsock_p),
                            "console_log": str(console_p),
                            "rosetta": True,
                            "shares": [],
                        },
                        timeout=30.0,
                    )
                    g.close()
                    return resp

                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    fa = pool.submit(_do_restore, ra, ga, disk_a, vsock_a, console_a)
                    fb = pool.submit(_do_restore, rb, gb, disk_b, vsock_b, console_b)
                    resp_a = fa.result()
                    resp_b = fb.result()

                assert resp_a["ok"] is True, resp_a
                assert resp_b["ok"] is True, resp_b

                pa = wait_for_guest_ping(vsock_a)
                pb = wait_for_guest_ping(vsock_b)
                assert (pa.get("identity") or {}).get("instance_id") == boot_instance_id, pa
                assert (pb.get("identity") or {}).get("instance_id") == boot_instance_id, pb

                guest_write_file(vsock_a, marker_path, b"isolated_a")
                guest_write_file(vsock_b, marker_path, b"isolated_b")
                assert guest_read_file(vsock_a, marker_path) == b"isolated_a"
                assert guest_read_file(vsock_b, marker_path) == b"isolated_b"
                print("  [4] concurrent 2-VM restore OK (same instance_id, isolated ext4 disks verified)")

                assert ra.request({"id": 2, "op": "stop", "timeout_ms": 200})["ok"] is True
                assert rb.request({"id": 2, "op": "stop", "timeout_ms": 200})["ok"] is True
                assert ra.wait(timeout=5.0) == 0
                assert rb.wait(timeout=5.0) == 0
                assert not vsock_a.exists() and not vsock_b.exists()
            finally:
                for s in (ga, ha, gb, hb):
                    s.close()

        # ------------------------------------------------------------------
        # 4. Reject pause_and_save when shares is non-empty (error_code=unsupported)
        # ------------------------------------------------------------------
        share_dir = tmp_dir / "host-share"
        share_dir.mkdir()
        disk_share = tmp_dir / "vm_share.img"
        clone_disk(base_disk, disk_share)
        vsock_share = tmp_dir / "vm_share.sock"
        denied_state = tmp_dir / "denied.vzstate"

        r_share = RunnerProcess(binary)
        runners.append(r_share)
        start_share = r_share.request(
            {
                "id": 1,
                "op": "start",
                "kernel": str(kernel),
                "initrd": str(initrd),
                "cmdline": "quiet",
                "disk": str(disk_share),
                "vcpus": 2,
                "memory_mib": 512,
                "vsock_socket": str(vsock_share),
                "rosetta": False,
                "shares": [{"tag": "oci-layers", "host_path": str(share_dir), "read_only": True}],
            }
        )
        assert start_share["ok"] is True, start_share
        assert start_share["data"]["mac"] is None, start_share
        assert start_share["data"]["rosetta_attached"] is False, start_share
        wait_for_guest_ping(vsock_share)

        deny_resp = r_share.request(
            {"id": 2, "op": "pause_and_save", "state_path": str(denied_state)}
        )
        assert deny_resp["ok"] is False and deny_resp["error_code"] == "unsupported", deny_resp
        assert not denied_state.exists(), "denied pause_and_save must not create state file"
        # VM must remain running (untouched/unpaused).
        assert guest_rpc(vsock_share, {"type": "ping"}).get("type") == "pong"
        assert r_share.request({"id": 3, "op": "stop", "timeout_ms": 200})["ok"] is True
        assert r_share.wait(timeout=5.0) == 0
        assert not vsock_share.exists()
        print("  [5] pause_and_save with non-empty shares rejected cleanly (unsupported, VM untouched)")

        # ------------------------------------------------------------------
        # 5. Air-gapped zero-NIC boot + guest PID 1 SIGTERM self-poweroff async event
        # ------------------------------------------------------------------
        disk_air = tmp_dir / "vm_air.img"
        clone_disk(base_disk, disk_air)
        vsock_air = tmp_dir / "vm_air.sock"

        r_air = RunnerProcess(binary)
        runners.append(r_air)
        start_air = r_air.request(
            {
                "id": 1,
                "op": "start",
                "kernel": str(kernel),
                "initrd": str(initrd),
                "cmdline": "quiet",
                "disk": str(disk_air),
                "vcpus": 2,
                "memory_mib": 512,
                "vsock_socket": str(vsock_air),
                "rosetta": False,
            }
        )
        assert start_air["ok"] is True and start_air["data"]["mac"] is None, start_air
        wait_for_guest_ping(vsock_air)

        no_nic = guest_run_sh(vsock_air, "test ! -e /sys/class/net/eth0 && echo NO_ETH0")
        assert no_nic.get("exit_code") == 0 and no_nic.get("stdout", "").strip() == "NO_ETH0", no_nic

        # Trigger PID 1 SIGTERM -> shutdown_and_power_off() -> reboot(RB_POWER_OFF)
        # and verify unsolicited guest_stopped event.
        poweroff_started = guest_run_sh(vsock_air, "sleep 0.1 && kill -TERM 1", detached=True)
        assert poweroff_started.get("type") == "command_started", poweroff_started
        event = r_air.read_json_line(timeout=15.0)
        assert event == {"event": "guest_stopped", "reason": "poweroff", "error": None}, event
        r_air.close_stdin()
        assert r_air.wait(timeout=5.0) == 0
        assert not vsock_air.exists(), "vsock_air was not removed on guest poweroff"
        print("  [6] air-gapped zero-NIC boot & unsolicited guest_stopped(poweroff) event OK")

        # ------------------------------------------------------------------
        # 6. Owner stdin-EOF cleanup while VM is running
        # ------------------------------------------------------------------
        disk_eof = tmp_dir / "vm_eof.img"
        clone_disk(base_disk, disk_eof)
        vsock_eof = tmp_dir / "vm_eof.sock"

        r_eof = RunnerProcess(binary)
        runners.append(r_eof)
        start_eof = r_eof.request(
            {
                "id": 1,
                "op": "start",
                "kernel": str(kernel),
                "initrd": str(initrd),
                "cmdline": "quiet",
                "disk": str(disk_eof),
                "vcpus": 2,
                "memory_mib": 512,
                "vsock_socket": str(vsock_eof),
                "rosetta": False,
            }
        )
        assert start_eof["ok"] is True, start_eof
        wait_for_guest_ping(vsock_eof)
        assert vsock_eof.exists()

        # Send a long-timeout stop (30s) and immediately drop stdin (simulating daemon crash
        # during an in-flight blocking VM command); runner must exit promptly without waiting 30s.
        r_eof.send_json({"id": 2, "op": "stop", "timeout_ms": 30000})
        time.sleep(0.05)
        t_eof = time.monotonic()
        r_eof.close_stdin()
        rc_eof = r_eof.wait(timeout=5.0)
        eof_elapsed = time.monotonic() - t_eof
        assert rc_eof == 0, f"expected clean exit 0 on stdin EOF, got {rc_eof}\n{r_eof.stderr_text}"
        assert eof_elapsed < 3.0, f"stdin EOF waited on blocking stop ({eof_elapsed:.2f}s)"
        assert not vsock_eof.exists(), "vsock_eof leaked after stdin EOF"
        print(f"  [7] owner stdin-EOF cleanup during 30s stop OK in {eof_elapsed:.2f}s (VM stopped, vsock removed)")

        # ------------------------------------------------------------------
        # 7. SIGTERM cleanup while VM is running
        # ------------------------------------------------------------------
        disk_sig = tmp_dir / "vm_sig.img"
        clone_disk(base_disk, disk_sig)
        vsock_sig = tmp_dir / "vm_sig.sock"

        r_sig = RunnerProcess(binary)
        runners.append(r_sig)
        start_sig = r_sig.request(
            {
                "id": 1,
                "op": "start",
                "kernel": str(kernel),
                "initrd": str(initrd),
                "cmdline": "quiet",
                "disk": str(disk_sig),
                "vcpus": 2,
                "memory_mib": 512,
                "vsock_socket": str(vsock_sig),
                "rosetta": False,
            }
        )
        assert start_sig["ok"] is True, start_sig
        wait_for_guest_ping(vsock_sig)
        assert vsock_sig.exists()

        r_sig.proc.send_signal(signal.SIGTERM)
        rc_sig = r_sig.wait(timeout=10.0)
        assert rc_sig == 0, f"expected clean exit 0 on SIGTERM, got {rc_sig}\n{r_sig.stderr_text}"
        assert not vsock_sig.exists(), "vsock_sig leaked after SIGTERM"
        print("  [8] SIGTERM cleanup OK (VM stopped, vsock removed)")

        # Verify every spawned runner process has exited.
        alive = [r.proc.pid for r in runners if r.proc.poll() is None]
        assert not alive, f"lingering runner processes: {alive}"
        print("  [9] zero lingering local-sandbox-vz processes verified")
    finally:
        for r in runners:
            r.force_cleanup()
        shutil.rmtree(tmp_dir, ignore_errors=True)


def main() -> int:
    if len(sys.argv) != 2:
        print(f"Usage: {sys.argv[0]} <path-to-local-sandbox-vz>", file=sys.stderr)
        return 2

    binary = Path(sys.argv[1]).resolve()
    if not binary.is_file():
        print(f"error: binary not found: {binary}", file=sys.stderr)
        return 2

    test_version_json(binary)
    caps = test_capabilities_and_invalid_requests(binary)

    kernel_env = os.environ.get("VZ_TEST_KERNEL")
    initrd_env = os.environ.get("VZ_TEST_INITRD")
    disk_env = os.environ.get("VZ_TEST_DISK")

    if kernel_env and initrd_env and disk_env:
        if not caps["virtualization_supported"]:
            print("[skip] live VM tests skipped (virtualization_supported=False on this host)")
        else:
            test_live_vm_lifecycle(
                binary=binary,
                kernel=Path(kernel_env),
                initrd=Path(initrd_env),
                base_disk=Path(disk_env),
                caps=caps,
            )
    else:
        print("[skip] live VM tests skipped (set VZ_TEST_KERNEL, VZ_TEST_INITRD, VZ_TEST_DISK to enable)")

    print("ALL TESTS PASSED")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
