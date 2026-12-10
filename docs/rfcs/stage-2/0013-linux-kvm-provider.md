# RFC 0013: Rootless Linux KVM Virtualization with Firecracker

Status: stage-2
Date: 2026-12-08
Updated: 2026-12-09

## Summary

`local-sandbox` should support hardware-virtualized microVM sandboxes on Linux
(`x86_64` and `arm64`, with Windows 11 WSL2 validated as a follow-on target)
using Firecracker as the KVM virtual machine monitor, without requiring `sudo`,
host `TAP` interfaces, Docker, or unprivileged user namespaces.

RFC 0011 already separated the VM runtime (`vmlinux` and an initramfs carrying
`local-sandbox-guest-agent` as PID 1) from the pure OCI `ext4` root filesystem,
and RFC 0010 and RFC 0012 moved egress policy and Sandbox Credential Binding
(SCB) into the in-process pure-Rust `local-sandbox-net` stack. On Linux, almost
the entire codebase already compiles and passes tests. Bringing real microVMs
to Linux reduces to implementing `ProcessSpawner` for Firecracker, bridging
guest networking and OCI unpacking over Firecracker's `virtio-vsock` Unix
domain socket, making disk cloning sparse- and reflink-aware, and extending our
runtime lockfile and GHCR workflows to Linux targets.

To reconcile Firecracker's `TAP`-only networking with rootless execution on
modern Linux hosts (notably Ubuntu 24.04, where AppArmor restricts unprivileged
user namespaces by default), this proposal attaches no host network device to
Firecracker at all. Instead, PID 1 inside the guest creates a Layer-2 `eth0`
interface (`IFF_TAP | IFF_NO_PI`) and connects over `AF_VSOCK` to a host-bound
Unix listener owned by `local-sandbox-net`, relaying raw Ethernet frames
directly into our existing `smoltcp` stack. The same guest-initiated
`virtio-vsock` mechanism pulls OCI layer tarballs into the air-gapped unpacker
microVM, removing any need for `virtio-fs` or a temporary host staging copy.

## Motivation

Today, `local-sandbox` boots real microVMs only on Apple Silicon macOS. On
Linux, `local-sandbox-core`, `local-sandbox-net`, `local-sandbox-scb`,
`local-sandbox-oci`, `local-sandbox-daemon`, and `local-sandbox-cli` all
compile and pass unit tests, yet the daemon has no virtualization provider
beyond `--in-memory`.

That leaves Linux workstations, CI runners, and WSL2 environments unable to run
local sandboxes with VM isolation, egress policies, or SCB grants. It also
leaves downstream consumers such as `maintainer` without a way to run fast
Linux qualification suites against a real local provider, and it leaves a gap
in our core goal of local parity with production Vercel Sandbox—which runs
Amazon Linux 2023 inside Firecracker microVMs on Linux KVM.

At first glance, plugging Firecracker behind `ProcessSpawner` looks
straightforward. RFC 0011 was designed with Firecracker in mind: direct kernel
boot, an initramfs PID 1, a plain `ext4` root disk, and a host-side userspace
network stack. In practice, moving Firecracker from a managed cloud host onto a
developer's Linux laptop runs into two constraints that shape the whole design.

First, Firecracker only attaches `virtio-net` to Linux `TAP` devices; it does
not support `AF_UNIX` `SOCK_DGRAM` socketpairs (as macOS's
`VZFileHandleNetworkDeviceAttachment` does) or `vhost-user-net`. Creating a
`TAP` device on the host requires `CAP_NET_ADMIN`. The standard rootless
workaround—entering an unprivileged user and network namespace
(`CLONE_NEWUSER | CLONE_NEWNET`), creating a `TAP` device inside it, and
passing the file descriptor out—is blocked by default on Ubuntu 24.04+, where
`kernel.apparmor_restrict_unprivileged_userns = 1` strips capabilities inside
unprivileged user namespaces unless the user installs a system-wide AppArmor
profile or relaxes the sysctl with `sudo`. Requiring root setup or a privileged
host helper would break the zero-install experience we worked hard to achieve
on macOS.

Second, Firecracker does not support `virtio-fs`. On macOS, the air-gapped OCI
unpacker microVM reads downloaded layer tarballs from the host cache over
Apple's built-in `virtio-fs`. Without `virtio-fs`, a Linux Firecracker unpacker
needs another way to receive read-only layer blobs from the host without
introducing external daemons or compromising isolation.

The real design question is whether we have to choose between Firecracker
parity and a zero-root Linux developer experience—or whether `virtio-vsock`,
which Firecracker already exposes as an unprivileged host Unix domain socket,
lets us keep both while making the host implementation simpler than `TAP` or
`vhost-user-net` ever could be.

## Guide-level explanation

From the perspective of a developer or an SDK caller, a Linux sandbox works the
same way as a macOS sandbox. The daemon serves the same `/v2/sandboxes` API,
enforces the same egress policies and SCB grants, boots the same Amazon Linux
2023 `node24` rootfs (or any matching-architecture OCI image), and supports
`persistent: "processes"` across stop and resume. The only host prerequisite is
read/write access to `/dev/kvm`.

```mermaid
flowchart LR
    Daemon["local-sandbox-daemon (Rust)<br/>ManagedSandboxProvider + local-sandbox-net (smoltcp) + local-sandbox-scb"]
    FC["firecracker (1 per VM)<br/>KVM + virtio-blk + virtio-vsock (no host NIC)"]
    VM["Linux 6.18 microVM (x86_64 or arm64)<br/>PID 1 guest-agent + eth0 (IFF_TAP) + pure OCI ext4"]

    Daemon <-->|"HTTP over fc-api.sock"| FC
    Daemon <-->|"host -> guest: vsock.sock CONNECT 1024 (control RPC)"| FC
    Daemon <-->|"guest -> host: vsock.sock_1025 (L2 Ethernet frames)"| FC
    FC <-->|"direct vmlinux + virtio-blk + virtio-vsock"| VM
```

### Rootless networking without a host NIC

On macOS, `local-sandbox-net` owns a `socketpair(AF_UNIX, SOCK_DGRAM)` whose
other end is handed to `Virtualization.framework` to back the guest's
`virtio-net` interface. Every Ethernet frame leaving the guest arrives directly
in `smoltcp`, with no host bridge or kernel routing involved.

On Linux, we preserve that exact boundary by moving the `TAP` device inside the
guest and letting Firecracker's hybrid `virtio-vsock` carry the Ethernet frames
out to `local-sandbox-net`. Firecracker starts the VM with a single disk
(`/dev/vda`), an entropy device, and a `virtio-vsock` device at
`<sandbox_dir>/vsock.sock`—and no network interface at all. Inside the guest,
`local-sandbox-guest-agent` is already PID 1 running as guest root, so it has
full `CAP_NET_ADMIN` inside the VM's own kernel. During boot, PID 1 opens
`/dev/net/tun` with `IFF_TAP | IFF_NO_PI`, names the interface `eth0`,
configures static `192.168.64.2/24` with gateway `192.168.64.254`, and opens a
guest-initiated `AF_VSOCK` stream to host CID `2`, port `1025`.

Firecracker's hybrid vsock design makes that guest-initiated connection fit our
existing daemon startup order without any new coordination hooks. When a guest
calls `connect(VMADDR_CID_HOST, 1025)`, Firecracker automatically connects to a
host Unix listener bound at `<uds_path>_1025`. That means
`SmoltcpNetworkManager` can bind `vsock.sock_1025` up front—before Firecracker
even spawns—and pass its health check immediately, just as it allocates a
socketpair on macOS. Because PID 1 connects port `1025` before opening its
control listener on port `1024`, a sandbox cannot become ready to callers until
`eth0` is already bridged into `smoltcp`.

Nothing inside the sandbox changes: `ip addr`, `curl`, `node`, `git`, and
nested `dockerd` all see a normal Layer-2 `eth0` interface with a MAC address
and default gateway `192.168.64.254`. Nothing on the host needs
`CAP_NET_ADMIN`, `/dev/net/tun`, or a user namespace, so the same mechanism
works across Ubuntu 24.04, Fedora, Debian, Arch, NixOS, and GitHub Actions
runners—and extends naturally to Windows 11 WSL2 (on `x86_64` hosts with nested
virtualization enabled in `.wslconfig` and sandboxes stored on WSL2's Linux
`ext4` filesystem rather than `/mnt/c`).

Running the frame relay inside PID 1 does not weaken isolation. Because
Firecracker attaches no host NIC to the VM, `virtio-vsock` is the only path out
of the guest, and every byte crossing it terminates inside `local-sandbox-net`.
Even if a workload has root inside the sandbox and compromises the guest
kernel, it cannot bypass egress policy or SCB or reach the host network. Nor
can a normal workload accidentally terminate the relay: Linux marks PID 1
unkillable (`SIGNAL_UNKILLABLE`), so `kill -9 1` and the OOM killer leave it
alone, and `O_CLOEXEC` ensures spawned child commands never inherit the TAP or
vsock file descriptors. Guest root could explicitly delete `eth0` with
`ip link del eth0`, but doing so only cuts off the guest's own connectivity,
much like running `ip link set eth0 down` or unloading `virtio_net` on a
hardware NIC.

### Pause, resume, and future `Sandbox.fork()`

Firecracker's snapshot model fits `persistent: "processes"` naturally, matching
the paired checkpoint structure `VzProcessSpawner` already uses on macOS.
Pausing a sandbox writes its serialized device state (`vm.state`), guest RAM
(`vm.mem`), and an immutable clone of `disk.img` into a checkpoint directory
alongside `vm-state.json`, then stops the Firecracker process. Resuming clones
the checkpoint disk back into live `disk.img`, launches a fresh Firecracker
process, and maps `vm.mem` copy-on-write (`MAP_PRIVATE`).

Because `eth0` lives inside the guest kernel and its host uplink is a
guest-initiated `vsock` stream, snapshot recovery is unusually clean. When
Firecracker restores a VM, it injects a `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET`
event into the guest kernel, closing the pre-pause vsock stream without
touching `eth0`. The guest's IP address, routing table, and listening TCP
sockets remain intact while PID 1 automatically reconnects `(CID=2, 1025)` to
the restored host session's freshly bound `vsock.sock_1025`. Because
`local-sandbox-net` uses a fixed gateway MAC (`5a:94:ef:e4:0c:dd`), guest ARP
entries remain valid immediately after resume (while established outbound TCP
connections reset on restore, matching RFC 0011). Control RPCs on port `1024`
are already short-lived per request and recover automatically, and
`ManagedSandboxProvider` handles command re-import, guest clock sync, and
egress CA continuity across restore just as on macOS.

The same `MAP_PRIVATE` memory mapping also prepares Linux for a future
cross-platform `Sandbox.fork()` API. Note that fork latency on `ext4` is still
bounded by disk cloning—copying allocated blocks takes hundreds of milliseconds
to seconds on `ext4`, whereas btrfs and XFS reflinks are sub-millisecond.

### Air-gapped OCI unpacking over `vsock`

When a caller requests an arbitrary OCI image (`Sandbox.create({ image })`),
the host daemon downloads the image manifest and compressed layer tarballs into
its cache and boots a short-lived, zero-NIC Firecracker unpacker VM with an
empty sparse `ext4` file on `/dev/vda` (sized between 30 GiB and 128 GiB by the
shared disk-sizing policy).

Existing `unpacker.rs` performs two passes over each layer (first applying
`.wh.*` whiteouts, then extracting entries) inside a 512 MiB unpacker VM—too
small to buffer multi-gigabyte layers in RAM, while spooling layers onto
`/dev/vda` would permanently bloat the sparse disk. Instead of introducing
`virtiofsd` or a temporary staging block device on the host, the host binds
`<uds_path>_1026` and lets the guest pull each layer on demand over `AF_VSOCK`.
The guest reads `UnpackPlan`, requests each compressed layer twice as needed
for whiteouts and extraction, streams through `flate2`/`zstd` and `tar`, syncs
and unmounts `/dev/vda`, and only then emits `UnpackResult` and powers off. Untrusted tarballs stay isolated inside the
air-gapped VM, no external daemon is needed, and no duplicate staging file is
written to host disk.

### Disk cloning and host diagnostics

Cloning a 30 GiB sparse `ext4` disk on Linux requires care: macOS's `cp -c`
path falls back today to `std::fs::copy`, which materializes all 30 GiB of
zeros on `ext4`. On Linux, `clone_image` will try an instant copy-on-write
reflink (`FICLONE`, supported on btrfs, XFS, and bcachefs) and fall back to a
`SEEK_DATA`/`SEEK_HOLE` sparse copy on `ext4`, copying only the ~300 MiB of
allocated blocks while preserving the 30 GiB sparse layout.

When `/dev/kvm` is missing or not writable by the current user, daemon startup
and a new `local-sandbox doctor` subcommand fail early with concrete
remediation—identifying whether the user simply needs `kvm` group membership or
whether nested virtualization needs to be enabled on the host or in
`.wslconfig`.

## Reference-level explanation

### Firecracker provider (`crates/local-sandbox-linux`)

`LinuxProvider` mirrors `VzProvider` (`crates/local-sandbox-vz/src/lib.rs`),
wrapping `ManagedSandboxProvider` with `FirecrackerSpawner` and
`SmoltcpNetworkManager`. The daemon dispatches on `target_os` (`VzProvider` on
macOS, `LinuxProvider` on Linux) and adds a `--vmm-binary` /
`LOCAL_SANDBOX_VMM_BINARY` override alongside `--kernel` and `--initrd` (while
keeping `--vz-runner` / `LOCAL_SANDBOX_VZ_RUNNER` intact on macOS).

`FirecrackerSpawner` implements the six-method `ProcessSpawner` trait
(`crates/local-sandbox-core/src/runtime/process.rs`) by supervising one
`firecracker --api-sock ./fc-api.sock` child process per VM. Every child runs
with `current_dir(&spec.disk_path)` so relative paths (`./disk.img` matching
`DISK_IMAGE_FILE`, `./fc-api.sock`, and `./vsock.sock`) stay portable across
directories and checkpoints. Because Linux's `PR_SET_PDEATHSIG` fires when the
_spawning OS thread_ exits (which would kill live VMs if invoked from a Tokio
`spawn_blocking` worker thread), `FirecrackerSpawner` owns a single dedicated,
long-lived spawner thread that spawns every Firecracker child with
`prctl(PR_SET_PDEATHSIG, SIGKILL)` plus a post-`prctl` `getppid()` check. That
provides crash-time orphan cleanup matching macOS `local-sandbox-vz`'s
stdin-EOF exit without a wrapper process per VM. Because Firecracker's `jailer`
requires root, host confinement relies on `0700` per-sandbox directories
protecting the Unix sockets together with Firecracker's built-in default
seccomp filter. Serial console output is captured into a bounded 4 MiB
`console.log`.

To respect Linux's 108-byte `sun_path` limit on host-side `UnixStream::bind`
and `connect` calls when `$HOME` or `$TMPDIR` is deep, Firecracker always sees
relative `./vsock.sock` (so `vm.state` never bakes an ephemeral `/tmp` path),
while a shared short-path helper used by both `SmoltcpNetworkManager` (which
binds `vsock.sock_1025` first) and `FirecrackerSpawner` enforces
`MAX_UNIX_SOCKET_PATH_BYTES = 96` on `<sandbox_dir>/vsock.sock_1025` and falls
back to a short `0700` symlink path when needed (mirroring `vz/src/process.rs`).

Before spawning Firecracker, `FirecrackerSpawner::start` unlinks stale
`./fc-api.sock` and `./vsock.sock` (leaving `./vsock.sock_1025` untouched,
since `SmoltcpNetworkManager` has already bound it). On a cold start
(`DiskBootMode::CloneFromBase` or `DiskBootMode::ExistingDisk`), it configures
the VM over `fc-api.sock`:
`PUT /machine-config` (`vcpu_count`, `mem_size_mib`, `smt: false`,
`track_dirty_pages: spec.persist_processes`),
`PUT /boot-source` (kernel, initrd, and architecture-appropriate boot args:
`console=ttyS0 8250.nr_uarts=1 reboot=k panic=1 pci=off` on `x86_64` or
`console=ttyAMA0 panic=1` on `aarch64`, plus `local_sandbox.rosetta=0`,
`local_sandbox.net=vsock:1025`, and `local_sandbox.poweroff=reboot` on
`x86_64`), `PUT /drives/rootfs` (`path_on_host: "./disk.img"`,
`is_root_device: false`, letting initramfs PID 1 mount `/dev/vda` and call
`switch_root`), `PUT /vsock` (`guest_cid: 3`, `uds_path: "./vsock.sock"`), and
`PUT /entropy`, with no `/network-interfaces` call, followed by `PUT /actions`
(`InstanceStart`). Note that Firecracker exposes a legacy serial console rather
than `hvc0` (Kata `6.18.62` stalls if `console=hvc0` is passed without a
virtio-console device), and `local_sandbox.rosetta=0` is explicit because
`cmdline.rs` defaults `rosetta` to `true`.

On restore (`spec.disk_boot_mode == DiskBootMode::RestoreFromState`), `start`
validates `vm-state.json`, clones the immutable checkpoint `disk.img` back into
live `disk.img` (so a failed restore never mutates the saved checkpoint), keeps
a reference to the restored sparse `vm.mem` as the active memory base for any
subsequent pause, and calls `PUT /snapshot/load` with `snapshot_path`,
`mem_backend` (`File`, mapped `MAP_PRIVATE`), `track_dirty_pages: true`, and
`resume_vm: true`.

Pausing (`pause_and_save_and_stop`) issues `PATCH /vm` (`Paused`) and uses
`PUT /snapshot/create` with **`snapshot_type: "Diff"`** rather than `"Full"`.
As Phase 0 demonstrated, Firecracker's `"Full"` snapshot writes all configured
RAM densely (4 GiB in ~54.6 s on a 4 GiB VM whose guest only touched ~205 MiB),
whereas `"Diff"` with `track_dirty_pages: true` writes only KVM-dirtied pages
sparsely (~202 ms and ~205 MiB allocated out of 4 GiB logical). On a first
pause after cold boot, the sparse `"Diff"` file is already a complete
standalone `vm.mem`; on a subsequent pause after restore, `FirecrackerSpawner`
clones the active base `vm.mem` (`FICLONE` or `SEEK_DATA`/`SEEK_HOLE` sparse
copy) and overlays only the `SEEK_DATA` extents of the new `"Diff"` file onto
it so every checkpoint remains self-contained and sparse. It then saves an
immutable `0400` clone of `disk.img` alongside `vm.state` and `vm.mem` inside
`checkpoints/<uuid>/`, writes `vm-state.json` (recording `kernel_sha256`,
`initrd_sha256`, `egress_ca_path`, `egress_ca_sha256`, `cmdline`, `vcpus`,
`memory_mib`, `firecracker_version`, and architecture, matching
`VzProcessSpawner`), atomically publishes the manifest, and terminates the
paused Firecracker process.

For normal `stop`, `ManagedSandboxProvider` already runs
`sync_filesystem_bounded` over `ProtocolAgent` before calling `process.stop`
(`engine.rs:632-641`), so `FirecrackerSpawner::stop` does not invert layering
by calling `ProtocolAgent`. It sends `SIGTERM`, waits within a bounded grace
window, and escalates to `SIGKILL` (optionally issuing `SendCtrlAltDel` on
`x86_64`—noting that Firecracker returns `400` for `SendCtrlAltDel` on
`aarch64`). For guest-initiated poweroff (such as the unpacker VM),
`pid1::power_off()` checks `local_sandbox.poweroff=reboot` and calls
`reboot(LINUX_REBOOT_CMD_RESTART)` on `x86_64` Firecracker (where `reboot=k`
triggers the i8042 reset that exits Firecracker cleanly, whereas
`LINUX_REBOOT_CMD_POWER_OFF` halts vCPUs in a loop without exiting), while
keeping `LINUX_REBOOT_CMD_POWER_OFF` (PSCI `SYSTEM_OFF`) on `aarch64`.

### Guest-side `eth0` and cancel-safe `VsockFrameTap`

When the kernel command line contains `local_sandbox.net=vsock:1025`,
`pid1::bootstrap_before_runtime()` opens `/dev/net/tun` with
`O_CLOEXEC | O_NONBLOCK`, issues `TUNSETIFF` with `ifr_name = "eth0"` and
`IFF_TAP | IFF_NO_PI` (which leaves `IFF_VNET_HDR` / GSO / TSO disabled so
frames remain standard Ethernet packets), lets `netlink::configure_guest_network`
bring up `eth0` with MTU `1500`, `192.168.64.2/24`, and default route
`192.168.64.254` (using the kernel-assigned LAA MAC, which `smoltcp` learns via
ARP without requiring new `IFLA_ADDRESS` netlink code), and returns the live
TAP `OwnedFd` alongside `BootConfig` so the fd stays open for PID 1's lifetime.
All `AF_VSOCK` sockets in `vsock_raw.rs` are updated to use `SOCK_CLOEXEC` and
`accept4(..., SOCK_CLOEXEC)` so spawned user commands never inherit the TAP or
vsock descriptors.

Before opening the port `1024` control listener, PID 1 spawns a dedicated OS
thread running a panic-free `eth0` ↔ `AF_VSOCK` relay isolated from the
control-plane Tokio runtime. That thread connects to `(VMADDR_CID_HOST, 1025)`
and signals readiness once connected; if the stream closes (for example on
`VIRTIO_VSOCK_EVENT_TRANSPORT_RESET` during snapshot restore), it loops and
reconnects to `(VMADDR_CID_HOST, 1025)` without touching `eth0`. Each Ethernet
frame is prefixed with a 2-byte little-endian length (`u16`, bounded to
`14..=1514` bytes). TAP reads use a buffer larger than 1514 bytes (and handle
`EMSGSIZE`) so that if guest root raises `eth0`'s MTU, oversized frames are
dropped cleanly rather than tearing down the vsock stream.

On the host, `NetworkAttachment` in
`crates/local-sandbox-core/src/runtime/network.rs` gains a `VsockFrames`
variant alongside `SocketPair`:

```rust
pub enum NetworkAttachment {
    /// In-process network backend over an inherited `AF_UNIX` `SOCK_DGRAM` socketpair (macOS).
    SocketPair,
    /// In-process network backend listening on a host Unix socket (`<vsock_path>_<port>`)
    /// for guest-initiated Firecracker `AF_VSOCK` L2 Ethernet frames (Linux).
    VsockFrames {
        listener_path: PathBuf,
        port: u32,
    },
    /// Backend-specific network attachment descriptor.
    Custom(String),
}
```

During `SmoltcpNetworkManager::start_with_options`, Linux sessions bind
`<sandbox_dir>/vsock.sock_1025` (`0600`) immediately and start `run_reactor`
with `VsockFrameTap`—matching `ManagedSandboxProvider::boot_runtime`'s existing
`network.start` → `ensure_healthy` → `process.start` sequence with zero new
orchestration hooks.

Because `stack.rs`'s `run_reactor` polls `tap.recv_frame` and `tap.send_frame`
inside `tokio::select!`, cancelling a raw `UnixStream::read_exact` or
`write_all` mid-frame would desynchronize the byte stream. `VsockFrameTap`
therefore runs dedicated async accept/reader/writer tasks decoupled from
`run_reactor` via bounded `tokio::sync::mpsc` frame channels. Because any
process inside the guest can attempt `connect(VMADDR_CID_HOST, 1025)`,
`VsockFrameTap` holds one active stream at a time and immediately closes any
additional connections while a stream is live, accepting a new stream only
after the active stream hits EOF or error. On cold boot, PID 1 connects before
any workload can run; on restore, the restored `SmoltcpNetworkSession` starts
with a fresh listener so PID 1's reconnect after
`VIRTIO_VSOCK_EVENT_TRANSPORT_RESET` is accepted immediately (noting that on
restore port `1024` is already listening in guest RAM while port `1025`
reconnects in parallel, so `VsockFrameTap` tolerates the brief (~1 ms) window
before that first accept completes without marking the session unhealthy). That
makes `recv_frame`,
`try_recv_frame`, `send_frame`, and `try_send_frame` strictly cancel-safe and
drop-on-backpressure, feeding the unchanged `FilteredEndpoint`, `smoltcp`
interface, `EgressProxy`, and `ScbProxy`.

### Control channel multiplexing (`CONNECT 1024\n`)

Firecracker multiplexes host-initiated vsock streams over `./vsock.sock` via a
text line handshake (`CONNECT <port>\n` → `OK <host_port>\n`). `RunningProcess`
(`crates/local-sandbox-core/src/runtime/process.rs`) is extended to expose an
`AgentSocketEndpoint` (path plus `AgentSocketProtocol`), propagated through
`engine.rs` into `SandboxAgent::register_protocol_client` and
`AgentSocketHandle`:

```rust
pub enum AgentSocketProtocol {
    /// Raw framed protocol directly over the Unix domain socket (macOS VZ runner).
    Direct,
    /// Firecracker hybrid vsock mux (`CONNECT <port>\n` -> `OK <port>\n`).
    VsockMux { port: u32 },
}
```

Both `ProtocolAgent` (`agent.rs`) and `AgentPortProxy` (`proxy.rs`, which
currently calls `UnixStream::connect` directly) share a single
`AgentSocketHandle::connect()` helper. In `VsockMux` mode, `connect()` writes
`CONNECT <port>\n`, reads the `OK <host_port>\n` reply byte-by-byte (capped at
64 bytes so no subsequent binary frame or raw TCP bytes are ever over-read into
a dropped buffer), and maps early-boot EOF or reset during the handshake to
`AgentControlFailure::Connect` (`request_accepted: false`) so `wait_until_ready`
retries cleanly while the guest finishes booting. Active `AgentPortProxy`
tunnels close on `pause_and_save_and_stop` and re-dial on demand after resume.

### Zero-`unsafe` Linux disk cloning

`crates/local-sandbox-core` inherits workspace `unsafe_code = "forbid"`. On
Linux, we enable `rustix`'s `"fs"` feature and replace the `std::fs::copy`
fallback in `crates/local-sandbox-core/src/runtime/disk.rs:clone_image` with
zero `unsafe` code: open the destination (`0600`), attempt
`ioctl_ficlone(dst, src)` for an instant CoW clone on btrfs, XFS (`reflink=1`),
and bcachefs, and on `EOPNOTSUPP`, `EXDEV`, or `EINVAL` set the logical length
via `ftruncate` and copy only populated extents via `lseek` (`SEEK_DATA` /
`SEEK_HOLE`) and `copy_file_range` (treating `ENXIO` at a trailing hole as
clean completion). Only `crates/local-sandbox-linux` needs a narrow
`unsafe_code = "allow"` for `CommandExt::pre_exec` + `prctl`. As a small
portability cleanup, `unix_process_definitely_dead` (`process.rs:51`) can also
replace its `/bin/kill` subprocess call with `rustix::process::test_kill_process`
so NixOS hosts work without `/bin/kill`.

### Shared OCI image cache and two-pass `vsock` unpacking

The OCI image cache and unpack orchestration currently inside
`crates/local-sandbox-vz` (`image_cache.rs` and `unpack.rs`) are extracted
behind an `UnpackVmRunner` trait and parameterized by host
`native_architecture` and `supported_architectures` (removing `image_cache.rs`'s
hardcoded `Arm64` native assumption so Linux `x86_64` resolves `linux/amd64`
and `node24` natively).

On Linux, the host binds `<unpack_dir>/vsock.sock_1026` (`0600`) and boots a
zero-NIC Firecracker unpacker VM with `local_sandbox.mode=unpack`,
`local_sandbox.unpack_transport=vsock:1026`, `local_sandbox.rosetta=0`, and
`local_sandbox.poweroff=reboot` (on `x86_64`), with `/dev/vda` attached to the
empty sparse target file sized by `compute_unpack_disk_size_mib`. The guest
opens a short-lived `(VMADDR_CID_HOST, 1026)` connection per RPC: `GetPlan`
returns the JSON `UnpackPlan` (label, `oci_config`, and ordered layer
descriptors with compression codec and exact byte length—whose blobs were
already SHA-256 verified on the host by `OciClient`), and each
`ReadLayer { index }` streams that compressed layer directly from the host
cache—called twice per layer to reuse `unpacker.rs`'s audited two-pass whiteout
and extraction logic with zero guest RAM buffering and zero sparse `/dev/vda`
bloat. Using separate short-lived streams ensures that aborting a layer
mid-stream on corrupt tar or decompression errors can never desynchronize the
final `ReportResult` frame. After all layers extract and
`/etc/local-sandbox/oci-config.json` is written, the guest runs `sync()`,
`umount()`, and `sync()` **before** sending `ReportResult` (`UnpackResult`),
closes the socket, and exits.

### Multi-arch `runtime-lock.json` and GHCR artifacts

`runtime-lock.json` (`schema_version: 1`) currently pins single-architecture
`arm64` artifacts. To support Linux `x86_64` and `arm64` alongside macOS
`arm64`, we bump the lockfile to `schema_version: 2`, keying `kernel` and
`default_image` by guest architecture (`arm64`, `x86_64`) and `runners` by
hypervisor and host target (`darwin-arm64`, `linux-x86_64`, `linux-arm64`):

```json
{
  "schema_version": 2,
  "kernel": {
    "reference": "ghcr.io/vercel-labs/local-sandbox/kernel@sha256:...",
    "build_key": "kata-4.4.0-linux-6.18.62-...",
    "arches": {
      "arm64": {
        "vmlinux_zst": { "file": "vmlinux-arm64.zst", "...": "..." },
        "initrd_gz": { "file": "initrd-arm64.cpio.gz", "...": "..." }
      },
      "x86_64": {
        "vmlinux_zst": { "file": "vmlinux-x86_64.zst", "...": "..." },
        "initrd_gz": { "file": "initrd-x86_64.cpio.gz", "...": "..." }
      }
    }
  },
  "runners": {
    "vz": {
      "reference": "ghcr.io/vercel-labs/local-sandbox/vz-runner@sha256:...",
      "protocol_version": 1,
      "build_key": "...",
      "signing": "developer-id-notarized",
      "binaries": {
        "darwin-arm64": {
          "file": "local-sandbox-vz-darwin-arm64",
          "...": "..."
        }
      }
    },
    "firecracker": {
      "reference": "ghcr.io/vercel-labs/local-sandbox/firecracker@sha256:...",
      "version": "v1.11.0",
      "binaries": {
        "linux-x86_64": { "file": "firecracker-linux-x86_64", "...": "..." },
        "linux-arm64": { "file": "firecracker-linux-arm64", "...": "..." }
      }
    }
  },
  "default_image": {
    "runtime": "node24",
    "reference": "ghcr.io/vercel-labs/local-sandbox/runtime-node24@sha256:...",
    "build_key": "node24-...",
    "arches": {
      "arm64": {
        "disk_zst": { "file": "node24-arm64.ext4.zst", "...": "..." }
      },
      "x86_64": {
        "disk_zst": { "file": "node24-x86_64.ext4.zst", "...": "..." }
      }
    }
  }
}
```

`local-sandbox-oci`'s `find_artifact_descriptor` already matches layers by
`org.opencontainers.image.title`, so a single `kernel@sha256:...` and a single
`runtime-node24@sha256:...` manifest can carry both `arm64` and `x86_64`
layers. `RuntimeComponent` and `local-sandbox runtime pull` add `firecracker`
as the Linux runner component (keeping `vz-runner` on macOS).

Our GHCR publication workflows extend symmetrically while preserving open-source
license compliance and GPLv2 Corresponding Source archives:

- `kernel-ghcr.yml` publishes both `arm64` (uncompressed Linux `Image` with
  `ARMd` header, shared by Apple VZ and Firecracker `aarch64`) and `x86_64`
  (uncompressed ELF `vmlinux`, required by Firecracker `x86_64`) from Kata
  Containers `4.4.0` (`6.18.62`), verifying `CONFIG_VIRTIO_MMIO=y`,
  `CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y` (on `x86_64`),
  `CONFIG_VIRTIO_VSOCKETS=y`, and `CONFIG_TUN=y`, building static
  `local-sandbox-guest-agent` and `mke2fs` for both `musl` targets, and
  including both architecture configs in `kernel-source`.
- `runtime-image-ghcr.yml` builds `node24-x86_64.ext4.zst` alongside
  `node24-arm64.ext4.zst` with SHA-256-pinned official Node `24.23.0` binaries
  and publishes AL2023 SRPM Corresponding Source for both architectures in
  `runtime-node24-source`.
- A new `firecracker-ghcr.yml` workflow downloads official upstream Firecracker
  release tarballs (`x86_64` and `aarch64`), verifies their SHA-256 digests,
  generates `THIRD_PARTY_NOTICES.txt` from the matching release tag's
  `Cargo.lock`, bundles Apache-2.0 `LICENSE`, and publishes
  `ghcr.io/vercel-labs/local-sandbox/firecracker`.
- `daemon-ghcr.yml` adds `local-sandbox-daemon-linux-x86_64` and
  `local-sandbox-daemon-linux-arm64` alongside `darwin-arm64`.

On Linux, guests match the host CPU architecture (`linux/amd64` on `x86_64`,
`linux/arm64` on `arm64`), and OCI pulls return a structured error if an image
does not publish a matching platform manifest.

### Capabilities, diagnostics, and phased rollout

`GET /capabilities` keeps its existing `SandboxCapabilities` contract
(`crates/local-sandbox-core/src/contract.rs` and
`crates/local-sandbox-daemon/src/lib.rs`) without inventing incompatible
top-level fields: `provider.provider` reports `"kvm-firecracker"`,
`provider.architectures` reports `["x86_64"]` or `["arm64"]`, and
`provider.features` includes `snapshots` (disk snapshots) in Phase 1 and adds
`process_persistence` (`SandboxFeature::ProcessPersistence`) once Phase 2
passes qualification. `credentialBroker` remains identical to macOS. Phase 1
also introduces a new `local-sandbox doctor` CLI subcommand checking `/dev/kvm`
availability and permissions, reporting whether the data directory supports
`FICLONE` reflinks (informational on `ext4`), and verifying cached runtime
artifacts.

### Phase 0 spike results (`x86_64` bare-metal KVM)

We validated all four Phase 0 gates on Fedora Linux 44 (`x86_64`, Linux 7.2.11,
`btrfs`) running as an unprivileged user (`uid=99` `nobody`) with Firecracker
`v1.18.0` (3.8 MiB static binary) and Kata Containers `4.4.0` (`vmlinux-6.18.62-211`,
39 MiB uncompressed ELF):

- **Kernel & clean exit:** All required options (`CONFIG_VIRTIO_MMIO=y`,
  `CONFIG_VIRTIO_MMIO_CMDLINE_DEVICES=y`, `CONFIG_VIRTIO_VSOCKETS=y`,
  `CONFIG_TUN=y`, `CONFIG_VIRTIO_BLK=y`, `CONFIG_EXT4_FS=y`,
  `CONFIG_SERIAL_8250_CONSOLE=y`, `CONFIG_BLK_DEV_INITRD=y`,
  `CONFIG_RD_GZIP=y`) are already built into Kata `4.4.0`'s prebuilt kernel.
  Booting over `ttyS0` and exiting via `reboot=k` + `LINUX_REBOOT_CMD_RESTART`
  exited Firecracker cleanly with code `0`.
- **Two-pass `vsock.sock_1026` OCI unpacker:** Booting the unpacker VM,
  formatting a 30 GiB sparse `ext4` image with static `mke2fs`, pulling three
  OCI layers (Alpine minirootfs + two whiteout test layers) twice each
  (`pass_counts = [2, 2, 2]`), syncing/unmounting, reporting `UnpackResult`,
  and exiting took **734–929 ms** end to end (625 MiB allocated out of 30 GiB
  logical). Warm `btrfs` `FICLONE` took **0.62–1.08 ms**, and the
  `SEEK_DATA`/`SEEK_HOLE` sparse copy fallback took **190–201 ms** while
  preserving sparse allocation.
- **Cold boot, PID 1 `eth0`-over-vsock, TLS MITM + SCB, and throughput:** Cold
  boot from `InstanceStart` to PID 1 `switch_root`, `eth0` connected on
  `vsock.sock_1025`, and `CONNECT 1024` `Ping` ready took **154–195 ms**.
  End-to-end HTTPS through `local-sandbox-net` (`smoltcp` + Stage B TLS MITM +
  `ScbProxy`) injected the real SCB secret upstream, and a rogue non-PID-1
  guest `connect(CID=2, 1025)` was closed immediately while `eth0` stayed up.
  Sustained 64 MiB TCP transfer through `eth0` → `vsock.sock_1025` → `smoltcp`
  measured **679–831 Mbps** (even with an extra spike socketpair hop that
  Phase 1's direct `VsockFrameTap` eliminates), with TCP RTT **min 0.12–0.15 ms**,
  **p50 0.18–0.26 ms**, and **p99 0.72–1.29 ms**.
- **4 GiB snapshot, sparse `Diff` discovery, and concurrent restore:** A
  `"Full"` snapshot on a 4 GiB RAM VM materialized a dense 4,096 MiB `vm.mem`
  in **54.6 s**. Switching to `track_dirty_pages: true` + `"Diff"` dropped the
  4 GiB snapshot to **201.7 ms** and **205.1 MiB** allocated on disk (270×
  faster, 20× smaller). Restoring **two concurrent 4 GiB forks** via
  `PUT /snapshot/load` (`MAP_PRIVATE`, separate `current_dir` sandboxes)
  completed and answered `Ping` in **15.8 ms total**, preserving a live
  background PID (`bg_pid=124`), automatically reconnecting `eth0` on
  `vsock.sock_1025`, and independently injecting distinct SCB secrets in each
  fork.

### Implementation status and field findings

Phases 1 and 2 are implemented and merged on `main` (PRs #6–#12), with multi-arch
GHCR artifacts published for `firecracker`, `kernel` (including both `arm64` and
`x86_64` initramfs images), `runtime-node24`, and `daemon` (`darwin-arm64`,
`linux-x86_64`, and `linux-arm64`). Running the live Firecracker KVM
qualification suite on GitHub Actions `ubuntu-24.04` exposed two real-world
behaviors that are now built into the implementation and CI:

- **Firecracker vsock half-close (`PR #12`):** Upstream Firecracker's vsock UDS
  mux (`src/vmm/src/devices/virtio/vsock/csm/connection.rs`) ignores write-only
  `VSOCK_OP_SHUTDOWN` (`VSOCK_FLAGS_SHUTDOWN_SEND`) packets from the guest and
  only drains and closes the host Unix socket once both `RCV` and `SEND` flags
  are set. Using `tokio::io::copy_bidirectional` in `local-sandbox-guest-agent`
  deadlocked port-forwarded `Connection: close` responses (and any
  server-closes-first TCP protocol). Replacing it with `relay_connect_stream`
  (returning once the guest TCP peer finishes writing) and issuing `SHUT_RDWR`
  in `AsyncVsockStream::drop` resolved the deadlock while keeping client
  half-close (`nc -N`) working on macOS VZ.
- **Persistent `kvm` group membership in CI (`PR #11`):** Standard GitHub
  Actions `ubuntu-24.04` runners expose `/dev/kvm` (`crw-rw---- 1 root kvm`).
  An ephemeral `setfacl` entry on `/dev/kvm` sufficed for a single cold boot,
  then failed with `EACCES` on a subsequent `PUT /snapshot/load` restore after
  the first microVM exited. Adding the runner user to the `kvm` group and
  executing under `sg kvm`—matching what `local-sandbox doctor` recommends on
  Linux hosts—kept `/dev/kvm` accessible across consecutive VM lifetimes.

With those fixes in place, the live Firecracker KVM E2E qualification suite
(`crates/local-sandbox-linux/tests/kvm_e2e.rs`) runs on every PR against real
`/dev/kvm` on `ubuntu-24.04` (~26 s end to end), verifying cold boot
(`Firecracker v1.18.0`, Node `v24.23.0`, `eth0 192.168.64.2/24`), port
forwarding over the `CONNECT 1024` mux, `eth0` ↔ `vsock.sock_1025` ↔ `smoltcp`
with Stage B TLS MITM and SCB secret substitution, two consecutive
`persistent: "processes"` pause/resume cycles (`179 MiB` / `2048 MiB` at 8%
allocated on first pause, `194 MiB` / `2048 MiB` at 9% after post-restore RAM
and disk mutation overlaid via `SEEK_DATA` onto `active-base.mem`), two-pass
`vsock.sock_1026` OCI unpacking with `.wh.` whiteouts (`975 ms`), and zero
leaked Firecracker processes.

Phase 3 is now in progress: enabling multi-arch/Linux `local-sandbox` support
in downstream consumers (`maintainer`), while live Windows 11 WSL2 and native
`linux-arm64` KVM hardware validation remain open verification items.
Cross-platform `Sandbox.fork()` (currently `501 unsupported` on macOS as well)
remains a separate cross-platform follow-up.

## Drawbacks

Relaying `eth0` frames through PID 1 (`IFF_TAP` ↔ `AF_VSOCK`) introduces one
extra guest kernel↔userspace copy per packet compared to a hardware-virtualized
`virtio-net` NIC. Phase 0 measured 679–831 Mbps sustained TCP throughput and
~0.18–0.26 ms p50 RTT on `x86_64`, which is well above typical developer
sandbox workloads (`npm`, `git`, builds, LLM APIs), though workloads saturating
multi-gigabit host links will see higher CPU overhead than a native `virtio-net`
device.

Although PID 1 cannot be killed even by guest `root` and the relay runs on a
dedicated panic-free OS thread, a root process inside the sandbox can still
explicitly run `ip link del eth0` and break its own networking until restart.
This does not weaken security—no host NIC exists, so the guest can only
disconnect itself—and is practically similar to bringing down a hardware
`virtio-net` interface.

On `ext4` (the default on Ubuntu 24.04 and WSL2), `FICLONE` is unavailable, so
disk cloning and paired checkpoint saves must copy allocated extents (~200 ms
for ~625 MiB in Phase 0, scaling linearly with populated disk data), and
multi-pause sparse `Diff` snapshots require maintaining an active base `vm.mem`
to overlay newly dirtied extents onto.

Pinning upstream Firecracker static release binaries by SHA-256 matches the
trust model we already accept for Node.js and Kata kernels and avoids standing
up a custom hypervisor build pipeline. Its tradeoff is that if we ever discover
a Firecracker bug requiring an out-of-tree patch, we would need to switch
`firecracker-ghcr.yml` to compile Firecracker from source.

Finally, Linux has no built-in equivalent to macOS Rosetta, so Linux `arm64`
hosts will not run `linux/amd64` OCI images (or vice versa) without optional
`qemu-user-static` support later.

## Rationale and alternatives

The main alternative we seriously considered was **Cloud Hypervisor paired with
an in-process `vhost-user-net` backend** in `local-sandbox-net`. Cloud
Hypervisor is an Apache-2.0 Rust (`rust-vmm`) VMM that supports
`vhost-user-net` over a plain host Unix socket, giving the guest a real
`virtio-net` PCI device with zero guest-agent data-plane involvement while
staying completely rootless on Ubuntu 24.04 and WSL2. We stepped back from it
for two reasons: production Vercel Sandbox runs Firecracker, and implementing a
`vhost-user-net` slave in `local-sandbox-net` (managing `memfd` shared RAM,
`virtio-queue` rings, `vm-memory` bounds checks, and `vhost-user` reconnection
across `vm.snapshot` / `vm.restore`) adds roughly 1,500 lines of subtle VMM
plumbing where Firecracker + PID 1 `eth0`-over-vsock needs a compact
channel-backed `VsockFrameTap` and zero host-side startup-ordering changes.
Cloud Hypervisor remains our documented fallback if Phase 0 surfaces an
unexpected throughput or kernel blocker.

**Firecracker with host `TAP` devices** was rejected because creating a `TAP`
interface requires `CAP_NET_ADMIN`, and the unprivileged user-namespace
workaround is blocked by default on Ubuntu 24.04+. Requiring `sudo` setup or a
privileged helper would compromise the zero-install developer experience.

**QEMU (`-netdev dgram`)** would plug straight into our existing `socketpair`
path, but QEMU is a ~100+ MiB general-purpose emulator with heavy shared
library and GPLv2/LGPL distribution overhead, slower cold boot, and fragile
snapshots compared to Firecracker; relying on distro-installed `qemu` would
recreate the `vfkit` version drift RFC 0011 eliminated.

**A custom in-process `rust-vmm` hypervisor** (such as `locald-vmm`) would
avoid an external binary altogether, but owning a production KVM VMM across
`x86_64` and `arm64` with live VM snapshot/restore is a multi-quarter
hypervisor effort. Firecracker already solves that problem in ~3 MiB.

**Pure-Rust host `ext4` generation** was considered as a way to eliminate the
unpacker microVM, but no mature pure-Rust `mkfs.ext4` writer exists, and
unpacking untrusted OCI tarballs inside an air-gapped microVM with the real
Linux `ext4` driver is both more faithful and safer. Pulling layers over
`vsock` removes the remaining friction (`virtiofsd` and temp staging copies)
while keeping `unpacker.rs`'s two-pass whiteout handling intact.

**Rootless containers (Podman / Bubblewrap)** and **`libkrun`** were ruled out
because containers share the host kernel, hit the same Ubuntu 24.04 userns
restrictions, and cannot run nested `dockerd` or VM snapshots cleanly, while
`libkrun` lacks VM snapshot/restore and is oriented around transparent socket
interception rather than raw-L2 air-gapped egress.

## Prior art

RFC 0011 established the direct-kernel, initramfs PID 1, pure OCI `ext4`, and
`ProcessSpawner` boundaries specifically so a Linux Firecracker provider could
join macOS `VzProvider`. Firecracker itself powers production Vercel Sandbox
and AWS Lambda, proving `MAP_PRIVATE` snapshot/restore and hybrid vsock Unix
socket multiplexing at scale. `gvisor-tap-vsock` (used by Podman Machine)
previously demonstrated relaying raw Ethernet frames over `virtio-vsock` into a
host userspace TCP/IP stack without host `TAP` privileges, and Kata Containers
already provides our pinned Linux `6.18.62` guest kernel while officially
supporting Firecracker on `amd64` and `arm64`.

## Unresolved questions

- **Linux `arm64` KVM hardware validation:** Phases 0–2 validated `x86_64`
  end to end on bare-metal Fedora and GitHub Actions `ubuntu-24.04`, and
  multi-arch `linux-arm64` artifacts compile and publish cleanly, but live
  `arm64` Linux KVM (`ttyAMA0`, PSCI `SYSTEM_OFF`, and Firecracker `aarch64`
  snapshot/restore with Kata `4.4.0` `Image`) still needs real hardware
  verification before declaring `linux-arm64` production-ready.
- **Windows 11 WSL2 live validation:** The provider targets WSL2 (`ext4`
  storage, `nestedVirtualization=true`, `/dev/kvm` diagnostics), but end-to-end
  testing on a real Windows 11 WSL2 host remains to be run.
- **Guest-side SHA-256 verification during `vsock` unpack:** Since `OciClient`
  already verifies blob SHA-256 on the host, should `unpacker.rs` re-verify
  SHA-256 during Pass 1 (adding a `sha2` dependency to
  `local-sandbox-guest-agent`) for defense in depth?
- **Unifying macOS OCI unpacking onto `vsock`:** Now that two-pass `vsock`
  unpacking is running in live KVM CI on Linux, should macOS migrate off
  `virtio-fs` so both platforms share a single unpacker transport?

## Future possibilities

Because `FirecrackerSpawner` sits behind `ProcessSpawner`, a future opt-in host
`TAP` network mode can be added for managed Linux server deployments where
`CAP_NET_ADMIN` is available, without changing the daemon API or guest images.
Optional `qemu-user-static` `binfmt_misc` registration inside the initramfs
could bring Rosetta-style cross-architecture OCI execution to Linux hosts.
Once both macOS and Linux support `ProcessPersistence`, a dedicated
cross-platform `Sandbox.fork()` RFC can build on Firecracker's `MAP_PRIVATE`
(and optionally `Diff` / `userfaultfd`) snapshots while preserving shared
parent checkpoints across forks. Finally, while WSL2 covers Windows 11
developers via this Linux provider, a future native Windows Hypervisor Platform
(WHP) backend can reuse the same `ProcessSpawner`, `SmoltcpNetworkManager`, and
multi-arch `runtime-lock.json` v2 infrastructure.
