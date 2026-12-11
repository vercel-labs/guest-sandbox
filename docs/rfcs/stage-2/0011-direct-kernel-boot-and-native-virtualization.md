# RFC 0011: Direct Kernel Boot, Pure OCI Rootfs, and Native `Virtualization.framework`

Status: stage-2
Date: 2026-12-05
Updated: 2026-12-08

## Summary

`guest-sandbox` should stop booting sandboxes as full UEFI Linux servers and
stop delegating macOS virtualization to `vfkit`.

Under this proposal, every sandbox boots directly into a pinned Linux kernel
(`VZLinuxBootLoader`) with a tiny initramfs carrying `guest-sandbox-guest-agent`
as PID 1, mounts a pure OCI ext4 root filesystem, and runs inside a small
first-party Swift runner (`tools/guest-sandbox-vz`) built directly on Apple's
`Virtualization.framework`. Networking runs through `guest-sandbox-net` (RFC 0010), attached over an
inherited `socketpair(AF_UNIX, SOCK_DGRAM)` with a static guest IP, retiring
both `NativeNat` and guest DHCP. Arbitrary OCI images (`Sandbox.create({ image })`)
materialize into cached ext4 disks inside an air-gapped microVM, removing
Docker Desktop and Homebrew prerequisites from developer machines.

Separating the VM runtime (`kernel` and `initrd`) from the user environment
(pure OCI `ext4`) eliminates roughly 2,500 lines of privileged disk assembly,
cuts cold boot from multiple seconds to ~250–350 ms, aligns macOS with a future
Linux Firecracker backend, brings local guests closer to how production
microVMs actually boot, and builds `Virtualization.framework` VM state
save/restore into the runner protocol from day one for `persistent: "processes"`
and `Sandbox.fork()`.

## Motivation

When `guest-sandbox` first stood up macOS virtualization on `vfkit`, it took the
most familiar route for booting Linux in a VM: assemble a 30 GiB sparse raw disk
with a GPT partition table, a 512 MiB FAT32 EFI System Partition, GRUB2, a
distro kernel and initramfs, full `systemd` (`systemd-networkd` and
`systemd-resolved`), DHCP, and `guest-sandbox-guest-agent` baked into the root
filesystem—all constructed inside a privileged `amazonlinux:2023` Docker
container.

That choice looked contained at first, yet it ended up generating most of the
accidental complexity in the repository. `crates/guest-sandbox-vfkit` itself is
only ~1,500 lines wrapping five virtio devices, whereas the disk builder in
`crates/guest-sandbox-cli/src/vfkit_image.rs` grew past 2,500 lines. Every VM
has to pair its cloned disk with a mutable `efi-vars` store and guard against
mismatched reinitialization. Cold boot spends seconds stepping through UEFI,
GRUB2, `systemd`, and DHCP before `guest-sandbox-guest-agent` ever accepts a
vsock connection. Upgrading the guest agent forces a full base-image rebuild.
None of that UEFI and GRUB2 machinery carries over to Linux Firecracker, which
boots a Linux kernel directly. And supporting arbitrary OCI images
(`Sandbox.create({ image })`) under that model would mean running privileged
Docker disk repacking on every user's laptop.

Meanwhile, `vfkit` itself has become an awkward indirection over what we
actually use from `Virtualization.framework`. Downstream callers have to check
for `brew install vfkit` and cope with Homebrew version drift. Because `vfkit`
exposes vsock and virtio-net only through filesystem socket paths, the daemon
carries `/tmp/lsb-*` socket-length workarounds and cleanup code. More
consequentially, `vfkit` does not expose `VZVirtualMachine`'s native
`saveMachineStateTo` and `restoreMachineStateFrom` APIs, blocking local support
for `persistent: "processes"` and `Sandbox.fork()`.

Before proposing a replacement, we checked the two assumptions keeping the old
stack in place. First, typical sandbox workloads do not rely on `systemd`
running as PID 1—cloud microVM sandboxes boot a Linux kernel directly with a
minimal custom init, and even nested `dockerd` runs without `systemd` provided
cgroup v2 subtree delegation is configured. Second, a live spike on macOS 26.7.3 (arm64)
verified that Apple's `Virtualization.framework` supports our entire device
set—`VZLinuxBootLoader`, vsock, `VZFileHandleNetworkDeviceAttachment`, Rosetta
(`VZLinuxRosettaDirectoryShare` with `.abstractSocket` caching), and
`VZSingleDirectoryShare`—alongside full runtime save/restore and concurrent
multi-process cloning from a single saved state.

The real design question is therefore not how to trim seconds off `vfkit` or
simplify the UEFI image builder. It is what `guest-sandbox` looks like when we
treat a sandbox as a disposable execution environment wrapped around a pure OCI
filesystem, rather than a general-purpose booted Linux server.

## Guide-level explanation

Think of a sandbox as two cleanly separated artifacts with different lifecycles:
a versioned **VM runtime** owned by `guest-sandbox` (`kernel`, `initrd`, and
`guest-sandbox-vz`), and a **pure OCI root filesystem** representing the
environment the user requested.

```mermaid
flowchart LR
    Daemon["guest-sandbox-daemon (Rust)<br/>embeds guest-sandbox-net (smoltcp) + guest-sandbox-scb"]
    VZ["guest-sandbox-vz (Swift, 1 per VM)"]
    VM["Linux 6.18 microVM<br/>initrd (guest-agent PID 1) + pure OCI ext4"]

    Daemon <-->|"JSON-lines control + vsock"| VZ
    Daemon <-->|"inherited socketpair(SOCK_DGRAM)<br/>static 192.168.64.2/24"| VZ
    VZ <-->|"VZLinuxBootLoader + virtio-blk + vsock + Rosetta"| VM
```

### Booting a sandbox

When a caller creates a sandbox, the daemon resolves the requested runtime or
OCI image to a cached plain ext4 file and clones it via APFS `clonefile()` in a
fraction of a millisecond. It allocates a `socketpair(AF_UNIX, SOCK_DGRAM)`,
attaches one end to an in-process `guest-sandbox-net` `smoltcp` session, and
starts one `guest-sandbox-vz` runner holding the other. `guest-sandbox-vz` boots
the pinned Linux kernel directly via `VZLinuxBootLoader` with our small
initramfs and the cloned ext4 disk on `/dev/vda`.

Inside the guest, the kernel immediately executes `/init` from the initramfs,
which is the static `guest-sandbox-guest-agent` binary. Rather than touching the
user's ext4 image, `/init` mounts `/dev/vda` and an ephemeral `tmpfs` at `/run`,
copies itself into `/run/guest-sandbox/guest-agent`, calls `switch_root` into
the ext4 rootfs, and `exec`s itself as PID 1. It performs minimal Linux boot
setup—virtual filesystems, cgroup v2 delegation, loopback and static
`192.168.64.2/24` on `eth0`, optional Rosetta `binfmt_misc`—and listens on vsock
port `1024`. From `vm.start()` to the first vsock response takes ~250–350 ms.

Because the guest agent runs out of ephemeral `/run` `tmpfs` and the disk carries
no bootloader or kernel, upgrading `guest-sandbox-guest-agent` or the kernel
never invalidates cached rootfs images. The exact same `kernel + initrd + ext4`
interface carries directly to a future Linux Firecracker provider.

### Bringing arbitrary OCI images to macOS without Docker

Built-in runtimes such as `node24` ship as prebuilt compressed ext4 images on
GHCR so default startup needs no image conversion at all.

When a caller asks for an arbitrary OCI image (`Sandbox.create({ image })`) or a
local tarball, macOS has a well-known trap: unpacking Linux tar layers onto host
APFS corrupts case-sensitive filenames and strips `root:0` ownership and
`setuid` bits (breaking commands like `sudo`). Rather than requiring Docker
Desktop, Homebrew `e2fsprogs`, or a hand-rolled userspace ext4 writer on the
host, `guest-sandbox` uses its own microVM in a dedicated initramfs unpacker
mode (`guest_sandbox.mode=unpack`). The daemon downloads the OCI manifest and
layer blobs over HTTPS, boots an **air-gapped** (zero-NIC) `guest-sandbox-vz`
instance with the layers mounted read-only and an empty sparse file on
`/dev/vda`. Staying inside the initramfs, `/init` runs a bundled static `mke2fs`
to format `/dev/vda`, mounts it via the Linux kernel `ext4` driver, and extracts
every layer with faithful ownership, permissions, xattrs, hardlinks, and OCI
whiteouts—recording the OCI image's `USER`, `WORKDIR`, and `ENV` metadata beside
the cached ext4 image for instant `clonefile()` reuse.

### Where VM state save/restore fits

Benchmarks from our spike surfaced a useful constraint: at 2–4 GiB of configured
RAM, direct-kernel cold boot (~300 ms) is actually _faster_ than restoring an
idle `.vzstate` file (~450–680 ms), while consuming zero snapshot disk space.
Empty `Sandbox.create()` calls therefore stay cold-booted instead of maintaining
warm `.vzstate` pools.

`saveMachineStateTo` and `restoreMachineStateFrom` earn their keep on **live
process state**: pausing and resuming a sandbox with running dev servers, open
PTYs, and warm caches (`persistent: "processes"`), or branching a live sandbox
into independent concurrent clones (`Sandbox.fork()`).

One `Virtualization.framework` rule pairs unusually well with RFC 0010's network
architecture. Apple requires any restored VM to reuse the exact
`VZGenericMachineIdentifier` and `VZMACAddress` that were active when the state
was saved. On a shared `vmnet` bridge (`NativeNat`), restoring two clones with
the same MAC collides at L2. Because every sandbox instead talks over a private
point-to-point `socketpair` into its own isolated `guest-sandbox-net` session,
concurrent clones sharing a guest MAC and static `192.168.64.2/24` IP never
collide and never need DHCP renegotiation. Building the save/restore verbs into
`tools/guest-sandbox-vz` now lets us land the `vfkit` cutover cleanly and wire
`persistent: "processes"` and `Sandbox.fork()` right afterward without changing
the runner protocol.

## Reference-level explanation

### Guest kernel artifact

Stock Amazon Linux 2023 EC2 arm64 kernels cannot boot under `VZLinuxBootLoader`.
Unlike UEFI + ACPI, `VZLinuxBootLoader` exposes Apple's PCIe ECAM virtio bus via
Device Tree (FDT), and AL2023's kernel omits `CONFIG_PCI_HOST_GENERIC` (as well
as `virtiofs.ko`, `virtio_console.ko`, and `CONFIG_RTC_DRV_PL031`), preventing
it from discovering any virtio devices.

Compiling and maintaining a custom Linux kernel in `guest-sandbox` brings
ongoing LTS CVE tracking and kernel.org GPG verification overhead, whereas
having every developer fetch Kata Containers' official
`kata-static-*-arm64.tar.zst` release downloads ~570 MiB of unrelated hypervisor
binaries just for a ~35 MiB kernel. We avoid both downsides with a thin CI
repackage workflow (`.github/workflows/kernel-ghcr.yml`): pin an official Kata
Containers arm64 release tarball by SHA-256 (currently Linux 6.18.62, which
builds in `CONFIG_PCI_HOST_GENERIC=y`,
`CONFIG_VIRTIO_FS=y`, `CONFIG_BINFMT_MISC=y`, `CONFIG_OVERLAY_FS=y`,
`CONFIG_VIRTIO_VSOCKETS=y`, `CONFIG_EXT4_FS=y`, and `CONFIG_NF_TABLES=y` with no
external `.ko` modules), extract only the uncompressed arm64 `vmlinux`
(`Image`), verify boot in CI, and publish the ~12 MiB zstd-compressed kernel and
SHA-256 manifest to `ghcr.io/vercel-labs/guest-sandbox/kernel` via `oras`.

Guest PID 1 does not rely on `CONFIG_IP_PNP` or `CONFIG_RTC_DRV_PL031` (it
configures `eth0` via netlink and syncs time via a host RPC), keeping the kernel
a pure swappable `Image + sha256` artifact if we ever replace Kata's build.

### Initramfs bootstrap and PID 1 contract

`guest-sandbox-guest-agent` is compiled as a static Linux binary
(`aarch64-unknown-linux-musl`) and packaged into a small `initrd.cpio.gz`
published alongside the kernel (along with a static `mke2fs` binary used only in
unpacker mode). When invoked as `/init` inside the initramfs, it branches on the
kernel command line. In unpacker mode (`guest_sandbox.mode=unpack`), it stays in
the initramfs without attempting to mount or `switch_root` into the unformatted
`/dev/vda`, formats `/dev/vda` with `mke2fs`, mounts it via the kernel `ext4`
driver at `/mnt/target`, applies OCI tar layers (including `.wh.*` whiteouts,
hardlinks, xattrs, `uid`/`gid`, and `setuid`), syncs, unmounts, and powers off.
In normal sandbox mode, it mounts `/dev/vda` (ext4) and a `tmpfs` at `/run`,
copies itself to `/run/guest-sandbox/guest-agent`, calls `switch_root` into the
ext4 rootfs, and `exec`s `/run/guest-sandbox/guest-agent` as PID 1 so no
initramfs pages stay pinned in RAM.

Because `systemd` is gone, PID 1 owns three narrow responsibilities before it
begins accepting vsock RPCs.

First, it prepares kernel virtual filesystems, cgroups, and resource limits. It
mounts `/proc`, `/sys`, `/sys/fs/cgroup` (cgroup v2), `/dev` (`devtmpfs`),
`/dev/pts` (`devpts`, `ptmxmode=0666`), `/dev/shm` (`tmpfs`, `1777`),
`/dev/mqueue`, `/run` (`0755`), and `/tmp` (`1777`), ensuring
`/dev/{fd,stdin,stdout,stderr}` symlinks exist. Although Linux's cgroup v2 root itself is exempt from the no-internal-processes
constraint, PID 1 enables root controllers, creates `/sys/fs/cgroup/guest-agent`
for itself, and creates a process-free delegating parent
`/sys/fs/cgroup/workloads` with domain controllers enabled, placing each spawned
user command into its own leaf cgroup (such as
`/sys/fs/cgroup/workloads/cmd-<id>`) before `exec` (since forked children
otherwise inherit PID 1's cgroup). Keeping delegating parent cgroups
process-free isolates the guest agent from user workloads and lets nested
container runtimes (`dockerd`/`containerd`) enable domain controllers on their
own subtrees without hitting `EBUSY`. It sets `/proc/self/oom_score_adj` to
`-900` for itself—explicitly resetting `oom_score_adj` to `0` on every spawned
user child so workloads cannot inherit OOM immunity—raises `RLIMIT_NOFILE` to
`1048576`, and writes standard sandbox sysctls
(`fs.inotify.max_user_watches = 524288`, `kernel.pid_max = 4194304`,
`net.ipv4.ping_group_range = 0 2147483647`).

Second, it configures networking, Rosetta, image-independent execution identity,
and TLS trust. It brings up loopback `lo` (`127.0.0.1/8`, `::1/128`). If `eth0`
is present, it configures static `192.168.64.2/24`, default route
`192.168.64.254`, and MTU `1500` via netlink, replaces any stale
`/etc/resolv.conf` symlink (common in distro images expecting
`systemd-resolved`) with a regular file pointing at `192.168.64.254`, sets the
hostname, and writes `127.0.0.1 localhost <hostname>` into `/etc/hosts`. If
virtio-fs mount tag `vz-rosetta` is present, PID 1 mounts it read-only at
`/mnt/rosetta`, mounts `binfmt_misc` at `/proc/sys/fs/binfmt_misc`, and
registers the `x86_64` ELF rule with `OCF` flags.

Because arbitrary OCI images need not ship a `vercel-sandbox` account, `sudo`,
OpenSSL, or distro trust-store utilities, guest-agent execution and trust
installation cannot assume them. Command execution resolves the default user,
working directory, and environment from the cached OCI image config (`USER`,
`WORKDIR`, `ENV`), falling back to `vercel-sandbox` and `/vercel/sandbox` when
that account exists in `/etc/passwd` and to `root` (`0:0`) with `/vercel/sandbox`
(created on demand) otherwise; `NoNewPrivileges` remains `false` so `sudo` works
whenever installed, without requiring `sudo` on minimal images. Similarly, `InstallTrust` invokes distro updaters (`update-ca-trust` or
`update-ca-certificates`) when present, writes the per-sandbox root CA to
`/run/guest-sandbox/ca.pem` for additive hooks (`NODE_EXTRA_CA_CERTS`), and—only
when an existing system or image-configured root bundle is found—constructs a
combined `/run/guest-sandbox/ca-bundle.pem` (existing roots plus the per-sandbox
CA) before exporting replacement variables (`SSL_CERT_FILE`,
`REQUESTS_CA_BUNDLE`) into spawned command environments. Guarding replacement
variables on a real base root bundle ensures minimal OCI images with
runtime-bundled roots (such as Python `certifi`) never lose upstream root CAs
for non-intercepted hosts. OpenSSL configuration
(`/etc/guest-sandbox/node-openssl.cnf`) is written only when an OpenSSL runtime
is present or configured.

Third, it owns process reaping, clean shutdown, and post-restore clock sync. A
PID 1 binary must never run a blind `waitpid(-1, WNOHANG)` loop on `SIGCHLD`,
because doing so races with direct children managed by
`tokio::process::Child::wait()` and steals their exit statuses. Instead, PID 1
guards reaping around child spawn and scans `/proc` for zombie processes
(`State == Z`, `PPid == 1`) outside its tracked child PID set, triggered by
`SIGCHLD` with a periodic fallback ticker. It installs explicit `SIGTERM` and
`SIGINT` handlers; on shutdown, it terminates and reaps children, calls
`sync()`, and exits via `reboot(LINUX_REBOOT_CMD_POWER_OFF)` (returning from
`main` as PID 1 panics the kernel). Finally, it exposes a `SetClock` vsock RPC
calling `clock_settime(CLOCK_REALTIME)` so restored VMs immediately reflect host
UTC.

### First-party macOS runner (`tools/guest-sandbox-vz`)

`tools/guest-sandbox-vz` is a standalone Swift executable supervised by
`crates/guest-sandbox-vz` (one process per VM) over a versioned JSON-lines
control pipe on stdin/stdout:

```json
{"id":1,"op":"capabilities"}
{"id":2,"op":"start","kernel":"...","initrd":"...","disk":"...","vcpus":4,"memory_mib":2048,"machine_id_b64":"...","mac":"52:54:00:12:34:56","net_fd":3,"rosetta":true,"shares":[]}
{"id":3,"op":"pause_and_save","state_path":".../state.vzstate"}
{"id":4,"op":"restore_and_resume","state_path":".../state.vzstate","disk":"...","net_fd":3}
{"id":5,"op":"stop","timeout_ms":5000}
```

Internally, the runner builds a `VZGenericPlatformConfiguration` (with an
explicit persisted `VZGenericMachineIdentifier`), `VZLinuxBootLoader`,
`VZVirtioBlockDeviceConfiguration`, `VZVirtioEntropyDeviceConfiguration`, and
`VZVirtioSocketDeviceConfiguration` (port `1024`). When `net_fd` is supplied, it
attaches `VZFileHandleNetworkDeviceAttachment` using the inherited
`socketpair(AF_UNIX, SOCK_DGRAM)` file descriptor (configured with 1 MiB
`SO_SNDBUF`/`SO_RCVBUF`); when `net_fd` is omitted (air-gapped OCI unpacker), no
network device is attached. When `rosetta` is true and
`VZLinuxRosettaDirectoryShare.availability == .installed`, it attaches Rosetta
with `.abstractSocket("rosetta")` caching, skipping it cleanly when Rosetta is
not installed. Any entries in `shares` attach read-only or read-write
`VZSingleDirectoryShare` mounts. For host-to-guest RPCs, `guest-sandbox-vz`
listens on a sandbox-private Unix stream socket (`0600`) and bridges each
accepted stream directly to `VZVirtioSocketDevice.connect(toPort: 1024)`,
retiring `vfkit`'s `/tmp/lsb-*.sock` path plumbing while keeping
`guest-sandbox-core`'s existing per-RPC and per-route `UnixStream` client
unchanged.

Because `Virtualization.framework` requires the
`com.apple.security.virtualization` entitlement, `tools/guest-sandbox-vz` uses
a two-tier delivery model. Local development
and tests compile with `/usr/bin/swiftc` and ad-hoc sign via
`codesign --force --sign - --entitlements entitlements.plist`, which executes on
developer Macs with zero prompts or signing certificates. Release workflows
compile, Apple Developer ID sign, notarize, and publish digest-pinned
`darwin-arm64` binaries to GHCR so end users do not need Xcode Command Line
Tools installed.

### Network transport and `NativeNat` retirement

Consistent with RFC 0010, every networked sandbox routes through an isolated
per-sandbox `guest-sandbox-net` session attached via an inherited
`socketpair(AF_UNIX, SOCK_DGRAM)` file descriptor. `VZFileHandleNetworkDeviceAttachment`
exchanges raw Ethernet datagrams directly over the socketpair, replacing `/tmp`
Unix datagram socket paths.

`NativeNat` (`VZNATNetworkDeviceAttachment` / `vmnet`) is retired. Every
networked sandbox runs behind `crates/guest-sandbox-net` (pure-Rust in-process
`smoltcp` + embedded `guest-sandbox-scb`) with static `192.168.64.2/24`, keeping
DHCP out of guest PID 1 and guaranteeing that every sandbox honors RFC 0010's
egress boundary and supports duplicate-MAC cloning. _(The initial Phase 1
cutover attached the socketpair to a separate Go `guest-sandbox-net` helper
process; that external binary has since been retired in favor of the in-process
pure-Rust `crates/guest-sandbox-net` crate.)_

### Save/restore contract and empirical baseline

Our spike on macOS 26.7.3 (arm64, Swift 6.3.3) exercised the full stack
(`VZLinuxBootLoader` + vsock + `socketpair` net + Rosetta `.abstractSocket`)
across realistic memory footprints, verifying bit-exact RAM restoration with a
64-bit FNV-1a hash and live `x86_64` execution under Rosetta before save, after
restore, and inside concurrent multi-process clones:

| Operation (full stack + Rosetta)     | 512 MiB / 2 vCPU | 2 GiB / 4 vCPU (0–256 MiB dirty)      | 4 GiB / 4 vCPU (0–512 MiB random) |
| ------------------------------------ | ---------------- | ------------------------------------- | --------------------------------- |
| Cold boot -> first vsock echo        | 245–450 ms       | 293–506 ms                            | 300–309 ms                        |
| Pause + `saveMachineStateTo`         | 126–167 ms       | 518–849 ms                            | 1004–1232 ms                      |
| `.vzstate` disk size                 | 18 MiB           | 29 MiB (patterned) / 288 MiB (random) | 43 MiB (idle) / 572 MiB (random)  |
| Restore + resume -> first vsock echo | 216–422 ms       | 446–632 ms                            | 681–1216 ms                       |
| Concurrent 2-VM clone (1 `.vzstate`) | 323–409 ms       | —                                     | —                                 |

Because `saveMachineStateTo` captures only RAM and virtual-device state—not
block-device contents—the runner must capture both together while the VM is
paused: after `vm.pause()` halts vCPUs and flushes/drains outstanding virtio-blk
I/O, it writes `state.vzstate`, APFS `clonefile()`s the disk image into an
immutable snapshot copy (from which each restore or fork creates its own
writable clone), and atomically publishes the paired manifest before
stopping or resuming the source VM. Otherwise, later ext4 writes from a resumed
source would diverge from the captured RAM/page-cache state and corrupt a
restored or forked filesystem.

A saved VM state manifest persists the exact invariants Apple's validator and
RFC 0010's Stage B proxy require on restore:

```json
{
  "version": 1,
  "vzstate_path": "state.vzstate",
  "disk_path": "disk.ext4",
  "egress_ca_path": "egress-ca.pem",
  "kernel_sha256": "...",
  "initrd_sha256": "...",
  "machine_id_b64": "...",
  "mac_address": "52:54:00:12:34:56",
  "vcpus": 4,
  "memory_mib": 2048,
  "rosetta": true,
  "shares": []
}
```

Each entry in `shares` records `{ "tag", "host_path", "read_only" }` so
`VZSingleDirectoryShare` device layouts match on restore. Because host-side
edits after saving can invalidate restored guest page caches and open file
handles even for `read_only` mounts, `pause_and_save` fails closed with
`unsupported` for any VM carrying host `shares` unless their backing content is
immutable or atomically snapshotted—deferring mutable host-share snapshotting
and remapping rules to the `mounts` follow-up. Restoring with a different
`VZGenericMachineIdentifier`, `VZMACAddress`, or share layout fails immediately
(`VZErrorDomain` code 12). On restore, pre-existing accepted vsock
streams cleanly fail with `ENOTCONN` while the guest's port `1024` listener
accepts fresh host connections within ~1 ms of `resume()`. Because Linux
`CLOCK_REALTIME` resumes frozen at save time even though Apple's emulated PL031
RTC advances to host UTC, the daemon issues `SetClock` over vsock immediately
after `resume()`.

Live-process restore and fork also require **Stage B egress CA continuity**.
By default each `guest-sandbox-net` session mints a fresh, memory-only
interception CA at startup. If a resumed or forked VM attached to a new session
with a new CA, long-lived guest processes that already loaded
`NODE_EXTRA_CA_CERTS` or TLS roots into memory before pause would reject
intercepted HTTPS even if the certificate file on disk were replaced. For
sandboxes that support save/restore or fork, the daemon therefore generates or
persists the per-sandbox egress CA keypair in a host-only `0600` file
(`egress_ca_path`) alongside the snapshot and loads it into the new
`guest-sandbox-net` session on restore or fork. The CA private key never enters
guest memory or disk, preserving RFC 0010's trust boundary while ensuring
long-lived guest processes can establish new intercepted HTTPS connections after
restore or fork. (In-flight TCP and TLS sockets that existed before pause still
reset and must reconnect, because a replacement `guest-sandbox-net` session does
not preserve prior `smoltcp` TCP flows or TLS connection state.)

Older macOS versions (14 and 15) apply stricter `validateSaveRestoreSupport()`
rules around Rosetta and virtio-fs. The daemon therefore queries `capabilities`
at startup and gates `persistent: "processes"` and `Sandbox.fork()` on runtime
`validateSaveRestoreSupport()`. Ordinary `Sandbox.create()` still cold-boots
normally on those hosts, while `persistent: "processes"` resume and
`Sandbox.fork()` fail closed with a typed `unsupported` error without discarding
or replacing saved state.

### Clean cutover and cache layout

Rather than carrying dual `vfkit` and `guest-sandbox-vz` backends,
`crates/guest-sandbox-vfkit` is replaced by `crates/guest-sandbox-vz` while
keeping `crates/guest-sandbox-core`'s `ProcessSpawner`, `NetworkManager`, and
`ManagedSandboxProvider` traits backend-agnostic for future Linux Firecracker.
`crates/guest-sandbox-cli/src/vfkit_image.rs`, `efi-vars` state handling, and
`NativeNat` are removed.

Cached artifacts move to a clean layout under `~/.cache/guest-sandbox/` so old
UEFI images can never be misread as plain ext4 disks:

```text
~/.cache/guest-sandbox/
├── runtime/     # digest-pinned kernel, initrd.cpio.gz, guest-sandbox-vz
├── images/      # digest-keyed pure OCI ext4 base images (<digest>.ext4 + manifest)
└── sandboxes/   # per-sandbox APFS-cloned disks, metadata, and optional .vzstate snapshots
```

If a caller passes legacy `GUEST_SANDBOX_VFKIT_*` environment variables or a
legacy UEFI `base.img` bundle, startup fails loudly with an actionable migration
message instead of attempting to boot an incompatible image.

## Drawbacks

Introducing `tools/guest-sandbox-vz` adds a second language—a small Swift
executable—alongside Rust. Local development requires only Apple's
Command Line Tools (`/usr/bin/swiftc` and ad-hoc `codesign`), but publishing
prebuilt zero-CLT binaries on GHCR requires wiring Apple Developer ID signing
and notarization into CI.

Re-hosting Kata Containers' arm64 `vmlinux` couples guest kernel updates to
Kata's release cadence. If a future workload needs a kernel `CONFIG_*` toggle
that Kata does not enable, we will have to switch `.github/workflows/kernel-ghcr.yml`
to compile from verified kernel.org sources.

Cutting over cleanly is a breaking change for existing UEFI `base.img` caches
and `GUEST_SANDBOX_VFKIT_*` overrides. Downstream consumers that pin
`guest-sandbox` releases will update once when bumping
their pin, dropping their `brew install vfkit` prerequisite check in the same
step.

Finally, full save/restore with Rosetta and virtio-fs is empirically proven on
macOS 26; developers on macOS 14 or 15 will still get fast direct-kernel cold
boot, but live-process pause/resume and forking will remain gated by runtime
`validateSaveRestoreSupport()`.

## Rationale and alternatives

**Why not migrate `vfkit` to `--bootloader linux` first and defer Swift?**
`vfkit` already supports `--bootloader linux`, so a two-stage migration would
defer adding Swift. In practice, that keeps the Homebrew `vfkit` prerequisite
and `/tmp` socket plumbing alive, requires throwaway glue to adapt `vfkit` to
direct boot and `socketpair` networking, and still blocks
`saveMachineStateTo`/`restoreMachineStateFrom`. Since `tools/guest-sandbox-vz`
is ~350 lines of Swift already proven in our spike, going straight to it is less
total work than maintaining an intermediate `vfkit` phase.

**Why not compile our own Linux kernel from day one?**
Compiling from kernel.org yields full control over every `CONFIG_*` option, at
the cost of owning ongoing Linux LTS CVE builds and GPG release-signer
verification. Kata Containers already builds and tests Linux 6.18.56 with every
driver we need built in, and Apple's own `container` tool defaults to it.
Extracting only `vmlinux` onto GHCR cuts the download from ~570 MiB to ~12 MiB
with zero kernel compilation maintenance, while keeping the kernel a swappable
`Image + sha256` artifact if we ever need a custom build later.

**Why PID 1 `guest-agent` directly instead of a two-layer `crun` container inside the VM?**
Multi-tenant cloud microVMs often run a cell daemon as VM PID 1 and launch the
user filesystem inside a `crun` child container. Because each local VM is
already a dedicated single-tenant sandbox, adding `crun` and OCI bundle
generation inside the guest adds complexity without unlocking a new local
capability. Running `guest-sandbox-guest-agent` from the initramfs via
`switch_root` keeps customer OCI images equally untouched with far fewer moving
parts.

**Why not adopt `apple/containerization` or `libkrun` directly?**
`apple/containerization` validates the same core primitives (`VZLinuxBootLoader`,
minimal PID 1, CoW ext4 from OCI images), but its bundled `VmnetNetwork`
networking is gated at macOS 26 (even though the base library targets macOS 15)
and ties guests to `vmnet` (bypassing RFC 0010's egress proxy and credential
broker), and it replaces our Rust guest agent with its own `vminitd`. `libkrun`
sits directly on `Hypervisor.framework` (losing `VZVirtualMachine` save/restore),
adds C and `krunfw` build dependencies, and steers toward virtiofs/TSI rather
than explicit block devices and packet-level egress policy enforcement.

**Why an air-gapped microVM unpacker instead of a userspace ext4 writer?**
A userspace tar-to-ext4 formatter (like `apple/containerization`'s
`EXT4.Formatter`) avoids spawning a VM during image materialization, at the cost
of maintaining custom ext4 allocation, extent, xattr, hardlink, and whiteout
code. Reusing our ~250 ms air-gapped microVM—running standard `mke2fs` inside
the initramfs and extracting layers through the real Linux kernel `ext4`
driver—gives us faithful ext4 images with zero host dependencies and zero custom
filesystem code.

**Why give each sandbox an isolated point-to-point `socketpair` network session instead of a shared L2 bridge?**
Sharing one L2 bridge across sandboxes breaks duplicate-MAC VM restore/fork and
couples multiple sandboxes' ARP/DHCP/routing state together. Giving each sandbox
its own `socketpair(AF_UNIX, SOCK_DGRAM)` and dedicated in-process
`SmoltcpNetworkSession` (with its own interception CA, policy store, and
connection registry) keeps isolation strict, supports concurrent clones sharing
one static IP/MAC, and avoids the extra process-management and IPC overhead of
an external Go helper.

## Prior art

Cloud microVM sandboxes (such as Firecracker-based sandboxes and Vercel Sandbox)
already follow this core separation: direct Linux kernel boot with a minimal
custom PID 1 and no UEFI, GRUB2, or `systemd`. On macOS, Apple's open-source
`apple/container` and `apple/containerization` projects independently validate `VZLinuxBootLoader`, Kata Containers' prebuilt Linux
6.18.56 arm64 `vmlinux`, a minimal custom PID 1, and CoW ext4 images unpacked
from OCI layers. Within `guest-sandbox` itself, RFC 0010 established both the
per-sandbox `guest-sandbox-net` trust boundary and the digest-pinned GHCR OCI
delivery model that this RFC extends to `kernel`, `initrd`, `guest-sandbox-vz`,
and default runtime ext4 images.

## Unresolved questions

Of the two open operational details from the initial proposal, the guest `sudo` question is now resolved and Apple Developer ID signing is wired awaiting secret provisioning:

1. **Developer ID signing and notarization secrets:** `.github/workflows/vz-runner-ghcr.yml` is wired for Developer ID signing and Apple notarization using the `Apple code signing (main-only)` GitHub Actions environment (`APPLE_CERT_DATA`, `APPLE_CERT_PASSWORD`, `APPLE_API_KEY`). Until those secrets are provisioned, `runtime-lock.json` pins ad-hoc signed `guest-sandbox-vz` builds from GHCR (and local `swiftc` builds remain available for development).
2. **Debian/Ubuntu `sudo` and `pam_systemd.so` (resolved):** Smoke-testing `ubuntu:24.04` with `sudo` (`1.9.15p5-3ubuntu5.24.04.4`) and `libpam-systemd` (`255.4-1ubuntu8.19`, `session optional pam_systemd.so` active in `/etc/pam.d/common-session`) confirmed zero stall when `systemd-logind` and D-Bus are absent (`su - ubuntu -c "sudo -n id"` completed in 17 ms; `sudo --preserve-env=PATH,LD_LIBRARY_PATH -u root id` completed in 2 ms).

_(Target host architecture is Apple Silicon `arm64`, with guest `amd64` / `x86_64` OCI images supported via `Virtualization.framework` Rosetta (`VZLinuxRosettaDirectoryShare`); Intel Mac host support can be added later via the same Kata kernel and runner packaging if needed.)_

## Future possibilities

This design lands in two phases without revisiting earlier contracts.

Phase 1 (the full direct-boot and pure-OCI cutover) is implemented on `main` across PRs #122–#130 and its TypeScript client follow-up: pinned Kata arm64 `vmlinux` and `initrd.cpio.gz` with PID 1 `guest-sandbox-guest-agent` (PR #122), `tools/guest-sandbox-vz` (with `capabilities`, `start`, `pause_and_save`, `restore_and_resume`, and `stop` wired from day one) and inherited `SOCK_DGRAM` fd attachment (PRs #123–#124), `crates/guest-sandbox-vz` retiring `vfkit` (PR #125), `runtime-lock.json` GHCR auto-pull (PRs #126–#129), Docker-free `Sandbox.create({ image })` with `WORKDIR`, 30–128 GiB sparse unpack, Rosetta `amd64`, `guest-sandbox image` CLI (PR #130), and `@vercel-labs/guest-sandbox-client` `image`/`architecture` options.

Phase 2 (`persistent: "processes"` live VM save/restore with post-restore
`SetClock`, persisted egress CA continuity, and runtime
`validateSaveRestoreSupport()` gating) is implemented on `main` (PR #135), and
the in-process pure-Rust `smoltcp` network stack (`crates/guest-sandbox-net`, PR
#132) has replaced the external Go helper. Remaining follow-up work includes
`Sandbox.fork()` over concurrent multi-process `.vzstate` + APFS `clonefile()`
cloning and host directory `mounts` over `VZSingleDirectoryShare`. Over the
longer term, the shared `kernel + initrd + ext4` boot contract and
`guest-sandbox-core`'s backend-agnostic traits let a Linux Firecracker provider
slot in beside `crates/guest-sandbox-vz` without changing the daemon, guest
agent, or OCI image pipeline.
