# RFC 0014: Native Windows Virtualization with OpenVMM and WHP

Status: stage-0
Date: 2026-12-10

## Summary

`local-sandbox` should support hardware-virtualized microVM sandboxes natively
on Windows 11 (`windows-x86_64` and `windows-arm64`, with Windows 10 1803+
best-effort) using Microsoft's MIT-licensed OpenVMM (`microsoft/openvmm`) on
the built-in Windows Hypervisor Platform (`WinHvPlatform.dll`), without
requiring WSL2, nested virtualization, Windows Pro, or Administrator privileges
at runtime.

RFC 0011 and RFC 0013 already shaped our guest and host around a minimal,
portable contract: direct Linux kernel boot (`vmlinux` and an initramfs
carrying `local-sandbox-guest-agent` as PID 1), a pure OCI `ext4` root disk
formatted inside the guest, an in-process Rust network stack
(`local-sandbox-net`) enforcing RFC 0010 Stage A/B egress policy and RFC 0012
Sandbox Credential Binding (SCB), and Firecracker-style hybrid `virtio-vsock`
carrying control RPCs, Layer-2 `eth0` Ethernet frames, and streamed OCI layer
unpacking over host Unix domain sockets. Meanwhile, `local-sandbox-daemon`
already serves callers over localhost HTTP (`127.0.0.1`), so the daemon API
itself needs no Windows-specific IPC protocol.

OpenVMM fits that contract with striking precision. Running directly on L1
Windows Hypervisor Platform, it works unprivileged on both Windows 11 Home and
Pro across `x86_64` and `arm64`, direct-boots our existing Linux ELF (`x86_64`)
and `Image` (`arm64`) kernels without UEFI firmware, exposes `virtio-blk` for
raw `ext4` disks, and relays `virtio-vsock` over Windows `AF_UNIX` sockets
using Firecracker's exact hybrid `CONNECT <port>` and `<path>_<port>`
convention.

Because OpenVMM is still young (`v0.6.0`) and its `virtio-vsock` device does
not yet implement snapshot save/restore, this proposal gates commitment on a
bounded Phase 0 spike on a real WHP-capable `x86_64` Windows host, then ships a
disk-persistent Phase 1 provider on unmodified upstream OpenVMM before adding
`ProcessPersistence` in Phase 2.

## Motivation

`local-sandbox` now boots hardware-virtualized Linux microVMs on Apple Silicon
macOS (RFC 0011) and Linux KVM (RFC 0013). Windows is the remaining desktop
platform, and downstream work in `maintainer` is already adding a native
Windows host runtime ready for a native Windows microVM backend.

Developers who live inside a WSL2 terminal on `x86_64` Windows can already run
RFC 0013's Linux provider today, but relying on WSL2 leaves native Windows
users and tools like `maintainer` stuck in a three-way bind. Delegating from a
native Windows host into a managed WSL2 utility VM requires supervising a
second long-lived Linux VM (`vmmemWSL`), mutating the user's global
`%USERPROFILE%\.wslconfig` to enable `nestedVirtualization=true` and issuing
`wsl --shutdown` (which kills every other running WSL2 session), and splitting
state and Sandbox Credential Binding secrets across the Windows/WSL boundary.
Worse, WSL2 nested virtualization (`/dev/kvm`) is unavailable on consumer Windows
11 ARM64 laptops such as Snapdragon X devices, shutting out modern ARM64 Windows
hardware altogether.

Turning to Hyper-V's traditional management stack (`vmcompute.dll` / Host
Compute Service) avoids nested virtualization and works on both architectures,
but it excludes Windows Home completely (requiring Pro, Enterprise, or
Education) and requires Administrator or `Hyper-V Administrators` privileges.
Accepting that would abandon the unprivileged developer experience we built on
macOS and Linux, and it would still force a divergent VHDX and `AF_HYPERV`
host/guest stack without Firecracker-style snapshots.

Windows Hypervisor Platform (`WinHvPlatform.dll`) breaks that trilemma. WHP is
Microsoft's built-in L1 user-mode hypervisor API: it ships on Windows 11 Home
and Pro, works on both `x86_64` and `arm64`, needs no nested virtualization,
and runs unprivileged once the `HypervisorPlatform` optional Windows feature is
enabled. Microsoft's open-source OpenVMM builds directly on WHP and already
speaks our direct-boot Linux and hybrid `virtio-vsock` contract. The design
question for this RFC is how to adopt OpenVMM responsibly—keeping our Linux
kernel, guest agent, and network stack unified across macOS, Linux, and Windows
while isolating the risks of an evolving `0.x` VMM.

## Guide-level explanation

From the perspective of a developer, an SDK caller, or a native Windows host
like `maintainer`, a Windows sandbox behaves like a macOS or Linux sandbox.
`local-sandbox-daemon.exe` serves the same `/v2/sandboxes` HTTP API on
`127.0.0.1`, enforces the same RFC 0010 egress policies and RFC 0012 SCB grants
in native Windows process memory, and boots the same Amazon Linux 2023 `node24`
rootfs (or any matching-architecture OCI image) without Administrator
privileges at runtime.

```mermaid
flowchart LR
    Daemon["local-sandbox-daemon.exe (Windows native)<br/>ManagedSandboxProvider + local-sandbox-net (smoltcp) + local-sandbox-scb"]
    VMM["openvmm.exe (1 per VM, unprivileged)<br/>WinHvPlatform.dll (L1 WHP) + virtio-blk + virtio-vsock (no host NIC)"]
    VM["Linux 6.18 microVM (x86_64 or arm64)<br/>PID 1 guest-agent + eth0 (IFF_TAP) + pure OCI ext4"]

    Daemon <-->|"CLI / --rpc over Windows AF_UNIX"| VMM
    Daemon <-->|"host -> guest: CONNECT 1024 (control RPC)"| VMM
    Daemon <-->|"guest -> host: _1025 (L2 Ethernet frames)"| VMM
    VMM <-->|"direct vmlinux + virtio-blk + virtio-vsock"| VM
```

### Onboarding on a fresh Windows 11 laptop

Unlike macOS—where `Virtualization.framework` works out of the box once the
runner is signed—Windows ships with the `HypervisorPlatform` optional feature
disabled by default. Notably, even developers who already run WSL2 or Docker
Desktop (which enable `VirtualMachinePlatform`) commonly do not have
`HypervisorPlatform` enabled yet. Turning it on requires a one-time
Administrator action and a reboot.

To keep everyday operation strictly unprivileged without leaving users hunting
through Windows settings, `local-sandbox` separates daily runtime from one-time
host enablement. Both `local-sandbox-daemon.exe` and `local-sandbox.exe` run
strictly unprivileged and never auto-elevate during normal operation. Running
`local-sandbox doctor` checks whether WHP is active, whether firmware
virtualization is enabled, whether runtime artifacts are cached, and whether
sandbox storage supports sparse files. If WHP is not yet enabled, `doctor`
prints the exact elevated command to enable it and notes that a reboot is
required. For interactive convenience, an explicit opt-in `local-sandbox setup`
command previews that exact command, asks for confirmation, triggers a single
UAC prompt to enable `HypervisorPlatform`, and reports whether a reboot is
needed.

### Unified guest isolation with zero host drivers

Once WHP is enabled, Windows reuses the exact guest contract established by RFC
0011 and RFC 0013. OpenVMM boots our existing Linux kernel and initramfs with a
single `virtio-blk` disk and a single `virtio-vsock` device—attaching no host
NIC, no Hyper-V virtual switch, and no Wintun or TAP kernel driver. Inside the
microVM, PID 1 (`local-sandbox-guest-agent`) creates a standard Layer-2 `eth0`
interface and bridges Ethernet frames over `virtio-vsock` into our in-process
`local-sandbox-net` stack on Windows. Outbound requests pass through our
existing `smoltcp` TCP/IP stack, Stage A/B egress filtering, and SCB credential
substitution in native Windows memory, triggering no Windows Firewall prompts
for guest egress or localhost port forwards.

OCI image unpacking uses the same zero-host-tooling approach: an ephemeral
initramfs microVM receives layer tarballs over `virtio-vsock` and formats the
`ext4` disk inside Linux, so Windows never needs `e2fsprogs` or container
tooling installed on the host.

### Disk persistence first, process persistence second

In Phase 1, stopping a Windows sandbox powers off the microVM to free CPU and
RAM while preserving the `ext4` root disk across restarts (`persistent:
"disk"`). That matches how `maintainer` manages coordinator and child sandboxes
and mirrors RFC 0013's Phase 1 Linux rollout. Callers that explicitly request
`persistent: "processes"` receive a clear capability error rather than silent
downgrade.

In Phase 2, once OpenVMM's `virtio-vsock` device supports save/restore and we
wire NTFS sparse backing-file checkpoints, Windows advertises
`ProcessPersistence` and preserves live guest processes across stop and resume
just like macOS and Linux.

## Reference-level explanation

### Public contracts: capabilities, binaries, and CLI flags

On Windows, the daemon advertises its provider identity through
`GET /capabilities` consistently with `apple-vz` and `kvm-firecracker`:

- `provider.provider`: `"whp-openvmm"`
- `provider.architectures`: the host architecture (`["x86_64"]` or `["arm64"]`)
- `provider.features`: omits `ProcessPersistence` in Phase 1 (returning the
  standard unsupported-capability error when a caller requests
  `persistent: "processes"`), and advertises `ProcessPersistence` in Phase 2.

Both host executables—`local-sandbox-daemon.exe` (serving `/v2/sandboxes` on
`127.0.0.1:0` with bearer-token auth and `--instance-dir`) and
`local-sandbox.exe` (`health`, `doctor`, `capabilities`, `runtime`, `image`,
`runtime-image`, `grants`, and `setup`)—embed an `asInvoker` application
manifest so Windows never implicitly elevates either binary.

Runtime overrides mirror RFC 0013: Windows reuses `--vmm-binary` and
`LOCAL_SANDBOX_VMM_BINARY` to override the cached `openvmm.exe` path, extends
`RuntimeComponent` (`local-sandbox runtime pull`) with `Openvmm`, and honors
the existing `LOCAL_SANDBOX_ROOT_DIR` and `--instance-dir` storage overrides
(defaulting to `%LOCALAPPDATA%\local-sandbox`).

### Workspace portability and the `unsafe_code` boundary

The workspace root `Cargo.toml` sets `unsafe_code = "forbid"` across all shared
crates, with `local-sandbox-linux` narrowly setting `unsafe_code = "deny"` (and
targeted `#[allow(unsafe_code)]` for `pre_exec` + `PR_SET_PDEATHSIG`). Windows
requires Win32 FFI for NTFS/ReFS `DeviceIoControl` calls, `GetCompressedFileSizeW`,
Job Objects, process liveness (`OpenProcess`/`GetExitCodeProcess`), dynamic
loading of `WinHvPlatform.dll` and `WHvGetCapability`, NTFS DACL construction
and verification, `ShellExecuteExW("runas")`, and `AF_UNIX` socket plumbing.

To preserve `unsafe_code = "forbid"` across `local-sandbox-core`,
`local-sandbox-net`, `local-sandbox-oci`, `local-sandbox-scb`,
`local-sandbox-daemon`, and `local-sandbox-cli`, all Windows FFI is quarantined
behind safe, narrow Rust wrappers in a dedicated Windows platform crate
(`crates/local-sandbox-win32`, configured with `unsafe_code = "deny"` and
explicit per-call safety comments) consumed by `crates/local-sandbox-windows`
and `#[cfg(windows)]` branches in the shared crates.

Building the workspace for `x86_64-pc-windows-msvc` and
`aarch64-pc-windows-msvc` also requires retiring several existing Unix
assumptions in shared crates:

- **Decoupling provider crate dependencies.** Today `local-sandbox-cli` and
  `local-sandbox-daemon` unconditionally depend on `local-sandbox-vz`,
  `local-sandbox-linux`, and `libc`, importing shared helpers (default
  directories, `validate_ext4_disk_image`, `ENV_VMM_BINARY`) from those crates,
  while `local-sandbox-linux` has unconditional `std::os::unix` imports. Phase
  1 moves shared path, `ext4` validation, and env helpers into
  `local-sandbox-core` / `local-sandbox-oci` and target-gates provider crates
  (`local-sandbox-vz` on macOS, `local-sandbox-linux` on Linux,
  `local-sandbox-windows` on Windows).
- **Enabling core runtime and network modules on Windows.** Several modules
  currently carry `#[cfg(unix)]` gates whose `#[cfg(not(unix))]` fallbacks
  silently disable live behavior: `AgentPortProxy` in `local-sandbox-core`
  (falling back to `FakePortProxy`, with `rcgen` and `tokio-rustls` currently
  under `[target.'cfg(unix)'.dependencies]`), `AgentSocketHandle::connect` and
  `ProtocolAgent` in `agent.rs`, `unix_process_definitely_dead` in `process.rs`
  (breaking crash recovery and stale-owner pruning unless implemented via
  `OpenProcess`/`GetExitCodeProcess`), and `FrameTap`, `stack::run_reactor`,
  `NetBackend`, and `SmoltcpNetworkManager` in `local-sandbox-net`. Phase 1
  generalizes these over a platform local-socket abstraction so Windows runs
  the exact same agent, proxy, and `smoltcp` code paths as Unix.
- **OCI, file-rename, and process-tree fixes.** `local-sandbox-oci` must accept
  Windows in `host_target_for`, support `RuntimeComponent::Openvmm`, set
  `FSCTL_SET_SPARSE` before `set_len` during zstd disk expansion (`sparse.rs`),
  report physical disk usage via `GetCompressedFileSizeW` (`image_cache.rs`),
  check `%USERPROFILE%` in `resolve_docker_config_dir` (`auth.rs`), and spawn
  `openvmm.exe` from its immutable digest-keyed cache path so concurrent
  runtime updates never fail with `ERROR_SHARING_VIOLATION` on a running `.exe`.
  In `local-sandbox-core`, `write_json_atomic` must drop the temp file handle
  before `fs::rename`, and in `local-sandbox-scb`, child-process cleanup should
  wrap spawned helpers (such as `op`) in a Job Object on Windows so child trees
  terminate cleanly.

### OpenVMM invocation, direct boot, and lifecycle

For each running microVM, `local-sandbox-windows` spawns a dedicated
`openvmm.exe` process assigned to a Windows Job Object configured with
`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`. If `local-sandbox-daemon.exe` crashes or
exits unexpectedly, the Windows kernel terminates every child `openvmm.exe`
automatically.

OpenVMM's direct Linux loader (`vm/loader/src/linux.rs`) loads both of our
existing GHCR kernel binaries without UEFI firmware: static ELF `vmlinux` on
`x86_64` (`vmlinux-x86_64`) and uncompressed ARM64 Linux `Image` (`ARMd` magic)
on `arm64` (`vmlinux-arm64`). The provisional Phase 1 launch topology (exact
CLI option syntax to be pinned against `openvmm.exe --help` during Phase 0)
configures:

- Direct Linux boot with `--kernel`, `--initrd`, and `--cmdline` (serial on
  `ttyS0` for `x86_64` or `ttyAMA0` for `arm64`, omitting Firecracker's
  `pci=off` flag whenever Virtio-PCI is used so Virtio-PCI devices enumerate
  normally).
- `--processors <vcpus>` and `--memory size=<mib>M` (adding `file=<path>` in
  Phase 2 only when `persist_processes` is requested).
- A single `virtio-blk` root disk attaching `<sandbox_dir>\disk.img` as
  `/dev/vda`.
- A single `virtio-vsock` device bound to the short Windows `AF_UNIX` socket
  base path, with bus selection (`mmio` or `pci`) locked by Phase 0 testing.
- Serial output (`--com1`) routed to a pipe or log file rather than inheriting
  the daemon console, preventing OpenVMM from entering interactive `Ctrl-Q`
  console mode.
- No `--net`, no `--kernel-vmnic`, no VMBus (`--hv`), and no graphics or UEFI
  devices.

For graceful shutdown in Phase 1, `process.stop()` sends the existing
guest-agent shutdown RPC over vsock port `1024` so the Linux kernel flushes
`ext4` buffers before halting, then waits briefly for `openvmm.exe` to exit
before falling back to Job Object termination. Phase 0 will verify whether
guest `LINUX_REBOOT_CMD_POWER_OFF` causes `openvmm.exe` to exit cleanly on its
own (unlike Firecracker `x86_64`, which required `reboot=k` + reboot), and
whether driving OpenVMM over its `--rpc` (`ttrpc` over Windows `AF_UNIX`)
control plane is warranted in Phase 1 or deferred to Phase 2 when `SaveVM` and
`RestoreVM` require it. Deferring `--rpc` until Phase 2 keeps Phase 1 insulated
from OpenVMM's still-evolving `vmservice.proto` interface unless Phase 0 shows
we need `ShutdownVM` for clean disk flush.

### Hybrid `virtio-vsock` on Windows `AF_UNIX` and the `hvsock` nuance

On Windows, OpenVMM implements Firecracker's exact hybrid vsock protocol over
Windows `AF_UNIX` sockets for both `virtio-vsock` (`--virtio-vsock-path`) and
VMBus `hvsock` (`--hv --vmbus-vsock-path`): host-to-guest callers connect to
`<base>`, send `CONNECT <port>\n`, and read `OK <id>\n`; guest-to-host
connections to `<port>` cause OpenVMM to connect to `<base>_<port>`.

Two Windows `AF_UNIX` constraints require explicit design up front:

1. **Short socket paths and avoiding `\\?\` verbatim prefixes.** Winsock
   `SOCKADDR_UN.sun_path` is limited to 107 usable UTF-8 bytes (108 including
   NUL). Because `FilesystemDiskManager` names sandbox directories with 36-byte
   UUIDs, `C:\Users\<user>\AppData\Local\local-sandbox\sandboxes\<uuid>\vsock.sock_1025`
   is already `100 + len(user)` bytes—exceeding our 96-byte Unix cap for every
   username and overflowing Winsock's 107-byte limit for usernames of 8 or more
   characters (and worse under deep `--instance-dir` paths). Meanwhile,
   RFC 0013's symlink fallback requires Administrator privileges or Developer
   Mode on Windows, and `Path::canonicalize()` on Windows produces `\\?\C:\...`
   verbatim prefixes that Winsock `AF_UNIX` rejects. On Windows, we therefore
   decouple the `AF_UNIX` socket directory from `<sandbox_dir>`, placing
   ephemeral sockets in a short, owner-DACL-protected per-sandbox directory
   (such as `%LOCALAPPDATA%\lsb\<12hex>\v` with `_1025` / `_1026` suffixes, or
   an unprivileged NTFS directory junction when overridden), updating
   `SmoltcpNetworkManager` so the vsock listener directory can differ from the
   sandbox disk directory, removing stale `AF_UNIX` reparse-point files before
   binding, and normalizing/stripping `\\?\` prefixes before passing paths to
   Winsock or OpenVMM.
2. **Half-close and handshake verification.** `AgentSocketHandle::connect`
   currently expects `OK <u32>\n` (rejecting bare `OK\n`), and Windows's
   `afunix.sys` driver has well-known half-close edge cases if a peer closes a
   socket with unread data or concurrent overlapped I/O after
   `shutdown(SD_SEND)`. Phase 0 must verify both OpenVMM's exact `OK` line
   format and full half-close draining across port forwarding and OCI tar
   streams (building on the `relay_connect_stream` + `SHUT_RDWR` cleanup
   already in `local-sandbox-guest-agent`).

Inside Linux, both `virtio_vsock` and Hyper-V's `hv_sock` register under
standard `AF_VSOCK` with 32-bit port numbers (Linux maps `AF_VSOCK` port
numbers to Hyper-V GUIDs automatically). Understanding why we pick
`virtio-vsock` over `hvsock`—and how upstream OpenVMM maturity could affect
future work—is central to this RFC:

- **`virtio-vsock` preserves one guest contract across all three OSes.** Our
  existing Linux kernel already builds `CONFIG_VIRTIO_VSOCKETS=y` for both
  `x86_64` and `arm64`, uses the exact `virtio_vsock` guest driver we already
  hardened on macOS and Linux, and works with minimal direct Linux boot on both
  architectures without ACPI or UEFI.
- **`hvsock` is documented as a targeted fallback, not a free swap.** VMBus is
  OpenVMM's older, more battle-tested Hyper-V device path and already
  participates in OpenVMM's snapshot pipeline. However, adopting
  `--hv --vmbus-vsock-path` would require compiling `CONFIG_HYPERV` and
  `CONFIG_HYPERV_VSOCKETS` into our kernel, debugging a second guest vsock
  driver (`hv_sock` per-connection VMBus offers with 2-second open timeouts),
  and solving ARM64 VMBus discovery (which typically expects ACPI/UEFI rather
  than minimal direct boot, weakening our ARM64 motivation).
- **Evolution as OpenVMM matures.** OpenVMM already implements `SaveRestore`
  for `virtio-blk`, `virtio-net`, `virtio-rng`, `virtio-rtc`, and both Virtio
  PCI and MMIO transports; `virtio-vsock` is the sole remaining Virtio device
  we use that lacks it. Staying on `virtio-vsock` means that as OpenVMM's
  Virtio and `--rpc` support matures (accelerated by our own Phase 2
  `virtio_vsock` `SaveRestore` contribution), Windows converges completely onto
  the same pure-Virtio guest model as macOS and Linux without ever taking on
  Hyper-V kernel or firmware complexity.

### Storage: NTFS sparse files, ReFS block cloning, and security DACLs

Our default `node24` disk image expands to a **30 GiB** (`32,212,254,720`
bytes) sparse raw `ext4` file whose allocated data is roughly 400–500 MiB.
Preserving sparseness on Windows is mandatory for usable creation latency and
disk footprint:

- **Sparse expansion on pull and unpack.** Whenever `local-sandbox-oci`
  allocates an empty unpack disk or decompresses `node24-*.ext4.zst`, it issues
  `FSCTL_SET_SPARSE` before `set_len` and skips zero runs so untouched regions
  allocate zero NTFS clusters.
- **ReFS block cloning and NTFS sparse cloning in `clone_image`.** On Windows,
  `clone_image` first attempts ReFS block cloning via
  `FSCTL_DUPLICATE_EXTENTS_TO_FILE`—giving near-instant copy-on-write on
  Windows 11 Dev Drives and ReFS volumes. Because a single
  `FSCTL_DUPLICATE_EXTENTS_TO_FILE` IOCTL is capped below 4 GiB, requires
  cluster-aligned offsets and lengths (4 KiB or 64 KiB on ReFS), requires
  `SetEndOfFile` first, and requires matching sparse/integrity flags on the
  same volume, the ReFS path loops in cluster-aligned chunks below 4 GiB and
  cleanly falls back on any unsupported-volume or refcount-limit error. On
  standard NTFS, `clone_image` creates a sparse destination
  (`FSCTL_SET_SPARSE`), enumerates allocated ranges via
  `FSCTL_QUERY_ALLOCATED_RANGES`, and copies only allocated extents—mirroring
  our Linux `SEEK_DATA` copier without materializing holes.
- **Owner-only NTFS DACLs on both write and read.** Restrictive permissions
  apply not only to secret material (`ca-key.pem`, daemon bearer tokens, SCB
  config) but also to per-sandbox directories and the Windows `AF_UNIX` socket
  directory—mirroring RFC 0013's `0700` confinement so another local user on a
  shared Windows machine cannot connect to `vsock.sock` (`CONNECT 1024`) and
  execute commands inside a sandbox. Read-side security validators
  (`prepare_instance_dir`, `read_runtime_config_secure`, CA key loaders) must
  verify owner-only NTFS DACLs and reject unexpected reparse points on Windows,
  rather than leaving those checks `#[cfg(unix)]`-only.
- **Defender I/O guidance.** Real-time Windows Defender scanning of multi-GB
  virtual disk images can slow `ext4` writes. `local-sandbox doctor` notes
  optional Defender exclusion or Windows Dev Drive guidance without modifying
  Defender configuration.

### OpenVMM binary sourcing, GHCR packaging, and GA signing

Microsoft's OpenVMM releases (`v0.6.0`) publish a vendored source tarball
(`openvmm-0.6.0-vendor.tar.gz`) rather than prebuilt `.exe` release assets.
Compiling `openvmm.exe` ourselves from that pinned vendor tarball provides a
reproducible, auditable supply chain with zero unverified crates.io downloads:

- **`openvmm-ghcr.yml` workflow.** Downloads the pinned Microsoft release
  vendor tarball, verifies its SHA-256 checksum against a constant in the
  repository, builds `openvmm.exe` offline (`cargo build --release --frozen
  --offline`, installing pinned `protoc` as the only build-time tool) on
  `windows-2025` (`windows-x86_64`) and `windows-11-arm` (`windows-arm64`), and
  publishes a multi-arch OCI artifact to
  `ghcr.io/vercel-labs/local-sandbox/openvmm` with artifact type
  `application/vnd.vercel.local-sandbox.openvmm.v1` containing the binary
  (`application/vnd.vercel.local-sandbox.openvmm.binary.v1`),
  `openvmm-manifest.json`
  (`application/vnd.vercel.local-sandbox.openvmm.manifest.v1`), OpenVMM's MIT
  `LICENSE`, and generated `THIRD_PARTY_NOTICES.txt` from the vendored
  `Cargo.lock`—mirroring `firecracker-ghcr.yml`.
- **Single-file runtime footprint.** OpenVMM loads `WinHvPlatform.dll`
  dynamically from `System32` and requires no UEFI firmware files for direct
  Linux boot (Phase 0 will confirm zero non-system CRT/DLL runtime
  dependencies).
- **Lockfile and daemon artifacts.** `runtime-lock.json` (`schema_version: 2`)
  adds `runners.openvmm` alongside `runners.vz` and `runners.firecracker` with
  `windows-x86_64` and `windows-arm64` entries. `daemon-ghcr.yml` adds Windows
  targets publishing both `local-sandbox-daemon-windows-<arch>.exe` and
  `local-sandbox-windows-<arch>.exe` (plus `THIRD_PARTY_NOTICES`), using
  PowerShell or `rustc -vV` rather than Git Bash `uname -m` (which commonly
  reports emulated `x86_64` on `windows-11-arm`).
- **Windows Authenticode signing as GA release hardening.** Because WHP does
  not require a code-signing entitlement and programmatic GHCR downloads do not
  attach browser Mark-of-the-Web (`Zone.Identifier`), Phase 0 and Phase 1 do
  not block on Authenticode signing. In parallel with Phase 1, we will pursue
  Windows Authenticode signing (Azure Trusted Signing via GitHub Actions OIDC,
  or Vercel's existing Authenticode HSM certificate) and add `signtool` +
  `signtool verify /pa` steps to `openvmm-ghcr.yml` and `daemon-ghcr.yml`
  before GA, updating only the pinned GHCR digests with zero code changes.

### Host diagnostics (`doctor`) and explicit `setup` contract

`local-sandbox doctor` probes five host conditions unprivileged and exposes
them in both text and `--json` (using `camelCase`, including
`saveRestoreSupported: false` in Phase 1 and `true` in Phase 2):

1. **OS version and `AF_UNIX` support:** Confirms Windows 11 (or Windows 10
   1803+ best-effort).
2. **WHP and virtualization diagnosis:** Combines three checks because
   `WHvGetCapability` alone returns only a boolean:
   - `LoadLibraryW("WinHvPlatform.dll")` (distinguishing `HypervisorPlatform`
     feature not installed from feature installed),
   - `WHvGetCapability(WHvCapabilityCodeHypervisorPresent)` (confirming the
     hypervisor is active), and
   - `IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED)` when the hypervisor
     is inactive (separating firmware VT-x/AMD-V disabled in BIOS/UEFI or
     unsupported nested VM from `hypervisorlaunchtype off` or pending reboot).
3. **Architecture and cached artifacts:** Confirms host arch (`windows-x86_64`
   or `windows-arm64`) and matching cached kernel, initrd, `node24` disk, and
   `openvmm.exe`.
4. **Storage capabilities:** Checks `FILE_SUPPORTS_SPARSE_FILES` and ReFS
   availability on the data directory, warning clearly on FAT32/exFAT or
   network shares.
5. **Process persistence readiness:** Reports `saveRestoreSupported`.

When `HypervisorPlatform` is missing and firmware virtualization is available,
`doctor` prints:

```powershell
dism /online /enable-feature /featurename:HypervisorPlatform /all /norestart
```

Phase 1 also commits to an explicit `local-sandbox setup` subcommand with a
strict, predictable contract:

- **Idempotent and non-elevating when ready:** If WHP is already active,
  `setup` exits 0 without triggering UAC.
- **Fail fast when elevation cannot help:** If firmware virtualization is
  disabled in BIOS/UEFI or the host is inside an unsupported nested VM, `setup`
  prints the diagnosis and exits non-zero without prompting for UAC.
- **Explicit UAC boundary:** Otherwise, in an interactive terminal (or with
  `--yes`), `setup` previews the exact DISM command, invokes it directly if
  already elevated or via `ShellExecuteExW("runas")` (noting that UAC launches
  in a separate elevated console whose stdout/stderr cannot be captured
  directly), maps DISM exit code `3010` (`ERROR_SUCCESS_REBOOT_REQUIRED`) to a
  clear "enabled, reboot required" success outcome, and maps `1223`
  (`ERROR_CANCELLED`) to a clean cancellation exit. In non-interactive mode
  without `--yes` (e.g., CI or headless callers), `setup` never pops a hidden
  UAC dialog and instead prints the manual command and exits non-zero.

### Phase 2: `ProcessPersistence` on OpenVMM

Phase 2 enables `persistent: "processes"` on Windows with two bounded pieces:

1. **`virtio_vsock` `SaveRestore` in OpenVMM.** Implement `SaveRestore` on
   `VirtioVsockDevice`—serializing queue state and device configuration,
   dropping active host socket relays, and emitting
   `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET` on restore so the Linux guest cleanly
   resets pre-pause sockets and `guest-agent` re-establishes port `1024` and
   port `1025`. Contribute this upstream to `microsoft/openvmm`, carrying it as
   a minimal patch atop the pinned vendor tarball only until an upstream
   release includes it.
2. **Paired sparse checkpoints and `active-base.mem` staging.** When
   `spec.persist_processes` is enabled, OpenVMM launches with file-backed guest
   RAM (`--memory size=<mib>M,file=<sandbox_dir>\active-base.mem`, created as
   an NTFS sparse file on the same NTFS volume as `checkpoints/<uuid>/` so
   OpenVMM's `SaveVM` hard-link succeeds). On pause, `SaveVM` pauses the VM and
   writes `manifest.bin`, `state.bin`, and hard-linked `memory.bin` alongside a
   cloned `disk.img`, then `openvmm.exe` exits cleanly so all Windows file
   mappings on `active-base.mem` are released before staging cleanup. On
   restore, `local-sandbox-windows` sparse-clones `memory.bin` into a fresh
   `active-base.mem` so the committed checkpoint stays immutable across
   repeated pause/resume cycles. Existing Phase 1 `persistent: "disk"`
   sandboxes continue working unchanged without `file=...` RAM backing.

### Phased rollout, verification, and Windows CI reality

Hardware and cloud verification established an important asymmetry between
Windows `x86_64` and `arm64`:

- **Standard GitHub-hosted Windows runners (`windows-2025` and `windows-11-arm`)
  do not expose WHP** (`HypervisorPresent = False`), and GitHub's larger
  Windows `x64` runners mark nested virtualization experimental and
  unsupported. Standard runners compile `openvmm.exe`,
  `local-sandbox-daemon.exe`, and `local-sandbox.exe`, run all unit, NTFS
  sparse/DACL, `AF_UNIX`, and `doctor --json` tests, and publish GHCR
  artifacts.
- **Cloud `x86_64` WHP is readily available.** Both Azure (`Dv5`/`Dsv5`/`Ddsv5`/
  `Ev5`/`Dv6` with `HypervisorPlatform` enabled) and AWS EC2 8th-gen Intel
  (`C8i`/`M8i`/`R8i` with `--cpu-options NestedVirtualization=enabled`)
  officially support nested Windows Hyper-V/WHP (~$0.37–$0.41/hr on-demand,
  less via Spot or ephemeral runners). GCP Compute Engine explicitly does not
  support Windows Hyper-V/WHP.
- **Windows `arm64` WHP currently requires bare-metal hardware.** No major
  public cloud ARM64 VM (Azure Cobalt `Dpsv6` / Ampere `Dpsv5`, AWS Graviton,
  GCP Axion) supports nested virtualization for Windows ARM64, and Apple
  Silicon M3/M4 macOS 15+ nested virtualization supports Linux ARM64 guests
  only—Parallels, VMware Fusion, and UTM do not support nested WHP inside a
  Windows 11 ARM64 guest. Live `windows-arm64` WHP validation therefore
  requires a physical ARM64 Windows host (such as a Snapdragon X laptop or mini
  PC, or a Windows Dev Kit 2023 registered as a self-hosted runner).

RFC 0014 gates each phase on concrete, falsifiable criteria:

- **Phase 0 (Empirical `x86_64` WHP spike, gates Stage 1):** On a real
  WHP-capable `x86_64` Windows host (Azure `D4ds_v5` / AWS `m8i.xlarge` or a
  local Windows 11 PC), prove all of the following:
  1. Offline build of `openvmm-0.6.0-vendor.tar.gz` succeeds on `windows-2025`
     with no non-system runtime DLLs.
  2. Direct boot of our existing `vmlinux-x86_64` + `initrd-x86_64.cpio.gz` into
     `guest-agent` PID 1 and `virtio-blk` mount of `node24-x86_64.ext4` succeed
     with cold boot under 3 seconds.
  3. `virtio-vsock` over Windows `AF_UNIX` passes host→guest port `1024`
     control RPC, guest→host port `1025` `eth0` frame relay into `smoltcp`
     (including Stage B TLS MITM, SCB substitution, and sustained multi-megabyte
     HTTP transfers without `afunix.sys` half-close stalls), and port `1026`
     two-pass OCI unpacking.
  4. Clean shutdown and Job Object termination leave zero leaked `openvmm.exe`
     processes and release all disk and socket handles.

  **Phase 0 fallback decision rule:** If Phase 0 hits a defect isolated to
  OpenVMM's `virtio-vsock` relay, evaluate an upstreamable fix vs. falling back
  to VMBus `hvsock` (weighing the kernel and ARM64 ACPI/UEFI cost explicitly).
  If Phase 0 hits a fundamental WHP, Linux loader, or stability blocker in
  OpenVMM itself, reopen the architecture around Managed WSL2 + Firecracker
  (`x86_64`-only) or Hyper-V HCS rather than advancing to Stage 1.
- **Phase 1 (Native Windows provider, disk-only):** Land `local-sandbox-win32`,
  shared crate Windows portability, `local-sandbox-windows`, `openvmm-ghcr.yml`,
  Windows targets in `daemon-ghcr.yml`, `doctor` + `setup`, and a live `whp_e2e`
  suite passing on `x86_64` WHP (alongside compile, unit, and `doctor` CI on
  both `windows-2025` and `windows-11-arm`). Live `windows-arm64` WHP
  validation follows once bare-metal ARM64 Windows hardware is provisioned,
  matching how RFC 0013 validated `linux-x86_64` KVM in CI while shipping
  compiled `linux-arm64` artifacts ahead of ARM64 KVM runner availability.
- **Phase 2 (`ProcessPersistence`):** Land `virtio_vsock` `SaveRestore`,
  OpenVMM `--rpc` `SaveVM`/`RestoreVM`, NTFS sparse `active-base.mem` staging,
  and multi-cycle pause/resume assertions in `whp_e2e`.

## Drawbacks

Adopting OpenVMM at `v0.6.0` brings earlier-adopter risk compared with
Firecracker. Microsoft explicitly notes that OpenVMM's CLI and gRPC/ttrpc
interfaces can evolve between `0.x` releases; pinning an exact release vendor
tarball insulates users from silent regressions, but every intentional OpenVMM
upgrade will require re-verifying flags and RPCs against `whp_e2e`. Until
Microsoft publishes official signed `openvmm.exe` release binaries, we also
maintain `openvmm-ghcr.yml` on `windows-2025` and `windows-11-arm` plus one
additional public GHCR package.

On the user experience side, fresh Windows installations still require a
one-time elevated `HypervisorPlatform` enablement and reboot (even if WSL2 is
already installed), Phase 1 omits `ProcessPersistence` until Phase 2 lands
`virtio-vsock` save/restore, and Windows ARM64 hosts run only `linux/arm64`
microVM images—there is no cross-architecture `linux/amd64` emulation inside
Windows ARM64 sandboxes (unlike Rosetta on Apple Silicon or Prism for native
Windows apps). Finally, because free GitHub-hosted Windows runners do not
expose WHP, automated live `whp_e2e` CI requires either ephemeral cloud
`x86_64` nested-virt runners or self-hosted Windows hardware, with bare-metal
hardware required for live ARM64 WHP testing.

## Rationale and alternatives

The strongest alternative to OpenVMM on WHP is a **managed private WSL2 utility
VM running RFC 0013's Linux Firecracker provider**. On `x86_64` Windows 11,
that approach reuses our proven Firecracker provider and sparse `Diff` process
persistence almost verbatim and works unprivileged on Windows Home. We did not
choose it as our primary architecture because it cannot run on Windows ARM64
laptops (no nested KVM in WSL2 on ARM64), requires editing the user's global
`.wslconfig` and restarting all other WSL2 distros via `wsl --shutdown`, keeps
a separate `vmmemWSL` Linux VM resident beneath every microVM, and awkwardly
straddles the SCB secret boundary between native Windows and WSL2. It remains
the clearest `x86_64`-only fallback if Phase 0 exposes an unresolvable blocker
in OpenVMM.

A second alternative is **native Hyper-V Host Compute Service (`vmcompute.dll`
/ HCS)** with VHDX images and `AF_HYPERV` (`hv_sock`). HCS is Microsoft's
battle-tested L1 virtualization API and supports both `x86_64` and `arm64`
without third-party VMM binaries, but it requires Windows Pro or Enterprise
(excluding Windows Home) and Administrator or `Hyper-V Administrators`
privileges, while diverging sharply from our raw `ext4`, `virtio-vsock`, and
snapshot architecture.

**QEMU (`-accel whpx`)** and **Cloud Hypervisor** were also evaluated and set
aside: QEMU lacks Windows `virtio-vsock` host relay support and brings heavier
boot latency and GPLv2 packaging complexity, while Cloud Hypervisor targets
Linux KVM and MSHV rather than Windows WHP. OpenVMM is the only actively
maintained, MIT-licensed Rust VMM combining unprivileged L1 WHP across `x86_64`
and `arm64`, direct Linux kernel boot, and Firecracker-compatible
`virtio-vsock` over Windows `AF_UNIX`.

Finally, **deferring native Windows in favor of WSL2-terminal-only usage**
would require zero new code beyond RFC 0013, but it leaves native Windows
consumers like `maintainer` without a local sandbox backend and leaves Windows
ARM64 developers without any supported path.

## Prior art

RFC 0011 and RFC 0013 established the direct-boot Linux kernel, PID 1
`guest-agent`, in-process `local-sandbox-net` (`smoltcp` + Stage A/B egress +
SCB), and Firecracker hybrid `virtio-vsock` bridge (`eth0` on port `1025`, OCI
unpack on port `1026`) that this RFC carries onto Windows unchanged. Microsoft's
OpenVMM (`microsoft/openvmm`) provides the WHP hypervisor backend, direct Linux
loader, `virtio-blk`, Windows `AF_UNIX` `virtio-vsock` relay, and `SaveVM` /
`RestoreVM` snapshot machinery. On the host side, `maintainer`'s native Windows
platform work (`vercel-labs/maintainer#51`, establishing DPAPI secrets, NTFS
DACLs, Task Scheduler services, `.cmd` shims, and `windows-2025` CI) defines
the Windows host conventions this provider pairs with, while `locald`'s
separation of an unprivileged runtime from an explicit privileged setup verb
models the `doctor` / `setup` boundary adopted here.

## Unresolved questions

### Must answer in Phase 0 (gates Stage 1)

1. **Offline vendor build and runtime DLL check:** Does
   `openvmm-0.6.0-vendor.tar.gz` build cleanly offline (`--frozen --offline`)
   on `windows-2025` and `windows-11-arm` with only `protoc` added, and does
   the resulting `openvmm.exe` have zero non-system runtime DLL dependencies?
2. **Direct Linux boot flags and `virtio` bus selection:** Which exact `v0.6.0`
   CLI flags (`--virtio-blk`, `--virtio-vsock-bus` PCI vs. MMIO, `--com1`) boot
   our existing Kata `vmlinux-x86_64` kernel cleanly on WHP, and does Kata
   `6.18.62` already include `CONFIG_VIRTIO_PCI=y` if PCI is preferred over
   MMIO?
3. **Windows `AF_UNIX` `virtio-vsock` handshake and half-close:** Does
   OpenVMM's `UnixSocketRelay` reply with `OK <u32>\n` as required by
   `AgentSocketHandle::connect`, and does draining reads after
   `shutdown(SD_SEND)` avoid `afunix.sys` reset/stall issues under sustained
   `eth0` traffic and OCI tar streams?
4. **Headless shutdown and `--rpc` necessity in Phase 1:** Does guest
   `LINUX_REBOOT_CMD_POWER_OFF` cleanly terminate `openvmm.exe` with flushed
   `virtio-blk` buffers when stdio is redirected, or does Phase 1 need OpenVMM's
   `--rpc` `ShutdownVM` call from day one?
5. **Tokio Windows `AF_UNIX` adapter choice:** Which minimal Windows `AF_UNIX`
   async adapter integrates cleanly with Tokio inside `local-sandbox-win32`
   without blocking runtime worker threads or leaking overlapped I/O handles on
   cancellation?

### Deferred to Phase 2 and ARM64 bring-up

6. **NTFS sparseness of OpenVMM's `memory.bin`:** When Phase 2 runs OpenVMM
   with `--memory size=2048M,file=active-base.mem` on an NTFS sparse file, do
   untouched guest pages remain unallocated holes across `SaveVM`, or does
   Phase 2 need a post-save `FSCTL_SET_ZERO_DATA` compaction pass and explicit
   verification that `openvmm.exe` releases all `active-base.mem` handles on
   exit?
7. **Bare-metal `windows-arm64` WHP bring-up:** Once physical Snapdragon X or
   Windows Dev Kit 2023 hardware is available, does `vmlinux-arm64` direct boot
   cleanly on ARM64 WHP with the same `virtio` bus and command-line flags as
   `x86_64`?

## Future possibilities

Once OpenVMM matures upstream—publishing official signed `openvmm.exe` release
binaries and shipping `virtio-vsock` save/restore—we can retire our
vendor-tarball compilation workflow in favor of pinning Microsoft's signed
release binaries directly, matching our Firecracker packaging model. On top of
Phase 2's sparse checkpoints and ReFS block cloning, Windows becomes a natural
target for fast `Sandbox.fork()` cloning workflows on Windows 11 Dev Drives.
Longer term, generalizing `local-sandbox setup` into a single cross-platform
host-onboarding command (covering Windows WHP enablement and Linux `kvm` group
setup while staying a no-op on macOS) gives every desktop platform one
consistent, auditable boundary between one-time privileged setup and
unprivileged daily execution.
