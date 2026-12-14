# RFC 0014: Native Windows Virtualization with OpenVMM and WHP

Status: stage-2
Date: 2026-12-10
Updated: 2026-12-11

## Summary

`guest-sandbox` should support hardware-virtualized microVM sandboxes natively
on Windows 11 (`windows-x86_64` in Phase 1, with Windows 10 1803+ best-effort
and arch-neutral code ready for `windows-arm64` once bare-metal hardware is
available) using Microsoft's MIT-licensed OpenVMM (`microsoft/openvmm`) on the
built-in Windows Hypervisor Platform (`WinHvPlatform.dll`), without requiring
WSL2, nested virtualization, Windows Pro, or Administrator privileges at
runtime.

RFC 0011 and RFC 0013 already shaped our guest and host around a minimal,
portable contract: direct Linux kernel boot (`vmlinux` and an initramfs
carrying `guest-sandbox-guest-agent` as PID 1), a pure OCI `ext4` root disk
formatted inside the guest, an in-process Rust network stack
(`guest-sandbox-net`) enforcing RFC 0010 Stage A/B egress policy and RFC 0012
Sandbox Credential Binding (SCB), and Firecracker-style hybrid `virtio-vsock`
carrying control RPCs, Layer-2 `eth0` Ethernet frames, and streamed OCI layer
unpacking over host Unix domain sockets. Meanwhile, `guest-sandbox-daemon`
already serves callers over localhost HTTP (`127.0.0.1`), so the daemon API
itself needs no Windows-specific IPC protocol.

OpenVMM fits that contract with striking precision. Running directly on L1
Windows Hypervisor Platform, it works unprivileged on both Windows 11 Home and
Pro, direct-boots our existing static ELF `vmlinux-x86_64` kernel without UEFI
firmware, exposes `virtio-blk` for raw `ext4` disks, and relays `virtio-vsock`
over Windows `AF_UNIX` sockets using Firecracker's exact hybrid `CONNECT <port>`
and `<path>_<port>` convention.

Because OpenVMM is still young (`v0.6.0`), this RFC scopes commitment strictly
to two stages: a bounded **Phase 0** empirical spike on a real WHP-capable
`x86_64` Windows host (with explicit pass/fail criteria and fallback rules),
followed by a **Phase 1** disk-persistent (`persistent: true`) Windows
provider on unmodified upstream OpenVMM. Process persistence (`persistent:
"processes"`) and `windows-arm64` artifact publication are deliberately
deferred to dedicated follow-up RFCs once Phase 1 ships and bare-metal ARM64
WHP hardware is validated.

## Motivation

`guest-sandbox` now boots hardware-virtualized Linux microVMs on Apple Silicon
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
Worse, WSL2 nested virtualization (`/dev/kvm`) is unavailable on consumer
Windows 11 ARM64 laptops such as Snapdragon X devices, blocking any clean
future path to ARM64 Windows.

Turning to Hyper-V's traditional management stack (`vmcompute.dll` / Host
Compute Service) avoids nested virtualization, but it excludes Windows Home
completely (requiring Pro, Enterprise, or Education) and requires Administrator
or `Hyper-V Administrators` privileges. Accepting that would abandon the
unprivileged developer experience we built on macOS and Linux, and it would
still force a divergent VHDX and `AF_HYPERV` host/guest stack without
Firecracker-style snapshots.

Windows Hypervisor Platform (`WinHvPlatform.dll`) breaks that trilemma. WHP is
Microsoft's built-in L1 user-mode hypervisor API: it ships on Windows 11 Home
and Pro, supports both `x86_64` and `arm64`, needs no nested virtualization,
and runs unprivileged once the `HypervisorPlatform` optional Windows feature is
enabled. Microsoft's open-source OpenVMM builds directly on WHP and already
speaks our direct-boot Linux and hybrid `virtio-vsock` contract. The design
question for this RFC is how to adopt OpenVMM responsibly—keeping our Linux
kernel, guest agent, and network stack unified across macOS, Linux, and Windows
while staying brutally minimal in Phase 1.

## Guide-level explanation

From the perspective of a developer, an SDK caller, or a native Windows host
like `maintainer`, a Windows sandbox behaves like a macOS or Linux sandbox.
`guest-sandbox-daemon.exe` serves the same `/v2/sandboxes` HTTP API on
`127.0.0.1`, enforces the same RFC 0010 egress policies and RFC 0012 SCB grants
in native Windows process memory, and boots the same Amazon Linux 2023 `node24`
rootfs (or any `linux/amd64` OCI image) without Administrator privileges at
runtime.

```mermaid
flowchart LR
    Daemon["guest-sandbox-daemon.exe (Windows native)<br/>ManagedSandboxProvider + guest-sandbox-net (smoltcp) + guest-sandbox-scb"]
    VMM["openvmm.exe (1 per VM, unprivileged)<br/>WinHvPlatform.dll (L1 WHP) + virtio-blk + virtio-vsock (no host NIC)"]
    VM["Linux 6.18 microVM (x86_64)<br/>PID 1 guest-agent + eth0 (IFF_TAP) + pure OCI ext4"]

    Daemon <-->|"Atomic Job Object + CLI launch"| VMM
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
Administrator command and a reboot.

Following the exact unprivileged model established for Linux in RFC 0013 (where
`doctor` prints `sudo usermod -aG kvm "$USER"` rather than wrapping `sudo`),
both `guest-sandbox-daemon.exe` and `guest-sandbox.exe` stay strictly
unprivileged at all times. Running `guest-sandbox doctor` probes whether
unprivileged WHP partitions can actually be created, checks firmware
virtualization if no hypervisor is running, verifies cached runtime artifacts,
and checks whether sandbox storage supports NTFS sparse files. When
`HypervisorPlatform` is missing, `doctor` prints the exact elevated `dism`
command and notes that a reboot is required.

### Unified guest isolation with zero host drivers

Once WHP is enabled, Windows reuses the exact guest contract established by RFC
0011 and RFC 0013. OpenVMM boots our existing Linux kernel and initramfs with a
single `virtio-blk` disk and a single `virtio-vsock` device—attaching no host
NIC, no Hyper-V virtual switch, and no Wintun or TAP kernel driver. Inside the
microVM, PID 1 (`guest-sandbox-guest-agent`) creates a standard Layer-2 `eth0`
interface and bridges Ethernet frames over `virtio-vsock` into our in-process
`guest-sandbox-net` stack on Windows. Outbound requests pass through our
existing `smoltcp` TCP/IP stack, Stage A/B egress filtering, and SCB credential
substitution in native Windows memory, triggering no Windows Firewall prompts
for guest egress or localhost port forwards.

OCI image unpacking uses the same zero-host-tooling approach: an ephemeral
initramfs microVM receives layer tarballs over `virtio-vsock` and formats the
`ext4` disk inside Linux, so Windows never needs `e2fsprogs` or container
tooling installed on the host.

### Disk persistence in Phase 1

In Phase 1, stopping a Windows sandbox flushes the guest `ext4` filesystem via
`AgentRequest::Sync` and terminates the microVM to free CPU and RAM while
preserving the disk across restarts (`persistent: true`). Production Vercel
Sandbox (`@vercel/sandbox`) persists the filesystem only (`persistent: true`),
while `persistent: "processes"` (`SandboxFeature::ProcessPersistence`) is a
`guest-sandbox`-only extension—so Phase 1 already gives Windows full
persistence parity with both production Vercel Sandbox and `maintainer`
(mirroring RFC 0013's Phase 1 Linux rollout). Callers that explicitly request
`persistent: "processes"` receive the standard unsupported-capability error
rather than silent downgrade.

## Reference-level explanation

### Ownership boundary and evidence status

This RFC draws a strict ownership line: Windows owns L1 hardware virtualization
(`WinHvPlatform.dll`), atomic process-tree teardown (Job Objects), sparse disk
storage (NTFS), and local IPC confinement (NTFS DACLs + `AF_UNIX`). OpenVMM
owns the user-mode VMM loop, Linux direct kernel loader, `virtio-blk`, and
hybrid `virtio-vsock` relay. `guest-sandbox` owns the HTTP daemon API,
`smoltcp` egress and SCB proxy, OCI unpacking, sparse disk lifecycle, and
`doctor` diagnostics. Cross-architecture emulation, Hyper-V vSwitch or Wintun
drivers, ReFS block cloning, UAC elevation wrappers, and WSL2 nested-VM
management are out of scope for Phase 1.

As of Stage 1 (following the Phase 0 empirical spike on `windows-2025` and a
live Windows 11 LTSC `x86_64` WHP host), all five Phase 0 technical gates are
verified; **zero** Windows provider code has merged into `main` yet, and every
new Windows crate, wrapper, or workflow added in Phase 1 must close a concrete
Windows gap, preserve `unsafe_code = "forbid"` in all shared crates without
affecting macOS or Linux behavior, and carry a clear retirement trigger where
applicable (such as retiring our `openvmm-ghcr.yml` compilation workflow once
Microsoft ships signed `openvmm.exe` release binaries).

### Public contracts: capabilities, binaries, and CLI flags

On Windows, the daemon advertises its provider identity through
`GET /capabilities` consistently with `apple-vz` and `kvm-firecracker`:

- `provider.provider`: `"whp-openvmm"`
- `provider.architectures`: `["x86_64"]` in Phase 1
- `provider.features`: omits `ProcessPersistence` (`provider.rs` rejects
  `persistent: "processes"` requests with
  `SandboxError::unsupported("persistent_processes")`)

Both host executables—`guest-sandbox-daemon.exe` (serving `/v2/sandboxes` on
`127.0.0.1:0` with bearer-token auth and `--instance-dir`) and
`guest-sandbox.exe` (`health`, `doctor`, `capabilities`, `runtime`, `image`,
`runtime-image`, `grants`)—remain strictly unprivileged. If an application
manifest is embedded, it sets both `asInvoker` and `longPathAware`.

Runtime overrides mirror RFC 0013: Windows reuses `--vmm-binary` and
`GUEST_SANDBOX_VMM_BINARY` to override the cached `openvmm.exe` path, extends
`RuntimeComponent` (`guest-sandbox runtime pull`) with `Openvmm`, and honors
the existing `GUEST_SANDBOX_ROOT_DIR` and `--instance-dir` storage overrides
(defaulting to `%LOCALAPPDATA%\guest-sandbox`).

### Workspace portability, `unsafe_code` quarantine, and existing bugs to fix

The workspace root `Cargo.toml` enforces `unsafe_code = "forbid"` across every
shared crate (`guest-sandbox-core`, `guest-sandbox-net`, `guest-sandbox-oci`,
`guest-sandbox-scb`, `guest-sandbox-daemon`, and `guest-sandbox-cli`), with
`guest-sandbox-linux` narrowly setting `unsafe_code = "deny"` and per-call
`#[allow(unsafe_code)]`.

Because `guest-sandbox-scb` sits below `guest-sandbox-core` and both
`guest-sandbox-scb` and `guest-sandbox-net` enforce `#![forbid(unsafe_code)]`,
cross-crate Win32 FFI is quarantined behind safe, `OwnedHandle`-based Rust
wrappers (`windows-sys`) in a tiny `[target.'cfg(windows)'.dependencies]`-only
leaf crate, `crates/guest-sandbox-win32` (`unsafe_code = "deny"` with explicit
per-call `// SAFETY:` comments). `guest-sandbox-win32` is strictly bounded to
**four cross-crate primitives**:

1. Handle-based owner-only NTFS DACL creation/verification and reparse-point
   validation (`SECURITY_ATTRIBUTES` + `GetSecurityInfo` +
   `FILE_FLAG_OPEN_REPARSE_POINT`).
2. NTFS sparse file IOCTLs (`FSCTL_SET_SPARSE`,
   `FSCTL_QUERY_ALLOCATED_RANGES`) and handle-based physical allocated size
   (`GetFileInformationByHandleEx(FileCompressionInfo)` or
   `GetCompressedFileSizeW`).
3. Process liveness (`OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION |
SYNCHRONIZE, FALSE, pid)` + `WaitForSingleObject(h, 0) == WAIT_OBJECT_0`,
   avoiding the classic `GetExitCodeProcess == STILL_ACTIVE (259)` bug, paired
   with `GetProcessTimes` creation timestamps against aggressive Windows PID
   reuse).
4. Verbatim `\\?\` prefix normalization after `Path::canonicalize()`.

Provider-private Win32 FFI—dynamic loading of `WinHvPlatform.dll` /
`WHvCreatePartition` probing and atomic VM process spawning with Job
Objects—stays inside `crates/guest-sandbox-windows` (`unsafe_code = "deny"`),
never bloating `guest-sandbox-win32`. macOS and Linux builds never compile
either crate.

Compiling and running the shared workspace cleanly on `x86_64-pc-windows-msvc`
requires fixing concrete Unix assumptions and latent Windows bugs audited in
HEAD (`3fd859e`):

- **Decouple provider crates and remove `fs2`.** Today `guest-sandbox-cli` and
  `guest-sandbox-daemon` unconditionally depend on `guest-sandbox-vz`,
  `guest-sandbox-linux`, and `libc` (and `guest-sandbox-net` unconditionally
  depends on `libc`), while `guest-sandbox-cli` bounces six `guest-sandbox-oci`
  types through `guest-sandbox-vz`. Phase 1 hoists shared default-dir, `ext4`,
  and env constants into `guest-sandbox-core` and `guest-sandbox-oci`,
  target-gates `guest-sandbox-{vz,linux,windows}`, `libc`, and
  `daemon/src/{vz_runtime,linux_runtime}.rs`, and deletes the unmaintained
  `fs2 0.4.3` crate across the workspace in favor of Rust 1.89+ stdlib
  `File::lock` / `try_lock` (already used in `disk.rs:964` under our Rust 1.95
  MSRV).
- **Retire silent `#[cfg(not(unix))]` runtime stubs.** Move `rcgen` and
  `tokio-rustls` out of `[target.'cfg(unix)'.dependencies]` in
  `guest-sandbox-core/Cargo.toml`, and lift the `#[cfg(unix)]` gates on
  `AgentPortProxy` (which currently degrades to `FakePortProxy`),
  `AgentSocketHandle::connect` / `ProtocolAgent`, `host_process_definitely_dead`
  (currently returning `false`, breaking recovery and orphan pruning), and
  `SmoltcpNetworkManager` / `VsockFrameTap` / `FrameTap` / `stack::run_reactor`
  in `guest-sandbox-net` (leaving only `NetFdTap` / `SocketPair` / `vm_net_fd`
  Unix-only). Add Windows console shutdown handlers (`ctrl_break`,
  `ctrl_close`, `ctrl_shutdown`) in `guest-sandbox-daemon/src/main.rs`.
- **Fix verified Windows file-sync, rename, and path bugs.**
  - `egress/ca.rs:876-894` (`sync_dir`) unconditionally calls
    `File::open(dir)?.sync_all()`, and `disk.rs:977-981` (`sync_path`) calls
    `sync_all()` on a read-only `File::open` handle—both fail with
    `ERROR_ACCESS_DENIED` on Windows (`FlushFileBuffers` requires write access
    on a regular file). Gate `sync_dir` behind `#[cfg(unix)]` (matching
    `disk.rs:983-991`) and open `sync_path` with write access or flush on the
    existing writer handle.
  - `disk.rs:1013-1027` (`write_json_atomic`) holds `file` open across both
    `fs::rename` and error-path `fs::remove_file`; close the handle before
    renaming or unlinking. Add bounded retry/backoff on `ERROR_ACCESS_DENIED` /
    `ERROR_SHARING_VIOLATION` for directory and atomic file renames
    (`disk.rs:518`, `daemon/src/lib.rs:992, 1023`, `ca.rs:408`) where Windows
    Defender real-time scanning can hold transient handles.
  - `net/src/manager.rs:1050, 1072` only case-folds containment checks on
    macOS, and `split_abs_parts` (`manager.rs:1099-1106`) drops
    `Component::Prefix` (drive letters), which would let `C:\foo` match
    `D:\foo` if naively enabled on Windows. Preserve drive prefixes and enable
    Windows case-folding.
  - Normalize `\\?\` verbatim prefixes centrally right after
    `Path::canonicalize()` (`daemon/src/lib.rs`, `cli/src/main.rs`,
    `net/src/manager.rs`) so verbatim paths never leak into `runtime.json`,
    Winsock, or OpenVMM CLI arguments.
- **`guest-sandbox-oci` Windows fixes.** Accept Windows in `host_target_for`,
  replace `#[cfg(target_os = "macos")]` / `not(macos)` fallthroughs in
  `RuntimeComponent` (`ALL`, `default_for_target`, `status`), set
  `FSCTL_SET_SPARSE` before `set_len` in `sparse.rs:179-181`, check
  `%USERPROFILE%` in `auth.rs:251` and pass `CREATE_NO_WINDOW` when spawning
  credential helpers (`auth.rs:342-376`, `scb/src/sources.rs:381`), and use
  handle-based allocated size in `image_cache.rs:1328-1332`.

### OpenVMM invocation, direct boot, and lifecycle

For each running microVM, `guest-sandbox-windows` spawns a dedicated
`openvmm.exe` process atomically bound to a per-VM Windows Job Object
(`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) using `CreateProcessW` with
`STARTUPINFOEXW` (`PROC_THREAD_ATTRIBUTE_JOB_LIST` +
`PROC_THREAD_ATTRIBUTE_HANDLE_LIST` + `CREATE_NO_WINDOW`). Atomic Job Object
assignment eliminates the spawn-to-assign race of `Command::spawn()` +
`AssignProcessToJobObject`, prevents unintended handle inheritance, suppresses
console flashes under GUI/IDE hosts, and guarantees zero orphaned `openvmm.exe`
processes if `guest-sandbox-daemon.exe` crashes.

OpenVMM's direct Linux loader (`vm/loader/src/linux.rs`) loads our existing
GHCR static ELF `vmlinux-x86_64` binary without UEFI firmware (and
`load_linux_arm64` loads uncompressed ARM64 `Image` binaries with `ARMd` magic
for future ARM64 bring-up). Phase 0 empirically verified the exact `v0.6.0`
Phase 1 launch topology—running with zero `--hv`, zero VMBus, and zero UEFI:

- `--single-process` so OpenVMM runs as a single process inside the per-VM Job
  Object rather than spawning a secondary mesh worker process.
- Direct Linux boot with `-k <vmlinux-x86_64>`, `-r <initrd-x86_64.cpio.gz>`,
  and `-c` (`console=ttyS0 8250.nr_uarts=1 panic=1 guest_sandbox.rosetta=0
guest_sandbox.net=vsock:1025 guest_sandbox.hostname=sbx-<short_id>`, omitting
  Firecracker's `pci=off` so Kata 6.18.62's compiled-in `CONFIG_VIRTIO_PCI`
  enumerates PCIe devices).
- `-p <vcpus>` and `-m <mib>M`.
- A minimal PCIe root complex and root port
  (`--pcie-root-complex rc0,segment=0,start_bus=0,end_bus=255,low_mmio=4M,high_mmio=1G --pcie-ecam-below-4gb --pcie-root-port rc0:rp0`)
  hosting `--virtio-blk file:<sandbox_dir>\disk.img,pcie_port=rp0` (Phase 0
  confirmed `file:C:\...` drive colons parse cleanly and `/dev/vda` mounts
  directly).
- `--virtio-vsock-bus mmio --virtio-vsock-path <short_socket_base>` (Phase 0
  verified both `mmio` and `pcie:rp1` cleanly; `mmio` needs only one root port).
- Serial output routed via `--com1 file=<log_path>` rather than inheriting the
  daemon console, while keeping OpenVMM's `stdin` pipe open for the lifetime of
  the VM.
- No `--net`, no `--kernel-vmnic`, no `--hv`/VMBus, and no graphics or UEFI
  devices.

For stopping a running sandbox in Phase 1, `guest-sandbox-windows` follows the
exact layering of RFC 0013: `ManagedSandboxProvider::stop` (`engine.rs:632-641`)
already flushes the guest `ext4` filesystem via `AgentRequest::Sync` before
invoking `ProcessSpawner::stop` (there is no guest-agent shutdown RPC in
`AgentRequest`, and `OpenvmmSpawner::stop` does not invert layering by calling
`ProtocolAgent`). Phase 0 verified that closing OpenVMM's held `stdin` pipe
causes its REPL controller to stop the VM cleanly (`vm stopped`, `exit code: 0`)
in under 1 ms (`~957 µs`) with committed `ext4` writes verified byte-for-byte
across cold restarts; `OpenvmmSpawner::stop` closes `stdin`, waits briefly for
clean exit, and falls back to Job Object termination if needed. For the
ephemeral OCI unpacker VM, Phase 0 confirmed guest `LINUX_REBOOT_CMD_POWER_OFF`
triggers ACPI S5 cleanly (`guest halted reason=PowerOff`), after which the
unpacker host closes `stdin` to exit OpenVMM cleanly. OpenVMM's `--rpc`
(`ttrpc` / `vmservice.proto`) control plane is therefore not needed in Phase 1.

### Windows `AF_UNIX` async I/O, short socket paths, and the `hvsock` nuance

On Windows, OpenVMM implements Firecracker's exact hybrid vsock protocol over
Windows `AF_UNIX` sockets (`CONNECT <port>\n` → `OK <u32>\n` for host→guest;
`<base>_<port>` for guest→host). Source inspection of
`vm/devices/virtio/virtio_vsock/src/connections.rs` confirms both that OpenVMM
tracks three independent half-close flags (`send_shutdown`, `receive_shutdown`,
`local_send_shutdown`) and that `CONNECT <port>\n` replies with `OK <u32>\n`,
matching `AgentSocketHandle::connect`.

Three concrete Windows `AF_UNIX` engineering rules keep this transport sound
and secure:

1. **Zero custom `unsafe` async I/O (`socket2` + `async-io`).** `tokio 1.54.1`
   and `mio 1.2.5` do not expose Windows `UnixStream`, `UnixListener`, or
   `AsyncFd`. Hand-rolling Win32 `OVERLAPPED`/IOCP FFI is a severe
   use-after-free hazard because `AsyncRead::poll_read` borrows stack buffers
   (`vsock_frames.rs:424`, `agent.rs:205`) under aggressive cancellation
   (`tokio::select!`, `tokio::time::timeout`, `task.abort()`), while wrapping
   blocking sockets in `spawn_blocking` leaks OS threads (up to 128 threads per
   sandbox under `AgentPortProxy`). Instead, we wrap **`socket2 0.6.5`**
   (already in `Cargo.lock`, with safe Windows `Domain::UNIX` +
   `SockAddr::unix` + `set_no_inherit`) inside **`async-io`** (`polling`/wepoll
   readiness) behind one concrete
   `guest_sandbox_core::runtime::local_socket::{LocalStream, LocalListener}`
   type (`tokio::net::Unix*` on Unix, zero-cost). Because readiness polling
   never holds in-flight kernel pointers to borrowed Rust buffers, it is
   cancel-safe, consumes zero blocking-pool threads, supports split read/write
   halves (`Arc<Async<Socket>>`), and wakes both `current_thread` and
   `multi_thread` Tokio runtimes. Phase 0 verifies `async-io::Async<Socket>`
   against real Windows 11 `afunix.sys` + OpenVMM under `select!` cancellation
   and `shutdown(SD_SEND)` half-close draining.
2. **Short decoupled socket directory (no NTFS junctions).** Winsock
   `SOCKADDR_UN.sun_path` is capped at 107 usable UTF-8 bytes (108 including
   NUL). Because `FilesystemDiskManager` names sandbox directories with 36-byte
   UUIDs, `%LOCALAPPDATA%\guest-sandbox\sandboxes\<uuid>\vsock.sock_1025`
   exceeds 107 bytes for any username of 8 or more characters, while symlinks
   require Admin/Developer Mode and NTFS directory junctions contradict
   reparse-point rejection and behave poorly with `afunix.sys`. On Windows,
   ephemeral sockets therefore **never** live inside `<sandbox_dir>`: they
   always live in a dedicated short per-sandbox directory
   (`%LOCALAPPDATA%\lsb\<12hex>\v`, with `_1025` / `_1026` suffixes, falling
   back to `%TEMP%\lsb\<8hex>\v` if `%LOCALAPPDATA%` exceeds 55 bytes).
   `SmoltcpNetworkManager` accepts an explicit short socket directory alongside
   `runtime_dir`, cleans up stale `IO_REPARSE_TAG_AF_UNIX` reparse-point files
   before binding, and deletes the per-sandbox socket directory on sandbox stop
   and delete.
3. **Atomic owner-only directory confinement.** Winsock `bind()` takes no
   `SECURITY_ATTRIBUTES`, so applying a DACL _after_ `bind()` leaves a race
   window where another local user can connect and send `CONNECT 1024`. We
   therefore create the short socket directory (and per-sandbox/instance
   directories) atomically with `CreateDirectoryW(path, &sa_owner_only)` using
   `SE_DACL_PROTECTED` and an explicit allowlist of `{TokenUser, SYSTEM,
BuiltinAdministrators}` (handling UAC split-token ownership cleanly). All
   read-side security checks (`prepare_instance_dir`,
   `read_runtime_config_secure`, CA key loaders) open files with
   `FILE_FLAG_OPEN_REPARSE_POINT`, reject `SYMLINK`/`MOUNT_POINT` reparse tags
   via `FileAttributeTagInfo`, and verify the DACL on the open handle via
   `GetSecurityInfo(handle)`—eliminating path-based TOCTOU attacks.

Inside Linux, both `virtio_vsock` and Hyper-V's `hv_sock` expose standard
`AF_VSOCK` with 32-bit ports. We choose `virtio-vsock` over VMBus `hvsock`
(`--hv --vmbus-vsock-path`) because `virtio-vsock` requires zero changes to our
minimal Linux kernel (`CONFIG_VIRTIO_VSOCKETS=y` is already compiled in), keeps
macOS, Linux, and Windows on one guest driver, and avoids pulling Hyper-V VMBus
and ACPI/UEFI discovery requirements into future ARM64 Linux direct boot.
VMBus `hvsock` stays documented strictly as a Phase 0 escape hatch if OpenVMM's
`virtio-vsock` relay hits an unfixable bug—recognizing that adopting `hvsock`
would require adding `CONFIG_HYPERV` + `CONFIG_HYPERV_VSOCKETS` to the kernel
and solving ARM64 ACPI/UEFI boot later.

### Storage: NTFS sparse files and Dev Drive guidance

Our default `node24` disk image expands to a **30 GiB** (`32,212,254,720`
bytes) sparse raw `ext4` file whose allocated data is roughly 400–500 MiB.
Phase 1 preserves sparseness end to end on NTFS without taking on ReFS
chunking complexity:

- **Sparse expansion on pull and unpack.** Whenever `guest-sandbox-oci` creates
  an empty unpack disk or decompresses `node24-x86_64.ext4.zst`, it sets
  `FSCTL_SET_SPARSE` before `set_len` and skips zero runs so untouched regions
  allocate zero NTFS clusters.
- **NTFS sparse `clone_image`.** On Windows, `clone_image` creates a sparse
  destination (`FSCTL_SET_SPARSE`), enumerates allocated extents via
  `FSCTL_QUERY_ALLOCATED_RANGES`, and copies only allocated ranges—replacing
  the current `fs::copy` fallback (which materializes 30 GiB dense). Because
  ReFS also supports `FSCTL_SET_SPARSE` and `FSCTL_QUERY_ALLOCATED_RANGES`,
  this single path works on both NTFS and Windows 11 Dev Drives with zero ReFS
  `< 4 GiB` chunking FFI.
- **Dev Drive recommendation over Defender exclusions.** Rather than advising
  users to carve manual Windows Defender folder exclusions (which weaken
  endpoint security and are frequently blocked by corporate Intune/tamper
  protection), `doctor` recommends placing `GUEST_SANDBOX_ROOT_DIR` on a
  **Windows 11 Dev Drive** if users hit disk I/O bottlenecks—giving Microsoft's
  native asynchronous Defender performance mode automatically.

### OpenVMM build, GHCR packaging, Authenticode signing, and Maintainer alignment

Inspection of `microsoft/openvmm`'s `openvmm-v0.6.0` release revealed three
critical supply-chain and packaging facts that shape our Windows workflows:

1. **`openvmm-0.6.0-vendor.tar.gz` contains only `vendor/` and `cargo_config`,
   not OpenVMM's source tree**, and `microsoft/openvmm` `Cargo.toml` requires
   **`rust-version = "1.97"`** (`edition = "2024"`), newer than
   `guest-sandbox`'s `1.95.0` (so `openvmm-ghcr.yml` sets
   `RUSTUP_TOOLCHAIN=1.97.0` to override `guest-sandbox`'s parent
   `rust-toolchain.toml`). `openvmm-ghcr.yml` checks out OpenVMM's exact
   **pinned git commit SHA** (`f5fbeb5b0eacb8540bdf2a7103d747e756260b65`),
   downloads and verifies `openvmm-0.6.0-vendor.tar.gz` by SHA-256, installs a
   SHA-256-pinned `protoc` binary, and builds strictly
   `cargo build --release --frozen --offline -p openvmm --no-default-features --features virt_whp`
   on `windows-2025` (`windows-x86_64` only in Phase 1). Stripping default
   features (`gdb`, `tpm`, `disklayer_sqlite`, `net_*`, other hypervisors)
   keeps the offline build at **18.17 MiB** raw (**5.05 MiB** `zstd -19`) with
   zero OpenSSL or SQLite C builds.
2. **Static CRT linking is mandatory on fresh Windows 11.** Rust's
   `x86_64-pc-windows-msvc` target dynamically links `VCRUNTIME140.dll` by
   default, which is _not_ preinstalled on fresh Windows 11. Both
   `openvmm-ghcr.yml` and Windows jobs in `daemon-ghcr.yml` build with
   `RUSTFLAGS="-C target-feature=+crt-static"` and run a CI `dumpbin /dependents`
   gate that fails if any non-`System32` DLL appears in the PE import table
   (verified clean in Phase 0: zero `VCRUNTIME140*.dll`).
3. **OCI packaging and immutable Windows installs.** `openvmm-ghcr.yml` pins
   all GitHub Actions to commit SHAs, reuses a parameterized
   `scripts/generate-third-party-notices.py` (custom upstream copyright header
   and broader SPDX coverage rather than another inline Python script),
   publishes zstd-compressed `openvmm-windows-x86_64.exe.zst`
   (`application/vnd.vercel.guest-sandbox.openvmm.binary.v1+zstd`, shrinking
   downloads 3.6x from 18.17 MiB to 5.05 MiB), `LICENSE`, and
   `THIRD_PARTY_NOTICES.txt` to `ghcr.io/vercel-labs/guest-sandbox/openvmm`
   (omitting a bespoke `openvmm-manifest.json` that no Rust client reads, using
   standard OCI manifest annotations instead), and attaches SLSA build
   provenance via `actions/attest-build-provenance`. `runtime-lock.json`
   (`schema_version: 2`) adds an optional `runners.openvmm` entry
   (backward-compatible for macOS/Linux). On Windows, `guest-sandbox-oci`
   deletes the redundant mutable `runtime_dir\openvmm.exe` alias and validates
   and spawns solely from content-addressed `by-sha256/<sha>/openvmm.exe` so
   running VMs or AV scanners never trigger `ERROR_SHARING_VIOLATION` during
   upgrades or lockstep rollbacks.
4. **Authenticode signing pulled up to Phase 1 external beta.** Although WHP
   does not require a hypervisor entitlement, Windows 11 **Smart App Control
   (SAC)** enforces at the OS Code Integrity layer independently of browser
   Mark-of-the-Web and hard-blocks unsigned unknown `.exe` binaries with no
   "Run Anyway" override, while corporate WDAC/AppLocker blocks unsigned
   binaries under `%LOCALAPPDATA%`. Unsigned builds are therefore used **only
   for internal Phase 0 spikes**. Before external Phase 1 beta, we wire
   Authenticode signing for `guest-sandbox-daemon.exe`, `guest-sandbox.exe`,
   and `openvmm.exe` via **Azure Artifact Signing** (rebranded from Azure
   Trusted Signing; GitHub Actions OIDC, no hardware HSM token) or Vercel's
   existing cloud-backed HSM Authenticode certificate (preferred if it already
   carries SmartScreen publisher reputation), verified with `signtool verify
/pa` in CI.
5. **Downstream `maintainer` alignment.** `daemon-ghcr.yml` keeps
   `daemon-manifest.json` at `schema_version: 2` (adding `windows-x86_64` with
   `.exe` filenames under `binaries` so existing macOS/Linux `maintainer`
   clients remain compatible). In `maintainer`, `selection.ts` (`schema: 3`)
   and `artifacts.ts` will be updated in a coordinated follow-up so
   `windows-x86_64` is optional or bumped to `schema: 4`, `.exe` layer names
   are read from `daemon-manifest.json`, `runtime pull` selects `openvmm`, and
   the spawned env allowlist includes `USERPROFILE`, `LOCALAPPDATA`,
   `SystemRoot`, and `TEMP`.

### Host diagnostics (`doctor`)

`guest-sandbox doctor` probes host readiness strictly unprivileged and reports
text and `--json` (`camelCase`, including `saveRestoreSupported: false` in
Phase 1):

1. **OS version and `AF_UNIX` support:** Confirms Windows 11 (or Windows 10
   1803+ best-effort).
2. **Ground-truth WHP probe:** Because `WinHvPlatform.dll` ships in `System32`
   even when `HypervisorPlatform` is disabled, `WHvCapabilityCodeHypervisorPresent`
   returns `TRUE` whenever VBS/HVCI or WSL2 is active, and
   `IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED)` returns `FALSE`
   whenever _any_ hypervisor is running, `doctor` uses a real unprivileged
   `WHvCreatePartition` + `WHvDeletePartition` call as its readiness truth.
   Only when partition creation fails does it check
   `WHvCapabilityCodeHypervisorPresent`: if `TRUE`, it diagnoses missing
   `HypervisorPlatform` (even with VBS/WSL2 active); if `FALSE`, it checks
   `PF_VIRT_FIRMWARE_ENABLED` to separate "VT-x/AMD-V disabled in BIOS/UEFI or
   unsupported nested VM" from "`HypervisorPlatform` disabled or
   `hypervisorlaunchtype off`."
3. **Architecture and cached artifacts:** Confirms `windows-x86_64` (returning
   a clear unsupported-architecture message on `windows-arm64` until ARM64
   bring-up completes) and matching cached kernel, initrd, `node24` disk, and
   `openvmm.exe`.
4. **Storage capabilities:** Checks `FILE_SUPPORTS_SPARSE_FILES` on the data
   directory, warning on FAT32/exFAT or network shares, and noting Windows 11
   Dev Drive as an optional performance tip.

When `HypervisorPlatform` is not yet enabled, `doctor` prints the exact
elevated command and reboot note:

```powershell
dism /online /enable-feature /featurename:HypervisorPlatform /all /norestart
```

### Phased rollout, verification, and Windows CI reality

Hardware and cloud verification established a sharp asymmetry between Windows
`x86_64` and `arm64`:

- **Standard GitHub-hosted Windows runners (`windows-2025` and `windows-11-arm`)
  do not expose WHP** (`HypervisorPresent = False`), and GitHub's larger
  Windows `x64` runners mark nested virtualization experimental and
  unsupported. Standard `windows-2025` runners build `openvmm.exe`,
  `guest-sandbox-daemon.exe`, and `guest-sandbox.exe`, verify PE imports with
  `dumpbin /dependents`, run unit, NTFS sparse/DACL, `AF_UNIX`, and `doctor
--json` tests, and publish GHCR artifacts.
- **Cloud `x86_64` WHP is readily available.** Both Azure (`Dv5`/`Dsv5`/`Ddsv5`/
  `Ev5`/`Dv6` with `HypervisorPlatform` enabled) and AWS EC2 8th-gen Intel
  instances (`C8i`/`M8i`/`R8i` with `--cpu-options NestedVirtualization=enabled`)
  officially support nested Windows Hyper-V/WHP (~$0.37–$0.41/hr on-demand,
  less via Spot or ephemeral runners). GCP Compute Engine explicitly does not
  support Windows Hyper-V/WHP.
- **Windows `arm64` WHP currently requires bare-metal hardware.** No major
  public cloud ARM64 VM (Azure Cobalt `Dpsv6` / Ampere `Dpsv5`, AWS Graviton,
  GCP Axion) supports nested virtualization for Windows ARM64, and Apple
  Silicon M3/M4 macOS 15+ nested virtualization supports Linux ARM64 guests
  only—Parallels, VMware Fusion, and UTM do not support nested WHP inside a
  Windows 11 ARM64 guest. Because we will not publish unbooted hypervisor
  binaries into `runtime-lock.json`, Phase 1 ships `windows-x86_64` artifacts
  only and defers `windows-arm64` publication until a physical Snapdragon X or
  Windows Dev Kit 2023 machine passes live WHP E2E.

RFC 0014 gates advancement on concrete, falsifiable criteria:

- **Phase 0 (Empirical `x86_64` WHP spike, gates Stage 1):** On a real
  WHP-capable `x86_64` Windows host (Azure `D4ds_v5` / AWS `m8i.xlarge` or a
  local Windows 11 PC), prove all five items:
  1. Offline build of pinned OpenVMM `v0.6.0` commit +
     `openvmm-0.6.0-vendor.tar.gz` succeeds on `windows-2025` with Rust `1.97+`
     and `+crt-static`, passing `dumpbin /dependents` with zero non-`System32`
     DLLs.
  2. Direct boot of our existing `vmlinux-x86_64` + `initrd-x86_64.cpio.gz` into
     `guest-agent` PID 1 and `virtio-blk` mount of `node24-x86_64.ext4`
     (including Windows drive-colon path parsing) succeed with cold boot under
     3 seconds.
  3. `async-io::Async<socket2::Socket>` over Windows `AF_UNIX` + OpenVMM
     `virtio-vsock` passes host→guest port `1024` control RPC, guest→host port
     `1025` `eth0` frame relay into `smoltcp` (Stage B TLS MITM, SCB
     substitution, sustained multi-MB transfers, `select!` cancellation, and
     `shutdown(SD_SEND)` half-close draining without `afunix.sys` stalls), and
     port `1026` two-pass OCI unpacking.
  4. `AgentRequest::Sync` flushes guest `ext4` writes through `virtio-blk`
     cleanly before Job Object termination, the ephemeral unpacker VM exits
     cleanly on guest `LINUX_REBOOT_CMD_POWER_OFF`, and zero `openvmm.exe`
     processes or locked handles remain.
  5. Ground-truth `WHvCreatePartition` + `WHvDeletePartition` runs cleanly
     unprivileged on a Windows 11 host with VBS/WSL2 active.

  **Phase 0 fallback decision rule:** If Phase 0 hits a defect isolated to
  OpenVMM's `virtio-vsock` relay or `async-io` on `afunix.sys`, evaluate an
  upstreamable fix (or alternative readiness adapter) vs. falling back to VMBus
  `hvsock` (weighing the kernel and future ARM64 ACPI/UEFI cost explicitly). If
  Phase 0 hits a fundamental WHP, Linux loader, or stability blocker in OpenVMM
  itself, reopen the architecture around Managed WSL2 + Firecracker or Hyper-V
  HCS rather than advancing to Stage 1.

- **Phase 1 (`windows-x86_64`, disk-only):** Land `guest-sandbox-win32`,
  shared crate Windows portability and bug fixes, `guest-sandbox-windows`,
  `openvmm-ghcr.yml`, `daemon-ghcr.yml` Windows targets, `doctor`, live
  `whp_e2e` passing on `x86_64` WHP, and Authenticode signing before external
  beta.

## Drawbacks

Adopting OpenVMM at `v0.6.0` brings earlier-adopter risk compared with
Firecracker. Microsoft notes that OpenVMM's CLI interface can evolve between
`0.x` releases; compile-time lockstep pinning in `runtime-lock.json` plus
content-addressed `by-sha256/<sha>/` installs protect users from silent version
skew, but every intentional OpenVMM upgrade must be re-verified against
`whp_e2e`. Until Microsoft publishes official signed `openvmm.exe` release
binaries, we also maintain `openvmm-ghcr.yml` (tracking OpenVMM's `1.97+` Rust
toolchain independently of `guest-sandbox`'s `1.95.0`) plus one additional
public GHCR package.

On the user experience side, fresh Windows 11 installations still require a
one-time elevated `HypervisorPlatform` enablement and reboot (even if WSL2 or
Docker Desktop is already installed). Phase 1 supports `windows-x86_64` and
filesystem persistence (`persistent: true`) only—giving full persistence parity
with production Vercel Sandbox (`@vercel/sandbox`), while leaving
`guest-sandbox`'s `persistent: "processes"` extension (`ProcessPersistence`)
to a follow-up RFC—and automated live `whp_e2e` CI requires either ephemeral
cloud `x86_64` nested-virt runners or self-hosted Windows hardware rather than
free GitHub-hosted Windows runners.

## Rationale and alternatives

The strongest alternative to OpenVMM on WHP is a **managed private WSL2 utility
VM running RFC 0013's Linux Firecracker provider**. On `x86_64` Windows 11,
that approach reuses our proven Firecracker provider and sparse `Diff` process
persistence almost verbatim and works unprivileged on Windows Home. We did not
choose it as our primary architecture because it cannot extend to Windows ARM64
laptops (no nested KVM in WSL2 on ARM64), requires editing the user's global
`.wslconfig` and restarting all other WSL2 distros via `wsl --shutdown`, keeps
a separate `vmmemWSL` Linux VM resident beneath every microVM, and awkwardly
straddles the SCB secret boundary between native Windows and WSL2. It remains
the clearest fallback if Phase 0 exposes an unresolvable blocker in OpenVMM.

A second alternative is **native Hyper-V Host Compute Service (`vmcompute.dll`
/ HCS)** with VHDX images and `AF_HYPERV` (`hv_sock`). HCS is Microsoft's
battle-tested L1 virtualization API and needs no third-party VMM binary, but it
requires Windows Pro or Enterprise (excluding Windows Home) and Administrator
or `Hyper-V Administrators` privileges, while diverging sharply from our raw
`ext4`, `virtio-vsock`, and direct-boot architecture.

**Writing a first-party Rust WHP VMM**, **QEMU (`-accel whpx`)**, and **Cloud
Hypervisor** were also ruled out: `WinHvPlatform.dll` is a low-level
`/dev/kvm`-equivalent API requiring a full Linux loader, interrupt controller,
and Virtio device stack; QEMU lacks Windows `virtio-vsock` host relay support
and brings heavier boot latency and GPLv2 packaging; and Cloud Hypervisor does
not target Windows WHP. Finally, **deferring native Windows in favor of
WSL2-terminal-only usage** leaves native Windows tools such as `maintainer`
without a local sandbox backend.

## Prior art

RFC 0011 and RFC 0013 established the direct-boot Linux kernel, PID 1
`guest-agent`, in-process `guest-sandbox-net` (`smoltcp` + Stage A/B egress +
SCB), and Firecracker hybrid `virtio-vsock` bridge (`eth0` on port `1025`, OCI
unpack on port `1026`) that this RFC carries onto Windows unchanged. Microsoft's
OpenVMM (`microsoft/openvmm`) provides the WHP hypervisor backend, direct Linux
loader, `virtio-blk`, and Windows `AF_UNIX` `virtio-vsock` relay. On the host
side, `maintainer`'s native Windows platform work (`vercel-labs/maintainer#51`,
establishing DPAPI secrets, NTFS DACLs, Task Scheduler services, `.cmd` shims,
and `windows-2025` CI) defines the Windows host conventions this provider pairs
with.

## Unresolved questions

Phase 0 empirically resolved Questions 1–4 from Stage 0, and Phase 1
implementation + live nested-WHP qualification (`whp_e2e` on Windows 11 LTSC
`x86_64`) verified the full `WindowsProvider` stack end-to-end:

- Published and SLSA-attested offline OpenVMM `v0.6.0` `+crt-static` binary
  (`18.17 MiB` uncompressed / `5.05 MiB` `zstd -19`, zero non-`System32` DLLs)
  pinned in `runtime-lock.json` (`schema_version: 2`) with immutable
  `by-sha256/<sha>/openvmm.exe` installs.
- Direct Kata `vmlinux-x86_64` + `node24` (`v24.23.0`) boot via
  `--single-process`, PCIe `virtio-blk`, MMIO `virtio-vsock`, and bounded
  `--com1 stderr` logging (`4 MiB` pipe cap) with zero `--hv`.
- `WindowsProvider` live E2E (`whp_e2e`, `34.85 s` total): capabilities +
  fail-closed `persistent: "processes"` rejection, `exec` + file I/O,
  `AgentPortProxy` HTTP route forwarding, `eth0` ↔ `v_1025` ↔ `smoltcp` host
  loopback under `deny_all`, `persistent: true` cold stop/start disk
  persistence, Stage B TLS MITM + SCB placeholder secret substitution over
  HTTPS, two-pass `v_1026` OCI layer unpacking (`5.18 MB` allocated / `128 MiB`
  logical NTFS sparse), and zero leaked `openvmm.exe` processes.
- Unprivileged `guest-sandbox doctor --json` reporting `provider: "whp-openvmm"`,
  `whp: { state: "ready" }`, `sparseStorage: { state: "supported", filesystem: "NTFS" }`,
  and the Windows 11 Dev Drive tip.

One operational item remains in flight ahead of Phase 1 external beta:

1. **Authenticode signing rollout:** Selected Vercel's existing Azure Artifact
   Signing account (`vercel-cli-signing`, `vercel-cli` certificate profile) via
   GitHub Actions OIDC (`windows-code-signing` environment, staged in
   [#31](https://github.com/vercel-labs/guest-sandbox/pull/31)); awaiting IT
   app-registration provisioning (`AZURE_CLIENT_ID`) before republishing signed
   `openvmm.exe` and Windows daemon/CLI release binaries.

## Future possibilities

- **Follow-up RFC for Windows `ProcessPersistence` (Phase 2):** OpenVMM already
  implements `SaveVM` / `RestoreVM` on WHP (`x86_64` and `arm64`) for Virtio
  PCI/MMIO, `virtio-blk`, `virtio-rng`, and 16550 serial, and
  `openvmm_helpers/src/shared_memory.rs` reuses a pre-sized backing file via
  `CreateFileMappingW`. Once Phase 1 ships, a dedicated RFC can specify
  upstreaming `SaveRestore` for OpenVMM's `VirtioVsockDevice` (emitting
  `VIRTIO_VSOCK_EVENT_TRANSPORT_RESET` on restore) and empirically verifying
  NTFS sparse `active-base.mem` hard-linking, mapped-page-writer flush
  ordering, and Defender shared-inode teardown against `SaveVM`.
- **Follow-up RFC for bare-metal `windows-arm64` bring-up:** Keep Phase 1 Rust
  code arch-neutral, then validate `vmlinux-arm64` direct boot and `whp_e2e` on
  physical Snapdragon X or Windows Dev Kit 2023 hardware before publishing
  `windows-arm64` artifacts in `openvmm-ghcr.yml`, `daemon-ghcr.yml`, and
  `runtime-lock.json` (noting that Windows ARM64 microVMs run `linux/arm64`
  images only, with no cross-arch `linux/amd64` emulation).
- **Retiring our OpenVMM compilation workflow:** If Microsoft begins publishing
  official signed `openvmm.exe` binaries on GitHub releases, we can retire
  `openvmm-ghcr.yml`'s Rust build in favor of pinning Microsoft's release
  binaries directly, matching our Firecracker packaging model.
- **ReFS Dev Drive block cloning and `Sandbox.fork()`:** Once Dev Drive usage
  is measured (or when `Sandbox.fork()` lands across providers), adding chunked
  `< 4 GiB` ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE` cloning gives near-instant
  copy-on-write on Windows 11 Dev Drives.
- **Cross-platform `guest-sandbox setup`:** If user feedback shows that
  one-time privileged host onboarding (Windows `HypervisorPlatform`, Linux
  `kvm` group) merits an explicit opt-in CLI verb beyond `doctor`'s printed
  command, we can design a single cross-platform `setup` contract cleanly in a
  separate RFC.
