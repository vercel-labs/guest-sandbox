# RFC 0016: Cross-Platform `Sandbox.fork()` (Disk and Live-Process Branching)

Status: stage-0
Date: 2026-12-11
Updated: 2026-12-11

## Summary

`guest-sandbox` should implement `Sandbox.fork()` (`POST /v2/sandboxes/{sandbox_name}/fork`, currently returning `501 unsupported`) across macOS, Linux, and Windows, enabling callers and coding-agent workflows to branch an existing sandbox into one or more independent child sandboxes with copy-on-write storage and strict network/credential isolation.

To keep the contract honest across hypervisors without delaying cross-platform utility, this RFC splits `fork` into two explicit, capability-negotiated modes that mirror our existing `persistent` model:

1. **Disk fork (`mode: "disk"`, default):** Available on **all three platforms** (macOS APFS `clonefile`, Linux `FICLONE` / sparse extent copy, Windows ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE` / NTFS sparse copy). Flushes guest dirty pages when the source is running, clones the source's ext4 root disk into a new sandbox directory, and cold-boots the forked sandbox with a fresh guest identity, network stack, and empty credential grants.
2. **Live-process fork (`mode: "processes"`):** Available on **macOS** (`Virtualization.framework` `.vzstate` + APFS `clonefile`) and **Linux** (Firecracker `Diff` snapshot + sparse `vm.mem` / `MAP_PRIVATE`), gated behind `SandboxFeature::ProcessFork` (and returning `501 unsupported` on Windows Phase 1 until OpenVMM supports `VirtioVsockDevice` `SaveRestore`). Forks a stopped-with-checkpoint or running persistent-process sandbox into an independent VM with live processes and RAM intact, while starting with a fresh `guest-sandbox-net` session, cloned egress CA trust continuity, and zero active SCB credential grants.

## Motivation

Today, branching a sandbox in `guest-sandbox` requires taking an explicit snapshot (`POST /v2/sandboxes/sessions/{id}/snapshot`), waiting for a cold stop or snapshot copy, and creating a new sandbox from that snapshot—and even then, live processes are lost and the `@vercel/sandbox` SDK's `Sandbox.fork()` endpoint fails closed with `501 unsupported` (`sdk_fork_sandbox_unsupported` in `crates/guest-sandbox-daemon/src/sandbox_sdk.rs`).

For coding agents, parallel test runners, and speculative execution (trying two refactors or dependency upgrades from the same warm build cache or running dev server), `Sandbox.fork()` is the natural primitive:

- **Warm build/install branching on every OS:** A single `npm install` or `cargo build` sandbox can be forked in milliseconds via APFS `clonefile`, Linux `FICLONE`, or Windows 11 Dev Drive ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE` without duplicating physical disk blocks.
- **Concurrent speculative agents with live state on macOS and Linux:** Both `guest-sandbox-vz` (RFC 0011) and `guest-sandbox-linux` (RFC 0013) already implement paired immutable checkpoints (`checkpoints/<uuid>/` with `0400 disk.img` + VM memory/device state), per-sandbox isolated `smoltcp` network sessions, and persisted egress CA keypairs for TLS continuity. Exposing `fork` turns that existing machinery into a first-class user capability.
- **SDK parity:** Implementing `POST /v2/sandboxes/{sandbox_name}/fork` closes one of the largest remaining local-meaningful `501 unsupported` gaps in `guest-sandbox-daemon`'s `@vercel/sandbox` v2/v3 compatibility layer.

## Guide-level explanation

From a caller's perspective, forking a sandbox produces a brand-new, independent sandbox whose filesystem (and optionally live memory/processes) starts as an exact point-in-time copy of the source sandbox:

```ts
// Disk fork (works on macOS, Linux, and Windows):
const branch = await sandbox.fork({ name: "experiment-a" });

// Live-process fork (macOS and Linux when ProcessFork is advertised):
const liveBranch = await sandbox.fork({
  name: "experiment-live",
  mode: "processes",
});
```

Key behavioral guarantees the caller can rely on:

- **Source independence:** Mutating files, stopping, or deleting the fork never affects the source sandbox, and mutating or deleting the source never invalidates an existing fork.
- **Fresh host identity and routes:** Each fork receives a new `SandboxId`, its own per-sandbox `smoltcp` network session and `guest-sandbox-net` socket directory, and newly allocated loopback host ports for any copied routes.
- **Fail-closed security on fork:** Consistent with RFC 0012, forks inherit **zero active SCB credential grants**. Network policy defaults to the source sandbox's policy (or an explicit override in the fork request), and callers must explicitly attach any SCB grants the forked sandbox is allowed to use.
- **Explicit capability negotiation:** `GET /capabilities` advertises `SandboxFeature::Fork` on all VM providers (and in-memory mode) and `SandboxFeature::ProcessFork` on providers that support live memory branching (macOS VZ and Linux Firecracker). Requesting `mode: "processes"` on a provider without `ProcessFork` fails closed with `501 unsupported` (`fork_processes`).

## Reference-level explanation

### 1. Contract and SDK API

Add the following types and trait method to `guest-sandbox-core`:

- `SandboxFeature::Fork` — disk-level `fork_sandbox` is supported.
- `SandboxFeature::ProcessFork` — live-process (`mode: "processes"`) `fork_sandbox` is supported.
- `ForkMode` enum: `Disk` (default) | `Processes`.
- `ForkSandboxRequest`:
  - `name: Option<String>` — optional unique sandbox name for the fork.
  - `mode: ForkMode` — defaults to `ForkMode::Disk`.
  - `persistent: Option<bool>` — defaults to the source sandbox's `persistent` setting.
  - `persist_processes: Option<bool>` — defaults to `true` when `mode == ForkMode::Processes`, else `false`.
  - `labels: Option<BTreeMap<String, String>>` — overrides or inherits source labels.
  - `network_policy: Option<NetworkPolicy>` — optional policy override (defaults to the source's current policy).
  - `timeout_ms: Option<u64>` — optional timeout override.
- `SandboxProvider::fork_sandbox(&self, source_id: SandboxId, request: ForkSandboxRequest) -> ProviderFuture<'_, SandboxInfo>` with a default implementation returning `SandboxError::unsupported("sandbox_fork")`.

In `crates/guest-sandbox-daemon/src/sandbox_sdk.rs`:

- Replace `sdk_fork_sandbox_unsupported` on `POST /v2/sandboxes/{sandbox_name}/fork` with `sdk_fork_sandbox`.
- Resolve `sandbox_name` via `resolve_sdk_sandbox_id`, parse the optional JSON body, call `state.fork_sandbox(source_id, request)`, and return the standard `{ "sandbox": ..., "session": ... }` response matching `create_sandbox`.

### 2. Disk fork (`mode: "disk"`) lifecycle

Works identically across macOS, Linux, and Windows (both `Running` and `Stopped` sources):

1. **Acquire per-sandbox operation lock** on `source_id` so concurrent stops, snapshots, or deletes cannot race the disk copy.
2. **Quiesce filesystem if `Running`:** Send `AgentRequest::Sync` to flush guest ext4 journal and dirty page-cache buffers to `disk.img` (reusing the exact quiescence path already used by `create_snapshot` and `stop_sandbox`).
3. **Stage new sandbox directory:** Allocate a new `SandboxId`, create its owner-only sandbox directory, and clone `source/disk.img` into `fork/disk.img` via `clone_image` (APFS `clonefile` on macOS, `FICLONE` / sparse extent copy on Linux, ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE` / NTFS sparse copy on Windows).
4. **Boot the fork:** Start a fresh `SmoltcpNetworkManager` session (with the inherited or overridden `NetworkPolicy` and **zero SCB grants**), boot the VM with `DiskBootMode::ExistingDisk` and a fresh guest hostname (`sbx-<fork_short_id>`), allocate fresh host route ports if requested, and return `SandboxInfo` in `Running` state.
5. **Cleanup on failure:** If any step before the fork reaches `Running` fails, delete the staged fork directory and release its network/route handles without mutating the source sandbox.

### 3. Live-process fork (`mode: "processes"`) lifecycle

Supported on macOS (`VzProcessSpawner`) and Linux (`FirecrackerSpawner`), where paired checkpoints already exist:

1. **Validate capability:** Verify `ProcessFork` is enabled on the provider; otherwise fail closed with `SandboxError::unsupported("fork_processes")`.
2. **Obtain a paired immutable checkpoint (`vm.state` + `vm.mem` + `0400 disk.img`):**
   - If the source is **`Stopped` with saved state**, validate its existing checkpoint (`validate_restore`) and clone the checkpoint directory into the fork's sandbox directory without modifying the source's checkpoint.
   - If the source is **`Running`**, add a `ProcessSpawner::checkpoint_live(&self, handle, sandbox_dir) -> SandboxResult<PathBuf>` hook (or pause → save checkpoint → resume source):
     - **Linux Firecracker:** Pause microVM (`PATCH /vm { "state": "Paused" }`), write a sparse `Diff` snapshot (`PUT /snapshot/create`), copy the paired checkpoint + overlaid sparse `vm.mem` + cloned `disk.img` into the fork directory, and resume the source microVM (`PATCH /vm { "state": "Resumed" }`).
     - **macOS `Virtualization.framework`:** Pause VM, save `.vzstate` + APFS `clonefile` of `disk.img` into the fork directory, and resume the source VM.
3. **Stage B egress CA continuity (RFC 0011 / RFC 0012):**
   - A live-forked guest already trusts the source sandbox's Stage B interception CA inside its running processes (`NODE_EXTRA_CA_CERTS`, OpenSSL trust store).
   - Copy the source's persisted host-only `0600` egress CA keypair (`egress-ca-keypairs/<source_id>.pem`) to `egress-ca-keypairs/<fork_id>.pem` (owner-only `0600`) so the fork's `SmoltcpNetworkManager` can mint leaf certs trusted by live guest processes while keeping the two sandboxes' lifecycle cleanup completely independent.
   - Do **not** copy any SCB grants, host service bindings, or in-flight TCP connections; existing guest TCP sockets observe normal disconnect/reset on the new `smoltcp` session and reconnect cleanly.
4. **Boot the fork from checkpoint:** Start a fresh `SmoltcpNetworkManager` session backed by `egress-ca-keypairs/<fork_id>.pem`, restore the forked VM via `DiskBootMode::RestoreFromState` (mapping its own cloned `active-base.mem` and `disk.img`), discard the fork's staging checkpoint once `Running`, and return `SandboxInfo`.
5. **Source guest identity note:** Live-forked guests retain the source's in-memory hostname until reset or reboot; host-side routing, `SandboxId`, `smoltcp` sessions, and agent socket paths are strictly isolated per `SandboxId`.

### 4. Storage and security invariants

- **Copy-on-write everywhere possible:** Both `disk.img` and (on Linux) `vm.mem` are cloned via `clone_image` so multiple concurrent forks share immutable parent extents until written.
- **No cross-sandbox shared mutable files:** Every fork owns its own `disk.img`, `active-base.mem`, `egress-ca-keypairs/<fork_id>.pem`, and vsock/socketpair directory. Deleting the source never breaks a running or stopped fork.
- **Fail-closed SCB grants:** `fork_sandbox` never clones `GrantStore` entries from the source. Callers must issue fresh `set_grants` calls for each fork if credential binding is desired.
- **Owner-only permissions:** Forked directories, disks, checkpoints, and CA keypairs inherit the same `0700`/`0600` POSIX modes and Win32 owner-only DACLs enforced by `guest-sandbox-core` and `guest-sandbox-win32`.

## Drawbacks

- **Brief pause on live-process fork of a running source:** Pausing the source VM to capture a consistent RAM + disk checkpoint introduces a short pause (tens to hundreds of milliseconds depending on dirty RAM size) for the source sandbox.
- **Guest randomness / nonce reuse after live-process fork:** Forking a running Linux VM clones the kernel's CSPRNG state at the instant of pause. While `virtio-rng` reseeds the guest kernel on subsequent entropy draws, cryptographic applications running inside a live-forked VM could briefly share pre-fork userspace PRNG state. Documenting this clearly (and defaulting `fork()` to `mode: "disk"`, which cold-boots with fresh entropy) mitigates accidental misuse.
- **Duplicate-MAC / network isolation:** Sharing an L2 bridge across live-forked VMs would collide guest MAC/IP addresses. Because `guest-sandbox-net` already gives every sandbox its own isolated in-process `smoltcp` instance over a private `socketpair` or `AF_VSOCK`, duplicate guest IPs (`192.168.64.2`) never collide on the host.

## Rationale and alternatives

- **Why two modes (`disk` and `processes`) instead of live-process-only?** Making `mode: "disk"` the default gives immediate, consistent `Sandbox.fork()` support across macOS, Linux, and Windows—with fresh kernel entropy and instant CoW cloning on APFS, Btrfs/XFS, and ReFS Dev Drives—while `mode: "processes"` unlocks sub-second live RAM branching on macOS and Linux without blocking on Windows OpenVMM `VirtioVsockDevice` `SaveRestore`.
- **Why copy the egress CA keypair on `mode: "processes"` instead of minting a fresh CA?** Running guest processes cache CA bundles at process startup (`NODE_EXTRA_CA_CERTS`, Go/OpenSSL root pools). A fresh CA would break HTTPS inside live-forked processes until they restart. Copying the host-only `0600` keypair preserves TLS continuity while keeping the CA private key strictly on the host and keeping source/fork lifetimes decoupled.
- **Alternative: requiring explicit snapshot + create instead of `fork`.** Forces callers to manage temporary snapshot lifecycles and still cannot branch live processes or satisfy the `@vercel/sandbox` `Sandbox.fork()` API.

## Unresolved questions

1. **Default `fork()` payload compatibility with `@vercel/sandbox`:** Confirm exact request/response field names (`name`, `timeout`, `networkPolicy`, `ports`, `mode`) expected by the latest `@vercel/sandbox` client SDK before promoting to Stage 1.
2. **CLI ergonomics:** Should `guest-sandbox fork <source> [name] [--processes]` be added alongside RFC 0015's developer CLI lifecycle commands?
3. **Concurrent live-fork memory sharing on Linux:** Should Stage 1 Linux live-process fork clone `vm.mem` per fork via `FICLONE` / sparse copy (simplest, fully independent) or support read-only `MAP_PRIVATE` sharing of a common parent `vm.mem`? Starting with `clone_image` (instant on Btrfs/XFS, sparse on ext4) keeps deletion/lifetime semantics trivial and can be optimized later if needed.
4. **Windows `ProcessFork`:** Deferred to the follow-up RFC for Windows `ProcessPersistence` once `VirtioVsockDevice` `SaveRestore` lands in OpenVMM.
