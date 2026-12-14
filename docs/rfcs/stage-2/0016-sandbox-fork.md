# RFC 0016: Cross-Platform `Sandbox.fork()`

Status: stage-2
Date: 2026-12-11
Updated: 2026-12-12

## Summary

`guest-sandbox` should implement `Sandbox.fork()` (`POST /v2/sandboxes/{sandbox_name}/fork`, currently returning `501 unsupported`) across macOS, Linux, and Windows, matching the `@vercel/sandbox@5.1.0` static `Sandbox.fork({ sourceSandbox, ... })` contract with copy-on-write storage, crash-consistent filesystem quiescence, and fail-closed network and credential isolation.

Following an architectural review across hypervisor, storage, security, and SDK boundaries, this RFC scopes **Phase 1** strictly to **cross-platform disk fork**—cold-booting a copy-on-write clone of an existing `Running` or `Stopped` sandbox's ext4 root disk on all three desktop OSes (macOS APFS `clonefile`, Linux `FICLONE` / sparse extent copy, Windows ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE` / NTFS sparse copy). Live-process RAM branching (**Phase 2**) is explicitly deferred until the upstream `@vercel/sandbox` SDK defines a wire contract for it and the hypervisor prerequisites (Firecracker `active-base.mem` generation advancement, synchronous post-restore guest CRNG reseeding, and macOS concurrent `VZGenericMachineIdentifier` validation) are empirically resolved.

## Motivation

Today, branching a sandbox in `guest-sandbox` requires taking an explicit snapshot (`POST /v2/sandboxes/sessions/{id}/snapshot`), waiting for snapshot persistence, creating a new sandbox from that snapshot, and manually cleaning up the temporary snapshot—and `create_snapshot` cannot snapshot a `Stopped` persistent sandbox at all. Meanwhile, `@vercel/sandbox`'s `Sandbox.fork()` fails closed with `501 unsupported` (`sdk_fork_sandbox_unsupported` in `crates/guest-sandbox-daemon/src/sandbox_sdk.rs`).

Implementing disk-level `Sandbox.fork()` in Phase 1 delivers the core developer and coding-agent workflow immediately on every OS:

- **Instant warm-state branching everywhere:** A single sandbox with dependencies installed (`npm install`, `cargo build`, or a pre-populated repo) can be forked in milliseconds via APFS `clonefile`, Linux `FICLONE`, or Windows 11 Dev Drive ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE` without duplicating physical disk blocks or polluting `snapshots/`.
- **Clean security and entropy boundaries:** Every fork cold-boots with fresh kernel entropy, a fresh hostname and `SandboxId`, a fresh ephemeral Stage B egress CA, an isolated in-process `smoltcp` session, fail-closed `NetworkPolicy::deny_all()` by default, and zero inherited SCB credential grants or service bindings.
- **Exact `@vercel/sandbox@5.1.0` SDK parity:** Flips the existing `Sandbox.fork({ sourceSandbox, ... })` compatibility check in `packages/guest-sandbox-client/test/sandbox-sdk-facade-compat.test.mjs` from `501` to a live end-to-end test without inventing local-only wire fields.

## Guide-level explanation

From a `@vercel/sandbox` caller's perspective, forking a sandbox uses the standard static `Sandbox.fork()` API:

```ts
import { Sandbox } from "@vercel/sandbox";

const branch = await Sandbox.fork({
  ...sdkOptions,
  sourceSandbox: source.name,
  name: "experiment-a",
  ports: [3000],
});
```

Key behavioral guarantees the caller can rely on:

- **Works on both `Running` and `Stopped` sources:** Disk fork supports live running sandboxes (quiescing the guest filesystem before cloning) as well as stopped persistent sandboxes on macOS, Linux, and Windows.
- **Source independence:** Mutating files, stopping, or deleting the fork never affects the source sandbox, and mutating or deleting the source never invalidates an existing fork.
- **Inherited configuration with explicit overrides:** By default, the fork inherits the source's `architecture`, `runtime`, `image`, `default_cwd`, `resources`, `labels`, `timeout_ms`, and persistence mode (`persistent`, `persist_processes`), while allowing explicit overrides for `name`, `ports`, `timeout`, `resources`, `persistent`, `networkPolicy`, and `tags`.
- **Fail-closed security by default:** Forks always start with `NetworkPolicy::deny_all()` (unless an explicit `networkPolicy` is supplied in the fork request), **zero** active SCB credential grants, and **zero** inter-sandbox service bindings—matching `create_sandbox` and `resume_sandbox` under `initial_deny_all: true`.
- **No new capability flags required:** Disk fork is supported by every VM provider (`vz`, `kvm-firecracker`, `whp-openvmm`) and `InMemorySandboxProvider`, so no redundant `SandboxFeature::Fork` bit is added.

## Reference-level explanation

### 1. Contract and `@vercel/sandbox@5.1.0` HTTP API

Add a minimal, impossible-state-free fork contract to `guest-sandbox-core`:

- `PersistenceMode` enum: `Ephemeral` | `Disk` | `Processes` (mapping 1-to-1 from `SdkPersistent`: `false` → `Ephemeral`, `true` → `Disk`, `"processes"` → `Processes`). Using `Option<PersistenceMode>` instead of two independent `Option<bool>` fields prevents invalid combinations like `(persistent: false, persist_processes: true)` and makes `None` cleanly inherit `(source.persistent, source.persist_processes)`.
- `ForkSandboxRequest`:
  - `id: Option<SandboxId>` — optional explicit sandbox ID (used when a caller supplies a UUID-shaped `name` so the fork preserves that identity).
  - `name: Option<String>` — optional unique sandbox name for the fork.
  - `persistence: Option<PersistenceMode>` — `None` inherits source persistence; `Some(PersistenceMode::Processes)` fails closed with `501 unsupported("persistent_processes")` on providers without `SandboxFeature::ProcessPersistence` (e.g., Windows Phase 1).
  - `resources: Option<SandboxResources>` — optional vCPU/memory override (validated via `VmResources::from_request`).
  - `routes: Option<Vec<CreateSandboxRouteRequest>>` — optional exposed ports override (`ports`).
  - `labels: Option<BTreeMap<String, String>>` — optional labels/tags override (`tags`; `None` inherits source labels).
  - `network_policy: Option<NetworkPolicy>` — optional explicit policy; **`None` defaults to fail-closed `NetworkPolicy::deny_all()`** (never implicitly inherits `source.policy`).
  - `timeout_ms: Option<u64>` — optional timeout override.
- `SandboxProvider::fork_sandbox(&self, source_id: SandboxId, request: ForkSandboxRequest) -> ProviderFuture<'_, SandboxInfo>` with a default implementation returning `SandboxError::unsupported("sandbox_fork")`.

In `crates/guest-sandbox-daemon/src/sandbox_sdk.rs`:

- Replace `sdk_fork_sandbox_unsupported` on `POST /v2/sandboxes/{sandbox_name}/fork` with `sdk_fork_sandbox`.
- Resolve `sandbox_name` via `resolve_sdk_sandbox_id`, parse the optional `@vercel/sandbox@5.1.0` `ForkSandboxParams` JSON body, and **fail closed with `501 unsupported`** for any present unsupported SDK fields (`image`, non-empty `env`, `mounts`, `networkId`, `snapshotExpiration`, `expiryNotificationLeadTime`, `keepLastSnapshots`, non-`"local"` `region`, non-empty `failoverRegions`)—matching `sdk_create_sandbox_request`.
- Return `201 Created` with `sdk_sandbox_and_session_response(&sandbox, None, false)` (`{ "sandbox": ..., "session": ..., "routes": ... }`), matching `sdk_create_sandbox`.

### 2. Quiescence and disk cloning (`run_quiesced`)

Disk-forking a **running** VM requires stronger quiescence than `AgentRequest::Sync` (`libc::sync()`):

- `libc::sync()` flushes dirty buffers only up to the moment it returns, after which background guest writes immediately resume. On non-atomic copy paths—Linux `ext4` sparse fallback, Windows NTFS sparse fallback, and Windows ReFS `FSCTL_DUPLICATE_EXTENTS_TO_FILE` (which splits a 30 GiB disk into 15 × 2 GiB IOCTLs)—concurrent writes can produce a time-skewed ext4 image that violates `jbd2` journal ordering.
- Add a guest-agent freeze primitive (`AgentRequest::FreezeFilesystem { timeout_ms }` / `AgentRequest::ThawFilesystem`, protocol v5, `FREEZE_FILESYSTEM_PROTOCOL_VERSION = 5`) using Linux `FIFREEZE` / `FITHAW` on `/`, with a mandatory guest-side auto-thaw watchdog running on a dedicated OS thread (`fs-freeze-watchdog`, default 10 seconds) so neither a crashed host nor a saturated Tokio runtime can wedge the guest. Because `/run` is already mounted `tmpfs` (`crates/guest-sandbox-guest-agent/src/pid1.rs`), the guest agent can hold `/` frozen safely without touching rootfs.
- **Freeze-expiry fail-closed check:** `AgentRequest::ThawFilesystem` returns whether the filesystem was still frozen at thaw time (`still_frozen: bool`). If `clone_image` outlasted the guest auto-thaw watchdog (`still_frozen == false`), the freeze RPC returned an uncertain/transport error (always followed by a best-effort thaw rather than falling back to `Sync`), or the thaw RPC fails, `run_quiesced` **discards the staged fork directory and fails closed** rather than committing a potentially time-skewed disk image (instructing the caller to retry or stop the source first if the host filesystem is doing a slow sparse copy). Older guest agents below protocol v5 fall back to `AgentRequest::Sync`.
- Share one `ManagedSandboxProvider::run_quiesced` helper across both `fork_sandbox` and `create_snapshot` so both paths benefit from crash-consistent live ext4 clones.

### 3. Atomic staging, boot, and crash recovery

To prevent mid-fork crashes from leaking partial disks or creating false-resumable `Stopped` sandboxes (since `sandbox_dir_is_orphan` in `crates/guest-sandbox-core/src/runtime/disk.rs` refuses to prune any `<root>/<uuid>/` directory containing `disk.img`, and `recover_status` marks `persistent=true, disk_exists=true, NotLaunched` as resumable):

1. **Reserve the fork and acquire per-sandbox op-locks:** Reserve the new fork ID/name and hold `fork_guard` continuously from reservation through `boot_runtime` (eliminating any unlocked window where another caller could observe or mutate the staged fork), while acquiring `source_guard` to verify the source is `Running` or `Stopped` (and not `liveness_unproven`) and read its inherited configuration and `source/disk.img` path.
2. **Stage in `.fork-staging-<uuid>/`:** Create `<root>/.fork-staging-<uuid>/` with owner-only permissions (`0700` on Unix, owner-only DACL on Windows), run `run_quiesced` on the source (freezing `/` via `FIFREEZE` if `Running` on protocol v5+, cloning `source/disk.img` into `.fork-staging-<uuid>/disk.img` via `clone_image`, thawing `/` immediately, and verifying `still_frozen == true` — aborting and deleting `.fork-staging-<uuid>/` if the guest auto-thawed before the clone completed), and release `source_guard` immediately after staging so the source lock window stays minimal.
3. **Sync and commit atomically:** Call `sync_path` on `.fork-staging-<uuid>/disk.img`, write `owner.json` and `sandbox.json`, sync the staging directory, and atomically commit via `rename_atomic("<root>/.fork-staging-<uuid>", "<root>/<fork_id>")` + `sync_dir(root)`.
4. **Boot the fork via `boot_runtime`:** Reuse `ManagedSandboxProvider::boot_runtime` with `DiskBootMode::ExistingDisk`, a fresh `SmoltcpNetworkManager` session (fresh ephemeral egress CA, `NetworkPolicy::deny_all()` unless overridden, zero SCB grants, zero service bindings), a fresh guest hostname (`sbx-<fork_short_id>`), and newly allocated `127.0.0.1:0` loopback ports via `AgentPortProxy`.
5. **Startup sweep:** Extend `prune_orphaned_sandbox_dirs()` to sweep stale `.fork-staging-*` directories (matching `remove_stale_snapshot_staging`) and orphaned `egress-ca-keypairs/*.pem` files whose `<root>/<id>` directory does not exist.

### 4. Security invariants and known limitations

- **Fail-closed `NetworkPolicy`:** Forked sandboxes never implicitly inherit `source.policy` (preventing silent cloning of `NetworkPolicy::has_secrets()` transform headers and preserving `initial_deny_all: true` parity with `create_sandbox` and `resume_sandbox`).
- **Zero SCB grants and zero service bindings:** `ScbRegistry` and `service_authority` are never copied onto the fork. Callers must explicitly attach any SCB grants or service bindings the fork is allowed to use.
- **Stale SCB placeholders and non-SCB secrets on disk:** Config files written onto `disk.img` by prior `apply_sandbox_grants` calls (e.g., `~/.npmrc` containing `scb_ph_v1_...` placeholders) remain on the cloned disk. Because the fork's `GrantStore` is empty, those placeholders are unrecognized and pass through without secret substitution (yielding upstream `401`, with zero real secret leakage). Non-SCB secrets written directly to guest disk (`.env`, `~/.ssh`) are unavoidably cloned; callers must rely on SCB for fail-closed credential isolation across forks.
- **Storage hardening prerequisites (shipped in [#36](https://github.com/vercel-labs/guest-sandbox/pull/36)):**
  - Replaced macOS `cp -c` shell-out + silent dense `fs::copy` fallback in `disk.rs` with direct `clonefile(2)` + `0600` mode + sparse fallback.
  - Returned an `io::Error` instead of silently truncating in Linux `sparse_copy_file` if `hole_start <= data_start`.
  - Created destination files/directories with `create_file_owner_only` / `create_dir_owner_only` in Windows `clone_sparse_file` and `FilesystemDiskManager::prepare`. (Verified against `microsoft/openvmm` `v0.6.0` `openvmm_helpers/src/disk.rs:open_raw_disk`: OpenVMM opens raw disks via Rust's `std::fs::OpenOptions`, which sets `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` by default on Windows, so `clone_sparse_file` can read a live running VM's `disk.img` without `ERROR_SHARING_VIOLATION`.)
  - Hardened `validate_persisted_egress_ca_file` (`0600`, `PRIVATE KEY` block, `notBefore <= now < notAfter`) and stopped writing the unused `egress_ca_path` field in `VmStateManifest`.

## Implementation status (Phase 1)

Phase 1 is implemented and verified on `main`:

- **Storage, DACL, and CA hardening** ([#36](https://github.com/vercel-labs/guest-sandbox/pull/36))
- **Core contract, atomic `.fork-staging-<uuid>/` staging, HTTP facade, and live `@vercel/sandbox` `Sandbox.fork()` compatibility tests** ([#37](https://github.com/vercel-labs/guest-sandbox/pull/37))
- **Protocol v5 `FIFREEZE`/`FITHAW` guest-agent quiescence with dedicated OS watchdog thread and fail-closed `run_quiesced` shared by `fork_sandbox` and `create_snapshot`** ([#39](https://github.com/vercel-labs/guest-sandbox/pull/39))
- **Published and pinned protocol v5 kernel/initrd artifact in `runtime-lock.json`**, verified across macOS VZ, Linux x86_64/arm64 KVM integration, and Windows x86_64 CI ([#41](https://github.com/vercel-labs/guest-sandbox/pull/41))

## Drawbacks

- **Cold boot latency vs. live RAM fork:** Phase 1 forks cold-boot the cloned ext4 disk (~1–3 seconds) rather than resuming live guest processes in RAM. In exchange, every fork gets fresh kernel entropy, clean network/process state, and identical semantics across macOS, Linux, and Windows.
- **Brief guest filesystem freeze on live source:** Holding `FIFREEZE` around `clone_image` briefly pauses guest disk writes on the source VM (milliseconds on APFS/XFS/Btrfs/ReFS; longer on ext4/NTFS sparse fallback). Stopping the source first avoids any live-write pause.

## Rationale and alternatives

- **Why scope Phase 1 to disk fork and defer live-process fork to Phase 2?** `@vercel/sandbox@5.1.0` has no `mode` parameter on `Sandbox.fork()`, and live-process fork introduces four substantial hypervisor/security problems that do not exist for disk fork: (1) Firecracker `PUT /snapshot/create { "snapshot_type": "Diff" }` clears KVM's dirty-page bitmap, so resuming the source without atomically advancing `active-base.mem` to a new merged inode corrupts the source's next snapshot; (2) Linux `virtio-rng` feeds `hwrng` asynchronously rather than synchronously reseeding CRNG on `getrandom()`, requiring a host-driven `AgentRequest::ReseedRng` (`RNDADDENTROPY` + `RNDRESEEDCRNG`) to avoid duplicate TLS nonces/UUIDs across forks; (3) macOS `Virtualization.framework` requires concurrent VMs restored from `.vzstate` to share the exact `VZGenericMachineIdentifier` and `VZMACAddress`, which is empirically untested; and (4) live-process fork requires copying host-only `0600` egress CA keypairs (sharing a 14-day expiry cliff) and carefully handling `commands.json` and `PATCH /vm { "state": "Resumed" }` failures. Deferring Phase 2 lets Phase 1 ship cleanly and cross-platform with zero `ProcessSpawner` or `SandboxFeature` churn.
- **Why a dedicated `fork_sandbox` method instead of composing `create_snapshot` + `create_sandbox`?** `create_snapshot` rejects `Stopped` sandboxes, pollutes `list_snapshots` / `snapshots/` with temporary artifacts, requires two clones + two fsync barriers, and does not inherit source sandbox configuration. Reusing `run_quiesced` + `boot_runtime` inside `ManagedSandboxProvider::fork_sandbox` avoids all of those issues with minimal code.

- **CLI `guest-sandbox fork` verb** — exposes `guest-sandbox fork <source> [--name <name>] [--persistent|--persistent-processes|--ephemeral] [-p <port>] [--grant ...] [--network-policy ...] [--json]` backed by `POST /v2/sandboxes/{sandbox_name}/fork`.

## Unresolved questions

None for Phase 1.

## Future possibilities (Phase 2: Live-process fork)

Once `@vercel/sandbox` defines a wire contract for live-process branching, Phase 2 can build on Phase 1 on macOS and Linux after resolving:

- **Firecracker base-memory generation swapping:** Update `FirecrackerProcess::active_base_mem` to `Mutex<Option<PathBuf>>` and atomically advance it to a newly merged sparse memory inode on every live `Diff` checkpoint before resuming the source (and reconcile source state if `PATCH /vm { "state": "Resumed" }` fails). Never share a single `MAP_PRIVATE` parent `vm.mem` across sandboxes; keep per-sandbox `clone_image` for independent deletion.
- **Synchronous post-restore entropy reseeding:** Add `AgentRequest::ReseedRng { entropy: [u8; 64] }` (`ioctl(RNDADDENTROPY)` + `RNDRESEEDCRNG`) invoked right after `sync_guest_clock` on `DiskBootMode::RestoreFromState`, and document that pre-fork userspace PRNG state in live processes cannot be reseeded externally.
- **macOS VZ concurrent identity check:** Empirically validate running source and fork concurrently on Apple Silicon with identical `VZGenericMachineIdentifier`, `VZMACAddress`, and Rosetta configuration.
- **CA keypair & manifest cleanup:** Unify `validate_persisted_egress_ca_file` with `EgressAuthority::load_cert_authority`, require `persist_processes == true` on both source and fork, and start forked sandboxes with an empty host `AgentClient` command table (`commands.json` not cloned).
