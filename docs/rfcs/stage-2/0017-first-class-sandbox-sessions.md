# RFC 0017: First-Class Sandbox Sessions (`sandbox` vs. `sandboxSession`)

Status: stage-2
Date: 2026-12-19
Updated: 2026-12-20

## Summary

`guest-sandbox` separates a durable **sandbox** (`SandboxId` UUID or unique name) from an ephemeral **execution session** (`SessionId`, formatted as `se_<32 lowercase hex chars>`). Every VM incarnation created by `create`, `resume`, or `fork` mints a fresh `SessionId` that is never reused. Runtime endpoints under `/v2/sandboxes/sessions/{sessionId}/*` and canonical local endpoints under `/v1/local/sessions/{sessionId}/{grants,pty}` address a specific incarnation and fail closed once that incarnation is retired, while `ScbRegistry` binds credential grants and background secret refreshers structurally to `SessionId` and `NetworkHandle` teardown.

Before this RFC, `sandbox.currentSessionId` and `session.id` were aliases for the sandbox's own UUID, and session routes accepted bare sandbox names and UUIDs interchangeably:

```http
# Before: session identity == sandbox identity; stop/resume reused the same ID
POST /v2/sandboxes { "name": "agent-work", "persistent": true }
-> sandbox.currentSessionId = "550e8400-e29b-41d4-a716-446655440000"
-> session.id               = "550e8400-e29b-41d4-a716-446655440000"

POST /v2/sandboxes/sessions/agent-work/stop
GET  /v2/sandboxes/agent-work?resume=true
-> session.id               = "550e8400-e29b-41d4-a716-446655440000"  # unchanged; stale workers still hit the resumed VM
```

After this RFC, durable resource identity and ephemeral VM incarnation are distinct on the wire, in provider state, and on disk:

```http
# After: every boot mints a fresh `se_` SessionId; retired sessions are fenced
POST /v2/sandboxes { "name": "agent-work", "persistent": true }
-> sandbox.currentSessionId = "se_a1b2c3d4e5f60718293a4b5c6d7e8f90"
-> session.id               = "se_a1b2c3d4e5f60718293a4b5c6d7e8f90"

POST /v2/sandboxes/sessions/se_a1b2c3d4e5f60718293a4b5c6d7e8f90/stop
GET  /v2/sandboxes/agent-work?resume=true
-> sandbox.currentSessionId = "se_b2c3d4e5f60718293a4b5c6d7e8f9011"
-> session.id               = "se_b2c3d4e5f60718293a4b5c6d7e8f9011"

POST /v2/sandboxes/sessions/se_a1b2c3d4e5f60718293a4b5c6d7e8f90/cmd   -> 410 Gone (code: "sandbox_stopped")
POST /v2/sandboxes/sessions/se_a1b2c3d4e5f60718293a4b5c6d7e8f90/stop  -> 200 OK (idempotent no-op; se_b2... untouched)
GET  /v2/sandboxes/sessions/agent-work                               -> 404 Not Found (code: "session_not_found")
```

Phase 1 (first-class `SessionId` identity, retired-session persistence and fencing, crash-safe `ScbRegistry` teardown, canonical `/v1/local/sessions/{sessionId}/{grants,pty}` routes, and CLI adoption) is implemented in this branch. Phase 2 (session-scoped bearer tokens for `sandboxSession` ownership and attenuated exec-only delegation) is explicitly deferred and scoped in the later sections of this document.

## Terminology

Because `sandbox` and `session` were previously interchangeable in `guest-sandbox`, this document uses the following terms strictly:

- A **sandbox** is the durable logical resource identified by a `SandboxId` UUID and an optional unique `name`. It owns the persistent ext4 disk (`disk.img`), labels/tags, snapshots, fork ancestry, and the `currentSessionId` pointer. Callers address it at `/v2/sandboxes/{sandbox_name}`.
- A **sandbox session** (or **session**) is one live VM incarnation of a sandbox, identified by a `SessionId` (`se_<32 lowercase hex chars>`). It owns ephemeral runtime state: guest processes, the in-process `smoltcp` network stack, loopback port routes, registered inter-sandbox service bindings, interactive PTY streams, SCB credential grants, and background secret refreshers. Callers address it at `/v2/sandboxes/sessions/{sessionId}/*` and `/v1/local/sessions/{sessionId}/{grants,pty}`.
- A **current session** is the session referenced by `sandbox.current_session_id`. While a persistent sandbox is `Stopped` or `Failed`, `current_session_id` remains pointed at that most recent session until a subsequent `resume` rotates it.
- A **retired session** is a previous session of a persistent sandbox that has been superseded by a newer boot on `resume`. Its compact metadata (`RetiredSessionInfo`) is retained on disk up to a bounded FIFO window (`MAX_RETIRED_SESSIONS = 32`) so stale callers can be fenced accurately instead of treated as nonexistent or silently routed to the newer VM.

## Motivation

Until now, `guest-sandbox` treated `session.id` as a cosmetic alias for `sandbox.id`. `sdk_sandbox_value` emitted `"currentSessionId": sandbox.id`, `sdk_session_value` emitted `"id": sandbox.id`, every `/v2/sandboxes/sessions/{id}/*` handler called `resolve_sdk_sandbox_id` (which happily resolved bare sandbox names and UUIDs), and `ScbRegistry` keyed active credential grants and refresh tasks by `SandboxId`.

That shortcut worked while sandboxes were short-lived and driven by a single caller. Once persistent sandboxes, multi-worker coding-agent orchestrators, `Sandbox.fork()`, and Sandbox Credential Binding (RFC 0012) entered daily use, three concrete failure modes fell directly out of the conflation.

### 1. Stale caller bleed across stop and resume

Suppose a coordinator starts a persistent sandbox `"agent-work"` and hands its session handle to a background sub-worker. The coordinator later stops `"agent-work"` and resumes it for a fresh task with a different network policy or credential set. Because the resumed VM kept the exact same identifier, the stale sub-worker's late requests still matched the live sandbox. A delayed `/cmd`, `/fs/write`, `/network-policy`, or `/services` call silently mutated the new task's VM, and a late cleanup `POST /stop` from the old worker tore down the newer resumed VM out from under the coordinator.

### 2. Credential-binding and crash-teardown fragility

Under RFC 0012, `ScbRegistry` stored each sandbox's `ScbProxy` handle, `GrantRefreshManager`, and rendered placeholder environment in a map keyed by `SandboxId`. Teardown relied on imperative `state.scb.teardown_sandbox(sandbox_id)` calls placed at explicit HTTP lifecycle entry points (`stop_sandbox`, `delete_sandbox`, `resume_sandbox`, and daemon shutdown).

That design had a structural hole: a spontaneous VM or network backend crash transitions a sandbox from `Running` to `Failed` inside `ManagedSandboxProvider` (`fail_and_teardown`) without passing through `DaemonState::stop_sandbox` or `delete_sandbox`. When that happened, `ScbRegistry` never received a teardown signal. `GrantRefreshManager` kept polling external secret stores (such as `op://` references via 1Password CLI) in the background, and resolved secrets stayed resident in `ScbProxy`'s `GrantStore` until some unrelated caller happened to inspect or delete the failed sandbox.

### 3. Drift from hosted Vercel Sandbox and SCB

Upstream hosted Vercel Sandbox (`@vercel/sandbox` 5.x, `vercel/api#126640`, `#126701`, `#126652`) explicitly separates `sandbox` (the durable resource for lifecycle, disk, snapshots, fork, and resume) from `sandboxSession` (an ephemeral `se_`-prefixed execution incarnation with its own authorization boundary and `sourceSessionId` snapshot provenance). Likewise, Sandbox Credential Binding (`SCB-7.4`) specifies that credential grants are bound to a single live session and must not survive session termination or bleed into a successor incarnation. Keeping `session.id == sandbox.id` left `guest-sandbox` unable to uphold either contract cleanly—and blocked any future session-scoped bearer token model because there was no session identity to bind a token to.

## Guide-Level Explanation

The fix rests on one clean boundary: **sandboxes persist; sessions are born once and die once.**

A sandbox owns everything that survives across boots: its UUID, optional unique name, persistent ext4 disk, labels/tags, snapshot history, and a pointer to its current session. A session owns everything that exists only while one VM instance is alive: guest PIDs, memory, loopback routes, service bindings, PTY streams, SCB grants, and background secret refreshers. Creating, resuming, or forking a sandbox always mints a new `SessionId` (`se_<32 lowercase hex chars>`). Stopping a sandbox ends the live VM while keeping `currentSessionId` aimed at that stopped session for inspection; resuming retires the old session and mints a new one.

To see how every piece fits together, follow one persistent coding-agent sandbox named `"agent-work"` from creation through crash and deletion.

### Step 1: Create and attach a session-scoped grant

A coordinator creates `"agent-work"` with `POST /v2/sandboxes`:

```json
POST /v2/sandboxes
{ "name": "agent-work", "persistent": true, "ports": [3000], "networkPolicy": { "mode": "allow-all" } }
```

The daemon mints initial session `se_a1...` and returns both representations: `sandbox.name` is `"agent-work"`, `sandbox.currentSessionId` is `"se_a1..."`, and `session.id` is `"se_a1..."`. Note that `se_a1...` is syntactically distinct from `"agent-work"` and from the sandbox's internal UUID.

The coordinator attaches a 1Password-backed SCB grant directly to this session via `PUT /v1/local/sessions/se_a1.../grants` (`op://Engineering/API/token`). `ScbRegistry` registers `se_a1...`, starts `GrantRefreshManager`, and attaches a teardown watcher to the session's `NetworkHandle`. The coordinator then hands `se_a1...` to a sub-worker to run commands.

### Step 2: Stop the sandbox

When the first task finishes, the coordinator stops the session:

```http
POST /v2/sandboxes/sessions/se_a1.../stop
-> 200 OK
   session.id = "se_a1...", session.status = "stopped"
   sandbox.currentSessionId = "se_a1...", sandbox.status = "stopped"
```

Because `"agent-work"` is persistent, its disk and record remain on disk and `currentSessionId` stays `se_a1...` while `Stopped`. The VM and `NetworkHandle` shut down immediately, revoking all SCB grants and halting the `op://` refresh loop.

### Step 3: Resume rotates to a fresh session

Later, the coordinator resumes `"agent-work"` for a second task:

```http
GET /v2/sandboxes/agent-work?resume=true
-> 200 OK
   resumed = true
   sandbox.currentSessionId = "se_b2..."
   session.id = "se_b2...", session.status = "running"
```

The provider moves `se_a1...` into `retired_sessions` (persisted atomically in `sandbox.json`, so this history survives daemon restarts) and mints `se_b2...` with a fresh `NetworkHandle`, fresh loopback routes, and an empty SCB `GrantStore`.

### Step 4: The stale sub-worker is cleanly fenced

Now the sub-worker from Step 1 wakes up still holding `se_a1...` and tries four operations:

1. **Inspecting the old session** (`GET /v2/sandboxes/sessions/se_a1...`) succeeds with `200 OK`, returning `session.status: "stopped"`, `stoppedAt`, and `routes: []`. Read-only auditability stays intact without revealing or touching `se_b2...`.
2. **Retrying stop** (`POST /v2/sandboxes/sessions/se_a1.../stop`) succeeds idempotently with `200 OK`, returning the retired stopped session while leaving live `se_b2...` completely untouched. Even if the sub-worker's `/stop` request raced concurrently with the coordinator's `?resume=true`, re-verification under the sandbox lifecycle lock turns the late stop into the same safe no-op.
3. **Executing or mutating runtime state** (`POST /cmd`, `/fs/read`, `/fs/write`, `/fs/mkdir`, `/snapshot`, `/extend-timeout`, `/network-policy`, `/services`, `/v1/local/sessions/se_a1.../grants`, or `GET /v1/local/sessions/se_a1.../pty`) fails closed with `410 Gone` (`code: "sandbox_stopped"`). Even if the worker sends `se_a1...` to the backward-compatible `/v1/local/sandboxes/se_a1.../{grants,pty}` alias, any `se_`-formatted identifier is strictly fenced with `410 Gone`.
4. **Addressing a session route by sandbox name or UUID** (`GET /v2/sandboxes/sessions/agent-work` or `/v1/local/sessions/agent-work/grants`) fails closed with `404 Not Found` (`code: "session_not_found"`). Session routes accept only `SessionId` values.

Meanwhile, `guest-sandbox grants ls agent-work` and other operator tools that intentionally target "whatever session `"agent-work"` is running right now" continue to work through the backward-compatible `/v1/local/sandboxes/{id}/{grants,pty}` aliases when passed a sandbox name or UUID.

### Step 5: Spontaneous crash revokes credentials automatically

Suppose the coordinator attaches a fresh `op://` grant to `se_b2...`, and the VM or network stack later crashes spontaneously (`Running` -> `Failed`) without any client ever calling `/stop`. Inside `ManagedSandboxProvider`, failure teardown stops or drops `se_b2...`'s `NetworkHandle`. Its embedded `tokio::sync::watch::Sender<bool>` immediately signals `true` (explicitly on `stop_network_holding_sync` and unconditionally on `Drop`). The `ScbRegistry` watcher task wakes up, calls `teardown_session(se_b2...)`, halts `GrantRefreshManager` so no further `op://` polls occur, and revokes every grant in `ScbProxy`'s `GrantStore`.

### Step 6: Deleting the sandbox purges session history

Finally, `DELETE /v2/sandboxes/agent-work` removes the sandbox record, disk, and both live and retired session indices. Subsequent lookups against either `se_a1...` or `se_b2...` return `404 Not Found` (`code: "session_not_found"`).

### What happens on `persistent: "processes"` resume?

Checkpointed process persistence (`persistent: "processes"`, `DiskBootMode::RestoreFromState`) follows the exact same session-rotation rule. Resuming a checkpointed VM rotates `SessionId` and starts with a fresh `NetworkHandle` and an empty `GrantStore` (fail closed per RFC 0012 and SCB-7.4). Any in-memory `scb_ph_v1_...` placeholder tokens still held by restored guest processes are deliberately invalidated on resume: outbound requests carrying those placeholders receive zero secret substitution (yielding an SCB `403` or upstream `401` with zero secret leakage) until the caller explicitly installs new grants on the resumed `SessionId`.

## Reference-Level Explanation

### 1. Core Identity Types and Errors

`crates/guest-sandbox-core/src/contract.rs` introduces the session identity primitives and extends the public contract types:

- `SESSION_ID_PREFIX: &str = "se_"` and `MAX_RETIRED_SESSIONS: usize = 32`.
- `SessionId(Uuid)` serializes via `Display` as `se_<32 lowercase hex chars>` (`self.0.simple()`). Its `FromStr` and `Deserialize` implementations require the exact `se_` prefix followed by 32 lowercase ASCII hex digits (`0-9`, `a-f`), returning `ParseSessionIdError` otherwise. This guarantees zero lexical ambiguity against hyphenated `SandboxId` UUIDs and ordinary sandbox names.
- `SessionId::from_legacy_sandbox_id(sandbox_id: SandboxId) -> SessionId` derives a deterministic `se_<uuid_simple>` identifier from a `SandboxId` when upgrading pre-RFC-0017 persisted records or legacy snapshots.
- `RetiredSessionInfo` stores `{ id: SessionId, status: SandboxStatus, created_at_unix_ms: u64, stopped_at_unix_ms: u64 }`.
- `ResolvedSession` distinguishes `Current(SandboxInfo)` from `Retired { sandbox: SandboxInfo, retired: RetiredSessionInfo }`.
- `SandboxInfo` adds `current_session_id: SessionId` and `current_session_created_at_unix_ms: u64` (both `#[serde(default)]` for serde compatibility).
- `SnapshotInfo` adds `source_session_id: Option<SessionId>` (`#[serde(default, skip_serializing_if = "Option::is_none")]`), populated on snapshot creation from `info.current_session_id`.

`crates/guest-sandbox-core/src/error.rs` adds `SandboxErrorCode::SessionNotFound` and `SandboxError::SessionNotFound { session_id: String }` (constructor `SandboxError::session_not_found`). In `crates/guest-sandbox-daemon/src/lib.rs`, `DaemonError::into_response` maps `SessionNotFound` to HTTP `404 Not Found` (`"code": "session_not_found"`) and retains HTTP `410 Gone` (`"code": "sandbox_stopped"`) for `SandboxErrorCode::SandboxStopped`.

### 2. Provider Boundary, Runtime State, and Disk Persistence

`crates/guest-sandbox-core/src/provider.rs` extends `SandboxProvider` (and `delegate_sandbox_provider!`) with two methods and one struct:

- `resolve_session(&self, session_id: SessionId) -> ProviderFuture<'_, ResolvedSession>` (default returns `SandboxError::session_not_found(session_id.to_string())`).
- `embedded_scb_session(&self, sandbox_id: SandboxId) -> ProviderFuture<'_, Option<EmbeddedScbSession>>` (default returns `Ok(None)`), where `EmbeddedScbSession` carries `{ session_id: SessionId, proxy: ScbProxy, shutdown: tokio::sync::watch::Receiver<bool> }`. The existing `embedded_scb_proxy` method remains available for direct inspection.

Inside `crates/guest-sandbox-core/src/runtime/state.rs`, `RuntimeState` maintains a secondary index `sessions: BTreeMap<SessionId, SandboxId>`, and each `SandboxRecord` stores `retired_sessions: Vec<RetiredSessionInfo>`:

- `RuntimeState::insert` indexes `record.info.current_session_id` and every entry in `record.retired_sessions`.
- `RuntimeState::remove` deletes `record.info.current_session_id` and every retired session ID from `sessions`.
- `RuntimeState::rotate_session_on_resume(sandbox_id, now_unix_ms)` appends a `RetiredSessionInfo` for the outgoing `current_session_id`, mints `SessionId::new()` as the new `current_session_id` (updating `current_session_created_at_unix_ms = now_unix_ms`), enforces the FIFO cap `MAX_RETIRED_SESSIONS = 32` by draining the oldest excess entries and removing their keys from `sessions`, and inserts the new `SessionId` into `sessions`.
- `RuntimeState::resolve_session(session_id)` looks up `sandbox_id` in `sessions` and returns `ResolvedSession::Current` if `record.info.current_session_id == session_id`, `ResolvedSession::Retired` if found in `record.retired_sessions`, or `SandboxError::session_not_found`.

In `crates/guest-sandbox-core/src/runtime/engine.rs`, `create_sandbox_sync` and `fork_sandbox_sync` mint `SessionId::new()` for every new sandbox. `stop_locked` leaves `current_session_id` intact on persistent sandboxes while `Stopped` (and removes ephemeral sandboxes). `resume_sandbox_sync` calls `state.rotate_session_on_resume(sandbox_id, now)` immediately before `self.advance(sandbox_id, SandboxStatus::Starting, None)`, which atomically writes `sandbox.json` with the rotated `current_session_id` and updated `retired_sessions`. `create_snapshot` records `snapshot.source_session_id = Some(info.current_session_id)`. `InMemorySandboxProvider` mirrors all of these invariants identically so in-memory tests and VM-backed providers share one behavioral contract.

In `crates/guest-sandbox-core/src/runtime/disk.rs`, `SandboxRecord` persists `retired_sessions: Vec<RetiredSessionInfo>` alongside `info` in `sandbox.json`. Custom deserialization through `SandboxRecordWire` handles pre-RFC-0017 records transparently:

1. If `info.current_session_id` is absent in the JSON on disk, it is populated deterministically with `SessionId::from_legacy_sandbox_id(info.id)`.
2. If `info.current_session_created_at_unix_ms` is absent or `0`, it falls back to `info.created_at_unix_ms`.
3. If a hand-edited or older record contains more than `MAX_RETIRED_SESSIONS` entries, the oldest prefix is drained so memory and disk stay bounded on recovery.

When `ManagedSandboxProvider::recover_persisted` loads persisted sandboxes after a daemon restart, both `current_session_id` and `retired_sessions` are re-indexed in `RuntimeState.sessions`, preserving `410 sandbox_stopped` fencing across restarts.

### 3. HTTP Routing, Session Fencing, and TOCTOU Protection

`crates/guest-sandbox-daemon/src/sandbox_sdk.rs` enforces strict session resolution across all `/v2/sandboxes/sessions/{session_id}/*` endpoints via two helpers:

- `resolve_sdk_session(&state, raw)` parses `raw` strictly as `SessionId` (returning `404 session_not_found` for bare sandbox names, UUIDs, or unknown IDs) and calls `provider.resolve_session(session_id)`.
- `resolve_active_sdk_session(&state, raw)` unwraps `ResolvedSession::Current(sandbox)` into `(sandbox.id, sandbox.current_session_id)` and converts `ResolvedSession::Retired { sandbox, .. }` into `410 Gone` (`SandboxError::sandbox_stopped(sandbox.id)`).

Because a concurrent `stop` or `resume` can arrive between initial path resolution and executing a mutation, every mutating session handler (`sdk_create_command`, `sdk_write_files`, `sdk_mkdir`, `sdk_extend_timeout`, `sdk_create_snapshot`, `sdk_update_network_policy`, `sdk_set_services`) acquires `sandbox_lifecycle.lock(sandbox_id)` and calls `ensure_active_session(provider.as_ref(), sandbox_id, session_id)` under that lock before invoking the provider. Likewise, `DaemonState::stop_session(sandbox_id, session_id)` re-checks `provider.resolve_session(session_id)` under `sandbox_lifecycle.lock(sandbox_id)`: if a concurrent `resume` already retired `session_id`, `stop_session` returns `ResolvedSession::Retired` without touching the newly resumed VM.

The exact HTTP behavior by route class is summarized below:

| Route                                                                                    | Live current `se_...`                                                                                        | Stopped current `se_...`                                              | Retired `se_...`                                       | Bare name / UUID / unknown                         |
| ---------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ | --------------------------------------------------------------------- | ------------------------------------------------------ | -------------------------------------------------- |
| `GET /v2/sandboxes/sessions/{id}`                                                        | `200` (live session + routes)                                                                                | `200` (`status: "stopped"`, `routes: []`)                             | `200` (`status: "stopped"` / `"failed"`, `routes: []`) | `404 session_not_found`                            |
| `POST /v2/sandboxes/sessions/{id}/stop`                                                  | `200` (stops sandbox + revokes SCB)                                                                          | `200` (idempotent)                                                    | `200` (idempotent no-op; live session untouched)       | `404 session_not_found`                            |
| `POST /v2/sandboxes/sessions/{id}/{cmd,fs/*,snapshot}` & `GET`/`POST .../cmd/{cmd_id}/*` | executes on live session                                                                                     | `410 sandbox_stopped`                                                 | `410 sandbox_stopped`                                  | `404 session_not_found`                            |
| `POST /v2/sandboxes/sessions/{id}/{extend-timeout,network-policy}`                       | applies to live session                                                                                      | `200` (updates persisted config before resume)                        | `410 sandbox_stopped`                                  | `404 session_not_found`                            |
| `GET` / `POST /v2/sandboxes/sessions/{id}/services`                                      | reads/updates live service bindings                                                                          | `200` (`services: []`) on `GET`; `409 conflict` on `POST`             | `410 sandbox_stopped`                                  | `404 session_not_found`                            |
| `PUT` / `GET` / `DELETE /v1/local/sessions/{id}/grants{,/{grant_id}}`                    | operates on live session's SCB grants                                                                        | `410 sandbox_stopped` (`PUT`/`DELETE`); `200` (`grants: []`) on `GET` | `410 sandbox_stopped`                                  | `404 session_not_found`                            |
| `GET /v1/local/sessions/{id}/pty` (WebSocket)                                            | `101 Switching Protocols`                                                                                    | `409 conflict` (not running)                                          | `410 sandbox_stopped`                                  | `404 session_not_found`                            |
| `/v1/local/sandboxes/{id}/{grants,pty}` (alias)                                          | resolves name/UUID to current session, or enforces strict `SessionId` fencing when `{id}` parses as `se_...` | same as above                                                         | `410 sandbox_stopped` (for `se_...`)                   | `404 sandbox_name_not_found` / `session_not_found` |

Response payloads consistently emit the real session identity:

- `sdk_sandbox_value` emits `"currentSessionId": sandbox.current_session_id`.
- `sdk_session_value` emits `"id": sandbox.current_session_id` and uses `current_session_created_at_unix_ms` (falling back to `created_at_unix_ms`) for `requestedAt`, `startedAt`, and `createdAt`.
- `sdk_retired_session_value` emits the retired session's `id`, terminal `status`, `created_at_unix_ms`, and `stopped_at_unix_ms` (`updatedAt` / `stoppedAt`).
- `sdk_command_value` and `sdk_services_response` emit `"sessionId": session_id` (`se_...`).
- `sdk_snapshot_value_with_status` emits `"sourceSessionId": snapshot.source_session_id` (falling back to `SessionId::from_legacy_sandbox_id(snapshot.sandbox_id)` for pre-RFC snapshots).
- `GET /v2/sandboxes/sessions` (`sdk_list_sessions`) lists the current session of each live/persisted sandbox.

### 4. Crash-Safe Structural SCB Binding

`crates/guest-sandbox-core/src/runtime/network.rs` attaches a private `NetworkShutdownSignal` (`tokio::sync::watch::Sender<bool>`) inside `NetworkHandle`:

- `NetworkHandle::signal_shutdown(&self)` explicitly sends `true` on the watch channel. `ManagedSandboxProvider::stop_network_holding_sync` (`crates/guest-sandbox-core/src/runtime/services.rs`) invokes `handle.signal_shutdown()` before calling `self.network.stop(handle)`. Because every network termination path—explicit `stop_sandbox`, `delete_sandbox`, `shutdown_sandboxes`, service-revocation failure, and `teardown_failed` after spontaneous VM/network crash—goes through `stop_network_holding_sync`, every controlled or crash-driven shutdown signals immediately.
- `NetworkShutdownSignal` implements `Drop` to send `true` as well. Even if a `NetworkHandle` is dropped without calling `stop_network_holding_sync`, closing/signaling the channel still wakes every subscriber.
- `NetworkHandle::shutdown_receiver(&self)` returns a `tokio::sync::watch::Receiver<bool>` exposed through `SandboxProvider::embedded_scb_session`.

In `crates/guest-sandbox-daemon/src/scb.rs`, `ScbRegistry` keys active sessions by `SessionId` (`BTreeMap<SessionId, ScbSandboxSession>`). Each `ScbSandboxSession` stores its `sandbox_id`, `ScbProxy`, `GrantRefreshManager`, and placeholder-only `grant_envs`. When `ScbRegistry::ensure_session` initializes an entry for `(sandbox_id, expected_session_id)`:

1. It queries `provider.embedded_scb_session(sandbox_id)` and checks `embedded.session_id == expected_session_id` (returning `SandboxError::sandbox_stopped(sandbox_id)` on mismatch so grants can never attach to a rotated session).
2. It inserts the `ScbSandboxSession` under `expected_session_id` and spawns a lightweight watcher task listening on `embedded.shutdown`.
3. As soon as `*shutdown_rx.borrow()` becomes `true` or the sender drops, the watcher invokes `registry.teardown_session(expected_session_id).await`, which shuts down `GrantRefreshManager` (halting all `op://` polling) and calls `proxy.revoke_all_grants().await`.

Explicit `teardown_sandbox(sandbox_id)` calls on `stop_sandbox`, `delete_sandbox`, `resume_sandbox`, and `shutdown_sandboxes_after_quiescence` remain in place as synchronous barriers so grants are revoked before those HTTP handlers return, while the `NetworkHandle` watcher guarantees zero-leak teardown on spontaneous `Running` -> `Failed` transitions.

### 5. Local Routes, Capability Discovery, and CLI Updates

`crates/guest-sandbox-daemon/src/scb.rs` and `pty_ws.rs` expose canonical session-scoped local routes alongside the pre-existing sandbox-scoped aliases:

- Canonical routes: `PUT` / `GET /v1/local/sessions/{session_id}/grants`, `DELETE /v1/local/sessions/{session_id}/grants/{grant_id}`, and `GET /v1/local/sessions/{session_id}/pty`.
- Retained aliases: `PUT` / `GET /v1/local/sandboxes/{id}/grants`, `DELETE /v1/local/sandboxes/{id}/grants/{grant_id}`, and `GET /v1/local/sandboxes/{sandbox_id}/pty`. Whenever `{id}` parses as a `SessionId`, the alias delegates to `resolve_active_sdk_session` so stale session IDs cannot bypass fencing through the older path.

`GET /capabilities` (`crates/guest-sandbox-daemon/src/lib.rs`) advertises both paths under `credentialBroker.scb`:

```json
"scb": {
  "specVersion": "0.1",
  "endpoint": "/v1/local/sandboxes/{id}/grants",
  "sessionEndpoint": "/v1/local/sessions/{sessionId}/grants",
  "capabilities": ["scb.core", "scb.l7_rules", "scb.inject", "scb.basic_username", "scb.query"]
}
```

In `crates/guest-sandbox-cli`:

- `run_cmd.rs` and `sandbox_cmd.rs` (`run_create`, `run_fork`) install `--grant` / `--grants-file` grants via `PUT /v1/local/sessions/{current_session_id}/grants`.
- `pty_client.rs` (`build_pty_ws_request`) connects interactive PTY sessions (`run -it`, `exec -it`, `connect`) over `ws://.../v1/local/sessions/{session_id}/pty`, using `sandbox_cmd.rs::resolve_session_id` to resolve a user-supplied sandbox name or UUID via `GET /v2/sandboxes/{ref}` to `currentSessionId` (or pass an explicit `se_...` ID straight through).
- `grants.rs` (`guest-sandbox grants {set, ls, revoke} <sandbox_id>`) continues targeting `/v1/local/sandboxes/{sandbox_id}/grants{,/{grant_id}}` so operators can pass a sandbox name, UUID, or `se_...` session ID directly.

## Implementation Status (Phase 1)

Phase 1 is implemented and verified on the `wycats/sandbox-sessions` branch:

- **Core contract, errors, persistence, and network shutdown signal:** `crates/guest-sandbox-core/src/{contract.rs, error.rs, provider.rs}` and `crates/guest-sandbox-core/src/runtime/{disk.rs, engine.rs, network.rs, services.rs, state.rs}`.
- **Daemon session fencing, TOCTOU locks, crash-safe `ScbRegistry`, and canonical `/v1/local/sessions/{sessionId}/{grants,pty}` routes:** `crates/guest-sandbox-daemon/src/{lib.rs, sandbox_sdk.rs, scb.rs, pty_ws.rs}`.
- **CLI & TypeScript client adoption:** `crates/guest-sandbox-cli/src/{run_cmd.rs, sandbox_cmd.rs, pty_client.rs}` and `packages/guest-sandbox-client/src/sandbox.ts` (`sandbox.sandboxId` returns durable `sandbox.name` distinct from rotating `sandbox.sessionId`, and grants methods target `/v1/local/sessions/{sessionId}/grants`).
- **End-to-end integration coverage:** `crates/guest-sandbox-daemon/tests/sandbox_sessions.rs` tests session rotation across `create`/`stop`/`resume`/`fork`, retired-session `GET` and idempotent `POST /stop`, `410 sandbox_stopped` fencing across all runtime and local endpoints, `404 session_not_found` rejection of bare names/UUIDs on session routes, `retired_sessions` persistence across daemon restarts, deterministic legacy `sandbox.json` upgrades, and spontaneous `Running` -> `Failed` SCB grant revocation and refresh halt.

## Phase 2 Scope (Deferred): Session-Scoped Bearer Tokens

Today, `guest-sandbox-daemon` authorizes every request against a single daemon-wide bearer token stored in `runtime.json` (`authorize` in `crates/guest-sandbox-daemon/src/lib.rs`). Separating `sandbox` from `sandboxSession` in Phase 1 establishes the identity boundary needed for a two-tier session-scoped token model in Phase 2, which is intentionally deferred from this branch:

1. **Session-owner token (`sandboxSession` full tier):** Scoped to a single `SessionId` and matching hosted Vercel Sandbox's `sandboxSession` permission set (`vercel/api#126640`): `GET` session, `POST /stop`, `/cmd`, `/fs/*`, `/extend-timeout`, `/snapshot`, `/network-policy`, `/services`, `/v1/local/sessions/{sessionId}/pty`, and `/v1/local/sessions/{sessionId}/grants`. Cannot create, list, fork, resume, or delete sandboxes or access any other session.
2. **Attenuated exec-only delegation token:** Scoped to a single `SessionId` with execution-only operations (`cmd`, `fs`, `logs`, `pty`)—explicitly excluding `grants`, `network-policy`, `services`, `stop`, and `snapshot` unless opted in. This allows an agent orchestrator to hand a worker or sub-agent direct execution access to one session without delegating credential-broker mutation, egress policy expansion, or lifecycle control.

Because Phase 1 already binds all runtime and SCB state to `SessionId` and retires sessions atomically on `stop`/`resume`, Phase 2 tokens can be invalidated automatically when their bound `SessionId` stops or crashes without re-architecting any provider state.

## Drawbacks

- **Two identifiers to track for callers using raw HTTP:** Callers talking directly to the HTTP API can no longer pass a sandbox name to `/v2/sandboxes/sessions/{id}/*`; they must extract `session.id` (or `sandbox.currentSessionId`) from `create`, `fork`, or `GET /v2/sandboxes/{name}`. `@vercel/sandbox` 5.x and `guest-sandbox-cli` already do this, and `/v1/local/sandboxes/{id}/{grants,pty}` preserves ergonomic name-based addressing for operator tooling, so the friction falls strictly on hand-rolled HTTP scripts.
- **Bounded retired-session window:** After 32 stop/resume cycles on the same persistent sandbox, the 33rd resume evicts the oldest `RetiredSessionInfo` entry from `sandbox.json`, causing that very old `SessionId` to return `404 session_not_found` instead of `410 sandbox_stopped`. In both cases the stale caller is safely denied access to the live VM; only the distinction between "retired" and "unknown" ages out past 32 boots.
- **Minor status-code asymmetry on stopped current sessions for PTY:** A retired session returns `410 Gone` (`sandbox_stopped`) on `GET /v1/local/sessions/{id}/pty`, whereas a _current_ session that is `Stopped` (not yet resumed) currently returns `409 Conflict` from `upgrade_pty_ws` (`pty_ws.rs`) rather than `410 Gone`. Aligning that single branch is straightforward if clients expect uniform `410` across all stopped-session endpoints.

## Rationale and Alternatives

### 1. Keep `session.id == sandbox.id` and add an `If-Match` / incarnation header

A skeptical maintainer could reasonably argue for leaving `session.id == sandbox.id`, keeping `sandbox.json` untouched, and adding an `X-Sandbox-Incarnation` or `If-Match` ETag header to fence stale callers across stop/resume. The genuine upside is zero wire ID churn and no retired-session table to persist or bound.

This approach fails against the actual clients and contracts `guest-sandbox` serves. `@vercel/sandbox` 5.x does not send a fencing header on `/v2/sandboxes/sessions/{sessionId}/*`; it relies on the session ID embedded in the URL path being unique per incarnation. Worse, hosted Vercel Sandbox and SCB both model `sandboxSession` (`se_...`) as a first-class resource identity—keeping `session.id == sandbox.id` would require permanent translation shims and would leave Phase 2 session-scoped tokens with no distinct session identity in the path to authorize against.

### 2. Keep `ScbRegistry` keyed by `SandboxId` and add `teardown_sandbox` hooks at every `Failed` transition

Another viable alternative is leaving `ScbRegistry` keyed by `SandboxId` and adding explicit `scb.teardown_sandbox(sandbox_id)` calls (or a provider callback) at every place a sandbox transitions to `Failed`. The upside is slightly less plumbing in `guest-sandbox-core`: no `NetworkShutdownSignal` watch channel on `NetworkHandle` and no `embedded_scb_session` method on `SandboxProvider`.

We rejected imperative failure-site hooks because they are structurally fragile. `ManagedSandboxProvider` lives in `guest-sandbox-core`, below `guest-sandbox-daemon`, and transitions to `Failed` from multiple control, network, service-revocation, and timeout paths across three hypervisor backends. Missing one failure edge—or adding a new provider path later—silently reintroduces leaked `GrantRefreshManager` tasks and stale secrets in `GrantStore`. Tying `ScbRegistry` teardown directly to `NetworkHandle`'s `watch::Sender<bool>` + `Drop` makes credential lifetime a structural consequence of network-stack lifetime: the moment a VM's network handle stops or drops for any reason, its SCB grants cannot outlive it.

### 3. Unbounded retired-session history or SQLite session log vs. bounded FIFO in `sandbox.json`

Instead of capping `retired_sessions` at `MAX_RETIRED_SESSIONS = 32` inside `sandbox.json`, we could persist an unbounded session history in a dedicated append-only log or SQLite database under the daemon instance directory. The genuine upside is that an arbitrarily old `SessionId` never ages out from `410 sandbox_stopped` to `404 session_not_found`, and `GET /v2/sandboxes/sessions` could eventually paginate full historical session logs.

For a local developer daemon, introducing a second storage engine and migration surface just to remember the 33rd-oldest stopped session of one sandbox is poor cost-benefit. Keeping a bounded 32-entry FIFO vector inside `sandbox.json` preserves single-file atomic persistence (`write_json_atomic` + `rename_atomic`), caps memory and disk growth strictly, and covers every realistic stale-worker fencing window by an order of magnitude. If multi-session audit history is ever needed in the future, it can be layered on without changing the wire contract.

## Prior Art

Hosted Vercel Sandbox (`@vercel/sandbox` 5.x, `vercel/api#126640`, `#126701`, `#126652`) directly informs the `sandbox` vs. `sandboxSession` split, the `se_`-prefixed session identifier format, `sandbox.currentSessionId`, `snapshot.sourceSessionId`, and the permission boundary planned for Phase 2. Sandbox Credential Binding v0.1 (`SCB-7.4`, RFC 0012) establishes the requirement that ephemeral credential grants bind strictly to one live session and fail closed across stop, resume, fork, and crash.

Internally, `guest-sandbox-core` already used monotonic `(incarnation, runtime_generation)` `Fence` values (`crates/guest-sandbox-core/src/runtime/state.rs`) to guard in-process async failure callbacks and inter-sandbox service bindings against stale mutations across stop/resume. RFC 0017 extends that same fencing philosophy from internal provider state out to the public HTTP, WebSocket, and SCB boundaries.

## Unresolved Questions

Phase 1 has no unresolved questions. The following questions remain open for Phase 2 (session-scoped bearer tokens) before implementation begins:

### Token minting surface and format

Should session-scoped bearer tokens be minted via a dedicated local daemon endpoint (for example `POST /v1/local/sessions/{sessionId}/tokens` with `{ "role": "owner" | "exec", "expiresInMs": ... }`), or optionally returned inline from `POST /v2/sandboxes` and `GET /v2/sandboxes/{name}?resume=true`? We also need to decide whether tokens are opaque random secrets stored in daemon memory (allowing instant revocation and zero crypto-key management) or HMAC-signed structured tokens carrying `(session_id, scope, exp)`.

### Delegation attenuation defaults

For the attenuated exec-only token tier, should `POST /fs/write` and `POST /fs/mkdir` be included by default alongside `POST /cmd` and `GET /pty`, or should Phase 2 distinguish read-only inspection (`GET /cmd/*`, `POST /fs/read`, `GET /logs`) from mutating execution (`POST /cmd`, `POST /fs/write`, `POST /fs/mkdir`, `GET /pty`)?

### `GET /v2/sandboxes/sessions` historical visibility

Currently, `GET /v2/sandboxes/sessions` returns only each sandbox's `current_session_id`, while `GET /v2/sandboxes/sessions/{sessionId}` resolves both current and retired sessions. Before stabilizing Phase 2 or expanding audit tooling, we should confirm whether `@vercel/sandbox` 5.x expects `GET /v2/sandboxes/sessions?name=<sandbox>` to include `retired_sessions` entries in addition to the current session.

### Uniform `410 sandbox_stopped` on stopped current PTY sessions

As noted in `Drawbacks`, `GET /v1/local/sessions/{sessionId}/pty` currently returns `410 Gone` (`sandbox_stopped`) for retired sessions and `409 Conflict` for a current session whose status is `Stopped`. Before promoting this RFC to Stage 3, we should decide whether to align `upgrade_pty_ws` with `scb.rs` and `sandbox_sdk.rs` so any `Stopped` session (current or retired) consistently yields `410 sandbox_stopped`.
