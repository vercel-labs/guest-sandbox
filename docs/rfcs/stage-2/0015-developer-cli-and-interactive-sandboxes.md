# RFC 0015: Developer CLI, Ergonomic Credential Binding, and Interactive Sandboxes

- **Status:** Stage 2 (Implemented: Phase 1, Phase 2A, and Phase 2B `--mount` on macOS VirtioFS)
- **Author:** Yehuda Katz
- **Updated:** 2026-12-14
- **Related RFCs:**
  - [RFC 0011: Direct Kernel Boot, Pure OCI Rootfs, and Native `Virtualization.framework`](0011-direct-kernel-boot-and-native-virtualization.md)
  - [RFC 0012: Credential Binding for Sandbox Egress](0012-credential-binding-for-sandbox-egress.md)
  - [RFC 0013: Rootless Linux KVM Virtualization with Firecracker](0013-linux-kvm-provider.md)
  - [RFC 0014: Native Windows Virtualization with OpenVMM and WHP](0014-windows-provider.md)
  - [RFC 0016: Cross-Platform `Sandbox.fork()`](0016-sandbox-fork.md)

## 1. Motivation

Today, `guest-sandbox` is a strong low-level substrate for orchestrators like Maintainer (which own a private `guest-sandbox-daemon --instance-dir ...` and speak `/v3/sandboxes`, `/v2/sandboxes`, and `/v1/local/sandboxes/{id}/grants` over HTTP). However, authoring the standalone quickstart made a sharp UX gap obvious:

- Running a coding agent (such as `fx`, Claude Code, or Codex) in an isolated local microVM currently requires opening a second terminal to start `guest-sandbox-daemon`, reading `runtime.json`, writing ~50 lines of TypeScript to drive `@vercel/sandbox` and `PUT` a verbose SCB v0.1 JSON grant, and still cannot attach an interactive terminal because `/v2/sandboxes/sessions/{id}/interactive` and `/cmd/{id}/stdin` return `501 unsupported`.
- Developers using `@vercel/sandbox` locally have no ergonomic CLI (`guest-sandbox ls`, `exec`, `stop`, `cp`, `env`) to inspect or interact with sandboxes running on their laptop.

This RFC defines a first-class developer CLI and interactive PTY transport built directly on top of the existing daemon and guest-agent architecture, without changing Maintainer's private-daemon ownership model.

## 2. Target Workflows & Non-Goals

### Primary workflows

1. **Run any coding agent in an isolated microVM:**

   ```bash
   # One-shot / non-interactive (Phase 1)
   guest-sandbox run --copy . --grant ai-gateway -- npx -y <agent> "summarize this repo"

   # Interactive TUI / shell (Phase 2)
   guest-sandbox run -it --copy . --grant ai-gateway -- fx
   ```

2. **Local `@vercel/sandbox` development CLI:**
   Expose a distilled 15-command CLI mirroring Vercel's `sandbox` lifecycle vocabulary (`run`, `create`, `ls` with `list` alias, `exec`, `connect`, `stop`, `rm`, `cp`, `snapshot {create, ls, rm}`), plus `grants`, `daemon`, `env`, `doctor`, `runtime`, and `image`, backed by an auto-started per-user default daemon.

### Explicit non-goals

- **No change to Maintainer's daemon contract:** Orchestrators continue spawning their own private `guest-sandbox-daemon --instance-dir <dir>` and talking HTTP directly.
- **No implicit host-directory mutation:** Untrusted agents never get live write access to the host filesystem unless the user explicitly opts into `--mount`.
- **No silent secret forwarding:** Host API keys are never auto-scraped into a sandbox without an explicit `--grant` or `--grants-file`.

## 3. Auto-Managed Per-User Default Daemon

When `guest-sandbox` lifecycle or grant commands (`run`, `create`, `ls`, `exec`, `connect`, `stop`, `rm`, `cp`, `snapshot`, `grants`) run without `--runtime-config` / `--endpoint` / `GUEST_SANDBOX_ENDPOINT`:

1. The CLI resolves a single per-user default instance directory (`~/.cache/guest-sandbox/daemon` on Unix; `%LOCALAPPDATA%\guest-sandbox\daemon` on Windows).
2. If `owner.json` reports `state: "starting"` for a live concurrent daemon startup, the CLI waits (up to 60 seconds) for readiness instead of racing a duplicate spawn.
3. If `runtime.json` points to a healthy, live daemon (verified via `GET /health` + owner PID/socket liveness):
   - The CLI checks `GET /capabilities` against the CLI binary version.
   - If the daemon version mismatches the CLI binary and has zero running sandboxes (failing closed if the sandbox listing is paginated), the CLI automatically shuts down the stale idle daemon and starts a fresh one matching the current CLI version. If sandboxes are still running, it warns and keeps the live daemon intact.
4. Otherwise, the CLI spawns `guest-sandbox-daemon --instance-dir <default-dir>` detached in the background, waits for `guest-sandbox-daemon-ready`, and reads `endpoint` + `token` from `runtime.json`.
5. Explicit daemon control is available via:
   - `guest-sandbox daemon start | status | stop` (stopping prefers `POST /v1/local/shutdown` for clean cross-platform teardown before falling back to OS signals).
   - `guest-sandbox env [--shell sh|fish|powershell]` (prints shell-appropriate exports for `GUEST_SANDBOX_ENDPOINT` and `GUEST_SANDBOX_TOKEN`).

Because the daemon stays warm across CLI invocations, subsequent `guest-sandbox run`, `exec`, and `ls` commands reuse cached runtime artifacts and APFS/FICLONE/sparse disk clones immediately. Non-interactive command output (`run` and `exec`) streams incrementally via NDJSON chunks (up to a 32 MiB per-line cap) rather than buffering the full output until command exit.

## 4. Distilled CLI Command Surface (15 Top-Level Commands)

The shipped `v0.1.0` CLI exposes 15 top-level commands (removing internal/redundant `health`, `capabilities`, and `runtime-image` subcommands in favor of `doctor --json` and `image`, and routing `grants` through the shared `daemon_client`):

| Command                                             | Behavior                                                                                                                                                                                                                             |
| --------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `guest-sandbox run [opts] [-- <cmd...>]`            | Create a sandbox, apply workspace & grants, run `<cmd...>` (or open a shell when `-it` with no command), stream stdout/stderr incrementally via NDJSON (or attach raw PTY in `-it` mode), and propagate exit code.                   |
| `guest-sandbox create [opts]`                       | Create a sandbox and print its ID/name (supports `--name`, `--image`, `--vcpus`, `--memory-mib`, `-p/--publish-port`, `-e/--env`, `--network-policy`, `--allowed-domain`, `--grant`, `--grants-file`, `--snapshot`, `--persistent`). |
| `guest-sandbox ls` (alias `list`)                   | List running/stopped sandboxes, their status, provider, and exposed host loopback routes.                                                                                                                                            |
| `guest-sandbox exec <sandbox> [-it] [-- <cmd...>]`  | Execute a command (streaming NDJSON) or open an interactive PTY (`-it`) inside an existing sandbox.                                                                                                                                  |
| `guest-sandbox connect <sandbox>`                   | Open an interactive PTY shell inside an existing running sandbox (never deletes the sandbox on exit).                                                                                                                                |
| `guest-sandbox stop <sandbox>`                      | Stop a running sandbox.                                                                                                                                                                                                              |
| `guest-sandbox rm <sandbox>`                        | Delete a sandbox.                                                                                                                                                                                                                    |
| `guest-sandbox cp <src> <dst>`                      | Copy files/directories between host and `<sandbox>:<path>` via `/fs/write` and `/fs/read` (tar-streamed).                                                                                                                            |
| `guest-sandbox snapshot {create, ls, rm}`           | Create, list, and delete snapshots.                                                                                                                                                                                                  |
| `guest-sandbox grants {ls, set, revoke}`            | Inspect, apply, or revoke SCB v0.1 credential grants on the default or targeted daemon (using shared `daemon_client`).                                                                                                               |
| `guest-sandbox daemon {start, status, stop}`        | Start, inspect, or cleanly stop (`POST /v1/local/shutdown`) the per-user default daemon.                                                                                                                                             |
| `guest-sandbox env [--shell sh\|fish\|powershell]`  | Emit shell environment exports for `GUEST_SANDBOX_ENDPOINT` and `GUEST_SANDBOX_TOKEN`.                                                                                                                                               |
| `guest-sandbox doctor [--json]`                     | Check host virtualization readiness, provider capabilities (`providerFeatures`, `vmmVersion`), storage clone support, and cached runtime artifacts without network pulls.                                                            |
| `guest-sandbox runtime {pull, status}`              | Pull or inspect pinned GHCR runtime artifacts (`kernel`, `vz-runner`, `firecracker`, `openvmm`, `node24`) verified against `runtime-lock.json`.                                                                                      |
| `guest-sandbox image {pull, ls, rm, unpack, check}` | Pull, list, remove, unpack, or validate pure-OCI ext4 root filesystem images.                                                                                                                                                        |

## 5. Workspace Modes (`--copy` and Opt-In `--mount`)

Coding agents need access to a project, and the right trust/ergonomics tradeoff depends on the user's workflow:

- **`--copy <host-dir>` (shipped, default, cross-platform):**
  - Walks `<host-dir>` with `.gitignore`-aware traversal (via the `ignore` crate), safely skipping and warning on symlinks, and uploads the archive into `/vercel/sandbox` via `/v2/sandboxes/sessions/{id}/fs/write`.
  - Preserves `.git/` by default so git status, diffs, and branch inspection work inside the sandbox, with `--no-git` to opt out.
  - Protects host credentials inside `.git/` by skipping `FETCH_HEAD` and sanitizing `.git/config` using a fail-closed allowlist (stripping credentials, embedded URL userinfo, credential helpers, and non-allowlisted sections before upload).
  - Host files are never touched while the agent runs.
  - Pair with `guest-sandbox cp <sandbox>:/vercel/sandbox <dir>` (or git patch export) to pull changes back after review.
- **`--mount <host>:<guest>[:ro|rw]` (shipped on macOS VirtioFS, Phase 2B):**
  - Repeatable opt-in live host directory share on `guest-sandbox run` and `guest-sandbox create`, defaulting to read-only (`:ro`) when `:ro`/`:rw` is omitted.
  - Backed by Apple `Virtualization.framework` VirtioFS (`VZSingleDirectoryShare` via `guest-sandbox-vz`) and guest-agent protocol v7 (`AgentRequest::MountShare` / `AgentResponse::MountShareOk`, mounting with `MS_NOSUID | MS_NODEV` and optional `MS_RDONLY`, symlink-safe mountpoint creation, and refusing `/` and reserved system directories `/proc`, `/sys`, `/dev`, `/etc`, `/run`, `/bin`, `/sbin`, `/usr`, `/lib`, `/lib64`).
  - Relative `<host>` paths are resolved and canonicalized by the CLI before sending `localMounts` to `POST /v3/sandboxes` / `POST /v2/sandboxes`; disk-persistent sandboxes re-attach their mounts on resume.
  - Can be combined with `--copy` as long as mountpoints do not overlap the `--copy` destination directory.
  - Explicitly incompatible with `persistent: "processes"` (Apple `Virtualization.framework` forbids live VM memory save/restore with VirtioFS shares attached), and fails fast on Linux and Windows with an actionable error recommending `--copy` until their directory-share backends land.

## 6. Ergonomic Credential Binding (`--grant`)

Rather than requiring users to hand-author full SCB v0.1 JSON for common AI and developer workflows, `guest-sandbox run` and `create` support built-in SCB provider profiles alongside raw grant files:

```bash
# Built-in provider profile (reads AI_GATEWAY_API_KEY from host env,
# auto-allows ai-gateway.vercel.sh in networkPolicy, injects opaque placeholder
# into guest AI_GATEWAY_API_KEY, binds Authorization: Bearer at the egress proxy)
guest-sandbox run --copy . --grant ai-gateway -- npx -y my-agent

# Explicit secret source (env:// or 1Password op://)
guest-sandbox run --copy . --grant anthropic=op://Private/Anthropic/api_key -- claude

# Custom SCB v0.1 authoring grants JSON
guest-sandbox run --copy . --grants-file ./grants.json -- ...
```

### Built-in profiles (initial set)

| Profile      | Default host source                  | Guest env var        | Allowed host & slot                              |
| ------------ | ------------------------------------ | -------------------- | ------------------------------------------------ |
| `ai-gateway` | `env://AI_GATEWAY_API_KEY`           | `AI_GATEWAY_API_KEY` | `ai-gateway.vercel.sh` (`Authorization: Bearer`) |
| `anthropic`  | `env://ANTHROPIC_API_KEY`            | `ANTHROPIC_API_KEY`  | `api.anthropic.com` (`x-api-key`)                |
| `openai`     | `env://OPENAI_API_KEY`               | `OPENAI_API_KEY`     | `api.openai.com` (`Authorization: Bearer`)       |
| `github`     | `env://GH_TOKEN` (or `GITHUB_TOKEN`) | `GH_TOKEN`           | `api.github.com` (`Authorization: Bearer`)       |

### Security invariants

- Every `--grant` compiles to a standard SCB v0.1 authoring grant with a fresh random `scb_ph_v1_...` placeholder and bounded TTL (default: sandbox timeout, refreshed automatically if the session is extended).
- Real secrets are resolved on the host inside `guest-sandbox-scb` and never appear in CLI args passed to the guest, guest env, or guest disk snapshots.
- When `--grant` is used with no explicit `--network-policy`, the sandbox starts in `allow-list` mode containing only the granted hosts (plus any user-supplied `--allowed-domains`).

## 7. Interactive PTY Transport and CLI Ergonomics (Phase 2A)

To run interactive coding agents (`fx`, `claude`, `codex`) and `guest-sandbox connect` natively, interactive terminal support belongs in the core daemon + guest-agent contract rather than uploading a separate helper binary into the guest.

### 7.1 Protocol upgrade (`guest-sandbox-protocol`)

Follow the same single-connection upgrade pattern already used by `AgentRequest::Connect` / `AgentResponse::ConnectOk`:

1. Bump `AGENT_PROTOCOL_VERSION` from `5` to `6` and define `INTERACTIVE_PTY_PROTOCOL_VERSION = 6` (backward compatible for all existing `v4`/`v5` requests; `v5` added `FreezeFilesystem`/`ThawFilesystem` in `#39`/`#41`). Because an older guest agent closes the connection when it fails to deserialize an unknown request variant, the host **must** check `protocol_version >= INTERACTIVE_PTY_PROTOCOL_VERSION` (from the agent identity / `Ping`) _before_ sending `StartPty`, returning an actionable upgrade error if the running guest initrd is `< 6`.
2. Add `AgentRequest::StartPty`:
   - `cmd: Option<String>`, `args: Vec<String>`: when `cmd` is `None` (or empty), the guest agent resolves a default login shell (`/bin/bash -l` if `/bin/bash` is executable, else `/bin/sh`), so `run -it` and `connect` work identically on both `node24` and minimal images like `alpine:3.21`.
   - `cwd: Option<String>`
   - `env: Option<BTreeMap<String, String>>`
   - `cols: u16`, `rows: u16` (clamped/validated to `1..=512`)
   - `term: Option<String>` (defaults to `"xterm-256color"` if omitted)
   - Note: `sudo` is **not** accepted on `StartPty` (the daemon rejects `sudo: true` with `SandboxError::unsupported("sudo_command")`, matching `sdk_create_command`).
3. Add `AgentResponse::PtyReady`:
   - Sent once the PTY master/slave pair is allocated, initial `TIOCSWINSZ` is applied, and the child process has been spawned inside its leaf cgroup.
   - Immediately after `PtyReady`, the vsock stream switches from length-prefixed JSON to 4-byte big-endian length-prefixed binary PTY frames (using the opcodes in Section 7.2).

### 7.2 Binary PTY frame format (end-to-end)

The same payload opcodes are used both inside WebSocket binary messages (CLI <-> daemon) and inside 4-byte length-prefixed vsock frames (daemon <-> guest-agent), keeping the daemon relay minimal and matching `@vercel/pty-tunnel`'s first three opcodes:

| Opcode | Direction        | Payload                                     | Meaning                                                                                                                                                                            |
| ------ | ---------------- | ------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `0x00` | Bidirectional    | Raw PTY bytes (up to 64 KiB per frame)      | Client -> guest: stdin keystrokes. Guest -> client: PTY master output.                                                                                                             |
| `0x01` | Client -> Guest  | `u16BE cols` + `u16BE rows` (exact 4 bytes) | Apply `TIOCSWINSZ` resize to the PTY (validated to `1..=512`).                                                                                                                     |
| `0x02` | Daemon -> Client | Empty                                       | Ready signal emitted once by the daemon after `AgentResponse::PtyReady` (guest-agent does not emit `0x02`, avoiding duplicate ready frames; compatible with `@vercel/pty-tunnel`). |
| `0x03` | Guest -> Client  | `i32BE exit_code` (exact 4 bytes)           | Clean child termination (normal exit code or `128 + signal`), followed by EOF / WebSocket close.                                                                                   |

Frames with unknown opcodes, wrong lengths (`0x01` != 4 bytes, `0x03` != 4 bytes), oversized payloads (> 64 KiB), or non-binary WebSocket frames after the initial JSON start handshake are rejected and close the session.

### 7.3 Guest agent PTY lifecycle (`guest-sandbox-guest-agent`)

- **Command context & privilege drop:** Reuse `prepare_command_context()` (OCI `USER` / `vercel-sandbox`, `HOME`, `PATH`, `default_cwd`, `trust::current_trust_env()`, Rosetta `LD_LIBRARY_PATH`, `oom_score_adj = 0`) and merge `StartPty.env` + `TERM` (default `xterm-256color`) on top.
- **Allocation & controlling terminal:** Open the Linux PTY master with `posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC)` -> `grantpt` -> `unlockpt` -> `ptsname`, set `O_NONBLOCK` on the master fd, wrap it in `tokio::io::unix::AsyncFd` (never `tokio::fs::File`, whose blocking threadpool reads cannot be cancelled on disconnect), and apply initial `TIOCSWINSZ(rows, cols)`. In `pre_exec`, call `setsid()`, open the slave PTY path, call `ioctl(slave_fd, TIOCSCTTY, 0)`, dup onto fd `0`/`1`/`2`, and close extra fds **before** dropping privileges (`setgroups` / `setgid` / `setuid`) so opening `/dev/pts/N` never fails with `EACCES`.
- **Reaper & cgroup containment:** Spawn the PTY child via `reaper::tracked_children().spawn_tracked(&mut command)` inside the existing `CommandCgroup` leaf (matching `spawn_command`), so PID 1's `SIGCHLD` reaper never reaps the child out from under `child.wait()`, and `cgroup.kill` prevents `setsid()` descendants from escaping teardown.
- **Linux `EIO` EOF handling:** On Linux, `read(master_fd)` returns `EIO` (`errno == 5`) when the last slave fd closes on child exit. Treat `EIO` as normal slave EOF, wait for `child.wait()`, emit binary frame `0x03` + `i32BE exit_code`, and close the stream cleanly.
- **Disconnect & cleanup:** When the host closes the vsock stream (client disconnect or daemon shutdown), close the PTY master fd, send `SIGHUP` to the child process group / cgroup, wait up to 500ms, then call `cgroup::signal_cgroup_dir(cg.dir(), libc::SIGKILL)`, reap the child via `child.wait()`, and finally call `cg.cleanup()`.
- **Rollout status:** Protocol v6 kernel/initrd artifacts were built via `kernel-ghcr.yml` and pinned in `runtime-lock.json` (`#46`).

### 7.4 Provider seam & Daemon WebSocket endpoint (`guest-sandbox-core`, `guest-sandbox-daemon`)

- **Provider seam (`SandboxProvider`):** Add `open_pty_stream(&self, sandbox_id: SandboxId, request: StartPtyRequest) -> ProviderFuture<'_, PtySessionStream>` to `SandboxProvider` (defaulting to `Err(SandboxError::unsupported("interactive_pty"))`, with an optional test hook on `InMemorySandboxProvider` for daemon WebSocket integration tests). Inside `guest-sandbox-core` (`ManagedSandboxRuntime` / `ProtocolAgent`):
  - Check `protocol_version >= 6` before opening.
  - Inject `NODE_OPTIONS` and `EgressTrustPaths` (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, etc.) identically to `ProtocolAgent::run_command`.
  - Follow `proxy.rs`'s admission pattern: acquire `active_proxy_pipes` permit for the session lifetime, acquire `active_transports` (limit 1) **only** for the `StartPty` -> `PtyReady` handshake, and **drop `active_transports` immediately after `PtyReady`** so other RPCs never deadlock.
- **Daemon route:** Add `GET /v1/local/sandboxes/{sandbox_id}/pty` with `axum` WebSocket upgrade (`axum` `ws` feature, behind the existing Bearer token auth middleware, accepting either sandbox ID or sandbox name, matching `/v1/local/sandboxes/{sandbox_id}/grants`). Keep `POST /v2/sandboxes/sessions/{session_id}/interactive` returning `501 unsupported` so upstream `@vercel/sandbox` parity remains undisturbed.
- **Security & lifecycle guards:**
  - Reject any WebSocket upgrade carrying an `Origin` header (preventing cross-site WebSocket hijacking from browsers, mirroring `browser_resume_allowed`).
  - Do **not** hold a `MutationAdmission` guard for the lifetime of an interactive session (which would block `daemon stop`); instead, listen to the daemon shutdown cancellation token and tear down active PTY sessions on shutdown.
  - Enforce a 5-second handshake timeout and bounded size (e.g. 64 KiB) on the initial JSON start frame, using a typed `#[serde(deny_unknown_fields)]` struct with validated `cols`/`rows` (`1..=512`), rejecting `sudo: Some(true)` with `unsupported("sudo_command")`.
- **Start handshake & SCB grant inheritance:** Immediately after upgrade, the client sends one JSON text frame (`cmd`, `args`, `cwd`, `env`, `cols`, `rows`, `term`). Putting `env` and `args` in the first WebSocket frame avoids leaking values into URLs or logs. The daemon merges `state.scb.merged_env(sandbox_id).await` underneath request `env` (matching `sdk_create_command`), so `guest-sandbox connect` and `exec -it` automatically inherit active SCB grant placeholders.
- **Capabilities:** Add `SandboxFeature::InteractivePty` (`"interactive_pty"` in `provider.features` on `GET /capabilities`) so the CLI can report a clear error if talking to an older daemon or an unsupported provider.

### 7.5 CLI ergonomics (`guest-sandbox-cli`, `guest-sandbox-win32`)

- **Flags on `guest-sandbox run` and `guest-sandbox exec`:**
  - Add `-i` / `--interactive` and `-t` / `--tty` (supporting combined `-it`).
  - Phase 2A requires `-i` and `-t` together (`-it`); passing only `-i` or only `-t` fails fast with a clear message (`interactive PTY mode requires both -i and -t (-it)`).
  - Make `command` optional in clap when `-it` is passed (validating in code that non-interactive `run` and `exec` still require a command). When `command` is omitted in `-it` mode, send `cmd: None` so the guest agent launches its default login shell.
- **New subcommand `guest-sandbox connect <sandbox> [--cwd <dir>] [-e K=V] [-- <cmd...>]`:**
  - Attaches an interactive PTY session to an existing running sandbox (defaulting to `cmd: None` when `<cmd...>` is omitted) and never deletes the sandbox on exit.
- **TTY safety, raw mode, and stdin reading:**
  - Check `std::io::IsTerminal` on both `stdin()` and `stdout()`; if either is not a TTY, fail fast before starting or attaching with a clear message pointing to non-interactive `run` / `exec`.
  - Unix raw mode uses `rustix::termios` (enabling `termios` feature in workspace `Cargo.toml`, keeping `#![forbid(unsafe_code)]` in `guest-sandbox-cli`) plus a `SIGWINCH` listener sending `0x01` resize frames.
  - Windows raw mode adds a small safe `console` module to `guest-sandbox-win32` (`RawConsoleGuard` using `GetConsoleMode`/`SetConsoleMode` to clear `ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT | ENABLE_PROCESSED_INPUT` and enable VT input/output, plus `GetConsoleScreenBufferInfo` for initial size and resize polling).
  - Read raw stdin on a dedicated `std::thread::spawn` sending into a bounded `tokio::sync::mpsc::channel(32)` (never leave `O_NONBLOCK` set on stdin, and never block Tokio runtime shutdown on stdin EOF when the WebSocket closes).
  - Use `tokio-tungstenite` with `default-features = false` (no TLS crate bloat for loopback `ws://127.0.0.1`), and do **not** apply the 5-minute `DAEMON_REQUEST_TIMEOUT` to the upgraded WebSocket stream.
  - Disable the `tokio::signal::ctrl_c()` select branch during raw PTY mode (Ctrl-C goes to the guest as `0x03`); handle `SIGTERM`/`SIGHUP` for graceful terminal restoration. Skip SSH-style `~.` escape parsing in Phase 2A (`guest-sandbox stop <sandbox>` handles hung guests without breaking pasted markdown).
  - Restore terminal raw mode via an RAII `Drop` guard **before** printing any post-session stderr messages (such as `sandbox kept: ...` or errors), and propagate the guest exit code from `0x03`.
- **Lifecycle & `--copy` default:**
  - Non-interactive unnamed `guest-sandbox run` sandboxes are removed on exit unless `--keep` is passed; named sandboxes (`--name <name>`) persist unless `--rm` is passed.
  - Interactive `guest-sandbox run -it --copy <dir>` unnamed sandboxes default to `--keep` (preserving edits inside `/vercel/sandbox` and printing the sandbox ID on exit) unless `--rm` is explicitly passed.

## 8. Implementation Status

- **Phase 1 (Shipped in `#32`, `#34`, `#43`):**
  - Auto-managed per-user default daemon (`guest-sandbox daemon`, `guest-sandbox env --shell <sh|fish|powershell>`), hardened with `POST /v1/local/shutdown`, concurrent `"starting"` wait, and version-mismatch idle auto-restart.
  - Distilled 15-command CLI surface: `run`, `create` (with `--grant` / `--grants-file`), `ls` (alias `list`), `exec`, `connect`, `stop`, `rm`, `cp`, `snapshot {create, ls, rm}`, `grants` (on shared `daemon_client`), `daemon`, `env`, `doctor`, `runtime`, and `image`.
  - Incremental NDJSON streaming for non-interactive `run` and `exec`.
  - `.gitignore`-aware `--copy` workspace upload preserving `.git` with fail-closed `.git/config` allowlist sanitization (and skipping `FETCH_HEAD`), `--no-git` opt-out, built-in `--grant` SCB profiles (`ai-gateway`, `anthropic`, `openai`, `github`), and `--grants-file`.
  - Updated Geistdocs `Run a Coding Agent` quickstart and CLI reference.
- **Phase 2A (Interactive PTY, shipped in `#40`, `#43`, `#46`):**
  - `AgentRequest::StartPty` / `AgentResponse::PtyReady` (`AGENT_PROTOCOL_VERSION = 6`, `INTERACTIVE_PTY_PROTOCOL_VERSION = 6`) in `guest-sandbox-protocol`.
  - Linux PTY allocation + `AsyncFd` + `EIO` EOF + `spawn_tracked` + `CommandCgroup` cleanup in `guest-sandbox-guest-agent`, with protocol v6 kernel/initrd artifacts pinned in `runtime-lock.json` (`#46`).
  - `SandboxProvider::open_pty_stream` + `ProtocolAgent` PTY upgrade in `guest-sandbox-core`.
  - `GET /v1/local/sandboxes/{sandbox_id}/pty` WebSocket relay + `SandboxFeature::InteractivePty` in `guest-sandbox-daemon` (keeping `POST /v2/sandboxes/sessions/{session_id}/interactive` reserved for upstream `@vercel/sandbox` parity).
  - Raw-mode `-it` on `run`/`exec` (with `run -it --copy` defaulting to `--keep`), `guest-sandbox connect`, and `guest-sandbox-win32::console` in `guest-sandbox-cli`.
- **Phase 2B (Opt-in live `--mount`, macOS VirtioFS shipped):**
  - `AgentRequest::MountShare` / `AgentResponse::MountShareOk` (`AGENT_PROTOCOL_VERSION = 7`, `HOST_MOUNTS_PROTOCOL_VERSION = 7`) in `guest-sandbox-protocol`, with symlink-safe `O_NOFOLLOW` mountpoint creation and `MS_NOSUID | MS_NODEV` (+ optional `MS_RDONLY`) VirtioFS mounting in `guest-sandbox-guest-agent`.
  - `SandboxFeature::HostMounts`, `HostMountSpec`, deterministic `mount-N` VirtioFS tags on `ProcessSpec`, resume persistence, and `persistent: "processes"` incompatibility enforcement in `guest-sandbox-core` and `guest-sandbox-vz`.
  - Optional `localMounts` support on `POST /v3/sandboxes` and `POST /v2/sandboxes` in `guest-sandbox-daemon`, plus repeatable `--mount <host>:<guest>[:ro|rw]` (default `:ro`) on `guest-sandbox run` and `guest-sandbox create`.
  - Linux (`virtiofsd`) and Windows (Plan9) directory-share backends remain follow-ups and fail fast with `--copy` guidance.

## 9. Open Questions (Resolved)

- **Resolved for Phase 2A:**
  1. Default shell fallback lives in `guest-sandbox-guest-agent` (`/bin/bash -l` else `/bin/sh` when `cmd` is omitted).
  2. `guest-sandbox connect` and `exec -it` automatically inherit active SCB grant placeholders via daemon-side `state.scb.merged_env(sandbox_id)`.
  3. No `~.` escape parser in Phase 2A; Ctrl-C passes through to the guest and `guest-sandbox stop` handles hung guests.
- **Resolved for Phase 2B (`--mount`):**
  1. API schema placement: optional `localMounts` array extension on `POST /v3/sandboxes` and `POST /v2/sandboxes`, keeping upstream `mounts` reserved.
  2. Guest-side mount descriptor transport: pre-ready vsock RPC (`AgentRequest::MountShare` / `AgentResponse::MountShareOk`, protocol v7) in `guest-sandbox-guest-agent`.
