# RFC 0015: Developer CLI, Ergonomic Credential Binding, and Interactive Sandboxes

- **Status:** Stage 0 (Proposal)
- **Author:** Yehuda Katz
- **Related RFCs:**
  - [RFC 0011: Direct Kernel Boot, Pure OCI Rootfs, and Native `Virtualization.framework`](../stage-2/0011-direct-kernel-boot-and-native-virtualization.md)
  - [RFC 0012: Credential Binding for Sandbox Egress](0012-credential-binding-for-sandbox-egress.md)
  - [RFC 0013: Rootless Linux KVM Virtualization with Firecracker](../stage-2/0013-linux-kvm-provider.md)
  - [RFC 0014: Native Windows Virtualization with OpenVMM and WHP](../stage-1/0014-windows-provider.md)

## 1. Motivation

Today, `guest-sandbox` is a strong low-level substrate for orchestrators like Maintainer (which own a private `guest-sandbox-daemon --instance-dir ...` and speak `/v3/sandboxes`, `/v2/sandboxes`, and `/v1/local/sandboxes/{id}/grants` over HTTP). However, authoring the standalone quickstart made a sharp UX gap obvious:

- Running a coding agent (such as `fx`, Claude Code, or Codex) in an isolated local microVM currently requires opening a second terminal to start `guest-sandbox-daemon`, reading `runtime.json`, writing ~50 lines of TypeScript to drive `@vercel/sandbox` and `PUT` a verbose SCB v0.1 JSON grant, and still cannot attach an interactive terminal because `/v2/sandboxes/sessions/{id}/interactive` and `/cmd/{id}/stdin` return `501 unsupported`.
- Developers using `@vercel/sandbox` locally have no ergonomic CLI (`guest-sandbox ls`, `exec`, `stop`, `cp`, `env`) to inspect or interact with sandboxes running on their laptop.

This RFC defines a first-class developer CLI and interactive PTY transport built directly on top of the existing daemon and guest-agent architecture—without changing Maintainer's private-daemon ownership model.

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
   Mirror Vercel's `sandbox` CLI vocabulary (`run`, `create`, `exec`, `connect`, `list`/`ls`, `stop`, `cp`, `snapshot`, `snapshots`) backed by an auto-started per-user default daemon, plus `guest-sandbox daemon` and `guest-sandbox env` to point local apps at the daemon.

### Explicit non-goals

- **No change to Maintainer's daemon contract:** Orchestrators continue spawning their own private `guest-sandbox-daemon --instance-dir <dir>` and talking HTTP directly.
- **No implicit host-directory mutation:** Untrusted agents never get live write access to the host filesystem unless the user explicitly opts into `--mount`.
- **No silent secret forwarding:** Host API keys are never auto-scraped into a sandbox without an explicit `--grant` or `--grants-file`.

## 3. Auto-Managed Per-User Default Daemon

When `guest-sandbox` lifecycle commands (`run`, `create`, `exec`, `connect`, `ls`, `stop`, `cp`, `snapshot`) run without `--runtime-config` / `GUEST_SANDBOX_ENDPOINT`:

1. The CLI resolves a single per-user default instance directory (`~/.cache/guest-sandbox/daemon` on Unix; `%LOCALAPPDATA%\guest-sandbox\daemon` on Windows).
2. If `runtime.json` points to a healthy, live daemon (verified via `GET /health` + owner PID/socket liveness), the CLI reuses it.
3. Otherwise, the CLI spawns `guest-sandbox-daemon --instance-dir <default-dir>` detached in the background, waits for `guest-sandbox-daemon-ready`, and reads `endpoint` + `token` from `runtime.json`.
4. Explicit daemon control is available via:
   - `guest-sandbox daemon start | status | stop`
   - `guest-sandbox env` (prints `export GUEST_SANDBOX_ENDPOINT=...` and `export GUEST_SANDBOX_TOKEN=...` for shell evaluation)

Because the daemon stays warm across CLI invocations, subsequent `guest-sandbox run`, `exec`, and `ls` commands reuse cached runtime artifacts and APFS/FICLONE/sparse disk clones immediately.

## 4. CLI Command Surface (Vercel `sandbox` Parity)

| Command                                            | Behavior                                                                                                                                                                                                                                       |
| -------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `guest-sandbox run [opts] [-- <cmd...>]`           | Create a sandbox (ephemeral with `--rm` by default when unnamed; persistent when `--name <name>` is passed), apply workspace & grants, run `<cmd...>` (or open a shell when `-it` with no command), stream stdout/stderr, propagate exit code. |
| `guest-sandbox create [opts]`                      | Create a sandbox and print its ID/name (supports `--name`, `--image`, `--vcpus`, `-p/--publish-port`, `-e/--env`, `--network-policy`, `--allowed-domains`, `--snapshot`, `--persistent`).                                                      |
| `guest-sandbox exec <sandbox> [-it] [-- <cmd...>]` | Execute a command inside an existing sandbox.                                                                                                                                                                                                  |
| `guest-sandbox connect <sandbox>`                  | Open an interactive shell inside an existing sandbox (Phase 2).                                                                                                                                                                                |
| `guest-sandbox list` (`ls`)                        | List running/stopped sandboxes, their status, provider, and exposed host loopback routes.                                                                                                                                                      |
| `guest-sandbox stop <sandbox>` / `rm <sandbox>`    | Stop or delete a sandbox.                                                                                                                                                                                                                      |
| `guest-sandbox cp <src> <dst>`                     | Copy files/directories between host and `<sandbox>:<path>` via `/fs/write` and `/fs/read` (tar-streamed).                                                                                                                                      |
| `guest-sandbox snapshot <sandbox>` / `snapshots`   | Create, list, and delete snapshots.                                                                                                                                                                                                            |

## 5. Workspace Modes (`--copy` vs. `--mount`)

Coding agents need access to a project, but the right trust/ergonomics tradeoff depends on the user's workflow:

- **`--copy <host-dir>` (default, cross-platform):**
  - Archives `<host-dir>` (respecting `.gitignore` by default, with `--copy-all` to include ignored files) and uploads it into `/vercel/sandbox` via `/v2/sandboxes/sessions/{id}/fs/write`.
  - Host files are never touched while the agent runs.
  - Pair with `--out <host-dir>` or `guest-sandbox cp <sandbox>:/vercel/sandbox <dir>` (or git push / patch export) to pull changes back after review.
- **`--mount <host-dir>[:<guest-dir>[:ro|rw]]` (opt-in):**
  - Attaches a live host directory share where the hypervisor supports it (Apple `Virtualization.framework` VirtioFS on macOS first; `virtiofsd` / Plan9 on Linux and Windows in follow-ups).
  - Fails fast with an actionable error suggesting `--copy` on platforms that do not yet support live directory shares.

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

## 7. Interactive PTY & Stdin Transport (Phase 2)

To run interactive coding agents (`fx`, `claude`, `codex`) and `guest-sandbox connect` natively, interactive terminal support belongs in the core daemon + guest-agent contract rather than a CLI-only side channel:

1. **Guest agent (`guest-sandbox-guest-agent`):**
   - Allocate a Linux PTY pair (`openpty` / `posix_openpt` + `TIOCSCTTY`) inside the command's leaf cgroup v2 (`CommandCgroup`), so `cgroup.kill` deadline/cancel enforcement applies identically to interactive sessions.
   - Stream raw PTY stdin/stdout bytes and out-of-band `TIOCSWINSZ` window resize frames over a dedicated vsock stream per interactive session.
2. **Daemon (`guest-sandbox-daemon`):**
   - Replace the current `501 unsupported` stub on `/v2/sandboxes/sessions/{session_id}/interactive` with a bidirectional WebSocket (or upgraded stream) matching `@vercel/sandbox`'s interactive protocol, plus `/v2/sandboxes/sessions/{session_id}/cmd/{command_id}/stdin`.
3. **CLI (`guest-sandbox`):**
   - Put the host terminal into raw mode (`termios` on Unix, Console Virtual Terminal mode on Windows), forward `SIGWINCH` / console resize events, and restore terminal state reliably on exit or signal.

## 8. Phased Rollout

- **Phase 1 (Non-interactive developer CLI + SCB presets):**
  - Auto-managed per-user default daemon (`guest-sandbox daemon`, `guest-sandbox env`).
  - `run` (non-interactive streaming), `create`, `exec`, `list`/`ls`, `stop`, `rm`, `cp`, `snapshot`/`snapshots`.
  - `--copy` workspace upload + built-in `--grant` SCB profiles (`ai-gateway`, `anthropic`, `openai`, `github`) + `--grants-file`.
  - Update the Geistdocs `Run a Coding Agent` quickstart to lead with `guest-sandbox run`.
- **Phase 2 (Interactive PTY + live `--mount`):**
  - PTY allocation + resize in `guest-sandbox-guest-agent`, `/v2/sandboxes/sessions/{id}/interactive` in `guest-sandbox-daemon`, and raw-mode `-it` / `connect` in `guest-sandbox`.
  - Opt-in `--mount` backed by macOS VirtioFS (`guest-sandbox-vz`), with clear unsupported-platform guidance on Linux/Windows until their directory-share backends land.

## 9. Open Questions

1. **Default ephemeral behavior for `guest-sandbox run`:** Should unnamed `guest-sandbox run` default to `--rm` (auto-delete on exit, unlike `sandbox run` which requires `--rm`), while `--name <name>` implies persistent/resumable?
2. **Default network policy when `--grant` is passed:** Should `--grant ai-gateway` default to strict `allow-list` (only `ai-gateway.vercel.sh`), or include package registries (`registry.npmjs.org`, `github.com`) via a convenience flag like `--allow-dev`?
3. **Interactive wire protocol parity:** Verify exact WebSocket frame schema used by `@vercel/sandbox`'s `pty-tunnel` so `sandbox connect` and `guest-sandbox connect` interoperate cleanly.
