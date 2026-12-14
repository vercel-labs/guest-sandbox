# guest-sandbox

Run real Linux microVMs on your own machine behind a [Vercel Sandbox](https://vercel.com/docs/vercel-sandbox)-compatible HTTP API.

`guest-sandbox` boots a pinned Linux kernel directly on your host hypervisor with no Docker Desktop, no `sudo`, and no host TAP devices. Every VM runs behind a host-side [Sandbox Credential Binding](https://sandbox-credential-binding.labs.vercel.dev) egress proxy so real API keys stay on your machine and never enter guest memory, logs, or snapshots.

**[Documentation](https://guest-sandbox.labs.vercel.dev)** · **[Run a Coding Agent](https://guest-sandbox.labs.vercel.dev/docs/quickstart-coding-agent)** · **[Security & Credential Binding](https://guest-sandbox.labs.vercel.dev/docs/security)** · **[Architecture RFCs](docs/rfcs/README.md)**

## Quickstart

Install the prebuilt native binaries for macOS (Apple Silicon), Linux (x64 and arm64), or Windows (x64):

```sh
npm install --global guest-sandbox
guest-sandbox doctor
```

On your first `guest-sandbox run`, the CLI starts a per-user background daemon and pulls the pinned Linux kernel, hypervisor runner, and `node24` rootfs (verified by SHA-256 against `runtime-lock.json`).

### Run a command or coding agent in a microVM

Start with an ephemeral one-shot run, or copy your repo (respecting `.gitignore` and stripping credentials from `.git/config`) and bind an API key at the host egress proxy for an interactive coding agent:

```sh
# Ephemeral one-shot command in a fresh Linux microVM
guest-sandbox run --copy . -- node -e "console.log(process.platform, process.version)"

# Interactive coding agent with host-side credential binding (keeps sandbox on exit)
export AI_GATEWAY_API_KEY="vck_..."

guest-sandbox run -it \
  --copy . \
  --grant ai-gateway \
  --allowed-domain fx.sh \
  --allowed-domain releases.fx.sh \
  -- sh -c 'curl -fsSL https://fx.sh/setup.sh | bash && exec "$HOME/.local/bin/fx"'
```

On Apple Silicon macOS, you can also attach opt-in live host directory shares (`--mount <host>:<guest>[:ro|rw]`, read-only by default):

```sh
guest-sandbox run --mount ./datasets:/mnt/data:ro -- ls /mnt/data
```

See the [coding-agent quickstart](https://guest-sandbox.labs.vercel.dev/docs/quickstart-coding-agent) for credential presets (`ai-gateway`, `anthropic`, `openai`, `github`), 1Password (`op://`) references, and copying edits back out.

### Use with `@vercel/sandbox`

Start the local daemon if needed and export its endpoint and bearer token into your shell, then pass them to `@vercel/sandbox` (see the [SDK guide](https://guest-sandbox.labs.vercel.dev/docs/vercel-sandbox-sdk)):

```sh
eval "$(guest-sandbox env --start)"
# PowerShell: guest-sandbox env --start --shell powershell | Invoke-Expression
```

For isolated CI runs or orchestrator-owned lifecycles, start a standalone daemon with its own private state directory:

```sh
mkdir -p -m 700 ~/.guest-sandbox
guest-sandbox-daemon --instance-dir ~/.guest-sandbox/dev
```

## Platforms

- **macOS (Apple Silicon, arm64)**: Apple Virtualization.framework via `guest-sandbox-vz`, APFS copy-on-write disks, live process persistence (`persistent: "processes"`), optional Rosetta amd64 execution, and opt-in VirtioFS `--mount`.
- **Linux (x86_64, arm64, and Windows 11 WSL2)**: Rootless Firecracker KVM (requires `/dev/kvm`), FICLONE / sparse disks, and live process persistence via sparse Diff snapshots.
- **Windows 11 (x86_64)**: Static-CRT OpenVMM on Windows Hypervisor Platform (WHP), ReFS / NTFS sparse disks, and full disk persistence (`persistent: true`).

## How It Works

### Isolated compute and filesystem

Every sandbox boots a pinned Kata Linux kernel with a static Rust PID 1 guest agent over vsock. Commands and interactive PTY sessions run inside per-command cgroup v2 leaves with `cgroup.kill` enforcement so backgrounded or `setsid` descendants cannot outlive timeouts or disconnects. Arbitrary OCI images (`alpine:3.21`, `node:24-slim`, and others) are unpacked inside an air-gapped microVM into pure ext4 disks.

### Zero-host-NIC networking and credential binding

Guests have no host network interface. All outbound TCP, UDP, and DNS traffic traverses an in-process pure-Rust smoltcp network stack embedding the Sandbox Credential Binding v0.1 proxy. Guests receive opaque `scb_ph_v1_...` placeholders; the host proxy enforces network policy allow-lists, verifies TLS SNI against the HTTP Host header, checks grant TTLs on every request and active stream, and substitutes real secrets only on the wire.

### Unified loopback daemon

`guest-sandbox-daemon` binds `127.0.0.1` with per-instance bearer authentication and serves a Vercel Sandbox-compatible HTTP API (`/v2/sandboxes` and `/v3/sandboxes`) covering sandbox lifecycles, commands, streaming NDJSON logs, filesystem reads and writes, loopback port forwarding, snapshots, `fork`, network policy, and sandbox-to-sandbox services, alongside local endpoints for credential grants and interactive PTYs.

## Workspace Layout

| Area                      | Crates / Packages                                                                                                                                  |
| ------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- |
| Core & networking         | `guest-sandbox-core`, `guest-sandbox-net`, `guest-sandbox-scb`, `guest-sandbox-oci`, `guest-sandbox-protocol`                                      |
| Guest & hypervisors       | `guest-sandbox-guest-agent`, `guest-sandbox-vz` + `tools/guest-sandbox-vz`, `guest-sandbox-linux`, `guest-sandbox-windows` + `guest-sandbox-win32` |
| Binaries, packages & docs | `guest-sandbox-daemon`, `guest-sandbox-cli`, `guest-sandbox-xtask`, `packages/npm/guest-sandbox`, `packages/guest-sandbox-client`, `apps/docs`     |

## Development

See [AGENTS.md](AGENTS.md) for workspace lint policy and security invariants.

```sh
pnpm format:check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
pnpm typecheck
pnpm test
```

## License

MIT. See [LICENSE](LICENSE).
