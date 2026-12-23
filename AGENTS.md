# Engineering Guide

This guide covers workspace structure, verification commands, and security
invariants for contributors and coding agents working in `guest-sandbox`.

## Workspace Layout

- `crates/guest-sandbox-core`: Provider-neutral contracts, network policy model,
  backend-agnostic VM runtime (`guest-sandbox-core::runtime`), and in-memory
  test provider.
- `crates/guest-sandbox-scb`: Pure-Rust (`#![forbid(unsafe_code)]`) Sandbox
  Credential Binding (SCB v0.1) grant validator, Stage B HTTP/TLS credential
  proxy, and conformance harness.
- `crates/guest-sandbox-net`: Pure-Rust (`#![forbid(unsafe_code)]`) `smoltcp`
  network stack implementing `NetworkManager` / `NetworkSession` over socketpair
  fds and embedding `guest-sandbox-scb` in-process.
- `crates/guest-sandbox-oci`: Native Rust OCI Distribution v2 client and pinned
  runtime artifact installer (`runtime-lock.json`).
- `crates/guest-sandbox-protocol`: Shared host/guest RPC types for vsock
  communication.
- `crates/guest-sandbox-guest-agent`: Static Linux PID 1 guest agent and
  initramfs OCI-to-ext4 unpacker binary.
- `crates/guest-sandbox-vz`: Apple Silicon macOS `Virtualization.framework`
  hypervisor adapter (supervising `tools/guest-sandbox-vz` and the air-gapped
  OCI-to-ext4 unpacker).
- `crates/guest-sandbox-linux`: Rootless Linux KVM Firecracker hypervisor
  adapter.
- `crates/guest-sandbox-windows`: Windows 11 WHP / OpenVMM hypervisor adapter.
- `crates/guest-sandbox-win32`: Quarantined Windows FFI primitives (`acl`,
  `console`, `path`, `process`, `sparse`).
- `crates/guest-sandbox-daemon`: Unified HTTP daemon serving `/health`,
  `/capabilities`, `/v3/sandboxes`, `/v2/sandboxes`, and `/v1/local/sandboxes`.
- `crates/guest-sandbox-cli`: Developer CLI (`run`, `create`, `exec`, `connect`,
  `ls`, `cp`, `snapshot`, `stop`, `rm`, `daemon`, `env`, `grants`, `doctor`,
  `image`, `runtime`).
- `crates/guest-sandbox-xtask`: Build, release, and compliance notice tooling.
- `tools/guest-sandbox-vz`: First-party Swift `Virtualization.framework` runner
  with direct kernel boot, vsock bridging, socketpair networking, Rosetta,
  directory shares, and save/restore.
- `packages/npm/guest-sandbox`: Cross-platform npm binary wrapper
  (`optionalDependencies`).
- `packages/guest-sandbox-client`: Thin `@vercel/sandbox` connector
  (`localSandboxOptions()`), session-ID-addressed local daemon helpers
  (`/capabilities`, `/v1/local/sessions/{sessionId}/grants`,
  `/v1/local/sessions/{sessionId}/pty`, `/v2/sandboxes/sessions/{sessionId}/services`),
  and native SCB v0.1 `createLocalScbBinder()`.
- `apps/docs`: Geistdocs documentation site (`guest-sandbox.labs.vercel.dev`).
- `docs/rfcs/`: Architecture RFCs.
- `docs/specs/`: Pinned upstream SCB v0.1 JSON Schemas (`schema/v0.1/`) and
  conformance suites (`conformance/v0.1/`) synchronized from
  `vercel-labs/sandbox-credential-binding` and verified against
  `scb-conformance.lock.json` via `cargo xtask sync-scb --check`.

## Formatting, Linting, and Testing

Run all applicable checks before opening a PR:

```sh
# Format checks (Rust, TOML, TypeScript/JS, JSON, Markdown, YAML)
pnpm format:check

# Rust lints (workspace enforces unsafe_code = "forbid", missing_docs = "warn",
# and clippy::pedantic with -D warnings)
cargo clippy --workspace --all-targets -- -D warnings

# Rust unit and integration tests
cargo test --workspace

# TypeScript typecheck and tests
pnpm typecheck
pnpm test
```

To normalize formatting across workspace-owned files, run `pnpm format`.

## Security Invariants

Treat these invariants as hard boundaries; do not weaken them for convenience:

1. **No credentials inside guest VMs.** Sensitive upstream tokens must be
   injected on the host wire by the Stage B egress proxy (`guest-sandbox-net` /
   `guest-sandbox-scb`) via `networkPolicy` header transforms or SCB grants with
   bounded leases (`X-Guest-Sandbox-Lease-Expires-At`). Guests receive only
   sentinel placeholders.
2. **Fail-closed network policy.** Default to `deny-all` when enforcing
   egress policy. Unclassified protocols, missing/malformed Host or SNI headers,
   unregistered host loopback ports, and network backend failures must fail
   closed rather than silently falling back to unrestricted NAT.
3. **Host management isolation.** Daemon HTTP management endpoints must bind
   loopback (`127.0.0.1`) and remain unreachable from guest VMs.
4. **Explicit host trust boundary.** The per-sandbox egress interception CA is
   installed only inside disposable guest VMs, never into the developer's host
   OS trust store. Any future host-side CA trust installation for browser HTTPS
   routes must be an explicit operator command, never a daemon startup side
   effect.
5. **Product-neutral substrate.** Keep all crates, the VZ runner, and the
   TypeScript client free of consumer-specific product concepts, credentials, or
   internal hostnames.
6. **Rust safety and lint policy.** `unsafe_code = "forbid"`,
   `missing_docs = "warn"`, and `clippy::pedantic` with `-D warnings` apply
   across the Rust workspace.

## Implementation Constraints

1. **Typed wire deserialization over `serde_json::Value`.** CLI and client
   code talking to `guest-sandbox-daemon` must deserialize HTTP responses into
   explicit `serde::Deserialize` structs matching `sandbox_sdk.rs` (and
   `scb.rs`) rather than ad-hoc `Value::get(...)` chains that silently return
   `None` when a field name differs.
2. **Exercise human output and edge paths in E2E tests.** CLI integration tests
   must assert human-formatted output (such as `ls` routes and error output)
   and relative/default paths—not only `--json` happy paths.
3. **Ground docs examples in live code.** Verify documented CLI flags, JSON
   schemas, and `@vercel/sandbox` snippets against clap definitions, daemon
   handlers, and real SDK types rather than writing from memory.

## Release & macOS Signing Policy

1. **Keep `runtime-lock.json` pinned to the current notarized `vz-runner`.**
   `runners.vz.build_key` must match
   `./tools/guest-sandbox-vz/build.sh --print-build-key` and `runners.vz.signing`
   must be `"developer-id-notarized"` before cutting any `v*` release. Do not
   bypass the `release.yml` preflight check or downgrade signing to `ad-hoc`.
   When a PR modifies `tools/guest-sandbox-vz/`, merge it to `main` first (which
   auto-triggers `.github/workflows/vz-runner-ghcr.yml` with `developer-id`),
   let the signed release publish, and immediately follow up with a PR updating
   `runners.vz` in `runtime-lock.json`.
2. **Hand off `Apple code signing (main-only)` approvals immediately.** Every
   workflow job that uses the `Apple code signing (main-only)` environment
   (`vz-runner-ghcr.yml`, `release.yml`, `macos-signing-check.yml`) pauses for a
   required reviewer before signing runs. Whenever you trigger or merge a change
   that starts one of those workflows, look up the created Actions run ID right
   away and give the maintainer the direct
   `https://github.com/vercel-labs/guest-sandbox/actions/runs/<id>` link so they
   can click **Review deployments → Approve and deploy** instead of leaving the
   run silently queued.
