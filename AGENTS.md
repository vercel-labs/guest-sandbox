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
- `crates/guest-sandbox-daemon`: Unified HTTP daemon serving `/health`,
  `/capabilities`, `/v3/sandboxes`, and `/v2/sandboxes`.
- `crates/guest-sandbox-cli`: CLI for host VZ capabilities, OCI-to-ext4 image
  unpacking, ext4 verification, runtime disk bundles, and daemon grants.
- `tools/guest-sandbox-vz`: First-party Swift `Virtualization.framework` runner
  with direct kernel boot, vsock bridging, socketpair networking, Rosetta, and
  save/restore.
- `packages/guest-sandbox-client`: TypeScript client targeting `/health`,
  `/capabilities`, and `/v2/sandboxes`.
- `docs/rfcs/`: Architecture RFCs.
- `docs/specs/`: Protocol/proxy specifications and declarative conformance
  fixtures (including `sandbox-credential-binding-v0.1.md` and `conformance/v0.1/`).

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
