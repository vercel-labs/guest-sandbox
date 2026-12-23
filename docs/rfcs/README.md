# guest-sandbox RFCs

This directory holds living design documents for `guest-sandbox`. RFCs capture
durable architecture contracts: ownership boundaries, security invariants,
interfaces, and failure semantics.

## Active RFCs

- [RFC 0003: Local HTTPS and Trust for Daemon-Owned Routes](stage-0/0003-local-https-and-trust-for-daemon-owned-routes.md) (Stage 0):
  Local CA generation, SNI leaf minting, explicit OS trust installation, and
  read-only trust detection for browser-facing daemon routes.
- [RFC 0011: Direct Kernel Boot, Pure OCI Rootfs, and Native `Virtualization.framework`](stage-2/0011-direct-kernel-boot-and-native-virtualization.md) (Stage 2):
  Retiring `vfkit` and UEFI/GRUB2/`systemd` in favor of direct Linux kernel
  boot, PID 1 `guest-agent` via initramfs, rootless microVM OCI-to-ext4
  unpacking, a first-party Swift `Virtualization.framework` runner, and
  `socketpair`-attached `guest-sandbox-net`.
- [RFC 0012: Credential Binding for Sandbox Egress](stage-2/0012-credential-binding-for-sandbox-egress.md) (Stage 2):
  Implementing the canonical
  [Sandbox Credential Binding (SCB) v0.1](https://sandbox-credential-binding.labs.vercel.dev)
  specification (`guest-sandbox-scb`, `/v1/local/sessions/{sessionId}/grants`
  with `/v1/local/sandboxes/{id}/grants` alias, and CLI `--grant`) via
  placeholder/inject credential grants, host-side secret resolution, and
  capability-negotiated HTTPS substitution in `guest-sandbox-net` (supersedes
  RFC 0010 for credential binding).
- [RFC 0013: Rootless Linux KVM Virtualization with Firecracker](stage-2/0013-linux-kvm-provider.md) (Stage 2):
  Adding rootless Linux KVM microVM support (`x86_64`, `arm64`, and WSL2)
  behind `ProcessSpawner` using Firecracker, PID 1 `eth0` (`IFF_TAP`) bridged
  over `AF_VSOCK` into `guest-sandbox-net`, `vsock`-streamed OCI unpacking,
  sparse/reflink Linux disk cloning, and multi-arch GHCR runtime artifacts.
- [RFC 0014: Native Windows Virtualization with OpenVMM and WHP](stage-2/0014-windows-provider.md) (Stage 2):
  Adding native unprivileged Windows microVM support (`windows-x86_64` in
  Phase 1, arch-neutral for future `windows-arm64`) behind `ProcessSpawner`
  using Microsoft OpenVMM on Windows Hypervisor Platform (`WinHvPlatform.dll`),
  reusing direct Linux boot and Firecracker-style hybrid `virtio-vsock` over
  Windows `AF_UNIX`, NTFS sparse disk cloning, and ground-truth WHP `doctor`
  diagnostics.
- [RFC 0015: Developer CLI, Ergonomic Credential Binding, and Interactive Sandboxes](stage-2/0015-developer-cli-and-interactive-sandboxes.md) (Stage 2):
  Auto-managed per-user default daemon (`POST /v1/local/shutdown`, concurrent
  startup wait, version-mismatch idle auto-restart), distilled 15-command CLI
  (`run`, `create`, `ls`/`list`, `exec`, `connect`, `stop`, `rm`, `cp`,
  `snapshot {create, ls, rm}`, `grants`, `daemon`, `env`, `doctor`, `runtime`,
  `image`), `.gitignore`-aware `--copy` with fail-closed `.git/config`
  sanitization, built-in `--grant` SCB presets, protocol v6 interactive PTY
  support over `GET /v1/local/sessions/{sessionId}/pty` (with
  `/v1/local/sandboxes/{sandbox_id}/pty` alias), and opt-in host
  directory mounts (`--mount` on macOS VirtioFS, Phase 2B).
- [RFC 0016: Cross-Platform `Sandbox.fork()`](stage-2/0016-sandbox-fork.md) (Stage 2):
  Implementing `@vercel/sandbox`-compatible `Sandbox.fork()`
  (`POST /v2/sandboxes/{sandbox_name}/fork`) and the `guest-sandbox fork` CLI
  command with crash-consistent `FIFREEZE`/`FITHAW` quiescence, CoW disk
  branching across macOS, Linux, and Windows, atomic staging, and fail-closed
  `NetworkPolicy::deny_all()` and SCB isolation (with live-process fork deferred
  to Phase 2).
- [RFC 0017: First-Class Sandbox Sessions (`sandbox` vs. `sandboxSession`)](stage-2/0017-first-class-sandbox-sessions.md) (Stage 2):
  Separating durable `sandbox` identity from ephemeral `sandboxSession`
  incarnations (`se_<32 lowercase hex>`), minting fresh `SessionId`s on
  `create`, `resume`, and `fork`, enforcing strict retired-session fencing
  across daemon restarts, binding `ScbRegistry` structurally to `SessionId` and
  `NetworkHandle` shutdown for crash-safe grant revocation, and adding canonical
  `/v1/local/sessions/{sessionId}/{grants,pty}` routes alongside compatible
  sandbox aliases (with session-scoped bearer tokens deferred to Phase 2).

## Superseded RFCs

- [RFC 0010: Authenticating Egress Proxy for Sandbox Network Policy](stage-0/0010-authenticating-egress-proxy-for-sandbox-network-policy.md) (Superseded by [RFC 0012](stage-2/0012-credential-binding-for-sandbox-egress.md)):
  Original host-owned in-process userspace network stack (`guest-sandbox-net`)
  and staged (Stage A SNI/Host, Stage B TLS-intercepting) egress policy
  enforcement; its Stage A/B network substrate remains active while credential
  binding is now defined and shipped under RFC 0012.

## Stages

| Stage              | Meaning                                                                      |
| ------------------ | ---------------------------------------------------------------------------- |
| Stage 0: Idea      | Exploratory draft or architectural proposal; not yet finalized.              |
| Stage 1: Proposal  | Accepted direction for active work; implementation may still be in progress. |
| Stage 2: Draft     | Detailed design backed by implementation experience.                         |
| Stage 3: Candidate | Nearly stable contract with broad validation.                                |
| Stage 4: Stable    | Durable contract whose implementation and operations are proven.             |

## Updating RFCs

1. Update or add an RFC whenever an architectural boundary, security invariant,
   or public interface changes.
2. Update this index when adding, renaming, or promoting an RFC.
