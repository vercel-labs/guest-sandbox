# local-sandbox RFCs

This directory holds living design documents for `local-sandbox`. RFCs capture
durable architecture contracts: ownership boundaries, security invariants,
interfaces, and failure semantics.

## Active RFCs

- [RFC 0003: Local HTTPS and Trust for Daemon-Owned Routes](stage-0/0003-local-https-and-trust-for-daemon-owned-routes.md)
  — Local CA generation, SNI leaf minting, explicit OS trust installation, and
  read-only trust detection for browser-facing daemon routes.
- [RFC 0010: Authenticating Egress Proxy for Sandbox Network Policy](stage-0/0010-authenticating-egress-proxy-for-sandbox-network-policy.md)
  — Host-owned in-process userspace network stack (`local-sandbox-net`) and
  staged (Stage A SNI/Host, Stage B TLS-intercepting) egress policy enforcement
  with host-side credential injection.
- [RFC 0011: Direct Kernel Boot, Pure OCI Rootfs, and Native `Virtualization.framework`](stage-2/0011-direct-kernel-boot-and-native-virtualization.md)
  — Retiring `vfkit` and UEFI/GRUB2/`systemd` in favor of direct Linux kernel
  boot, PID 1 `guest-agent` via initramfs, rootless microVM OCI-to-ext4
  unpacking, a first-party Swift `Virtualization.framework` runner, and
  `socketpair`-attached `local-sandbox-net`.
- [RFC 0012: Credential Binding for Sandbox Egress](stage-0/0012-credential-binding-for-sandbox-egress.md)
  — Adopting the [Sandbox Credential Binding (SCB) v0.1](../specs/sandbox-credential-binding-v0.1.md)
  specification via placeholder/inject credential grants, host-side secret
  resolution, and capability-negotiated HTTPS substitution in
  `local-sandbox-net`.
- [RFC 0013: Rootless Linux KVM Virtualization with Firecracker](stage-2/0013-linux-kvm-provider.md)
  — Adding rootless Linux KVM microVM support (`x86_64`, `arm64`, and WSL2)
  behind `ProcessSpawner` using Firecracker, PID 1 `eth0` (`IFF_TAP`) bridged
  over `AF_VSOCK` into `local-sandbox-net`, `vsock`-streamed OCI unpacking,
  sparse/reflink Linux disk cloning, and multi-arch GHCR runtime artifacts.
- [RFC 0014: Native Windows Virtualization with OpenVMM and WHP](stage-0/0014-windows-provider.md)
  — Adding native unprivileged Windows microVM support (`windows-x86_64` and
  `windows-arm64`) behind `ProcessSpawner` using Microsoft OpenVMM on Windows
  Hypervisor Platform (`WinHvPlatform.dll`), reusing direct Linux boot and
  Firecracker-style hybrid `virtio-vsock` over Windows `AF_UNIX`, NTFS/ReFS
  sparse disk cloning, and an explicit privileged `setup` boundary for one-time
  WHP enablement.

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
