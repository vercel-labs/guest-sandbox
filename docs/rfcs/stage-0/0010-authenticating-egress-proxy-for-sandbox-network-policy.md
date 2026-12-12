# RFC 0010: Authenticating Egress Proxy for Sandbox Network Policy

- **Status:** Superseded by [RFC 0012: Credential Binding for Sandbox Egress](../stage-2/0012-credential-binding-for-sandbox-egress.md)
- **Notes:** The Stage A (SNI/Host) and Stage B (selective TLS interception) host-owned `guest-sandbox-net` architecture established here remains the active egress substrate. Credential injection and request-matching transforms are now specified and implemented under [RFC 0012](../stage-2/0012-credential-binding-for-sandbox-egress.md) and the [Sandbox Credential Binding (SCB v0.1)](https://sandbox-credential-binding.labs.vercel.dev) specification (`crates/guest-sandbox-scb`).

## Summary

`guest-sandbox` honors the `@vercel/sandbox` network-policy surface by routing
guest egress through a host-owned policy backend. Compatibility is behavioral:
the public contract defines network-level host/CIDR filtering, request matching,
header-injecting transforms, and request forwarding, while keeping real
credentials outside the guest VM.

When a backend cannot satisfy a requested policy feature, it must return a typed
`unsupported` error rather than accepting the policy dishonestly. To close that
gap locally, guest egress runs through a host-owned proxy built in two stages:

- **Stage A**: SNI/Host enforcement without TLS decryption for allow-all,
  deny-all, and host allow-lists.
- **Stage B**: Selective TLS interception using a guest-trusted local CA for
  hosts whose rules carry header transforms, request matchers, or `forwardURL`
  rewrites.

## Motivation

Network policy is not merely a firewall feature; it is how host-orchestrated
workloads grant scoped API access to tools running inside a sandbox without
placing real secrets inside guest state:

- The policy vocabulary is `NetworkPolicy = { allow: Record<host, rules[]>, subnets?: ... }`,
  where a rule may carry `transform: [{ headers }]`, a `match` clause
  (path/method/query/headers), or a `forwardURL`. Host patterns support exact
  names, `*`, and subdomain-only `*.suffix` wildcards.
- A host-side credential broker mints short-lived tokens, composes per-host
  transform rules (for example, `api.github.com` or an AI/API gateway), and
  applies them via `setNetworkPolicy` with a bounded lease expiry header
  (`X-Guest-Sandbox-Lease-Expires-At`).
- The guest holds only sentinel placeholder credentials (such as a `REDACTED`
  token in CLI config). Guest tools send requests with the sentinel; the host
  egress proxy swaps the sentinel for the real token on the wire. Real secrets
  never enter the guest filesystem or environment.
- Git push flows can additionally use `forwardURL` to route traffic through an
  authenticated upstream proxy.

Honesty at the capability boundary is essential: accepting a transform-bearing
policy without a proxy would cause guest tools to send sentinel tokens directly
to upstream hosts and fail mysteriously. Keeping typed `unsupported` errors for
any unimplemented demand ensures callers never rely on unenforced security
rules.

## Detailed design

A host-owned, in-process pure-Rust userspace network stack (`crates/guest-sandbox-net`,
built on `smoltcp` with `#![forbid(unsafe_code)]`) terminates guest Ethernet
frames directly inside the daemon process. Each sandbox VM attaches its virtio
network device (`VZFileHandleNetworkDeviceAttachment` in `guest-sandbox-vz`)
over a private inherited `socketpair(AF_UNIX, SOCK_DGRAM)` file descriptor.
`guest-sandbox-net` owns Ethernet switching, ARP, ICMP, DHCP, policy-gated DNS,
packet admission, policy evaluation, and outbound forwarding.

_(Historical note: an initial prototype implemented `guest-sandbox-net` as an
external Go helper process using `gvisor-tap-vsock` behind `vfkit`. That
external helper and `vfkit` were subsequently retired in favor of the in-process
pure-Rust `smoltcp` crate and native `Virtualization.framework` per RFC 0011,
while preserving the exact Stage A / Stage B security boundary described below.)_

**Stage A — host enforcement without interception.** Guest egress passes through
`guest-sandbox-net`, which inspects TLS ClientHello SNI and plain HTTP `Host`
headers to enforce the allow-map (`*`, exact hosts, and `*.suffix` wildcards)
without decrypting traffic. This makes `deny-all` and host-only allow-lists
enforceable locally.

**Stage B — TLS interception for transforms and forwarding.** For hosts whose
rules carry inspection demands (`transform`, `match`, or `forwardURL`) or active
SCB credential grants (RFC 0012), the proxy terminates TLS using a per-sandbox
local CA that the guest VM trusts (generated via `rcgen` and installed into the
disposable guest trust store at boot — never into the developer's host OS trust
store, keeping RFC 0003's host trust boundary intact). With plaintext HTTP in
hand, the proxy evaluates `match` clauses, injects or replaces headers from
`transform`, honors `forwardURL`, and delegates SCB grant evaluation to the
embedded `guest-sandbox-scb` engine. Hosts without inspection demands pass
through at the TCP/SNI level without interception.

Empty subnet structures carry no enforcement demand. Non-empty subnet allow/deny
rules are enforced on resolved dial targets so an allowed hostname cannot be
abused to reach disallowed CIDR ranges or host loopback addresses.

### Per-sandbox lifecycle

The daemon allocates one `socketpair(AF_UNIX, SOCK_DGRAM)` and starts one
isolated `SmoltcpNetworkSession` before booting each sandbox VM, handing the
peer file descriptor to `guest-sandbox-vz`. Each session owns its own per-sandbox
interception CA, policy store, active connection registry, and lease expiry
timer. If a sandbox's network session fails or stops, the sandbox fails closed
rather than leaving a restrictive policy silently unenforced.

Host services registered explicitly for a sandbox bind host loopback and are
exposed only on the exact registered ports and hostnames (`.internal`).
Arbitrary host loopback ports (including the daemon's own management API) remain
unreachable from guest VMs.

### Policy revisions and leases

Policy updates carry a monotonically increasing revision, normalized mode,
host/request rules, subnet rules, and optional lease expiration timestamps.

`setNetworkPolicy` succeeds only after the network session acknowledges the exact
revision. Applying a new policy or revoking an expired lease closes flows
admitted under prior authority so stale connections cannot continue. Diagnostics
report backend name, policy revision, backend status, and bounded last error —
never request headers or credentials.

### Stage A policy semantics

- `allow-all` preserves TCP, UDP, ICMP, DHCP, DNS, and configured host-service
  reachability.
- `deny-all` preserves DHCP, DNS, and vsock guest control paths while rejecting
  external traffic and arbitrary host loopback access.
- `allow-list` mode admits only classified traffic:
  - plain HTTP classified by a well-formed `Host` header (headers bounded at
    64 KiB before parsing);
  - TLS classified by a complete ClientHello SNI, including fragmented records;
  - case-insensitive DNS matching for exact hosts, `*`, and subdomain-only
    `*.suffix` patterns;
  - unclassified protocols (missing/malformed identity, HTTP `CONNECT`, QUIC,
    external UDP, external ICMP) rejected.

After a `Host` or SNI identity is approved, `guest-sandbox-net` resolves and dials
that hostname on the requested transport port rather than dialing the guest-chosen
destination IP. This prevents an allowed name from being used as a label for a
connection to an arbitrary IP address.

## Drawbacks

- An intercepting proxy adds real protocol complexity: per-host leaf certificate
  minting, connection lifecycle management, HTTP/1.1 and HTTP/2 handling, and
  streaming request/response bodies. Proxy failures must surface clearly as
  proxy errors rather than opaque guest network failures.
- Guest images must support injecting a per-sandbox CA trust anchor at boot so
  guest runtimes and CLIs trust the local interception CA.
- Routing all guest egress through a userspace stack adds a local hop, though
  overhead is small relative to upstream network latency.

## Alternatives

- **Run an external Go network helper binary**: Used during initial prototyping,
  but added a separate Go toolchain, GHCR binary distribution, per-VM process
  supervision, and IPC serialization overhead compared to embedding a pure-Rust
  `smoltcp` stack directly in `guest-sandbox-daemon`.
- **Keep the `unsupported` boundary permanently**: Leaves credential-brokering
  workflows (`gh`, git over HTTPS, authenticated API gateways) unusable in local
  sandboxes.
- **Inject real credentials into the guest**: Simpler, but puts live secrets in
  guest memory and disk, violating the zero-secrets-in-guest security model and
  colliding with sentinel-file conventions.
- **Guest-side proxy agent**: Places policy enforcement inside the untrusted
  guest being policed; the host daemon and egress proxy form the true trust
  boundary.
