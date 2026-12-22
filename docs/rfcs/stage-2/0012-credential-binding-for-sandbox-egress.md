# RFC 0012: Credential Binding for Sandbox Egress

- **Status:** Stage 2 (Implemented)
- **Date:** 2026-12-07
- **Updated:** 2026-12-12
- **Canonical Specification:** [Sandbox Credential Binding (SCB) v0.1](https://sandbox-credential-binding.labs.vercel.dev) ([`vercel-labs/sandbox-credential-binding`](https://github.com/vercel-labs/sandbox-credential-binding), [`spec/sandbox-credential-binding-v0.1.md`](https://github.com/vercel-labs/sandbox-credential-binding/blob/main/spec/sandbox-credential-binding-v0.1.md)); pinned JSON Schemas and conformance vectors in [`docs/specs/schema/v0.1/`](../../specs/schema/v0.1/) and [`docs/specs/conformance/v0.1/`](../../specs/conformance/v0.1/) (verified by [`scb-conformance.lock.json`](../../../scb-conformance.lock.json))
- **Supersedes:** [RFC 0010: Authenticating Egress Proxy for Sandbox Network Policy](../stage-0/0010-authenticating-egress-proxy-for-sandbox-network-policy.md) (for credential injection and L7 grant binding; preserves RFC 0010's Stage A/B `guest-sandbox-net` substrate)

## Summary

`guest-sandbox` already enforces `@vercel/sandbox`'s `NetworkPolicy` outside the
guest VM through `guest-sandbox-net` (RFC 0010): selective TLS interception in
Stage B, HTTP request matching and header transforms, bounded lease expiry, and
HTTPS-only credential transforms (`plaintext_transform_refused`). That gives us
the right enforcement floor, yet a real gap remains between raw HTTP header
transforms and how developer tools, secret managers, and OAuth connectors
actually work.

This RFC specifies adopting the **Sandbox Credential Binding (SCB) v0.1**
specification ([sandbox-credential-binding.labs.vercel.dev](https://sandbox-credential-binding.labs.vercel.dev),
[`vercel-labs/sandbox-credential-binding`](https://github.com/vercel-labs/sandbox-credential-binding))
in `guest-sandbox` via a dedicated pure-Rust SCB engine
(`crates/guest-sandbox-scb`) paired with additive daemon, CLI, and client
APIs, preserving 100% compatibility with `@vercel/sandbox` 5.x while hooking
into `guest-sandbox-net`'s Stage B egress seam. Under SCB, a sandbox receives
only opaque, high-entropy placeholders in its environment (or templated config
files), while `guest-sandbox-scb` substitutes real secrets strictly inside
declared HTTPS authentication slots (`Authorization: Bearer`,
`Authorization: Basic` passwords for `git`, named headers, query parameters)
until a hard `expires_at` cutoff.

SCB separates a tiny universal proxy floor (`scb.core`) from named optional
capabilities (`scb.l7_rules`, `scb.inject`, `scb.query`, `scb.basic_username`,
`scb.path_template`, `scb.aws_sigv4`), cleanly separates credential
authorization from outer network firewalling, and splits host-facing grants
(which may reference external providers such as `op://`, Vault, or OAuth
credential brokers like Vercel Connect) from resolved proxy grants (which carry
only ephemeral in-memory secret bytes and support in-place secret rotation
without restarting sandbox processes). Beyond unblocking local 1Password and
secret-manager workflows in `guest-sandbox`, the RFC illustrates how
higher-level sandbox SDKs (such as `@vercel/sandbox`) and external OAuth/token
providers can compile down to the exact same portable primitive.

## Motivation

When RFC 0010 introduced Stage B TLS interception in `guest-sandbox-net`, it
recognized the essential boundary: keep real credentials outside the guest VM,
give the guest sentinel values, and inject real headers on the wire. Yet raw
`NetworkPolicy` transforms (`allow[host][].transform`) still force every caller
to assemble four fragile pieces by hand.

First, standard developer tools rarely send unauthenticated requests and wait
for a proxy to attach a header. `gh`, `git`, `npm`, `pip`, and the OpenAI,
Anthropic, Stripe, and AWS SDKs inspect environment variables (`GITHUB_TOKEN`,
`OPENAI_API_KEY`, `STRIPE_API_KEY`) or local config files before opening a
socket; if those values are missing—or fail local key-prefix checks—the client
refuses to run. Worse, `git` over HTTPS base64-encodes `x-access-token:<token>`
into an `Authorization: Basic` header, which unconditional header replacement
cannot handle cleanly across different repositories and usernames.

Second, sandbox runtimes typically sit across an awkward divide: hardcoded
first-party credential toggles on one side and low-level host-wide header
transforms (`networkPolicy.allow[host][].transform`) on the other. Neither gives
third-party APIs, GitHub read-only vs. push rules, OAuth token brokers (such as
Vercel Connect), or external secret managers a reusable way to bind credentials
to specific HTTP endpoints, methods, paths (including explicit `deny` rules for
token-minting subpaths), and TTLs.

Third, the wider agent-sandbox ecosystem is independently converging on the
exact same seam. Secret managers (1Password Environments, HashiCorp Vault,
Infisical) and sandbox runtimes (Docker Sandboxes `sbx`, OpenShell, E2B,
Daytona, Kubernetes SIG Apps `agent-sandbox`) all combine placeholder
environment variables with host-side proxy substitution and TTL custody—yet no
small, runtime-agnostic spec exists. Existing specs are either proprietary or
coupled to heavyweight gRPC gateways and OS-specific `seccomp` binary
allowlists.

By pairing RFC 0012 with the standalone **SCB v0.1** specification and
implementing it in `guest-sandbox-net` with an executable 21-vector conformance
suite, we solve our own local workflow needs cleanly, keep our egress proxy
simple and auditable, and produce a portable contract that can inform upstream
`@vercel/sandbox`, Vercel Connect, and external secret-manager integrations.

## Guide-level explanation

SCB splits credential brokering into three clean roles with distinct trust
levels: a zero-secret **Credential Profile**, an **Authoring Grant** submitted
to the host runtime, and a **Resolved Proxy Grant** enforced by
`guest-sandbox-net`.

### Zero-secret Credential Profiles

A Credential Profile describes _how a tool talks to a service_ without
containing any secrets. Teams can commit profiles to a repository, lint them in
CI, or pull them from a shared catalog:

```json
{
  "spec_version": "0.1",
  "id": "github-readonly",
  "credentials": [
    {
      "id": "token",
      "env": ["GITHUB_TOKEN", "GH_TOKEN"],
      "placements": [
        { "kind": "authorization", "scheme": "bearer" },
        { "kind": "authorization", "scheme": "token" },
        { "kind": "authorization_basic_password" }
      ]
    }
  ],
  "endpoints": [
    {
      "host": "api.github.com",
      "port": 443,
      "rules": [
        {
          "action": "allow",
          "methods": ["GET", "HEAD", "OPTIONS"],
          "paths": ["/**"]
        }
      ]
    },
    {
      "host": "github.com",
      "port": 443,
      "rules": [
        { "action": "allow", "methods": ["GET", "HEAD"], "paths": ["/**"] },
        {
          "action": "allow",
          "methods": ["POST"],
          "paths": ["/**/git-upload-pack"]
        },
        {
          "action": "deny",
          "methods": ["POST"],
          "paths": ["/**/git-receive-pack"]
        }
      ]
    }
  ]
}
```

When an SDK validates key prefixes locally before making a network call (for
example Stripe's `sk_test_` or PyPI's `pypi-`), a profile may declare an
optional `placeholder_prefix`; otherwise the runtime uses `scb_ph_v1_`.

### Authoring Grants vs. Resolved Proxy Grants

When a caller or secret manager grants access to a sandbox, it submits an
**Authoring Grant** naming a profile (or inline rules), a mandatory
`expires_at` timestamp (or explicit `null` only where local policy permits),
and either an ephemeral `inline` secret value (the 1Password Environments
temporary-custody model) or an external `ref` URI (such as `op://Work/GitHub/token`,
`vault://...`, `env://GITHUB_TOKEN`, or a connector reference from an OAuth
credential broker such as Vercel Connect).

The host daemon resolves any `ref` URI into an ephemeral in-memory secret,
mints a 128-bit+ CSPRNG placeholder (`scb_ph_v1_...`), exports only the
placeholder into the sandbox's command environment (and expands `{{placeholder}}`
in any optional profile `files[]` such as `~/.npmrc`), and installs the
**Resolved Proxy Grant** into `guest-sandbox-scb` on the host. Neither
`guest-sandbox-scb` nor `guest-sandbox-net` ever holds vault SDKs or makes
resolver network calls on the hot MITM path.

Because the placeholder is indirection, two powerful properties follow for free:

- **Live secret rotation without restarting processes:** When an upstream OAuth
  token (Vercel Connect, GitHub App, 1Password) refreshes before `expires_at`,
  the host daemon re-submits the same `grant_id` and `placeholder` with the new
  secret and extended `expires_at`. `guest-sandbox-scb` updates the binding in
  place while preserving active flows—matching RFC 0010's same-revision lease
  extension semantics—and running guest shells never see an env-var change.
- **Fail-closed RFC 0011 snapshots and forks:** When a VM is paused and saved
  (`.vzstate` + APFS `clonefile()` disk), real secret bytes never exist in
  guest RAM or disk. Restoring or forking that sandbox starts with zero active
  grants (fail-closed) until the caller explicitly attaches fresh grants—and by
  re-binding the existing placeholder strings on resume, long-lived guest
  processes immediately regain authorized access without restarting.

### Orthogonality to `NetworkPolicy`

SCB governs **credential authorization**, while `NetworkPolicy` continues to
govern **outer network access**:

- `guest-sandbox-net` still performs selective TLS interception—only hosts
  bound to active or tombstoned grants (or `NetworkPolicy` inspection rules) enter Stage B
  MITM, leaving unrelated allowed hosts on Stage A TCP/SNI passthrough so
  certificate-pinned clients keep working. Sending a meaningless placeholder to
  a Stage A passthrough host discloses zero secret bytes.
- On a grant-bound host, if a request carries **no** placeholder (and no
  `mode: "inject"` grant applies), `guest-sandbox-net` passes it through
  unauthenticated subject to `NetworkPolicy` (preserving `guest-sandbox-net`'s
  existing `no_rule_matched_passthrough` behavior). If a request **does** carry
  a known placeholder outside the grant's endpoints, methods, canonical paths,
  declared placements, or `expires_at`, `guest-sandbox-net` rejects it with
  `403 Forbidden`—and never scans arbitrary request bodies for placeholder
  strings.

### How higher-level SDKs and token providers compile onto SCB

Although RFC 0012 exposes SCB through additive `guest-sandbox` daemon/CLI/client
APIs so `@vercel/sandbox` 5.x wire compatibility stays untouched, the same model
fits higher-level sandbox SDKs, OAuth token brokers, and secret managers
cleanly:

- **Higher-level sandbox SDKs (such as `@vercel/sandbox`):** First-party
  credential integrations (for example, AI Gateway or private npm registry
  access) can compile onto reusable SCB profiles (`mode: "inject"` or
  placeholder headers bound to the service host, with optional templated config
  files such as `~/.npmrc`) backed by short-lived tokens refreshed in place
  before `expires_at`.
- **OAuth credential brokers (such as Vercel Connect):** Provider connectors map
  directly to SCB Profiles (provider-owned endpoints, method/path scopes, auth
  placements) + Authoring Grants whose host-side `SecretSource` adapter
  refreshes short-lived OAuth tokens in place on the same placeholder.
- **External secret managers (1Password Environments / `op://`, Vault):** Plug
  into the exact same Grant model—either pushing ephemeral `inline` custody
  grants with a user-approved TTL or supplying `op://` refs resolved on the
  host.

## Reference-level explanation

All normative schema definitions, capability definitions, proxy rules, and
conformance vectors live in the canonical
[Sandbox Credential Binding (SCB) v0.1](https://sandbox-credential-binding.labs.vercel.dev)
specification ([`vercel-labs/sandbox-credential-binding`](https://github.com/vercel-labs/sandbox-credential-binding),
[`spec/sandbox-credential-binding-v0.1.md`](https://github.com/vercel-labs/sandbox-credential-binding/blob/main/spec/sandbox-credential-binding-v0.1.md)).
This section specifies the shipped `guest-sandbox` implementation across
`guest-sandbox-scb` (pure safe Rust SCB engine + HTTP/TLS proxy),
`guest-sandbox-net` (in-process `smoltcp` integration), `guest-sandbox-core`,
`guest-sandbox-daemon`, and `guest-sandbox-cli`.

### `guest-sandbox-scb` engine and `guest-sandbox-net` integration

`crates/guest-sandbox-scb` (pure safe Rust, `#![forbid(unsafe_code)]`)
implements and advertises the following SCB v0.1 capabilities:

- `scb.core` (Bearer/Token, `authorization_basic_password`, named `header`,
  `mode: "placeholder"`, SNI/`Host` verification, duplicate-slot defense,
  cross-host/wrong-slot/expired `403` on all inspected requests, no default
  body scanning, in-place refresh, secret-safe logging, honest `scb_unsupported`)
- `scb.l7_rules` (`methods`, RFC 3986 §5.2.4 canonicalized `paths` globs,
  explicit `deny`-before-`allow` precedence)
- `scb.inject` (`mode: "inject"` subsuming RFC 0010 unconditional `HeaderOps`)
- `scb.basic_username` (`authorization_basic_username`)
- `scb.query` (`query` parameter substitution)

`scb.path_template` and `scb.aws_sigv4` return typed `scb_unsupported` errors at
grant admission until implemented in follow-up slices.

In Slice 1, `guest-sandbox-scb` stands completely on its own as a workspace
crate:

- **`GrantStore` & lifecycle operations (`set_grants` / `revoke_grant`):**
  Atomically installs or updates the sandbox's active Resolved Proxy Grants.
  Same-`grant_id` / same-`placeholder` updates that only refresh secret bytes
  or extend `expires_at` preserve existing connections; removed, narrowed, or
  expired grants retire bound connections immediately via `GrantConnections`
  (`tokio::sync::watch` cancellation signals). `revoke_grant` immediately
  zeroizes/drops secret bytes while retaining the placeholder in the
  known-placeholder tombstone set for the remainder of the sandbox lifetime so
  stale placeholder replays fail closed with `403`.
- **Stage B TLS proxy (`ScbProxy` via `rcgen` + `rustls` + `hyper`):** Terminates
  TLS on intercepted `(host, port)` sockets using a per-host leaf certificate
  from the sandbox egress CA, verifies SNI vs. `Host`, runs RFC 3986 path
  canonicalization and duplicate-header/query checks, performs constant-time
  placeholder lookup (`subtle::ConstantTimeEq`), applies slot substitution
  (including standard base64 decode/re-encode for `authorization_basic_password`
  and `authorization_basic_username`), enforces cross-host/wrong-slot/expired
  `403`, and refuses plaintext credential use (`scb_plaintext_refused`).

`crates/guest-sandbox-net` embeds `ScbProxy` directly in-process over `smoltcp`
so Stage B flows pass straight from the userspace TCP stack into
`guest-sandbox-scb` with zero IPC overhead, while secret custody, grant parsing,
and HTTP/TLS substitution remain isolated in `guest-sandbox-scb`. Because
`guest-sandbox-scb` owns no network-tap assumptions, it also exposes a
standalone L4 handoff framing (`serve_handoff_stream`) and `CONNECT` proxy for
external callers.

### Crate Boundary and L4 Handoff Wire Contract

To keep `guest-sandbox-scb` independently reusable across the in-process
`smoltcp` stack, standalone `CONNECT` proxy, and external L4 stacks:

- **Crate DAG invariant:** `crates/guest-sandbox-scb` MUST NOT depend on
  `guest-sandbox-core`. Upstream IP/CIDR admissibility (`DialPolicy`,
  `IpCidr`, `PolicyAwareDialer`), placeholder minting (`mint_placeholder`),
  external secret custody (`SecretSource`, `AuthoringGrant`,
  `SecretResolverRegistry`), and guest rendering (`render_guest_artifacts`)
  live directly in `guest-sandbox-scb` so daemon, CLI, standalone `CONNECT`,
  and pure-Rust network stacks share one implementation without circular
  dependencies.
- **Shared CA continuity:** `CertAuthority::from_pem`,
  `CertAuthority::from_combined_pem`, `CertAuthority::to_combined_pem`, and
  `CertAuthority::load_from_file` read and write the host-only `0600` combined
  `CERTIFICATE` + `PRIVATE KEY` PEM layout shared with `guest-sandbox-net`.
- **L4 handoff framing (`HANDOFF_PROTOCOL_VERSION = 1`):** For out-of-process
  L4 callers over a host `0600` Unix stream socket, the caller sends one
  newline-delimited JSON frame (`<= 4096` bytes) before streaming unmodified
  client bytes:
  `{"version":1,"host":"api.example.test","port":443,"is_tls":true}\n`.
  `ScbProxy::serve_handoff_stream` reads this line using a buffered reader and
  dispatches directly into `serve_intercepted_tls` or `serve_plain_http`
  without dropping already-buffered `ClientHello` or HTTP bytes.

### `guest-sandbox-core`, daemon, and CLI integration

- **Additive HTTP routes on `guest-sandbox-daemon`:** Session-scoped grant
  routes (`PUT` and `GET /v1/local/sessions/{sessionId}/grants`, plus
  `DELETE /v1/local/sessions/{sessionId}/grants/{grant_id}`, introduced in
  [RFC 0017](0017-first-class-sandbox-sessions.md)) bind active grants
  structurally to a live `SessionId` and its `NetworkHandle` lifecycle for
  crash-safe revocation, while `/v1/local/sandboxes/{id}/grants{,/{grant_id}}`
  is retained as a backward-compatible alias without altering existing
  `/v2/sandboxes` or `/v3/sandboxes` schemas expected by `@vercel/sandbox` 5.x.
- **CLI integration (`guest-sandbox-cli`):** `guest-sandbox run` and
  `guest-sandbox create` accept `--grant <preset[=URI]>` (built-in presets for
  `ai-gateway`, `anthropic`, `openai`, `github`) and `--grants-file <path>`,
  while `guest-sandbox grants {ls, set, revoke}` inspects, applies, and revokes
  grants on any running daemon (see
  [RFC 0015](0015-developer-cli-and-interactive-sandboxes.md)).
- **Guest environment & file rendering (`guest-sandbox-core`):** On grant
  admission, `guest-sandbox-core` mints compliant CSPRNG placeholders (honoring
  optional `placeholder_prefix`), merges `credentials[].env[]` placeholders
  into the sandbox's default command environment (including interactive PTY
  sessions via `state.scb.merged_env`), renders any optional
  `credentials[].files[]` via `WriteFiles` using ONLY the placeholder string,
  and never persists resolved secret values to `sandbox.json`, logs, or
  snapshot manifests.
- **Host `SecretSource` resolvers (`guest-sandbox-daemon` / `guest-sandbox-cli`):**
  Resolve `secret.kind == "ref"` URIs on the host before pushing Resolved Proxy
  Grants to `guest-sandbox-scb`:
  - `op://...` via the host 1Password CLI (`op read`) with background renewal
    before `expires_at`;
  - `env://VAR` for local development without exposing host env to the VM;
  - `inline` custody passed directly with mandatory `expires_at`;
  - Extensible `SecretSource` trait so OAuth credential brokers (such as Vercel
    Connect) or external secret-manager adapters plug in cleanly without
    changing `guest-sandbox-scb` or `guest-sandbox-net`.

### Conformance test suite

All 19 vectors applicable to `guest-sandbox-scb`'s advertised capabilities
(`SCB-01` through `SCB-19`, plus verifying `scb_unsupported` for `SCB-20` and
`SCB-21`) from the attached specification are checked in as language-agnostic
JSON fixtures under `docs/specs/conformance/v0.1/` matching SCB §10.1 and
executed against a real `rustls` + `hyper` `ScbProxy` instance in
`crates/guest-sandbox-scb/tests/conformance.rs`.

## Drawbacks

Implementing SCB in `guest-sandbox-scb` adds security-sensitive HTTP parsing on
the Stage B hot path (SNI/`Host` matching, RFC 3986 path normalization, Basic
auth base64 decode/re-encode, duplicate-slot rejection, and constant-time
placeholder matching). Any bug in canonicalization or header smuggling creates
a real security vulnerability, which is why the 21-vector conformance suite is
a hard ship gate.

Keeping selective Stage B TLS interception means a compromised guest can still
send a meaningless placeholder string to an unrelated Stage A passthrough host
without triggering an immediate proxy `403`. While zero secret bytes leak,
organizations that want intrusion alerting on every exfiltration attempt must
enable an optional full-interception audit mode (accepting its compatibility
cost for certificate-pinned clients).

Finally, defining a `0.1-draft` external specification carries schema churn
risk if upstream `@vercel/sandbox`, Vercel Connect, or partner secret managers
prefer different field shapes. Explicit `spec_version: "0.1"` versioning and a
small schema keep migration cost low.

## Rationale and alternatives

**Why define a minimal spec (`scb.core` + capabilities) instead of adopting
OpenShell's gateway and provider protos?**
OpenShell (`ai-openshell/openshell`, CNCF Sandbox) validates provider profiles,
endpoint-bound placeholders, Basic auth decode/re-encode, and native 1Password
Environments custody. Its wire specs, however, are tightly coupled to a
45-crate gRPC gateway, Cedar policy engine, SPIFFE identities, and in-guest
`seccomp-unotify` binary allowlists (`binaries: [/usr/bin/curl]`) that forbid
normal root/container workloads. Distilling the runtime-agnostic egress-proxy
seam into `scb.core` + optional capabilities lets lightweight proxies (including
`guest-sandbox-net`, `@vercel/sandbox`, Docker `sbx`, and Cloudflare Workers)
converge on one contract—while explicitly avoiding OpenShell's request-body
placeholder-scanning deadlock (`#5832`).

**Why keep SCB orthogonal to outer `NetworkPolicy` instead of letting grants
act as L7 firewalls for unauthenticated traffic?**
`guest-sandbox-net` already separates host admission from request-rule
matching (`no_rule_matched_passthrough`), and `@vercel/sandbox` already owns
`NetworkPolicy` as the outer firewall. Keeping SCB focused strictly on
credential authorization prevents surprising regressions (such as attaching a
read-only GitHub credential breaking unrelated unauthenticated fetches on the
same host) while still failing closed with `403` whenever a placeholder is
presented outside the grant's endpoints, methods, paths, placements, or TTL.

**Why split Authoring Grants (`inline` / `ref`) from Resolved Proxy Grants
(`inline` only)?**
Putting `op://`, Vault, or OAuth resolver logic inside the egress proxy would
bloat a security-critical MITM component with network I/O, vendor SDKs, and
credential-store failure modes on the packet hot path. Keeping secret resolution
in host adapters and passing only ephemeral resolved grants into
`guest-sandbox-scb` keeps the proxy small, deterministic, and easy to audit,
while giving users and secret managers a single declarative Authoring Grant
format.

And placing the SCB engine in its own pure safe Rust crate
(`crates/guest-sandbox-scb`) rather than coupling L7 credential logic to the
L3/L4 packet stack shares Rust types directly with `guest-sandbox-core` and
`guest-sandbox-daemon`, enables `zeroize` + `subtle` constant-time guarantees
under `#![forbid(unsafe_code)]`, and keeps the engine independent of how L3/L4
packets are terminated.

## Prior art

- **RFC 0010 (`guest-sandbox`):** Established `guest-sandbox-net`'s Stage A/B
  selective TLS interception, `plaintext_transform_refused`, `MatchCondition` /
  `HeaderOps`, and same-revision lease renewal.
- **RFC 0011 (`guest-sandbox`):** Established native `Virtualization.framework`
  save/restore (`.vzstate`) and Stage B egress CA continuity across VM resume
  and fork, which pairs naturally with SCB's fail-closed snapshot grant model.
- **OpenShell (`providers/*.yaml`):** Demonstrated zero-secret provider
  profiles, `Authorization: Basic` decode/re-encode, AWS SigV4 proxy re-signing,
  TTL custody (`credential_expiration_times`), and native 1Password Environments
  integration.
- **Docker Sandboxes (`sbx secret set --ref 'op://...'`):** Validated host-side
  `op://` secret references paired with in-sandbox placeholders for local
  developers.
- **OpenSandbox Credential Vault, Infisical Agent Vault, Blaxel, E2B, Daytona:**
  Independently converged on placeholder env vars with egress-proxy
  substitution.
- **IETF WIMSE & SPIFFE:** Standardize orthogonal workload identity and token
  delegation that can mint short-lived tokens upstream of SCB grants.

## Implementation status

Shipped in `v0.1.0`:

- **SCB engine (`crates/guest-sandbox-scb`):** Pure safe Rust (`#![forbid(unsafe_code)]`) implementation of `scb.core`, `scb.l7_rules`, `scb.inject`, `scb.basic_username`, and `scb.query`, with constant-time placeholder lookup (`subtle`), `zeroize` secret custody, `GrantStore` tombstone tracking, shared IP blocklist enforcement, and all 21 conformance vectors (`SCB-01` through `SCB-21`) verified in `crates/guest-sandbox-scb/tests/conformance.rs`.
- **In-process egress integration (`crates/guest-sandbox-net`):** Embeds `ScbProxy` directly over `smoltcp` for Stage B TLS interception, unified with `guest-sandbox-net`'s async per-sandbox CA and HTTP/1.1 parser hardening.
- **Daemon & CLI (`crates/guest-sandbox-daemon`, `crates/guest-sandbox-cli`):** Exposes canonical session-bound `/v1/local/sessions/{sessionId}/grants` (`GET`, `PUT`) and `/v1/local/sessions/{sessionId}/grants/{grant_id}` (`DELETE`) alongside backward-compatible `/v1/local/sandboxes/{id}/grants{,/{grant_id}}` aliases (with `ScbRegistry` keyed by `SessionId` and torn down automatically on `NetworkHandle` shutdown under [RFC 0017](0017-first-class-sandbox-sessions.md)), inherits active grant placeholders into both non-interactive commands and interactive PTY sessions, enforces fail-closed zero-grant isolation on snapshot restore, resume, and `Sandbox.fork()`, and exposes `--grant`, `--grants-file`, and `guest-sandbox grants {ls, set, revoke}` in the CLI.
- **Canonical external specification:** Published at [sandbox-credential-binding.labs.vercel.dev](https://sandbox-credential-binding.labs.vercel.dev) ([`vercel-labs/sandbox-credential-binding`](https://github.com/vercel-labs/sandbox-credential-binding)).
- **Deferred post-`v0.1.0`:** `scb.path_template` and `scb.aws_sigv4` remain explicitly unsupported (`scb_unsupported`) until implemented in follow-up slices.

## Unresolved questions

1. **Dynamic env updates for already-running processes:** Newly spawned
   commands automatically inherit newly attached grant placeholders, whereas
   long-lived processes started before a grant is attached cannot observe new
   environment variables unless they read a templated file (`files[]`). We
   should validate during prototyping whether create-time grants plus hot proxy
   refresh/revocation cover the primary workflows, or whether file-based hot
   reloading needs explicit conventions.
2. **Upstream `@vercel/sandbox`, Vercel Connect, and secret-manager alignment:**
   Advancing RFC 0012 to Stage 1 (accepted direction) and Stage 2 (backed by
   implementation experience in `guest-sandbox-scb`) does not require upfront
   schema freeze across external teams—prototyping SCB `0.1-draft` locally
   first gives everyone a concrete reference implementation and conformance
   suite to test against. Before advancing to Stage 3 (Candidate) or
   stabilizing SCB past `0.1-draft`, we should review field names, error codes,
   and `scb.aws_sigv4` priority with `@vercel/sandbox`, Vercel Connect, and
   interested external secret-manager teams (such as 1Password) so any breaking
   schema adjustments happen before broad adoption.

## Future possibilities

Once SCB v0.1 is validated in `guest-sandbox-scb` against the conformance
suite:

- **Shared zero-secret profile catalog:** Publish linted SCB v0.1 profiles
  (`github-readonly`, `github-pr`, `openai`, `anthropic`, `stripe-test`, `npm`,
  `pypi`, `vercel-ai-gateway`, `aws-s3-readonly`) reusable across
  `guest-sandbox`, `@vercel/sandbox`, and any conformant proxy.
- **AWS SigV4 capability (`scb.aws_sigv4`):** Implement SigV4 request
  re-signing in `guest-sandbox-scb` behind the `scb.aws_sigv4` capability flag
  so S3, ECR, and Bedrock work with placeholder AWS keys.
- **Pure-Rust L3/L4 network stack (`crates/guest-sandbox-net`):** Embeds
  `guest-sandbox-scb` directly in-process over `smoltcp` and serves as the sole
  `VzProvider` / `guest-sandbox-daemon` network backend (retiring the earlier
  external Go helper).
- **SCB v0.2 Secret-Source Pull Protocol:** If multiple secret managers want a
  standardized pull/refresh/revoke wire contract across runtimes beyond
  ephemeral push and local `op://` refs, layer it cleanly beneath Authoring
  Grants without altering the Resolved Proxy Grant contract.
- **Grant-diff human approval UI:** Because profiles declare explicit `(host,
method, path)` surfaces alongside credentials, agent harnesses can diff
  proposed grants before prompting a human—highlighting newly requested write
  methods, hosts, or path scopes.
