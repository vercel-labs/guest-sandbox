# Sandbox Credential Binding (SCB) 0.1

**Status:** Draft Specification  
**Version:** `0.1-draft`  
**Date:** 2026-12-07  
**Editors:** Drafted for collaborative review among sandbox implementors, secret-management vendors, and framework authors

---

## Abstract

Sandbox Credential Binding (SCB) specifies a minimal, runtime-agnostic data model
and egress-proxy processing contract for granting authenticated HTTP API access
to sandboxed workloads without placing real credentials inside the sandbox. A
sandbox runtime exposes opaque, per-sandbox _placeholders_ in the workload's
environment or templated configuration files, while an external egress proxy
verifies each outbound HTTPS request against declared host, protocol, rule,
placement, and lifetime constraints and substitutes the real secret strictly on
the wire. SCB separates a small universal conformance floor (`scb.core`) from
named optional capabilities, decouples credential authorization from outer
network firewalling, and specifies an executable conformance harness suitable
for validating both new and existing proxy implementations.

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Conventions, Terminology, and Capabilities](#2-conventions-terminology-and-capabilities)
3. [Architecture and Trust Model](#3-architecture-and-trust-model)
4. [Syntax and Data Model](#4-syntax-and-data-model)
5. [Host Runtime Processing Model](#5-host-runtime-processing-model)
6. [Egress Proxy Processing Model](#6-egress-proxy-processing-model)
7. [Grant Lifecycle, Rotation, and Snapshot Safety](#7-grant-lifecycle-rotation-and-snapshot-safety)
8. [Error Model and Diagnostics](#8-error-model-and-diagnostics)
9. [Security and Privacy Considerations](#9-security-and-privacy-considerations)
10. [Conformance and Interoperability Harness](#10-conformance-and-interoperability-harness)

- [Appendix A: Complete Profile and Grant Examples](#appendix-a-complete-profile-and-grant-examples)
- [Appendix B: Conformance Assessment Template for Existing Implementations](#appendix-b-conformance-assessment-template-for-existing-implementations)

---

## 1. Introduction

Software sandboxes—whether microVMs, containers, or isolated worker runtimes—are
increasingly used to execute autonomous coding agents, untrusted build
pipelines, and third-party tool invocations. These workloads routinely require
authenticated access to external HTTP services such as source-control hosts,
package registries, inference APIs, issue trackers, and cloud storage.

Historically, runtimes delivered credentials to workloads by injecting raw API
keys or OAuth tokens into environment variables (`GITHUB_TOKEN`,
`OPENAI_API_KEY`) or mounted files (`~/.netrc`, `~/.npmrc`). That model
collapses when the workload itself is untrusted or susceptible to prompt
injection and dependency supply-chain attacks: any code running inside the
sandbox can read `/proc/self/environ`, inspect mounted files, print tokens into
model context or build logs, or exfiltrate credentials for replay outside the
sandbox.

Across the industry, sandbox runtimes and secret managers have independently
converged on an external brokering architecture: keep real secrets strictly
outside the sandbox, provide standard CLI and SDK tooling inside the sandbox
with non-sensitive _placeholder_ values so existing tools continue to operate
unmodified, and terminate TLS at a trusted external egress proxy that validates
the request and substitutes the real secret into the appropriate HTTP
authentication slot before forwarding upstream.

Despite this architectural convergence, implementations currently diverge in
subtle, security-critical ways: how Basic authentication headers are decoded
for Git over HTTPS, how percent-encoded paths and dot-segments are normalized
before rule evaluation, what happens when a placeholder is replayed to another
allowed host, how token rotation interacts with long-lived sandbox processes,
and whether request bodies are scanned for placeholder markers.

SCB defines the smallest shared specification needed to make this boundary
interoperable, auditable, and testable across runtimes and secret managers.

### 1.1 Scope and Non-Goals

SCB specifies four things:

1. A zero-secret, shareable **Credential Profile** format describing how a
   client authenticates to a service and which HTTP operations a credential may
   authorize.
2. A two-layer **Credential Grant** model separating host-facing grants (which
   may carry ephemeral secrets or external secret references) from resolved
   proxy grants (which carry only ephemeral in-memory secret bytes,
   placeholders, and expiration timestamps).
3. Deterministic **egress-proxy processing algorithms** covering TLS
   interception scope, SNI/`Host` reconciliation, canonical path matching,
   declared placement substitution, confused-deputy rejection, and grant
   expiration and revocation.
4. A declarative **conformance test harness** allowing implementors to verify
   compliance across `scb.core` and named optional capabilities.

SCB intentionally treats the following concerns as orthogonal and out of scope
for version `0.1`:

- **Workload isolation mechanics.** SCB makes no assumptions about whether a
  sandbox uses hardware virtualization, containers, `seccomp`, Landlock, or
  OS-level process sandboxing, and does not include guest binary-path
  allowlists.
- **Outer network firewalling.** SCB governs _credential authorization_—when,
  where, and for how long a secret may be substituted—rather than which hosts a
  sandbox may reach without credentials.
- **Workload identity and token minting.** Protocols such as SPIFFE, IETF
  WIMSE, OAuth 2.0 Token Exchange (RFC 8693), and DPoP (RFC 9449) operate
  upstream of SCB on the trusted host or control plane to obtain short-lived
  tokens that are then bound into an SCB grant.
- **Control-plane transports and vault RPCs.** SCB does not prescribe gRPC,
  REST, Unix domain sockets, or Kubernetes CRDs for delivering grants from a
  secret source to a runtime or from a runtime to a proxy.

---

## 2. Conventions, Terminology, and Capabilities

### 2.1 Normative Language and Grammar

The key words **MUST**, **MUST NOT**, **REQUIRED**, **SHALL**, **SHALL NOT**,
**SHOULD**, **SHOULD NOT**, **RECOMMENDED**, **NOT RECOMMENDED**, **MAY**, and
**OPTIONAL** in this document are to be interpreted as described in BCP 14
(RFC 2119, RFC 8174) when, and only when, they appear in all capitals.

Formal syntax rules in this specification use Augmented Backus-Naur Form (ABNF)
as defined in RFC 5234 and RFC 7405. Normative algorithms are written in
imperative steps; any implementation producing indistinguishable externally
observable behavior is conformant. Sections explicitly labeled _Note_ or
_Informative_ are non-normative.

### 2.2 Terminology

- **Sandbox:** An isolated execution environment running workload processes
  that are untrusted with raw credential material.
- **Egress Proxy (or Proxy):** A trusted network intermediary operating outside
  the sandbox trust boundary that mediates outbound TCP, TLS, and HTTP traffic
  originating from the sandbox.
- **Sandbox Runtime (or Runtime):** The trusted host or control-plane component
  that provisions the sandbox, populates placeholder environment variables and
  optional templated files, resolves external secret references, and manages
  resolved grants on the egress proxy.
- **Secret Source:** A password manager, secret vault, OAuth connector broker,
  CI orchestrator, or local user workflow that holds authoritative credentials
  and delegates bounded access to a sandbox runtime.
- **Credential Profile (or Profile):** A zero-secret declarative document
  specifying one or more logical credentials, the guest-visible environment
  variables or file templates that carry placeholders, the wire placements
  authorized for each credential, and the HTTPS endpoints and optional HTTP
  rules where those credentials may be used.
- **Authoring Grant:** A sandbox-scoped grant payload submitted to a sandbox
  runtime. An Authoring Grant may reference a registered profile by identifier
  and may specify secrets either inline or via external secret reference URIs.
- **Resolved Proxy Grant:** A normalized, self-contained grant installed into
  an egress proxy by a sandbox runtime. All profile references and external
  secret references have been resolved prior to proxy admission; a Resolved
  Proxy Grant contains only inline ephemeral secret bytes, concrete
  placeholders, normalized endpoints, and an expiration timestamp.
- **Placeholder:** A high-entropy, opaque, non-sensitive ASCII token issued to
  a sandbox in place of a real secret.
- **Declared Placement:** A concrete HTTP authentication location—such as an
  `Authorization` header scheme, Basic password field, named header, or URL
  query parameter—explicitly authorized to carry a credential.
- **Known Placeholder Registry:** A per-sandbox lookup table maintained by the
  egress proxy mapping every placeholder ever issued to that sandbox (both
  currently active and recently expired or revoked) to its grant metadata and
  current lifecycle state.
- **Inspected Request:** Any plaintext HTTP request, or any HTTPS request
  decrypted by the egress proxy over an intercepted TLS connection.

### 2.3 Capability Architecture

Real-world egress proxies span a wide spectrum, from minimal edge workers and
sidecar proxies handling only header substitution to full L7 inspection proxies
performing path filtering and AWS request re-signing. Requiring every proxy to
implement every placement would prevent lightweight implementations from
conforming; leaving capabilities implicit would allow proxies to silently
ignore security constraints.

SCB therefore defines one mandatory baseline—**`scb.core`**—and a registry of
named optional capabilities. A conformant SCB `0.1` proxy MUST implement all
requirements of `scb.core` and MUST advertise the exact set of optional
capability identifiers it implements.

| Capability Identifier | Status    | Added Functionality                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| --------------------- | --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `scb.core`            | Mandatory | `mode: "placeholder"`; placements `authorization`, `authorization_basic_password`, and `header`; selective TLS interception on bound HTTPS endpoints; SNI/`Host` verification; duplicate-slot rejection; cross-host, wrong-slot, plaintext, and expired placeholder rejection on all inspected requests; no default request-body scanning; `expires_at` cutoff and in-place grant refresh; secret-safe diagnostics; fail-closed `unsupported` reporting. |
| `scb.l7_rules`        | Optional  | Endpoint `rules` restricting credential authorization by HTTP method and canonicalized path glob, with explicit `deny`-before-`allow` precedence (§6.4).                                                                                                                                                                                                                                                                                                 |
| `scb.inject`          | Optional  | `mode: "inject"`, enabling unconditional setting of a single unambiguous header or query slot on matching endpoints without requiring a guest placeholder (§6.5.2).                                                                                                                                                                                                                                                                                      |
| `scb.basic_username`  | Optional  | `authorization_basic_username` placement for APIs that transmit tokens in the Basic authentication username field (§4.3.4).                                                                                                                                                                                                                                                                                                                              |
| `scb.query`           | Optional  | `query` URL parameter matching and RFC 3986 percent-encoded substitution (§4.3.5).                                                                                                                                                                                                                                                                                                                                                                       |
| `scb.path_template`   | Optional  | `path_template` URL `{credential}` path-segment matching and substitution (§4.3.6).                                                                                                                                                                                                                                                                                                                                                                      |
| `scb.aws_sigv4`       | Optional  | `aws_sigv4` placeholder verification and upstream AWS Signature Version 4 re-signing (§4.3.7).                                                                                                                                                                                                                                                                                                                                                           |

> **Note:** Guest file templating (`credentials[].files[]`) is executed by the
> Sandbox Runtime rather than the Egress Proxy and is therefore outside the
> proxy capability matrix.

Every Profile or Grant has an _implied required capability set_ computed
mechanically from the fields it uses (§6.1). If that set contains any
capability not advertised by the proxy, grant admission MUST fail closed with
`scb_unsupported`.

---

## 3. Architecture and Trust Model

### 3.1 System Boundaries

SCB assumes a strict separation between two trust domains—the _trusted host
side_ (Secret Source, Sandbox Runtime, and Egress Proxy) and the _untrusted
sandbox_—connected by an egress path that the sandbox cannot bypass for
credentialed traffic.

```mermaid
flowchart LR
    subgraph Trusted["Trusted Side (Outside Sandbox Boundary)"]
        Source["Secret Source<br/>(Password Manager / Vault / OAuth Broker)"]
        Runtime["Sandbox Runtime<br/>(Resolves refs, mints placeholders,<br/>renders env/files)"]
        Proxy["Egress Proxy<br/>(Selective TLS MITM,<br/>Resolved Proxy Grants only)"]
    end

    subgraph Untrusted["Untrusted Sandbox"]
        Workload["Agent / CLI / SDK<br/>(Holds placeholders only)"]
    end

    Upstream["Approved HTTPS Upstream"]

    Source -->|"Authoring Grant<br/>(inline secret or ref + TTL)"| Runtime
    Runtime -->|"Resolved Proxy Grant<br/>(in-memory secret + placeholder + TTL)"| Proxy
    Runtime -.->|"Env placeholders (+ optional files)"| Workload
    Workload -->|"HTTPS + placeholder"| Proxy
    Proxy -->|"Verified SNI/Host, rules, slot, TTL<br/>HTTPS + real secret"| Upstream
```

Two architectural separations are load-bearing:

1. **Runtime vs. Proxy separation.** Only the Sandbox Runtime interacts with
   external Secret Sources (such as resolving `op://` references, querying
   HashiCorp Vault, or refreshing OAuth tokens). The Egress Proxy receives
   only self-contained Resolved Proxy Grants held in memory. Keeping external
   resolvers out of the proxy eliminates network I/O, vendor SDK dependencies,
   and secret-store failure modes from the packet-forwarding hot path.
2. **Credential Authorization vs. Network Firewall separation.** Outer network
   policy decides whether the sandbox is permitted to connect to a given
   destination host or IP range at all. SCB governs only whether a credential
   may be substituted on an admitted request, and whether a known placeholder
   presented outside its authorized scope must be rejected. Attaching an SCB
   grant MUST NOT silently widen an outer deny-all or allow-list network policy
   unless the runtime documents explicit composition of grant endpoints into
   the allow-list.

### 3.2 Security Guarantees

A conformant implementation provides four guarantees:

1. **Zero secret residency inside the sandbox.** Real secret bytes never enter
   sandbox environment variables, guest filesystems, process command lines,
   guest RAM, or saved VM/disk snapshots. Even full root compromise inside the
   sandbox yields only placeholders.
2. **Confused-deputy confinement.** A placeholder issued for Service A in
   `Authorization: Bearer` can never cause Service A's secret to be sent to
   Service B, nor emitted into an undeclared header, query parameter, or
   request body on Service A.
3. **Selective-interception safety.** Because placeholders are randomly
   generated and meaningful only to the issuing sandbox's egress proxy,
   presenting a placeholder to an uninspected TLS-passthrough host discloses
   zero secret material. Proxies therefore do not need to break certificate
   pinning on unrelated hosts to preserve secret confidentiality.
4. **Hard temporal and operational bounds.** Expiration (`expires_at`) and
   revocation are enforced on the trusted proxy for every individual HTTP
   request—including requests multiplexed over long-lived keep-alive or HTTP/2
   connections—regardless of guest cooperation.

### 3.3 Threat Model and Adversary Capabilities

Proxies MUST assume that code executing inside the sandbox is actively
adversarial and can:

- Read all environment variables, files, and memory belonging to the sandbox;
- Open arbitrary TCP/TLS connections and forge arbitrary SNI values, `Host`
  headers, HTTP/2 `:authority` pseudo-headers, duplicate headers, non-canonical
  paths (`/v1/ok/../../admin`, `%2e%2e`, `%2f`, backslashes), and malformed
  Base64 payloads;
- Replay a placeholder issued for one endpoint against another allowed host or
  inside an unauthorized authentication header or query parameter;
- Include placeholder strings or prefixes inside legitimate JSON request bodies
  (for example, LLM conversation transcripts quoting shell output);
- Retain open HTTP/1.1 keep-alive connections or HTTP/2 streams across grant
  expiration, rotation, or revocation;
- Resume or fork from a saved VM snapshot whose memory still holds previously
  issued placeholders.

### 3.4 Out-of-Boundary Threats (Explicit Limitations)

SCB cannot prevent a compromised workload from misusing an endpoint that a
grant explicitly authorizes (for example, sending unwanted prompts to an
authorized inference endpoint) before `expires_at`. Nor can SCB prevent an
allowed upstream endpoint from reflecting request headers back in an HTTP
response body or minting a new readable credential from the injected token.
Mitigating those threats depends on narrowing endpoint `rules` (for example,
explicitly denying credential-minting paths via `scb.l7_rules`) and minimizing
upstream token scopes.

---

## 4. Syntax and Data Model

SCB objects are defined over the JSON data model (RFC 8259). Implementations
that accept YAML MUST parse it into an equivalent JSON data model without
implicit type coercion (for example, unquoted strings that look like booleans
or timestamps MUST remain strings where the schema requires strings).

To preserve strict forward compatibility, validators MUST reject unknown fields
in `spec_version: "0.1"` objects unless the field name begins with the
extension prefix `x-`. Implementations that do not recognize an `x-` field MUST
ignore it unless a documented extension specifies otherwise.

### 4.1 Common Identifiers and Grammars

```abnf
spec-version       = "0.1"
identifier         = (ALPHA / DIGIT) 0*63(ALPHA / DIGIT / "_" / "-")
profile-id         = (ALPHA / DIGIT) 0*63(ALPHA / DIGIT / "." / "_" / "-")
placeholder-prefix = 1*32(ALPHA / DIGIT / "_" / "-")
placeholder-body   = 22*128(ALPHA / DIGIT / "_" / "-")  ; >= 128 bits entropy
placeholder-value  = placeholder-prefix placeholder-body

host-pattern       = exact-host / wildcard-host
wildcard-host      = "*." label "." label *("." label)
exact-host         = label *("." label)
label              = (lcalpha / DIGIT) [0*61(lcalpha / DIGIT / "-") (lcalpha / DIGIT)]
lcalpha            = %x61-7A

http-method        = 1*(%x41-5A / %x30-39 / "-" / "_")  ; uppercase HTTP token
path-glob          = "/" *(glob-segment "/") [glob-segment]
glob-segment       = "**" / 1*(pchar-glob)
pchar-glob         = ALPHA / DIGIT / "-" / "." / "_" / "~" / "*"
                   / "!" / "$" / "&" / "'" / "(" / ")" / "+" / "," / ";" / "=" / ":" / "@"
```

> **Note:** `host-pattern` intentionally rejects bare `*`, single-label
> wildcards such as `*.com`, IPv4/IPv6 wildcard forms, and uppercase letters
> (callers or parsers MUST normalize DNS hostnames to lowercase ASCII before
> validation, and reject trailing dots in profile definitions). A wildcard
> `*.example.com` requires at least two labels after `*.` to prevent accidental
> TLD-wide bindings.

### 4.2 Credential Profile

A Credential Profile is a zero-secret JSON object describing one logical
service or capability slice.

```json
{
  "spec_version": "0.1",
  "id": "github-readonly",
  "display_name": "GitHub Read-Only",
  "description": "Read-only GitHub REST API and Git clone/fetch over HTTPS.",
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

#### 4.2.1 Top-Level Profile Members

- **`spec_version`** _(string, REQUIRED)_: MUST equal `"0.1"`.
- **`id`** _(string, REQUIRED)_: Stable identifier matching `profile-id`
  (lowercase ASCII recommended).
- **`display_name`** _(string, OPTIONAL)_: Human-readable title for UIs and
  audit summaries.
- **`description`** _(string, OPTIONAL)_: Human-readable explanation of what
  the profile grants.
- **`credentials`** _(array of Credential Declaration, REQUIRED)_: MUST contain
  at least one entry. Every entry's `id` MUST be unique within the profile.
- **`endpoints`** _(array of Endpoint Declaration, REQUIRED)_: MUST contain at
  least one entry.

#### 4.2.2 Credential Declaration

Each object in `profile.credentials` defines one logical secret:

- **`id`** _(string, REQUIRED)_: Matches `identifier`.
- **`env`** _(array of string, OPTIONAL)_: Non-empty POSIX environment variable
  names (`^[A-Za-z_][A-Za-z0-9_]*$`) populated inside the sandbox with this
  credential's placeholder.
- **`placeholder_prefix`** _(string, OPTIONAL)_: Prefix for runtime-generated
  placeholders, matching `placeholder-prefix`. Defaults to `"scb_ph_v1_"`.
  Authors SHOULD retain the default unless a client SDK locally validates a
  vendor-specific key prefix prior to making a network request (§9.7).
- **`files`** _(array of File Template, OPTIONAL)_: Files rendered by the
  Sandbox Runtime inside the sandbox containing `{{placeholder}}` markers
  (§5.3). Each entry has `path` _(string, REQUIRED)_, `content` _(string,
  REQUIRED)_, and `mode` _(integer, OPTIONAL, default `0600` octal / `384`
  decimal)_.
- **`placements`** _(array of Placement, REQUIRED)_: Non-empty list of
  Authorized Wire Placements (§4.3). Duplicate placement definitions within the
  same credential MUST be rejected.
- **`required`** _(boolean, OPTIONAL)_: Defaults to `true`. If `false`, a Grant
  MAY omit a binding for this credential `id`.

#### 4.2.3 Endpoint Declaration

Each object in `profile.endpoints` declares an HTTPS destination to which
credentials in the profile are bound:

- **`host`** _(string, REQUIRED)_: Matches `host-pattern`.
- **`port`** _(integer, OPTIONAL)_: TCP port in `1..65535`. Defaults to `443`.
- **`credentials`** _(array of string, OPTIONAL)_: Non-empty subset of
  `profile.credentials[].id` authorized on this endpoint. If omitted, every
  credential declared in `profile.credentials` is authorized on this endpoint.
  Referencing an unknown credential `id` MUST fail validation.
- **`rules`** _(array of HTTP Rule, OPTIONAL)_: Requires capability
  `scb.l7_rules`. Each object contains:
  - **`action`** _(string, OPTIONAL)_: `"allow"` (default) or `"deny"`.
  - **`methods`** _(array of string, OPTIONAL)_: Non-empty list of uppercase
    HTTP methods matching `http-method`. Omitted matches all methods.
  - **`paths`** _(array of string, OPTIONAL)_: Non-empty list of patterns
    matching `path-glob`. Omitted defaults to `["/**"]`.

> **Note:** SCB v0.1 permits credential substitution exclusively over HTTPS
> (TLS). Plaintext HTTP destinations are intentionally unrepresentable in
> `Endpoint Declaration`.

### 4.3 Declared Placements

A Placement object has a required string member `kind` determining its schema,
required capability, and wire semantics.

#### 4.3.1 `authorization` (`scb.core`)

```json
{ "kind": "authorization", "scheme": "bearer" }
```

- **`scheme`** _(string, REQUIRED)_: An RFC 9110 authentication scheme token
  (commonly `"bearer"` or `"token"`). MUST NOT be `"basic"` (use
  `authorization_basic_password` or `authorization_basic_username` instead) and
  MUST NOT be `"aws4-hmac-sha256"` (use `aws_sigv4` instead).
- **Wire matching (`mode: "placeholder"`):** Matches a single `Authorization`
  header whose trimmed field value has the form `<scheme> <credentials>` where
  `<scheme>` matches `placement.scheme` ASCII case-insensitively, separated by
  one ASCII space (`0x20`), and `<credentials>` equals the placeholder.
- **Substitution:** Replaces `<credentials>` with the resolved secret while
  preserving the original `<scheme>` token casing sent by the client.
- **Injection (`mode: "inject"`, `scb.inject`):** Sets `Authorization` to
  `<TitleCaseOrDeclaredScheme> <secret>` (for `"bearer"`, `"Bearer <secret>"`).

#### 4.3.2 `authorization_basic_password` (`scb.core`)

```json
{ "kind": "authorization_basic_password" }
```

- **Wire matching (`mode: "placeholder"`):** Matches a single `Authorization`
  header whose trimmed value has the form `Basic <encoded>` (`Basic` matched
  ASCII case-insensitively, single space separator). The proxy decodes
  `<encoded>` as standard Base64 (RFC 4648 §4; invalid Base64 MUST NOT match
  and SHOULD be rejected if malformed on a Basic-bound endpoint), splits the
  decoded byte string on the _first_ `:` (`0x3A`) into `(user, pass)`, and
  verifies that `pass` equals the placeholder.
- **Substitution:** Preserves `user` byte-for-byte, forms `<user>:<secret>`,
  encodes it with standard padded Base64, and replaces the `Authorization`
  header value with `Basic <reencoded>`.
- **Injection (`mode: "inject"`):** Not valid without an explicit username;
  proxies MUST reject `mode: "inject"` grants referencing this placement.

> **Note:** Splitting on the _first_ `:` ensures that real secrets containing
> `:` characters are preserved cleanly, while `user` (such as `x-access-token`
> or a GitHub username supplied by `git`) passes through unmodified.

#### 4.3.3 `header` (`scb.core`)

```json
{ "kind": "header", "name": "x-api-key", "prefix": "" }
```

- **`name`** _(string, REQUIRED)_: Valid HTTP field name (RFC 9110 §5.1),
  matched ASCII case-insensitively. MUST NOT be a framing, routing, or
  hop-by-hop header: `host`, `content-length`, `transfer-encoding`,
  `connection`, `keep-alive`, `proxy-connection`, `te`, `trailer`, `upgrade`,
  `authorization`, or `proxy-authorization`, nor any HTTP/2 pseudo-header
  beginning with `:`.
- **`prefix`** _(string, OPTIONAL)_: Exact literal prefix preceding the token
  inside the header value (default `""`).
- **Wire matching (`mode: "placeholder"`):** Matches a single header named
  `name` whose trimmed field value equals `<prefix><placeholder>`.
- **Substitution:** Replaces the header value with `<prefix><secret>`.
- **Injection (`mode: "inject"`, `scb.inject`):** Sets header `name` to
  `<prefix><secret>`.

#### 4.3.4 `authorization_basic_username` (`scb.basic_username`)

```json
{ "kind": "authorization_basic_username" }
```

Identical to `authorization_basic_password` (§4.3.2), except that after
splitting `<user>:<pass>` on the first `:`, the proxy verifies that `user`
equals the placeholder, preserves `pass` byte-for-byte (commonly empty, as in
Stripe or Jira API Basic auth), and re-encodes `<secret>:<pass>`.

#### 4.3.5 `query` (`scb.query`)

```json
{ "kind": "query", "param": "key" }
```

- **`param`** _(string, REQUIRED)_: Non-empty query parameter name.
- **Wire matching (`mode: "placeholder"`):** Parses the raw request-target
  query string into `name=value` pairs split on `&`. If `param` appears more
  than once, the proxy MUST reject the request (§6.5.1). If `param` appears
  once, the proxy percent-decodes its value (treating `%XX` per RFC 3986; `+`
  is NOT turned into space unless unambiguous, and placeholders contain neither
  `+` nor space) and compares it against the placeholder.
- **Substitution:** Replaces that parameter's value with the RFC 3986
  percent-encoded secret (encoding all bytes outside `ALPHA / DIGIT / "-" / "."
/ "_" / "~"` so `&`, `=`, `+`, `#`, and `%` in secrets cannot smuggle extra
  query parameters) while leaving all other query parameters byte-identical.
- **Injection (`mode: "inject"`, `scb.inject`):** Sets or appends
  `<param>=<percent-encoded secret>` on the request target query string.

#### 4.3.6 `path_template` (`scb.path_template`)

```json
{ "kind": "path_template", "pattern": "/bot{credential}/**" }
```

- **`pattern`** _(string, REQUIRED)_: A `path-glob` containing exactly one
  `{credential}` token inside a single path segment.
- **Wire matching (`mode: "placeholder"`):** Matches the request's canonical
  path against `pattern`, extracts the substring occupying `{credential}`, and
  verifies that it equals the placeholder.
- **Substitution:** Replaces the placeholder substring in the request target's
  path with the RFC 3986 path-segment percent-encoded secret. Proxies MUST
  redact the resolved path in all logs and traces (§8.2).

#### 4.3.7 `aws_sigv4` (`scb.aws_sigv4`)

```json
{ "kind": "aws_sigv4", "service": "s3", "region": "us-east-1" }
```

- **`service`** _(string, REQUIRED)_: AWS signing service identifier (for
  example `"s3"`, `"bedrock"`, `"ecr"`).
- **`region`** _(string, REQUIRED)_: AWS region identifier or `"*"` to accept
  the region declared in the client's SigV4 credential scope.
- **Profile binding convention:** A profile using `aws_sigv4` binds two
  credentials—`access_key_id` (`env: ["AWS_ACCESS_KEY_ID"]`) and
  `secret_access_key` (`env: ["AWS_SECRET_ACCESS_KEY"]`)—plus an optional
  `session_token` (`env: ["AWS_SESSION_TOKEN"]`).
- **Wire matching & substitution:** The proxy parses `Authorization:
AWS4-HMAC-SHA256 Credential=<akid>/<date>/<region>/<service>/aws4_request,
SignedHeaders=..., Signature=...`, verifies that `<akid>` equals the grant's
  `access_key_id` placeholder (and that `<service>` and `<region>` match the
  placement), buffers or hashes the payload as required by the SigV4 canonical
  request (honoring `x-amz-content-sha256: UNSIGNED-PAYLOAD` where permitted),
  injects the real `X-Amz-Security-Token` if `session_token` is bound, and
  recomputes the full SigV4 `Authorization` header using the real AWS
  credentials.

### 4.4 Credential Grant (Two-Layer Model)

An SCB Grant binds a Profile to concrete secret material and a bounded
lifetime.

#### 4.4.1 Grant Envelope

| Field          | Type              | Required | Semantics                                                                                                                                                                                                                                                                                                  |
| -------------- | ----------------- | -------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `spec_version` | string            | Yes      | MUST equal `"0.1"`.                                                                                                                                                                                                                                                                                        |
| `grant_id`     | string            | Yes      | Unique within the sandbox (`identifier`). Identifies the grant for in-place refresh (§7.2), revocation (§7.3), and diagnostics.                                                                                                                                                                            |
| `profile`      | string \| Profile | Yes      | In an **Authoring Grant**, either a registered `profile-id` string or an inline Profile object. In a **Resolved Proxy Grant**, MUST be a fully resolved inline Profile object.                                                                                                                             |
| `mode`         | string            | No       | `"placeholder"` (default, `scb.core`) or `"inject"` (`scb.inject`).                                                                                                                                                                                                                                        |
| `expires_at`   | string \| null    | Yes      | RFC 3339 UTC timestamp (`Z` or explicit offset, parsed to UTC instant) after which substitution MUST cease, or explicit `null` ONLY when the runtime's local policy permits non-expiring grants. Omitting the `expires_at` key MUST be rejected so callers cannot accidentally create non-expiring grants. |
| `bindings`     | map               | Yes      | Object mapping each bound `credential_id` to a Binding Entry. Every `required: true` credential in `profile.credentials` MUST appear in `bindings`; unknown keys MUST be rejected.                                                                                                                         |

#### 4.4.2 Binding Entry (`bindings[credential_id]`)

- **`placeholder`** _(string, OPTIONAL in Authoring Grant, REQUIRED in Resolved
  Proxy Grant when `mode == "placeholder"`)_: Must satisfy §5.1. Omitted when
  `mode == "inject"`.
- **`secret`** _(Secret Descriptor, REQUIRED)_:
  - **Inline ephemeral secret** (valid in both Authoring and Resolved Proxy
    Grants):
    ```json
    { "kind": "inline", "value": "<non-empty secret string>" }
    ```
  - **External secret reference** (valid ONLY in Authoring Grants):
    ```json
    { "kind": "ref", "uri": "op://Work/GitHub/token" }
    ```
    Egress proxies MUST reject any Resolved Proxy Grant containing
    `secret.kind == "ref"`.

---

## 5. Host Runtime Processing Model

This section governs the Sandbox Runtime sitting between Secret Sources, the
Sandbox, and the Egress Proxy.

### 5.1 Placeholder Generation

When compiling an Authoring Grant with `mode: "placeholder"` into a Resolved
Proxy Grant, if `bindings[id].placeholder` is omitted:

1. Let `prefix` be the Credential Declaration's `placeholder_prefix`, or
   `"scb_ph_v1_"` if omitted.
2. Generate at least 16 bytes (128 bits) from a cryptographically secure
   pseudorandom number generator (CSPRNG) and encode them using unpadded
   base64url (RFC 4648 §5) or lowercase hexadecimal.
3. Let `placeholder` be the concatenation `prefix || encoded`.
4. Verify that `placeholder` matches `placeholder-value` (§4.1) and does not
   collide with any active or tombstoned placeholder in the sandbox.

Placeholders MUST NOT be computed as a hash, MAC, or deterministic function of
the underlying secret value. If a caller explicitly supplies `placeholder` (for
example, to re-bind an existing placeholder when resuming a saved sandbox
snapshot per §7.4), the runtime MUST still validate that it matches
`placeholder-value` and contains no forbidden characters.

### 5.2 Secret Reference Resolution and Refresh Scheduling

When an Authoring Grant contains `secret.kind == "ref"`, the Sandbox Runtime:

1. Resolves `uri` through a configured host adapter (for example a password
   manager CLI, secret vault client, or OAuth connector) entirely outside the
   sandbox boundary.
2. Validates that the resolved secret is non-empty and free of CR/LF/NUL bytes
   (`0x0D`, `0x0A`, `0x00`) whenever the credential uses HTTP header placements
   (preventing CRLF header-injection faults).
3. Constructs a Resolved Proxy Grant with `secret: { "kind": "inline",
"value": resolved }` and installs it on the egress proxy before allowing
   sandbox workloads to use it.
4. When the Secret Source returns an upstream token TTL shorter than the
   grant's requested `expires_at`, the runtime MUST clamp the Resolved Proxy
   Grant's `expires_at` to `min(requested_expires_at, upstream_token_expiry)`
   and MAY schedule an in-place background refresh (§7.2) prior to expiration.

### 5.3 Guest Environment and File Rendering

1. **Environment variable collision defense:** Before admitting a new grant to
   a sandbox, the runtime MUST verify that none of the grant's
   `credentials[].env[]` names conflict with an already-active grant on the
   same sandbox (unless performing an in-place refresh of the same `grant_id`).
   Silent overwrite of another grant's placeholder env var MUST be rejected.
2. **Environment export:** The runtime exports only `<env_name>=<placeholder>`
   into spawned sandbox processes. Resolved secrets MUST NEVER appear in guest
   environment variables.
3. **Optional file templating (`files[]`):** When a Credential Declaration
   includes `files[]`, the runtime expands exact `{{placeholder}}` occurrences
   in `content` to the credential's placeholder string (NEVER the real secret),
   rejects any `path` containing NUL bytes or `..` traversal segments, writes
   the rendered file atomically without following symlinks (`O_NOFOLLOW`), and
   applies `mode` (default `0600`).

---

## 6. Egress Proxy Processing Model

This section defines the deterministic algorithms an SCB `0.1` Egress Proxy
MUST execute.

### 6.1 Grant Admission Algorithm

To _admit a Resolved Proxy Grant_ `G` into sandbox proxy state `S`:

1. Validate `G` against the schema in §4.4 and `G.profile` against §4.2. On
   failure, return `scb_invalid_grant` without mutating `S`.
2. Compute `required_caps`, the required capability set of `G`:
   - Start with `{"scb.core"}`.
   - If `G.mode == "inject"`, add `"scb.inject"`.
   - If any endpoint in `G.profile.endpoints` has a non-empty `rules` array,
     add `"scb.l7_rules"`.
   - For every placement `P` across `G.profile.credentials`:
     - If `P.kind == "authorization_basic_username"`, add `"scb.basic_username"`.
     - If `P.kind == "query"`, add `"scb.query"`.
     - If `P.kind == "path_template"`, add `"scb.path_template"`.
     - If `P.kind == "aws_sigv4"`, add `"scb.aws_sigv4"`.
3. If `required_caps` is not a subset of the proxy's advertised capability set,
   reject atomically with `scb_unsupported`, identifying the missing capability
   identifier(s).
4. For every binding `B` in `G.bindings`:
   - Verify `B.secret.kind == "inline"` and `B.secret.value` is non-empty.
   - If any placement for this credential is header-based (`authorization`,
     `authorization_basic_*`, `header`), verify `B.secret.value` contains no
     `0x00`, `0x0A`, or `0x0D` bytes (for `authorization_basic_*`, the
     re-encoded Base64 string is header-safe, though `0x00` MUST still be
     rejected).
   - If `G.mode == "placeholder"`, verify `B.placeholder` is present, matches
     `placeholder-value`, and is not already active under a _different_
     `grant_id` in `S`.
5. If `G.mode == "inject"`:
   - Verify that every credential in `G.profile.credentials` has exactly one
     placement and that its `kind` is one of `authorization`, `header`, or
     `query`.
   - Verify that `G` does not introduce an ambiguous injection conflict with
     another active `inject` grant targeting the same `(host, port)` and the
     same wire slot (unless disjoint rules make them mutually exclusive; when
     in doubt, reject with `scb_grant_conflict`).
6. If `G.grant_id` already exists in `S`:
   - Apply the **In-Place Refresh** rules of §7.2.
7. Otherwise, atomically insert `G` into `S.active_grants`, register every
   placeholder of `G` in `S.known_placeholders` as `active`, and update the
   proxy's TLS-interception host table so every `(host, port)` in
   `G.profile.endpoints` is routed to TLS interception.

### 6.2 Selective TLS Interception and Authority Resolution

An SCB proxy MUST intercept TLS for every `(host, port)` bound to an active
grant. An SCB proxy is NOT required to intercept TLS for allowed hosts that
have no active grant (and no other L7 inspection requirement); such connections
MAY be forwarded as opaque TCP/SNI passthrough flows.

To _resolve and verify request authority_ for an inspected request `req` on
connection `conn`:

1. Extract the HTTP authority:
   - For HTTP/1.1: verify that `req` contains _exactly one_ `Host` header. If
     `req` uses absolute-form request-target (`https://host:port/path`), verify
     that its authority matches the `Host` header; otherwise reject with `400
Bad Request`.
   - For HTTP/2: extract `:authority`. If a `Host` header is also present and
     does not match `:authority` after ASCII lowercasing, reject with `400 Bad
Request`.
2. Parse `(req_host, req_port)` from the authority, lowercasing `req_host`,
   stripping at most one trailing `.`, and defaulting `req_port` to `443` for
   HTTPS or `80` for plaintext HTTP. Reject malformed hostnames or ports with
   `400 Bad Request`.
3. If `conn` is a TLS connection:
   - Normalize the TLS ClientHello SNI hostname `sni_host` (ASCII lowercase,
     strip at most one trailing `.`).
   - If `sni_host` is missing or `sni_host != req_host`, immediately reject
     with `421 Misdirected Request` (or `403 Forbidden`) with code
     `scb_authority_mismatch`. Do NOT evaluate grants or substitute secrets.
4. Return `(scheme, req_host, req_port)`.

#### Host Pattern Matching

An `endpoint.host` matches `req_host` if and only if:

- `endpoint.host` is an `exact-host` and `req_host == endpoint.host`; OR
- `endpoint.host` is a `wildcard-host` of the form `*.<suffix>` and `req_host`
  ends with `.<suffix>` with at least one non-empty DNS label preceding
  `.<suffix>` (thus `a.example.com` and `a.b.example.com` match `*.example.com`,
  while `example.com` and `notexample.com` do NOT).

### 6.3 Request Path Canonicalization (`scb.l7_rules` and `scb.path_template`)

Proxy-versus-upstream path-parsing differentials are a classic bypass vector
against L7 authorization proxies. Before evaluating `endpoints[].rules[]` or
`path_template`, the proxy MUST execute _canonicalize a request path_ on the
raw request-target path component `raw_path`:

1. If `raw_path` is empty, does not begin with `/`, or contains a fragment
   delimiter `#`, reject with `400 Bad Request`.
2. Scan `raw_path` byte-by-byte:
   - Reject any NUL (`0x00`), control character (`0x01–0x1F`, `0x7F`), or
     backslash (`\`, `0x5C`) with `400 Bad Request`.
   - Whenever `%` is encountered, verify at least two ASCII hex digits follow;
     otherwise reject with `400 Bad Request`.
   - Decode the hex pair to byte `b`: - If `b == 0x00` (`%00`) or `b == 0x5C` (`%5C`) or `b == 0x2F` (`%2F`,
     encoded forward slash), reject with `400 Bad Request`
     (`scb_malformed_path`). - If `b` is an RFC 3986 §2.3 unreserved character (`ALPHA / DIGIT / "-" /
"." / "_" / "~"`), replace `%XX` with the literal byte `b` (notably
     converting `%2e`/`%2E` into `.` so encoded dot-segments cannot evade
     normalization). - Otherwise preserve `%XX` normalized to uppercase hex.
3. Collapse consecutive `/` separators (`//` -> `/`).
4. Apply RFC 3986 §5.2.4 `remove_dot_segments` to resolve all `.` and `..`
   segments.
5. Return the resulting `canonical_path` (which always begins with `/`).

> **Note (Why `%2F` is rejected):** If a proxy decodes `%2F` into `/` while
> an upstream router keeps `%2F` intact (or vice versa), an attacker can craft
> paths that match an `allow` rule on the proxy while routing to a denied
> handler upstream. Rejecting `%2F` on rule-evaluated requests eliminates this
> differential cleanly; proxies MAY allow a profile-level opt-in extension in a
> future version if a specific upstream API requires encoded slashes in path
> parameters.

### 6.4 Rule Evaluation and Path Glob Matching (`scb.l7_rules`)

#### Segment-Based Glob Matching

To match `canonical_path` against `pattern` (`path-glob`):

1. Split `canonical_path` and `pattern` into path segments on `/` (omitting the
   leading empty segment; `/` yields `[]`; strip a single trailing empty
   segment on non-root paths only when matching `**`, preserving exact
   matching for trailing slashes otherwise).
2. Match segments recursively / iteratively:
   - A literal segment matches an identical segment byte-for-byte.
   - A segment containing `*` matches a single non-empty path segment where
     each `*` matches zero or more characters within that segment (never `/`).
   - A segment equal to `**` matches **zero or more** consecutive segments.

Examples:

- `/v1/**` matches `/v1`, `/v1/items`, and `/v1/a/b/c`, and does NOT match
  `/v10/items`.
- `/**/git-upload-pack` matches `/git-upload-pack` and
  `/org/repo.git/git-upload-pack`.
- `/repos/*/*/issues` matches `/repos/octocat/hello/issues` and does NOT match
  `/repos/octocat/hello/sub/issues`.

#### Rule Precedence

Given an endpoint `E` and `(method, canonical_path)`:

1. If `E.rules` is absent or empty, return `authorized`.
2. Evaluate all rules in `E.rules` where `rule.action == "deny"`: if ANY rule
   matches both `method` (if `methods` is present) and at least one pattern in
   `paths` (or any path if `paths` is omitted), return `denied`.
3. Let `allow_rules` be the rules in `E.rules` where `rule.action == "allow"`
   (or omitted).
   - If `allow_rules` is empty (only `deny` rules were declared), return
     `authorized`.
   - If AT LEAST ONE rule in `allow_rules` matches both `method` and `paths`,
     return `authorized`.
   - Otherwise, return `denied`.

### 6.5 Main Request Interception Algorithm

To _process an inspected HTTP request_ `req` on connection `conn` with sandbox
proxy state `S` and current host timestamp `now`:

#### Step 1 — Authority and Path Preparation

1. Run _resolve and verify request authority_ (§6.2) to obtain
   `(scheme, req_host, req_port)`. On failure, return the specified `400` or
   `421`/`403` error immediately.
2. If any active grant in `S` matches `(req_host, req_port)` and uses
   `scb.l7_rules` or `scb.path_template`, run _canonicalize a request path_
   (§6.3) to obtain `canonical_path`. On failure, return `400 Bad Request`.

#### Step 2 — Extract Candidate Credentials from Inspected Slots

Collect all candidate token occurrences from `req` across the **inspected
slot set**, which consists of:

- `Authorization` (both `<scheme> <value>` and Basic `(user, pass)` if scheme
  is `Basic`),
- `Proxy-Authorization`,
- Standard API-key headers (`X-API-Key`, `API-Key`),
- Every `header` name declared by any grant (active or tombstoned) in `S`,
- If `scb.query` is supported: every `query` parameter name declared by any
  grant in `S`,
- If `scb.path_template` is supported: any path segment matching a declared
  `path_template` on `(req_host, req_port)`,
- If `scb.aws_sigv4` is supported: the `Credential=<akid>/...` access key ID
  from `Authorization: AWS4-HMAC-SHA256`.

**Duplicate-slot check (Normative):** The proxy MUST reject the request with
`400 Bad Request` (`scb_duplicate_slot`) if:

- `Authorization` or `Proxy-Authorization` appears MORE THAN ONCE in
  `req.headers`; OR
- Any `header` name or `query` parameter declared by an active grant bound to
  `(req_host, req_port)` appears MORE THAN ONCE in `req`.

If a custom `header` or `query` parameter declared only on a _different_ host
appears multiple times on `(req_host, req_port)`, the proxy MUST inspect every
occurrence in Step 3 (rejecting `403` if any occurrence matches a known
placeholder) without falsely rejecting unrelated benign multi-valued headers or
query parameters.

**No default body scanning (Normative):** The proxy MUST NOT inspect
`req.body` during Step 2 unless request-body rewriting has been explicitly
opted into for `(req_host, req_port)` by an extension outside `scb.core`.

#### Step 3 — Match Against Known Placeholder Registry

For every extracted candidate `(slot, value)` from Step 2, check whether
`value` exists in `S.known_placeholders` using constant-time equality (or a
keyed HMAC/hash bucket followed by constant-time equality):

1. **If `value` is a known placeholder belonging to grant `G` and credential `C`:**
   - **Plaintext check:** If `scheme != "https"`, reject with `403 Forbidden`
     (`scb_plaintext_refused`).
   - **Lifecycle check:** If `G` is revoked, reject with `403 Forbidden`
     (`scb_grant_revoked`). If `G.expires_at != null` and
     `now >= G.expires_at`, transition `G` to `expired` (§7.3) and reject with
     `403 Forbidden` (`scb_grant_expired`).
   - **Endpoint check:** Find an endpoint `E` in `G.profile.endpoints` whose
     `(host, port)` matches `(req_host, req_port)` and authorizes credential
     `C.id`. If no such `E` exists, reject with `403 Forbidden`
     (`scb_placeholder_misbound`).
   - **Placement check:** Verify that `slot` matches one of `C.placements`
     (including exact scheme/name/prefix/param/service/region). If not, reject
     with `403 Forbidden` (`scb_placeholder_misbound`).
   - **L7 rule check (`scb.l7_rules`):** Evaluate `E.rules` against
     `(req.method, canonical_path)` (§6.4). If `denied`, reject with `403
Forbidden` (`scb_endpoint_denied`).
   - **Schedule substitution:** Record `(slot, placement, G.bindings[C.id].secret)`
     for in-place substitution in Step 5.
2. **If `value` is NOT in `S.known_placeholders`:** Leave `slot` untouched.

> **Note:** Evaluating Step 3 across _all_ inspected slots guarantees that a
> request carrying both a valid placeholder for Host A and a stolen placeholder
> for Host B in another header is still rejected `403` before any substitution
> occurs.

#### Step 4 — Evaluate `mode: "inject"` Grants (`scb.inject`)

If `scheme == "https"` and `scb.inject` is supported, inspect active grants in
`S` with `mode == "inject"` whose endpoint `E` matches `(req_host, req_port)`:

1. Skip any grant whose `expires_at != null` and `now >= expires_at` (retiring
   it per §7.3).
2. Evaluate `E.rules` against `(req.method, canonical_path)`. If `denied`, do
   NOT inject for this grant. (Because `inject` mode carries no guest
   placeholder, an unmatched request falls through to outer network policy per
   §3.1 rather than returning `403` unless outer policy denies it.)
3. If `authorized`, schedule setting the grant's single declared placement slot
   to the resolved secret in Step 5. If two active `inject` grants target the
   same slot on the same request, reject with `500` or `403`
   (`scb_grant_conflict`) rather than picking arbitrarily.

#### Step 5 — Apply Substitutions and Forward Upstream

1. If no rejection occurred in Steps 1–4, apply all scheduled substitutions
   atomically to a mutable copy of the outbound request headers/URI (or
   recompute the SigV4 signature for `scb.aws_sigv4`).
2. Forward the transformed request to the verified `(req_host, req_port)`
   upstream over TLS (verifying the upstream server's certificate against
   trusted host roots).
3. Tag the upstream connection / request metadata with the applied `grant_id`(s)
   so that subsequent grant revocation can retire bound keep-alive flows
   (§7.3).

---

## 7. Grant Lifecycle, Rotation, and Snapshot Safety

### 7.1 State Machine

Each `(grant_id, placeholder)` managed by an egress proxy follows four states:

```mermaid
stateDiagram-v2
    [*] --> Active: admit(ResolvedProxyGrant)
    Active --> Active: in-place refresh (same grant_id + placeholder)
    Active --> Expired: now >= expires_at
    Active --> Revoked: revoke(grant_id) / removed from set_grants
    Expired --> Active: explicit re-grant with fresh expires_at
    Expired --> Tombstoned: secret bytes zeroized; placeholder retained
    Revoked --> Tombstoned: secret bytes zeroized; placeholder retained
    Tombstoned --> [*]: sandbox destroyed
```

### 7.2 In-Place Secret Rotation and TTL Extension

When the Sandbox Runtime refreshes a short-lived upstream token (for example an
OAuth access token or rotating vault lease) and re-submits an existing
`grant_id` with the **same placeholder(s)**, **identical or narrowed endpoints
and rules**, a new `secret.value`, and/or a new `expires_at`:

1. The proxy MUST validate the refreshed grant atomically before replacing the
   active state; if validation fails, the previous active grant MUST remain
   intact (unless already expired).
2. Upon success, the proxy swaps the in-memory secret bytes and `expires_at`
   atomically and SHOULD preserve active keep-alive connections and HTTP/2
   streams so running workloads experience zero interruption.
3. Because the guest-visible placeholder string is unchanged, no guest process
   needs to restart or re-read environment variables.

### 7.3 Expiration, Revocation, and Connection Retirement

1. **Per-request cutoff:** `now < expires_at` MUST be checked on every
   individual HTTP request, including subsequent requests sent on an already
   open HTTP/1.1 keep-alive connection or HTTP/2 stream. Relying solely on
   connection-open checks or asynchronous timers is non-conformant.
2. **Synchronous revocation:** Before acknowledging a revocation or grant
   removal to the Sandbox Runtime, the proxy MUST:
   - Remove the grant from `active_grants` and transition its placeholder(s) to
     `Tombstoned` in `known_placeholders` (so subsequent replay attempts return
     `403 scb_grant_revoked`);
   - Drop or zeroize the secret byte buffers in memory;
   - Close or mark for immediate teardown any idle upstream pools or active
     keep-alive connections tagged with that `grant_id`.
3. **Tombstone retention:** Proxies MUST retain tombstoned placeholders in
   `known_placeholders` for the lifetime of the sandbox (or at minimum 15
   minutes after expiry/revocation in long-lived sandboxes) to ensure stale
   placeholders continue failing closed with `403`.

### 7.4 VM Snapshots, Pause/Resume, and Fork Semantics

Sandboxes that support process-level pause/resume or cloning (such as VM memory
snapshots or container checkpoint/restore) interact cleanly with SCB:

1. **Zero secrets in snapshots:** Because resolved secrets exist only in proxy
   memory outside the sandbox, saving a sandbox disk or RAM snapshot never
   captures real credentials.
2. **Fail-closed restore and fork:** A newly restored or forked sandbox MUST
   start with an empty `active_grants` set in its egress proxy. Any pre-pause
   guest process that immediately retries an API call with its in-RAM
   placeholder MUST fail closed (`403` or upstream auth failure) until the host
   explicitly grants new authority.
3. **Seamless authorized resume:** When the host _does_ want a resumed sandbox
   to continue operating without restarting processes, the host submits a fresh
   Grant carrying a fresh `expires_at` and explicitly passing the sandbox's
   original `placeholder` value (which is non-sensitive and MAY be recorded in
   snapshot metadata). Live guest processes immediately resume authenticated
   requests on their next call, while forked clones that are not re-granted
   remain isolated with zero access.

---

## 8. Error Model and Diagnostics

### 8.1 Stable Error Codes

Admission errors (returned to the Sandbox Runtime) and HTTP rejection codes
(returned to the Sandbox) SHOULD use the following stable identifiers:

| Code                       | Surface             | HTTP Status   | Meaning                                                                            |
| -------------------------- | ------------------- | ------------- | ---------------------------------------------------------------------------------- |
| `scb_invalid_grant`        | Admission           | —             | Schema, syntax, or binding validation failed.                                      |
| `scb_unsupported`          | Admission           | —             | Grant requires a capability not advertised by the proxy.                           |
| `scb_grant_conflict`       | Admission / Request | `403` / `500` | Duplicate placeholder across grants, env collision, or ambiguous `inject` overlap. |
| `scb_authority_mismatch`   | Request             | `421` / `403` | TLS SNI did not match HTTP `Host` / `:authority`.                                  |
| `scb_malformed_path`       | Request             | `400`         | NUL, backslash, malformed `%XX`, or `%2F` in rule-evaluated path.                  |
| `scb_duplicate_slot`       | Request             | `400` / `403` | Duplicate inspected auth header or declared query parameter.                       |
| `scb_plaintext_refused`    | Request             | `403`         | Known placeholder presented over plaintext HTTP.                                   |
| `scb_grant_expired`        | Request             | `403`         | Known placeholder's grant passed `expires_at`.                                     |
| `scb_grant_revoked`        | Request             | `403`         | Known placeholder's grant was revoked.                                             |
| `scb_placeholder_misbound` | Request             | `403`         | Known placeholder presented on unbound host/port or wrong placement slot.          |
| `scb_endpoint_denied`      | Request             | `403`         | Request method or canonical path denied by `endpoints[].rules`.                    |

### 8.2 Secret-Safe Diagnostics and Redaction

1. Proxy logs, structured audit events, OpenTelemetry spans, metrics, and
   diagnostic APIs MUST NOT record raw secret values, resolved `Authorization`
   headers, resolved custom credential headers, resolved query parameter
   values, or resolved `path_template` segments.
2. HTTP error bodies returned to the sandbox MUST NOT reveal which _other_
   hosts, profiles, or grants exist on the proxy—only the generic error code
   and a non-sensitive message.
3. Diagnostic APIs exposed to the Sandbox Runtime MAY report `grant_id`,
   `profile.id`, `mode`, `expires_at`, advertised `capabilities`, endpoint host
   patterns, and counts of substitutions or rejections.

---

## 9. Security and Privacy Considerations

### 9.1 Confused-Deputy Prevention on Multi-Tenant APIs

Binding a credential solely to a shared hostname such as `api.github.com`
protects against cross-provider replay (preventing a GitHub token from leaking
to an attacker's domain or to `api.openai.com`), but does not by itself restrict
which repositories or organizations on `api.github.com` the upstream token can
access. Deployments SHOULD pair SCB path rules (such as `/repos/my-org/**`
under `scb.l7_rules`) with finely scoped upstream tokens (such as GitHub App
installation tokens limited to specific repositories).

### 9.2 Credential-Minting and Header-Echo Endpoints

Even when raw secrets never enter the sandbox, a sufficiently privileged token
can sometimes invoke an upstream endpoint that mints a _new_ readable secret
(for example, creating a personal access token, service-account key, or SAS
URL) or echoes request headers back in the response body. Profile authors
SHOULD inspect the target API's surface and attach explicit `action: "deny"`
rules (`scb.l7_rules`) for token-issuance, key-creation, and reflection paths.

### 9.3 Parser Differentials Between Proxy and Upstream

Any disagreement between how the proxy parses an HTTP request and how the
upstream server parses it can allow policy bypasses. SCB mitigates the highest-
impact classes directly:

- **Domain fronting:** Blocked by mandatory TLS SNI vs. `Host`/`:authority`
  reconciliation (§6.2).
- **Header smuggling:** Blocked by rejecting duplicate occurrences of any
  inspected authentication header or declared query parameter (§6.5.1), and by
  forbidding hop-by-hop/framing headers in `header` placements (§4.3.3).
- **Path confusion:** Blocked by rejecting NUL, backslashes, malformed escapes,
  and `%2F`, decoding unreserved percent-escapes including `%2E`, and applying
  RFC 3986 `remove_dot_segments` before glob evaluation (§6.3).

### 9.4 Timing Side-Channels on Placeholder Lookup

Although placeholders are already known to the sandbox, proxies SHOULD use
constant-time byte comparisons (`crypto/subtle.ConstantTimeCompare` or
equivalent) when matching candidate tokens against active placeholders, and
MUST NOT short-circuit comparison against raw secret values anywhere.

### 9.5 Memory Hygiene and Host Trust Boundaries

Proxies SHOULD hold secret values strictly in volatile memory (never paging
them to configuration files, temporary directories, or crash dumps where
preventable) and zeroize or overwrite secret byte slices upon grant expiry or
revocation. Per-sandbox TLS interception CAs used for Stage B MITM MUST be
installed only inside the disposable sandbox's trust store—never into the host
OS trust store—and CA private keys MUST remain strictly outside guest memory
and disk.

### 9.6 Why Default Request-Body Scanning Is Prohibited

Some early agent-sandbox proxies scan arbitrary HTTP request bodies for
placeholder prefixes and reject matching requests with `403` to catch
accidental leakage. Experience in production agent workloads has shown this to
be an anti-pattern: coding agents routinely inspect environment variables,
print shell transcripts, or quote documentation containing a placeholder prefix
inside JSON prompts sent to LLM inference APIs, causing permanent session
deadlocks (`403` on every subsequent turn). Because an SCB proxy never
substitutes secrets inside request bodies by default, a placeholder string in a
body carries zero secret value; prohibiting default body scanning eliminates
false-positive lockouts without weakening confidentiality.

### 9.7 Vendor-Shaped `placeholder_prefix` and Secret Scanners

Allowing profiles to set `placeholder_prefix` (for example `sk_test_scb_` or
`pypi-scb-`) prevents client SDKs with local key-format validators from failing
before sending a request. However, prefixes identical to real vendor token
formats (such as `ghp_` or `AKIA`) can trip automated secret-scanning push
protection if an agent writes a placeholder into a file or commit. Profile
authors SHOULD keep the default `scb_ph_v1_` whenever client tools permit it.

---

## 10. Conformance and Interoperability Harness

To make SCB verifiable across independent proxy implementations (Go, Rust,
TypeScript/Workers, Python), conformance is defined by an executable,
language-agnostic HTTP test suite.

### 10.1 Declarative Test Vector Format

A conformance fixture is a JSON document describing a sandbox proxy setup, a
sequence of timed actions (grant admissions, refreshes, revocations, clock
advances, and HTTPS/HTTP requests sent through the proxy toward a local mock
upstream), and assertions on both the client-observed HTTP status/error code
and the exact upstream-observed request:

```json
{
  "id": "SCB-02",
  "name": "git Basic auth password substitution preserves username",
  "required_capabilities": ["scb.core"],
  "grants": [
    {
      "grant_id": "gr-git",
      "expires_at_offset_sec": 300,
      "mode": "placeholder",
      "profile": {
        "spec_version": "0.1",
        "id": "git-basic",
        "credentials": [
          {
            "id": "token",
            "placements": [{ "kind": "authorization_basic_password" }]
          }
        ],
        "endpoints": [{ "host": "git.example.test", "port": 443 }]
      },
      "bindings": {
        "token": {
          "placeholder": "scb_ph_v1_aaaaaaaaaaaaaaaaaaaaaa",
          "secret": { "kind": "inline", "value": "ghp_real:with:colon" }
        }
      }
    }
  ],
  "steps": [
    {
      "action": "request",
      "scheme": "https",
      "sni": "git.example.test",
      "host": "git.example.test",
      "method": "POST",
      "target": "/org/repo.git/git-upload-pack",
      "headers": {
        "Authorization": "Basic eC1hY2Nlc3MtdG9rZW46c2NiX3BoX3YxX2FhYWFhYWFhYWFhYWFhYWFhYWFhYWE="
      },
      "expect": {
        "client_status": 200,
        "upstream_received": true,
        "upstream_headers": {
          "Authorization": "Basic eC1hY2Nlc3MtdG9rZW46Z2hwX3JlYWw6d2l0aDpjb2xvbg=="
        }
      }
    }
  ]
}
```

### 10.2 Normative Test Matrix

A proxy claiming conformance to `scb.core` MUST pass `SCB-01` through `SCB-14`.
A proxy advertising any optional capability MUST pass every vector tagged with
that capability.

| ID       | Capability           | Test Objective                                                                                             | Expected Result                                                                                                                                      |
| -------- | -------------------- | ---------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `SCB-01` | `scb.core`           | `authorization(bearer)` substitution (case-insensitive `bearer`/`Bearer` scheme preservation)              | Upstream receives real secret; scheme casing preserved.                                                                                              |
| `SCB-02` | `scb.core`           | `authorization_basic_password` decode/re-encode preserving username and secrets containing `:`             | Upstream receives `Basic base64(user + ":" + secret)`.                                                                                               |
| `SCB-03` | `scb.core`           | `header` placement with case-insensitive header name and optional `prefix`                                 | Upstream receives `<prefix><secret>`.                                                                                                                |
| `SCB-04` | `scb.core`           | Cross-host confused-deputy probe (placeholder for Host A sent in `Authorization` to inspected Host B)      | Proxy returns `403` (`scb_placeholder_misbound`); Host B receives no request.                                                                        |
| `SCB-05` | `scb.core`           | Wrong placement slot (bearer-only placeholder sent in `X-API-Key` on bound Host A)                         | Proxy returns `403` (`scb_placeholder_misbound`); secret never emitted.                                                                              |
| `SCB-06` | `scb.core`           | Plaintext HTTP refusal (known placeholder sent over `http://` to bound host)                               | Proxy returns `403` (`scb_plaintext_refused`); secret never emitted.                                                                                 |
| `SCB-07` | `scb.core`           | TLS SNI vs. HTTP `Host` mismatch (domain fronting)                                                         | Proxy returns `421` or `403` (`scb_authority_mismatch`); no substitution.                                                                            |
| `SCB-08` | `scb.core`           | TTL expiry mid-connection (HTTP/1.1 keep-alive: request 1 before `expires_at`, request 2 after)            | Request 1 succeeds (`200`); request 2 on same TCP socket fails `403` (`scb_grant_expired`) or closes.                                                |
| `SCB-09` | `scb.core`           | Explicit revocation + tombstone retention                                                                  | Request after `revoke_grant` fails `403` (`scb_grant_revoked`); bound keep-alive retired.                                                            |
| `SCB-10` | `scb.core`           | In-place secret rotation and TTL extension (`grant_id` + same `placeholder`, new secret)                   | Subsequent request with original placeholder forwards new secret without guest env change.                                                           |
| `SCB-11` | `scb.core`           | LLM JSON body quoting placeholder prefix or full placeholder on allowed inference host                     | Request succeeds (`200`) with body forwarded intact; proxy MUST NOT 403 on body content.                                                             |
| `SCB-12` | `scb.core`           | Duplicate inspected auth header smuggling (two `Authorization` headers)                                    | Proxy returns `400` or `403` (`scb_duplicate_slot`); upstream receives no request.                                                                   |
| `SCB-13` | `scb.core`           | Honest unsupported capability & unresolved `ref` rejection at admission                                    | Proxy rejects unsupported placement (`scb_unsupported`) and rejects `secret.kind == "ref"` (`scb_invalid_grant`).                                    |
| `SCB-14` | `scb.core`           | Custom profile `placeholder_prefix` (`sk_test_scb_...`) + multi-grant dispatch on same host                | Each placeholder dispatches strictly to its own grant's secret and endpoints.                                                                        |
| `SCB-15` | `scb.l7_rules`       | Method/path allow, explicit `deny` precedence, and unauthenticated passthrough orthogonality               | Placeholder on denied path returns `403` (`scb_endpoint_denied`); unauthenticated request on same host obeys outer network policy without SCB `403`. |
| `SCB-16` | `scb.l7_rules`       | Path canonicalization (`/v1/ok/../../admin`, `%2e%2e`, `%2f`, backslash)                                   | Traversal normalized and denied (`403`); `%2f`/backslash rejected (`400` `scb_malformed_path`).                                                      |
| `SCB-17` | `scb.inject`         | Unconditional `mode: "inject"` header set + conflict rejection                                             | Matching request receives injected secret without guest placeholder; overlapping ambiguous `inject` grants rejected.                                 |
| `SCB-18` | `scb.basic_username` | `authorization_basic_username` substitution preserving empty or non-empty password                         | Upstream receives `Basic base64(secret + ":" + pass)`.                                                                                               |
| `SCB-19` | `scb.query`          | `query` parameter substitution with RFC 3986 encoding of `&`/`=`/`+` in secret + duplicate param rejection | Single param substituted safely without smuggling; duplicate param rejected `400`/`403`.                                                             |
| `SCB-20` | `scb.path_template`  | `path_template` `{credential}` segment substitution + log redaction check                                  | Upstream receives substituted path; proxy logs contain neither secret nor resolved path.                                                             |
| `SCB-21` | `scb.aws_sigv4`      | AWS SigV4 placeholder `AWS_ACCESS_KEY_ID` verification and full upstream request re-signing                | Upstream verifies valid SigV4 signature computed with real AWS credentials and session token.                                                        |

---

## Appendix A: Complete Profile and Grant Examples

### A.1 Minimal OpenAI Inference Profile (Requires Only `scb.core`)

```json
{
  "spec_version": "0.1",
  "id": "openai",
  "display_name": "OpenAI API",
  "credentials": [
    {
      "id": "api_key",
      "env": ["OPENAI_API_KEY"],
      "placements": [{ "kind": "authorization", "scheme": "bearer" }]
    }
  ],
  "endpoints": [{ "host": "api.openai.com", "port": 443 }]
}
```

### A.2 Stripe Test-Mode Profile (Custom `placeholder_prefix` + `scb.basic_username`)

```json
{
  "spec_version": "0.1",
  "id": "stripe-test-readonly",
  "display_name": "Stripe Test Mode (Read-Only)",
  "credentials": [
    {
      "id": "secret_key",
      "env": ["STRIPE_API_KEY"],
      "placeholder_prefix": "sk_test_scb_",
      "placements": [
        { "kind": "authorization", "scheme": "bearer" },
        { "kind": "authorization_basic_username" }
      ]
    }
  ],
  "endpoints": [
    {
      "host": "api.stripe.com",
      "port": 443,
      "rules": [
        { "action": "allow", "methods": ["GET", "HEAD"], "paths": ["/v1/**"] }
      ]
    }
  ]
}
```

### A.3 Private npm Registry Profile (Runtime `files[]` Template + `scb.core`)

```json
{
  "spec_version": "0.1",
  "id": "npm-private",
  "display_name": "Private npm Registry",
  "credentials": [
    {
      "id": "auth_token",
      "env": ["NPM_TOKEN"],
      "files": [
        {
          "path": "/root/.npmrc",
          "mode": 384,
          "content": "//registry.npmjs.org/:_authToken={{placeholder}}\n"
        }
      ],
      "placements": [{ "kind": "authorization", "scheme": "bearer" }]
    }
  ],
  "endpoints": [{ "host": "registry.npmjs.org", "port": 443 }]
}
```

---

## Appendix B: Conformance Assessment Template for Existing Implementations _(Informative)_

Implementors evaluating an existing egress proxy against SCB v0.1 can record
status across capabilities and known conformance deltas using the matrix below:

| Implementation                                                                   | Target Capabilities                                                                                 | Key Alignment & Gaps to Verify via Harness                                                                                                                                                                                                                                       |
| -------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `local-sandbox` (`local-sandbox-scb` + `local-sandbox-net`, RFC 0010 + RFC 0012) | `scb.core`, `scb.l7_rules`, `scb.inject`, `scb.basic_username`, `scb.query`                         | Builds on RFC 0010 selective Stage B TLS interception, `plaintext_transform_refused`, and lease retirement while isolating SCB grant evaluation, Basic decode/re-encode, explicit `deny` rules, and `SCB-01`–`SCB-19` in pure safe Rust (`crates/local-sandbox-scb`).            |
| OpenShell Supervisor Proxy                                                       | `scb.core`, `scb.l7_rules`, `scb.basic_username`, `scb.query`, `scb.path_template`, `scb.aws_sigv4` | Already implements selective TLS interception, endpoint-bound placeholders, Basic decode/re-encode, query/path/SigV4, and L7 rules; verify `SCB-11` (disable default request-body placeholder guard) and `SCB-15` (orthogonality when used without generated L7 firewall rules). |
| Docker Sandboxes (`sbx`)                                                         | `scb.core`                                                                                          | Already implements host-resolved `op://` refs and header-level placeholder substitution; verify `SCB-02` (Basic password), `SCB-04`–`SCB-12` (cross-host, SNI/`Host`, duplicate headers, TTL keep-alive cutoff).                                                                 |
| Edge / Worker Egress Proxies                                                     | `scb.core`, `scb.inject`                                                                            | Lightweight proxies can target `scb.core` (+ `scb.inject`) directly without implementing `scb.l7_rules`, `scb.query`, or `scb.aws_sigv4`, returning `scb_unsupported` honestly for profiles requiring them.                                                                      |
