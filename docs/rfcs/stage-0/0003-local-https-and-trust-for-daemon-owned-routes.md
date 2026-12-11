# RFC 0003: Local HTTPS and Trust for Daemon-Owned Routes

Status: draft
Date: 2026-05-29

## Summary

`guest-sandbox` should make browser-facing local routes available over real
HTTPS, without hiding the trust decision inside daemon startup.

The daemon can safely own certificate generation. It can create a per-user local
development CA, mint per-route certificates on demand, and serve them through a
`rustls` listener without asking the developer anything. Those are local file
and process operations. If something goes wrong, the user can delete the
`guest-sandbox` state directory and start over.

Installing that CA into the operating system trust store is different. That
changes the developer's machine. It should be a named action with visible
output, not a side effect of starting the daemon or visiting a route.

The design proposed here separates three concerns: automatic generation and
serving, explicit trust installation, and read-only trust detection. That gives
browser clients production-shaped secure-context behavior for local routes while
preserving self-contained infrastructure: no `mkcert`, no `openssl`, and no
hidden trust-store mutation.

## Motivation

Active HTTP sandbox routes can be proxied through the daemon alongside WebSocket
upgrade support. That is enough for host-side clients and plain-HTTP browser
flows, but it is not the end of the local route story.

Many browser flows expect the local environment to behave like production:
preview iframes, WebSocket-backed logs, callback handoffs, and any code path
that depends on secure-context APIs. Plain `http://127.0.0.1:...` routes are
useful for host-side testing, but they are not a faithful runtime boundary for
browser flows that require `https://` and `wss://` endpoints the browser will
actually accept.

The difficult part is not creating a TLS socket. Rust has mature libraries for
that. The difficult part is trust. A route with a browser-rejected self-signed
certificate is not meaningfully HTTPS for local development; it just moves the
failure from mixed content to interstitials and fetch errors.

The common shortcuts are also the ones this project should avoid. Depending on
`mkcert` turns HTTPS into an external tool prerequisite. Depending on `openssl`
leaves local certificate authoring as a manual userland ritual. Silently
installing a CA when the daemon starts would make the first run feel smooth, but
it would mutate a developer's machine in a way that is security-sensitive and
hard to notice.

So the design question is not "how do we make TLS work?" It is "which parts of
local HTTPS can be automatic without surprising the developer, and which parts
must be an explicit act?"

## Principle

The boundary is whether an operation changes the machine's trust decisions.

Generating a local CA does not. Minting a leaf certificate for `foo.localhost`
does not. Serving that certificate from a daemon-owned listener does not. Those
operations are safe to make automatic because they stay confined to
`guest-sandbox` state and processes.

Installing the CA into the system trust store does change the machine's trust
decisions. It should therefore be a command the developer runs intentionally.
The daemon may report that trust has not been installed, print the exact command
to run, and check whether the CA is already trusted. It should not perform trust
installation as an incidental side effect of starting services.

This keeps the runtime ergonomic without making the trust boundary invisible.

## Proposed model

The daemon owns a per-user local development CA. On first HTTPS use, it ensures
the CA files exist in the `guest-sandbox` state directory, for example under
`~/Library/Application Support/guest-sandbox/daemon/tls/` on macOS. The expected
files are a PEM-encoded CA certificate and a PEM-encoded private key. If both
are missing, the daemon generates them with `rcgen`. If exactly one exists, the
daemon refuses to serve HTTPS and reports partial certificate state.
Regenerating a mismatched CA/key pair silently would make existing trusted state
ambiguous.

That CA is not automatically trusted. At this point it is only a local signing
authority that `guest-sandbox` uses for certificates it serves. The CA private
key is written with owner-only permissions (`0600`) and treated like other local
runtime secrets.

For serving HTTPS, the daemon uses a `rustls` server configuration with an
SNI-driven certificate resolver. The resolver receives the requested server name
from `ClientHello`. If it has already minted a certificate for that name, it
returns the cached `CertifiedKey`. If not, it creates a new leaf certificate
whose Subject Alternative Name matches the requested name, signs it with the
local CA, includes the CA certificate in the served chain, caches the result,
and returns it.

This matters because the local route namespace is open-ended. Consumers may need
separate browser-visible names for sandboxes, routes, or WebSocket endpoints.
Pre-generating leaves for every possible name is the wrong model. SNI tells the
daemon what name the browser is trying to reach, and the daemon can mint that
leaf on demand.

Trust installation is a separate command: ensure the CA exists, install the CA
into the platform trust store, print what happened, and tell the developer that
browsers may need a restart. On macOS, the native `security add-trusted-cert`
CLI handles authorization dialogs and session context reliably. On Linux, the
equivalent path is distro-specific (`update-ca-trust` on Fedora/RHEL,
`update-ca-certificates` on Debian/Ubuntu).

The daemon also needs read-only trust detection so callers can inspect trust
status rather than guessing from browser failures. On macOS,
`security verify-cert -c <rootCA.pem>` checks whether the CA is trusted without
root privileges.

## Integration with sandbox routes

HTTPS should not create a second routing model; it should place a TLS listener
in front of the same daemon route proxy behavior. Active HTTP routes can then
expose `https://` and `wss://` URLs pointing at the TLS listener while retaining
`http://` and `ws://` endpoints for host-side callers that do not require a
secure context.

Capabilities or status endpoints should distinguish three states:

- HTTPS is not configured because CA files are missing or partially configured.
- HTTPS is serving with a generated CA, but the CA is not trusted by the OS.
- HTTPS is serving and the local CA is trusted.

A client that requires a trusted secure context can then surface a clear local
setup message instead of failing obliquely in the browser.

## What this does not decide yet

This RFC does not require the first implementation slice to install OS trust. A
clean first slice covers the automatic half: generate the CA, mint leaves
through SNI, serve routes over a TLS listener, and report trust state as
untrusted. That can be tested without mutating the developer's trust store.

The trust command should be explicit, idempotent, and reversible. If a
privileged helper path is needed, it should be designed as part of that command
rather than hidden inside daemon startup.

Finally, this RFC does not settle Linux trust-store automation; `guest-sandbox`
can implement macOS first and document Linux as manual/explicit until the
operator CLI is ready.

## Alternatives considered

- **Stay on plain HTTP**: Lowest effort and sufficient for host-side tests, but
  cannot satisfy browser flows that require secure contexts.
- **Depend on `mkcert`**: Pragmatic in some projects, but turns HTTPS into an
  external prerequisite when the daemon can generate and serve its own
  certificates directly.
- **Per-leaf self-signed certificates**: Avoids a root CA, but does not scale to
  an open-ended per-sandbox route namespace because every hostname becomes a new
  trust prompt.
- **Auto-install the CA on daemon start**: Smoothest first run, but crosses the
  wrong boundary by silently mutating OS trust settings.

## Prior art

This separation follows the pattern proven by `locald`: create a local Root CA
with `rcgen`, implement `rustls::server::ResolvesServerCert` to mint and cache
SNI leaf certificates, check trust read-only with `security verify-cert`, and
keep trust-store installation behind an explicit admin command.
