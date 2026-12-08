# local-sandbox

`local-sandbox` is a local virtual machine substrate implementing a
Vercel Sandbox-compatible (`/v3/sandboxes` and `/v2/sandboxes`) HTTP API. It
runs isolated Linux sandboxes on a developer machine with commands, file I/O,
port routes, snapshots, and a host-side authenticating egress proxy so real API
credentials never live inside guest VMs.

## Architecture

- **Sandbox-compatible HTTP API (`/v3/sandboxes`, `/v2/sandboxes`)**: Compatible
  with `@vercel/sandbox` 5.x and the included `@vercel-labs/local-sandbox-client`
  TypeScript client, plus `/health` and `/capabilities`.
- **Stage B authenticating egress proxy**: Guest VMs run behind an in-process
  pure-Rust `smoltcp` userspace network stack (`local-sandbox-net`) embedding
  the Sandbox Credential Binding proxy (`local-sandbox-scb`). Guests hold
  sentinel placeholder tokens; the host proxy enforces allow-lists and subnets,
  terminates TLS using a guest-trusted local CA only for matched hosts with
  transform/match/forwarding or grant rules, injects real headers on the wire
  under bounded leases, and brokers explicit sandbox-to-sandbox HTTP services.
- **Native macOS `Virtualization.framework` backend**: Apple Silicon macOS boots
  a pinned Linux kernel directly (`VZLinuxBootLoader`) via the first-party
  `local-sandbox-vz` Swift runner with a minimal initramfs PID 1 guest agent,
  pure OCI ext4 root filesystems, `virtio-vsock` RPCs, and inherited
  `socketpair(AF_UNIX, SOCK_DGRAM)` networking into `local-sandbox-net`.
- **Backend-agnostic runtime abstraction**: `local-sandbox-core::runtime`
  separates VM lifecycle, disk management, networking, command execution, and
  routing behind provider-neutral traits and contracts, ready for future Linux
  (Firecracker) and Windows (Hyper-V) backends.

## Workspace Layout

### Rust Crates

- `crates/local-sandbox-core`: Provider-neutral sandbox contract types,
  network policy validation, backend-agnostic VM runtime
  (`local-sandbox-core::runtime`), and an in-memory test provider.
- `crates/local-sandbox-scb`: Pure-Rust Sandbox Credential Binding (SCB v0.1)
  grant validator, Stage B HTTP/TLS credential proxy, and conformance suite.
- `crates/local-sandbox-net`: Pure-Rust in-process `smoltcp` userspace network
  stack implementing `NetworkManager` / `NetworkSession` over socketpair fds and
  embedding `local-sandbox-scb`.
- `crates/local-sandbox-oci`: Native Rust OCI Distribution v2 client and pinned
  GHCR runtime artifact installer (`runtime-lock.json`).
- `crates/local-sandbox-protocol`: Shared host/guest wire protocol over vsock.
- `crates/local-sandbox-guest-agent`: Static Linux PID 1 guest agent and
  initramfs OCI-to-ext4 unpacker running inside sandbox microVMs for command
  execution, file I/O, health probes, clock sync, and guest CA trust
  bootstrapping.
- `crates/local-sandbox-vz`: Apple Silicon macOS `Virtualization.framework`
  hypervisor adapter (supervising `tools/local-sandbox-vz` over JSON-lines and
  providing the air-gapped microVM OCI-to-ext4 unpacker), delegating lifecycle,
  persistence, guest-agent RPC, and port proxying to
  `local-sandbox-core::runtime` and networking to `local-sandbox-net`.
- `crates/local-sandbox-daemon`: Unified HTTP daemon exposing `/health`,
  `/capabilities`, `/v3/sandboxes`, and `/v2/sandboxes` (including sessions,
  commands, logs, filesystem read/write/mkdir, snapshots, network policy,
  credential-binding grants, and services).
- `crates/local-sandbox-cli`: Command-line tooling for querying host VZ
  capabilities, unpacking OCI tar layers into pure ext4 images, validating ext4
  images, managing standalone runtime disk bundles, and managing daemon grants.

### Virtualization Runner & Client

- `tools/local-sandbox-vz`: First-party Swift `Virtualization.framework` runner
  exposing direct kernel boot, vsock bridging, inherited socketpair networking,
  Rosetta, directory shares, and VM state save/restore over JSON-lines.
- `packages/local-sandbox-client`: Zero-dependency TypeScript client
  (`@vercel-labs/local-sandbox-client`) targeting `/health`, `/capabilities`,
  `/v2/sandboxes`, and `/v1/local/sandboxes/{id}/grants`.

## Quickstart

### Run the daemon (in-memory provider)

```sh
mkdir -p -m 700 ~/.local/state/local-sandbox
cargo run -p local-sandbox-daemon -- \
  --instance-dir ~/.local/state/local-sandbox/in-memory \
  --in-memory
```

The daemon prints a `local-sandbox-daemon-ready` JSON event with its loopback
endpoint URL.

### Run the daemon on Apple Silicon macOS (`local-sandbox-vz`)

On first run, `local-sandbox-daemon` and `local-sandbox` automatically pull and
verify the pinned GHCR runtime artifacts (`local-sandbox-vz`, `vmlinux-arm64`,
`initrd-arm64.cpio.gz`, and the default `node24` pure-ext4 image) into
`~/.cache/local-sandbox/`:

```sh
mkdir -p -m 700 ~/.local/state/local-sandbox
cargo run -p local-sandbox-daemon -- \
  --instance-dir ~/.local/state/local-sandbox/vz
```

You can also pre-populate or inspect the runtime cache and arbitrary OCI images:

```sh
cargo run -p local-sandbox-cli -- runtime pull
cargo run -p local-sandbox-cli -- runtime status
cargo run -p local-sandbox-cli -- capabilities
cargo run -p local-sandbox-cli -- image pull alpine:3.21
cargo run -p local-sandbox-cli -- image ls
cargo run -p local-sandbox-cli -- image rm alpine:3.21
```

Pass `--offline` (or `LOCAL_SANDBOX_OFFLINE=1`) to run strictly from pre-cached
or explicitly provided files without network pulls. Sandboxes created with an
OCI `image` (for example `alpine:3.21`, `node:24-slim`, or `caddy:2-alpine`)
pull, unpack into a 30 GiB sparse ext4 disk under
`~/.cache/local-sandbox/images/oci/`, inherit OCI `WORKDIR`/`USER`/`ENV`, and
support `x86_64` / `amd64` execution via Apple Rosetta when available.

### Package a runtime disk bundle from a pure ext4 image

```sh
cargo run -p local-sandbox-cli -- runtime-image build \
  --from-ext4 ~/.cache/local-sandbox/images/default.ext4 \
  --dockerfile /path/to/Dockerfile \
  --output /path/to/bundle
```

### Use the TypeScript client

```ts
import { LocalSandboxClient } from "@vercel-labs/local-sandbox-client";

const client = new LocalSandboxClient({
  endpoint: process.env.LOCAL_SANDBOX_ENDPOINT,
  token: process.env.LOCAL_SANDBOX_TOKEN,
});

const sandbox = await client.create({
  runtime: "node24",
  networkPolicy: "deny-all",
});

const cmd = await sandbox.runCommand({
  cmd: "node",
  args: ["--version"],
  logs: true,
});
console.log(await cmd.stdout());
await sandbox.stop();
```

## Development

```sh
pnpm format:check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
pnpm typecheck
pnpm test
```

## Design Documents

See [docs/rfcs/README.md](docs/rfcs/README.md) for active architecture RFCs.

## License

MIT — see [LICENSE](LICENSE).
