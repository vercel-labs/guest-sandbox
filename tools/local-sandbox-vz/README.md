# `local-sandbox-vz`

First-party macOS `Virtualization.framework` runner for `local-sandbox`
(RFC 0011). Each VM runs in its own `local-sandbox-vz` process controlled over
newline-delimited JSON on `stdin`/`stdout` (with diagnostic logs on `stderr`).

## Build

Local builds invoke Apple's `/usr/bin/swiftc` and ad-hoc sign with
`/usr/bin/codesign` using `entitlements.plist`
(`com.apple.security.virtualization`):

```sh
./tools/local-sandbox-vz/build.sh
```

The default output path is
`tools/local-sandbox-vz/dist/local-sandbox-vz-darwin-arm64` (git-ignored). Pass
`--output <path>` to build elsewhere.

## CLI

- `--version-json`: prints build and protocol metadata and exits `0`:

  ```json
  {
    "protocol_version": 1,
    "build": {
      "version": "0.1.0",
      "build_key": "vz-v1-...",
      "source_revision": "..."
    }
  }
  ```

- Default (no flags): reads JSON-lines requests from `stdin` and writes
  JSON-lines responses and unsolicited async events (`guest_stopped`) to
  `stdout`. Closing `stdin` (owner disconnect) or sending `SIGTERM`/`SIGINT`
  stops any running or paused VM, removes any runner-owned vsock Unix socket,
  and exits cleanly.

## Control Protocol (`protocol_version = 1`)

- `capabilities`: dynamically probes host `Virtualization.framework`
  capabilities (`virtualization_supported`, `rosetta_available`,
  `nested_virtualization_supported`, `save_restore_supported`,
  `save_restore_with_rosetta_supported`) using a representative
  `VZVirtualMachineConfiguration` and `validateSaveRestoreSupport()`.
- `start`: boots a direct Linux kernel (`VZLinuxBootLoader`) with virtio-blk,
  virtio-rng, virtio-vsock (bridged from an optional `0600` Unix stream socket
  to guest port `1024`, capped at 256 concurrent streams; refuses to overwrite
  any pre-existing path at `vsock_socket`), optional inherited `SOCK_DGRAM`
  `net_fd` (zero NICs when omitted), optional pipe-backed bounded `console_log`
  serial port (refuses symlinks via `O_NOFOLLOW`, strictly capped at 4 MiB on
  host disk including the truncation notice while continuously draining guest
  output), optional Rosetta (`vz-rosetta` with `.abstractSocket("rosetta")`),
  and optional virtio-fs `shares`.
- `pause_and_save`: fails closed with `error_code: "unsupported"` if any host
  `shares` are attached or `validateSaveRestoreSupport()` is false, and rejects
  destination collisions or existing checkpoint overwrites before pausing;
  otherwise pauses the VM, atomically publishes `state_path` (`0600`),
  optionally creates an owner-read-only APFS `clonefile` disk snapshot (`0400`)
  while paused, and leaves the VM paused.
- `resume`: resumes a paused VM.
- `restore_and_resume`: validates save/restore support, restores from
  `state_path`, resumes, and starts the vsock bridge.
- `stop`: attempts `requestStop()` up to `timeout_ms` (default `5000`), falls
  back to `stop()`, removes the vsock socket, replies `ok: true`, and exits.

### Console Serial Port & Save/Restore Note

Verified empirically on macOS 26.7.3 (arm64): attaching
`VZVirtioConsoleDeviceSerialPortConfiguration` with a pipe-backed write-only
`VZFileHandleSerialPortAttachment(fileHandleForReading: nil, fileHandleForWriting: pipeWriteHandle)`
drained by `BoundedConsoleLog` (capped at 4 MiB on disk) passes both
`validate()` and `validateSaveRestoreSupport()`, and preserves serial logging
across `saveMachineStateTo` and `restoreMachineStateFrom` (including when
restoring to a new `console_log` path). Only pass `console=hvc0` in `cmdline`
when `console_log` is attached (Kata Linux 6.18.62 stalls if `console=hvc0` is
requested with no virtio-console device present).

## Tests

### Protocol and capability tests (no guest artifacts required)

```sh
./tools/local-sandbox-vz/test.sh
```

### Full live macOS VM integration tests

The live test suite speaks the repository's length-prefixed JSON
`local-sandbox-protocol` against `local-sandbox-guest-agent` (PID 1 initramfs),
a direct-boot arm64 Linux kernel (such as the Kata Containers `vmlinux-arm64`
repackaged by `.github/workflows/kernel-ghcr.yml`), and a plain ext4 rootfs
disk. Checkpoint tests (`pause_and_save`, `resume`, `restore_and_resume`,
concurrent 2-VM restore) automatically gate on runtime `save_restore_supported`
so the suite remains runnable on macOS 14/15 as well as macOS 26.

1. Build a static arm64 Linux `local-sandbox-guest-agent` binary and package
   `initrd-arm64.cpio.gz` with `scripts/build-initrd.sh`:

   ```sh
   cargo build --release \
     --target aarch64-unknown-linux-musl \
     -p local-sandbox-guest-agent
   ./scripts/build-initrd.sh \
     --agent target/aarch64-unknown-linux-musl/release/local-sandbox-guest-agent \
     --output /tmp/initrd-arm64.cpio.gz
   ```

   (Pass `--mke2fs /path/to/static-mke2fs` to include `mke2fs` for air-gapped
   `local_sandbox.mode=unpack` ext4 materialization, as done in
   `.github/workflows/kernel-ghcr.yml`.)

2. Obtain the uncompressed arm64 Linux kernel `Image` (e.g. pull from
   `ghcr.io/vercel-labs/local-sandbox/kernel` or extract from Kata Containers'
   release tarball pinned in `.github/workflows/kernel-ghcr.yml`) and a plain
   ext4 root filesystem disk (containing `/bin/sh` and `ping`, such as an
   unpacked Alpine minirootfs ext4 image).

3. Run the live test suite:

   ```sh
   VZ_TEST_KERNEL=/path/to/vmlinux-arm64 \
   VZ_TEST_INITRD=/tmp/initrd-arm64.cpio.gz \
   VZ_TEST_DISK=/path/to/rootfs.ext4 \
     ./tools/local-sandbox-vz/test.sh
   ```
