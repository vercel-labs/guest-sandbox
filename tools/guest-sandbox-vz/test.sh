#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
BINARY=""
TMP_DIR=""

usage() {
  cat <<'EOF' >&2
Usage: test.sh [--binary <path>]

Builds and ad-hoc signs guest-sandbox-vz into a temporary directory (unless
--binary is provided) and runs the protocol test suite.

Set VZ_TEST_KERNEL, VZ_TEST_INITRD, and VZ_TEST_DISK to also run the full live
Virtualization.framework boot, vsock bridge, save/restore, concurrent clone,
and cleanup integration tests.
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --binary)
      BINARY="$2"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage
      exit 2
      ;;
  esac
done

cleanup() {
  if [[ -n "$TMP_DIR" ]]; then
    rm -rf "$TMP_DIR"
  fi
}
trap cleanup EXIT

if [[ -z "$BINARY" ]]; then
  TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/guest-sandbox-vz-test.XXXXXX")"
  BINARY="$TMP_DIR/guest-sandbox-vz"
  "$SCRIPT_DIR/build.sh" --output "$BINARY"
fi

cargo run --locked --manifest-path "$REPO_ROOT/Cargo.toml" -p guest-sandbox-xtask -- \
  test-vz-runner "$BINARY"
