#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

exec cargo run --locked --manifest-path "$REPO_ROOT/Cargo.toml" -p local-sandbox-xtask -- \
  collect-runtime-source "$@"
