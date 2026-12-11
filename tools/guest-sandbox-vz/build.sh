#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SWIFTC="/usr/bin/swiftc"
CODESIGN="/usr/bin/codesign"

DEFAULT_VERSION="0.1.0"
DEFAULT_TARGET="arm64-apple-macos14.0"

OUTPUT="${OUTPUT:-$SCRIPT_DIR/dist/guest-sandbox-vz-darwin-arm64}"
VERSION="${VERSION:-$DEFAULT_VERSION}"
BUILD_KEY="${BUILD_KEY:-}"
SOURCE_REVISION="${SOURCE_REVISION:-}"
TARGET="${TARGET:-$DEFAULT_TARGET}"
DO_SIGN=1
PRINT_BUILD_KEY=0

usage() {
  cat <<'EOF' >&2
Usage: build.sh [options]

Options:
  --output <path>           Output binary path (default: dist/guest-sandbox-vz-darwin-arm64)
  --version <version>       Embedded version string (default: 0.1.0)
  --build-key <key>         Embedded deterministic build key (default: computed from sources)
  --source-revision <sha>   Embedded git commit SHA (default: latest git commit touching tools/guest-sandbox-vz)
  --target <triple>         Swift target triple (default: arm64-apple-macos14.0)
  --no-sign                 Skip ad-hoc codesign (e.g., before Developer ID signing)
  --print-build-key         Print the deterministic build key and exit
  -h, --help                Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --output)
      OUTPUT="$2"
      shift 2
      ;;
    --version)
      VERSION="$2"
      shift 2
      ;;
    --build-key)
      BUILD_KEY="$2"
      shift 2
      ;;
    --source-revision)
      SOURCE_REVISION="$2"
      shift 2
      ;;
    --target)
      TARGET="$2"
      shift 2
      ;;
    --no-sign)
      DO_SIGN=0
      shift
      ;;
    --print-build-key)
      PRINT_BUILD_KEY=1
      shift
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

compute_source_hash() {
  (
    cd "$SCRIPT_DIR"
    if command -v sha256sum >/dev/null 2>&1; then
      {
        find Sources -type f -name '*.swift' -print0
        printf 'build.sh\0entitlements.plist\0'
      } | LC_ALL=C sort -z | xargs -0 sha256sum | sha256sum | awk '{print $1}'
    else
      {
        find Sources -type f -name '*.swift' -print0
        printf 'build.sh\0entitlements.plist\0'
      } | LC_ALL=C sort -z | xargs -0 shasum -a 256 | shasum -a 256 | awk '{print $1}'
    fi
  )
}

if [[ "$PRINT_BUILD_KEY" -eq 1 ]]; then
  source_hash="$(compute_source_hash)"
  printf 'vz-v1-%s\n' "${source_hash:0:20}"
  exit 0
fi

if [[ -z "$BUILD_KEY" ]]; then
  source_hash="$(compute_source_hash)"
  BUILD_KEY="vz-v1-${source_hash:0:20}"
fi

if [[ -z "$SOURCE_REVISION" ]]; then
  if command -v git >/dev/null 2>&1 && git -C "$SCRIPT_DIR" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    SOURCE_REVISION="$(GIT_CONFIG_COUNT=0 git -C "$SCRIPT_DIR" log -1 --format=%H -- . || true)"
  fi
  if [[ -z "$SOURCE_REVISION" ]]; then
    SOURCE_REVISION="unknown"
  fi
fi

if [[ ! -x "$SWIFTC" ]]; then
  echo "error: Apple swiftc not found at $SWIFTC (install Xcode Command Line Tools)" >&2
  exit 1
fi

if [[ "$DO_SIGN" -eq 1 && ! -x "$CODESIGN" ]]; then
  echo "error: codesign not found at $CODESIGN" >&2
  exit 1
fi

swift_escape() {
  local s="$1"
  s="${s//\\/\\\\}"
  s="${s//\"/\\\"}"
  printf '%s' "$s"
}

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/guest-sandbox-vz-build.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

GENERATED_BUILD_INFO="$TMP_DIR/BuildInfo.swift"
cat >"$GENERATED_BUILD_INFO" <<EOF
enum BuildInfo {
    static let protocolVersion = 1
    static let version = "$(swift_escape "$VERSION")"
    static let buildKey = "$(swift_escape "$BUILD_KEY")"
    static let sourceRevision = "$(swift_escape "$SOURCE_REVISION")"
}
EOF

SOURCES=()
while IFS= read -r -d '' file; do
  if [[ "$(basename "$file")" == "BuildInfo.swift" ]]; then
    continue
  fi
  SOURCES+=("$file")
done < <(find "$SCRIPT_DIR/Sources" -type f -name '*.swift' -print0 | LC_ALL=C sort -z)
SOURCES+=("$GENERATED_BUILD_INFO")

mkdir -p "$(dirname "$OUTPUT")"

"$SWIFTC" \
  -O \
  -target "$TARGET" \
  -framework Virtualization \
  -framework Foundation \
  -o "$OUTPUT" \
  "${SOURCES[@]}"

if [[ "$DO_SIGN" -eq 1 ]]; then
  "$CODESIGN" \
    --force \
    --sign - \
    --entitlements "$SCRIPT_DIR/entitlements.plist" \
    "$OUTPUT"
fi

echo "Built $OUTPUT (version=$VERSION build_key=$BUILD_KEY source_revision=$SOURCE_REVISION)" >&2
