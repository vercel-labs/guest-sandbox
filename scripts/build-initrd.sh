#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: build-initrd.sh --agent <path> --output <path> [--mke2fs <path>] [--sha256-output <path>]

Build a deterministic gzip-compressed Linux initramfs (SVR4 newc CPIO format)
containing /init (local-sandbox-guest-agent) and an optional static /bin/mke2fs
for air-gapped OCI-to-ext4 unpacker mode.

Options:
  --agent <path>          Path to static Linux local-sandbox-guest-agent ELF binary (required)
  --output <path>         Destination path for initrd.cpio.gz (required)
  --mke2fs <path>         Optional path to static Linux mke2fs ELF binary
  --sha256-output <path>  Optional path to write "<sha256>  <filename>" checksum
  -h, --help              Show this help message
EOF
}

AGENT_PATH=""
OUTPUT_PATH=""
MKE2FS_PATH=""
SHA256_OUTPUT_PATH=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --agent)
      AGENT_PATH="${2:-}"
      shift 2
      ;;
    --output)
      OUTPUT_PATH="${2:-}"
      shift 2
      ;;
    --mke2fs)
      MKE2FS_PATH="${2:-}"
      shift 2
      ;;
    --sha256-output)
      SHA256_OUTPUT_PATH="${2:-}"
      shift 2
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "$AGENT_PATH" || -z "$OUTPUT_PATH" ]]; then
  echo "error: --agent and --output are required" >&2
  usage >&2
  exit 1
fi

if [[ ! -f "$AGENT_PATH" ]]; then
  echo "error: guest agent binary not found: $AGENT_PATH" >&2
  exit 1
fi

if [[ -n "$MKE2FS_PATH" && ! -f "$MKE2FS_PATH" ]]; then
  echo "error: mke2fs binary not found: $MKE2FS_PATH" >&2
  exit 1
fi

command -v python3 >/dev/null 2>&1 || {
  echo "error: python3 is required to build a deterministic newc cpio initrd" >&2
  exit 1
}

python3 - "$AGENT_PATH" "$OUTPUT_PATH" "$MKE2FS_PATH" "$SHA256_OUTPUT_PATH" <<'PY'
import gzip
import hashlib
import os
import stat
import sys
import tempfile

agent_path, output_path, mke2fs_path, sha256_output_path = sys.argv[1:5]


def assert_elf_binary(path: str, label: str) -> bytes:
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 4 or data[:4] != b"\x7fELF":
        raise SystemExit(
            f"error: {label} ({path}) is not a Linux ELF binary "
            f"(magic={data[:4]!r}); cross-compile for Linux first"
        )
    return data


def pad4(length: int) -> bytes:
    rem = length % 4
    return b"\x00" * (4 - rem) if rem else b""


def cpio_newc_entry(
    ino: int,
    mode: int,
    nlink: int,
    name: str,
    data: bytes = b"",
) -> bytes:
    name_bytes = name.encode("utf-8") + b"\x00"
    header = (
        f"070701"
        f"{ino:08x}"
        f"{mode:08x}"
        f"{0:08x}"  # uid
        f"{0:08x}"  # gid
        f"{nlink:08x}"
        f"{0:08x}"  # mtime = 0 for reproducibility
        f"{len(data):08x}"
        f"{0:08x}"  # devmajor
        f"{0:08x}"  # devminor
        f"{0:08x}"  # rdevmajor
        f"{0:08x}"  # rdevminor
        f"{len(name_bytes):08x}"
        f"{0:08x}"  # check
    ).encode("ascii")
    assert len(header) == 110
    head_and_name = header + name_bytes
    head_and_name += pad4(len(head_and_name))
    body = data + pad4(len(data))
    return head_and_name + body


agent_bytes = assert_elf_binary(agent_path, "--agent")
mke2fs_bytes = assert_elf_binary(mke2fs_path, "--mke2fs") if mke2fs_path else None

# Build deterministic, sorted list of initramfs entries: (path, mode, nlink, data)
entries: list[tuple[str, int, int, bytes]] = [
    ("bin", stat.S_IFDIR | 0o755, 2, b""),
    ("dev", stat.S_IFDIR | 0o755, 2, b""),
    ("etc", stat.S_IFDIR | 0o755, 2, b""),
    ("init", stat.S_IFREG | 0o755, 1, agent_bytes),
    ("mnt", stat.S_IFDIR | 0o755, 2, b""),
    ("mnt/layers", stat.S_IFDIR | 0o755, 2, b""),
    ("mnt/rosetta", stat.S_IFDIR | 0o755, 2, b""),
    ("mnt/target", stat.S_IFDIR | 0o755, 2, b""),
    ("newroot", stat.S_IFDIR | 0o755, 2, b""),
    ("proc", stat.S_IFDIR | 0o755, 2, b""),
    ("run", stat.S_IFDIR | 0o755, 2, b""),
    ("sys", stat.S_IFDIR | 0o755, 2, b""),
    ("tmp", stat.S_IFDIR | 0o1777, 2, b""),
]

if mke2fs_bytes is not None:
    entries.append(("bin/mke2fs", stat.S_IFREG | 0o755, 1, mke2fs_bytes))
    entries.append(("bin/mkfs.ext4", stat.S_IFLNK | 0o777, 1, b"mke2fs"))

entries.sort(key=lambda item: item[0])

out_dir = os.path.dirname(os.path.abspath(output_path))
os.makedirs(out_dir, exist_ok=True)

fd, tmp_path = tempfile.mkstemp(prefix=".initrd-", suffix=".cpio.gz", dir=out_dir)
try:
    with os.fdopen(fd, "wb") as raw_out:
        with gzip.GzipFile(filename="", mode="wb", compresslevel=9, fileobj=raw_out, mtime=0) as gz:
            for idx, (path, mode, nlink, data) in enumerate(entries, start=1):
                gz.write(cpio_newc_entry(idx, mode, nlink, path, data))
            gz.write(cpio_newc_entry(0, 0, 1, "TRAILER!!!", b""))
    os.chmod(tmp_path, 0o644)
    os.replace(tmp_path, output_path)
except Exception:
    if os.path.exists(tmp_path):
        os.unlink(tmp_path)
    raise

hasher = hashlib.sha256()
with open(output_path, "rb") as f:
    for chunk in iter(lambda: f.read(65536), b""):
        hasher.update(chunk)
digest = hasher.hexdigest()
size = os.path.getsize(output_path)

if sha256_output_path:
    sha_dir = os.path.dirname(os.path.abspath(sha256_output_path))
    os.makedirs(sha_dir, exist_ok=True)
    with open(sha256_output_path, "w", encoding="utf-8") as f:
        f.write(f"{digest}  {os.path.basename(output_path)}\n")

print(
    f"Built initrd: {output_path} ({size} bytes, sha256={digest}, "
    f"mke2fs={'included' if mke2fs_bytes is not None else 'omitted'})"
)
PY
