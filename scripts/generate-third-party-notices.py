#!/usr/bin/env python3
"""Generate deterministic third-party license and NOTICE bundles for Rust artifacts.

Reads the locked Cargo dependency graph via `cargo metadata --locked --format-version 1`
and extracts LICENSE/COPYING/NOTICE files directly from the local Cargo registry cache
(requiring no external CI binaries beyond Python 3 and Cargo).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

SKIP_DIRS = {
    ".git",
    "benches",
    "bench",
    "examples",
    "example",
    "fuzz",
    "target",
    "test",
    "tests",
    "testdata",
}

SKIP_EXTENSIONS = {
    ".c",
    ".cc",
    ".cmake",
    ".cpp",
    ".go",
    ".h",
    ".hpp",
    ".js",
    ".json",
    ".lock",
    ".mjs",
    ".py",
    ".rs",
    ".sh",
    ".swift",
    ".toml",
    ".ts",
    ".yaml",
    ".yml",
}

LICENSE_PREFIXES = ("LICENSE", "LICENCE", "COPYING", "UNLICENSE", "COPYRIGHT")

DEFAULT_UPSTREAM_HEADER = (
    "This binary distribution includes first-party software licensed under the MIT License\n"
    "(Copyright (c) 2026 Vercel, Inc.; see the accompanying LICENSE file) together with\n"
    "the third-party Rust components listed below."
)

TOKEN_MARKERS: dict[str, tuple[str, ...]] = {
    "MIT": ("PERMISSION IS HEREBY GRANTED, FREE OF CHARGE",),
    "MIT-0": ("PERMISSION IS HEREBY GRANTED, FREE OF CHARGE", "MIT NO ATTRIBUTION"),
    "APACHE-2.0": ("APACHE LICENSE",),
    "APACHE-2.0 WITH LLVM-EXCEPTION": ("LLVM EXCEPTION", "APACHE LICENSE"),
    "LLVM-EXCEPTION": ("LLVM EXCEPTION",),
    "BSD-2-CLAUSE": ("REDISTRIBUTION AND USE IN SOURCE AND BINARY FORMS",),
    "BSD-3-CLAUSE": ("REDISTRIBUTION AND USE IN SOURCE AND BINARY FORMS",),
    "ISC": ("PERMISSION TO USE, COPY, MODIFY",),
    "ZLIB": ("ZLIB", "THIS SOFTWARE IS PROVIDED 'AS-IS'"),
    "0BSD": ("ZERO-CLAUSE BSD", "PERMISSION TO USE, COPY, MODIFY, AND/OR DISTRIBUTE"),
    "UNICODE-3.0": ("UNICODE",),
    "UNICODE-DFS-2016": ("UNICODE",),
    "MPL-2.0": ("MOZILLA PUBLIC LICENSE",),
    "CC0-1.0": ("CC0 1.0", "CREATIVE COMMONS"),
    "UNLICENSE": (
        "UNLICENSE",
        "FREE AND UNENCUMBERED SOFTWARE RELEASED INTO THE PUBLIC DOMAIN",
    ),
    "BSL-1.0": ("BOOST SOFTWARE LICENSE",),
    "CDLA-PERMISSIVE-2.0": (
        "COMMUNITY DATA LICENSE AGREEMENT",
        "CDLA-PERMISSIVE-2.0",
    ),
    "NCSA": ("UNIVERSITY OF ILLINOIS/NCSA OPEN SOURCE LICENSE",),
    "OPENSSL": ("OPENSSL LICENSE",),
}


@dataclass(frozen=True)
class CrateTextFile:
    crate_name: str
    crate_version: str
    rel_path: str
    kind: str  # "notice" or "license"
    text: str


def is_notice_filename(name: str) -> bool:
    upper = name.upper()
    if Path(name).suffix.lower() in SKIP_EXTENSIONS:
        return False
    return upper.startswith("NOTICE") or "NOTICES" in upper


def is_license_filename(name: str) -> bool:
    upper = name.upper()
    if Path(name).suffix.lower() in SKIP_EXTENSIONS:
        return False
    return any(upper.startswith(prefix) for prefix in LICENSE_PREFIXES)


def normalize_text(raw: str) -> str:
    text = raw.replace("\r\n", "\n").replace("\r", "\n")
    lines = [line.rstrip() for line in text.split("\n")]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()
    return "\n".join(lines) + "\n"


def read_text_file(path: Path) -> str:
    return normalize_text(path.read_text(encoding="utf-8", errors="replace"))


def collect_crate_files(pkg: dict) -> tuple[list[CrateTextFile], list[CrateTextFile]]:
    manifest_path = Path(pkg["manifest_path"])
    crate_dir = manifest_path.parent
    if not crate_dir.is_dir():
        raise SystemExit(
            f"error: crate directory missing for {pkg['name']} {pkg['version']}: {crate_dir}\n"
            "Run `cargo fetch --locked` or `cargo build --locked` before generating notices."
        )

    spdx = (pkg.get("license") or "").strip()
    spdx_upper = spdx.upper()
    has_gpl_spdx = "GPL" in spdx_upper

    seen_paths: set[str] = set()
    notices: list[CrateTextFile] = []
    licenses: list[CrateTextFile] = []

    def add_file(path: Path, kind: str) -> None:
        rel = path.relative_to(crate_dir).as_posix()
        if rel in seen_paths or not path.is_file():
            return
        text = read_text_file(path)
        if not text.strip():
            return
        # Skip non-elected GPL COPYING files vendored in subdirectories of dual-licensed
        # C libraries (e.g., zstd-sys declares BSD-3-Clause AND BSD-2-Clause, electing
        # BSD-3-Clause for vendored zstd rather than zstd/COPYING GPLv2).
        if (
            kind == "license"
            and "/" in rel
            and path.name.upper().startswith("COPYING")
            and "GNU GENERAL PUBLIC LICENSE" in text.upper()
            and not has_gpl_spdx
        ):
            return
        seen_paths.add(rel)
        entry = CrateTextFile(
            crate_name=pkg["name"],
            crate_version=pkg["version"],
            rel_path=rel,
            kind=kind,
            text=text,
        )
        if kind == "notice":
            notices.append(entry)
        else:
            licenses.append(entry)

    # 1. Explicit license-file declared in Cargo.toml
    explicit_license_file = pkg.get("license_file")
    if explicit_license_file:
        candidate = (crate_dir / explicit_license_file).resolve()
        if candidate.is_file() and candidate.is_relative_to(crate_dir.resolve()):
            add_file(candidate, "license")

    # 2. Top-level NOTICE* and LICENSE*/COPYING*/UNLICENSE* files
    for entry in sorted(crate_dir.iterdir(), key=lambda p: p.name):
        if not entry.is_file():
            continue
        if is_notice_filename(entry.name):
            add_file(entry, "notice")
        elif is_license_filename(entry.name):
            add_file(entry, "license")

    # 3. Subdirectory NOTICE* and LICENSE*/COPYING* files (e.g. ring, aws-lc-sys,
    #    regex-syntax unicode tables, tracing-core spin)
    for root, dirs, files in os.walk(crate_dir):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        root_path = Path(root)
        if root_path == crate_dir:
            continue
        for fname in sorted(files):
            fpath = root_path / fname
            if is_notice_filename(fname):
                add_file(fpath, "notice")
            elif is_license_filename(fname):
                add_file(fpath, "license")

    notices.sort(key=lambda item: item.rel_path)
    licenses.sort(key=lambda item: item.rel_path)
    return notices, licenses


def spdx_tokens(expr: str) -> list[str]:
    cleaned = re.sub(r"[()]", " ", expr)
    tokens: list[str] = []
    for part in re.split(r"(?i)\s+(?:AND|OR)\s+|/", cleaned):
        tok = re.sub(r"\s+", " ", part).strip()
        if not tok:
            continue
        tokens.append(tok)
    return tokens


def load_third_party_crates(
    packages: list[str],
    target: str | None,
    include_dev: bool,
    offline: bool,
    manifest_path: str | Path | None = None,
    no_default_features: bool = False,
    features: str | None = None,
) -> list[dict]:
    cmd = ["cargo", "metadata", "--locked", "--format-version", "1"]
    cwd: Path | None = None
    if manifest_path is not None:
        resolved_manifest = Path(manifest_path).resolve()
        if not resolved_manifest.is_file():
            raise SystemExit(f"error: Cargo manifest not found: {resolved_manifest}")
        cmd.extend(["--manifest-path", str(resolved_manifest)])
        # Run Cargo from the manifest directory so it discovers local `.cargo/config.toml`
        # (such as vendored source replacements for `--offline` builds).
        cwd = resolved_manifest.parent
    if target:
        cmd.extend(["--filter-platform", target])
    if no_default_features:
        cmd.append("--no-default-features")
    if features:
        cmd.extend(["--features", features])
    if offline:
        cmd.append("--offline")

    try:
        raw = subprocess.check_output(
            cmd,
            cwd=cwd,
            text=True,
            encoding="utf-8",
        )
    except subprocess.CalledProcessError as exc:
        raise SystemExit(f"error: `{' '.join(cmd)}` failed with exit code {exc.returncode}")

    meta = json.loads(raw)
    ws_ids = set(meta["workspace_members"])
    pkgs_by_id = {p["id"]: p for p in meta["packages"]}
    resolve_nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}

    ws_by_name = {
        pkgs_by_id[pid]["name"]: pid for pid in ws_ids if pid in pkgs_by_id
    }
    missing_roots = [name for name in packages if name not in ws_by_name]
    if missing_roots:
        raise SystemExit(
            f"error: unknown workspace package(s): {', '.join(missing_roots)} "
            f"(available: {', '.join(sorted(ws_by_name))})"
        )

    visited: set[str] = set()
    stack = [ws_by_name[name] for name in packages]
    while stack:
        cur = stack.pop()
        if cur in visited:
            continue
        visited.add(cur)
        node = resolve_nodes[cur]
        for dep in node.get("deps", []):
            dep_kinds = dep.get("dep_kinds", [])
            kinds = {dk.get("kind") for dk in dep_kinds}
            if include_dev or not kinds or None in kinds or "build" in kinds:
                stack.append(dep["pkg"])

    third_party = [
        pkgs_by_id[pid]
        for pid in visited
        if pid not in ws_ids and pkgs_by_id[pid].get("source") is not None
    ]
    third_party.sort(key=lambda p: (p["name"], p["version"], p["id"]))
    return third_party


def format_notices_document(
    title: str,
    packages: list[str],
    target: str | None,
    crates: list[dict],
    upstream_header: str | None = None,
) -> tuple[str, dict]:
    all_notices: list[CrateTextFile] = []
    license_groups: dict[str, tuple[str, list[str]]] = {}
    license_order: list[str] = []
    missing_license_files: list[dict] = []
    crate_records: list[dict] = []

    for pkg in crates:
        notices, licenses = collect_crate_files(pkg)
        all_notices.extend(notices)

        spdx = (pkg.get("license") or "").strip()
        if not licenses and not spdx:
            raise SystemExit(
                f"error: crate {pkg['name']} {pkg['version']} has neither a license file "
                "nor a declared SPDX license expression in Cargo.toml"
            )

        for lf in licenses:
            digest = hashlib.sha256(lf.text.encode("utf-8")).hexdigest()
            label = f"{lf.crate_name} {lf.crate_version} ({lf.rel_path})"
            if digest not in license_groups:
                license_groups[digest] = (lf.text, [label])
                license_order.append(digest)
            else:
                license_groups[digest][1].append(label)

        if not licenses:
            missing_license_files.append(pkg)

        crate_records.append(
            {
                "name": pkg["name"],
                "version": pkg["version"],
                "license": spdx or None,
                "repository": pkg.get("repository") or pkg.get("homepage") or None,
                "notice_files": [n.rel_path for n in notices],
                "license_files": [lf.rel_path for lf in licenses],
            }
        )

    # Sanity-check that any crate omitting packaged license files uses licenses already
    # represented by verbatim license texts in this bundle.
    bundled_blob = "\n".join(license_groups[h][0].upper() for h in license_order)
    for pkg in missing_license_files:
        spdx = (pkg.get("license") or "").strip()
        tokens = spdx_tokens(spdx)
        covered = any(
            marker in bundled_blob
            for tok in tokens
            for marker in TOKEN_MARKERS.get(tok.upper(), (tok.upper(),))
        )
        if not covered:
            raise SystemExit(
                f"error: crate {pkg['name']} {pkg['version']} ({spdx}) omits a packaged "
                "license file and no matching license text was bundled"
            )

    if upstream_header is None:
        header_lines = DEFAULT_UPSTREAM_HEADER.split("\n")
    else:
        normalized_header = normalize_text(upstream_header).rstrip("\n")
        if not normalized_header.strip():
            raise SystemExit("error: --upstream-header must not be empty")
        header_lines = normalized_header.split("\n")

    sep = "=" * 80
    subsep = "-" * 80
    out: list[str] = []

    out.append(sep)
    out.append(title)
    out.append(sep)
    out.append("")
    out.extend(header_lines)
    out.append("")
    out.append(f"Workspace packages : {', '.join(packages)}")
    out.append(f"Target platform    : {target or 'all-targets'}")
    out.append(f"Third-party crates : {len(crates)}")
    out.append(f"Notice files       : {len(all_notices)}")
    out.append(f"Unique license texts: {len(license_order)}")
    out.append("")

    # Section 1: Component Inventory
    out.append(sep)
    out.append("1. THIRD-PARTY COMPONENT INVENTORY")
    out.append(sep)
    out.append("")
    for pkg in crates:
        spdx = pkg.get("license") or pkg.get("license_file") or "SEE LICENSE TEXT"
        url = pkg.get("repository") or pkg.get("homepage") or f"https://crates.io/crates/{pkg['name']}"
        out.append(f"- {pkg['name']} {pkg['version']} | {spdx} | {url}")
    out.append("")

    # Section 2: Notice Files
    out.append(sep)
    out.append("2. THIRD-PARTY NOTICE FILES")
    out.append(sep)
    out.append("")
    if not all_notices:
        out.append("(No third-party NOTICE files were present in the resolved dependency graph.)")
        out.append("")
    else:
        for notice in all_notices:
            out.append(subsep)
            out.append(f"NOTICE: {notice.crate_name} {notice.crate_version} ({notice.rel_path})")
            out.append(subsep)
            out.append("")
            out.append(notice.text.rstrip("\n"))
            out.append("")

    # Section 3: License Texts
    out.append(sep)
    out.append("3. THIRD-PARTY LICENSE TEXTS")
    out.append(sep)
    out.append("")
    for idx, digest in enumerate(license_order, start=1):
        text, labels = license_groups[digest]
        out.append(subsep)
        out.append(f"LICENSE TEXT {idx} (sha256: {digest[:16]})")
        out.append("Applies to:")
        for label in labels:
            out.append(f"  - {label}")
        out.append(subsep)
        out.append("")
        out.append(text.rstrip("\n"))
        out.append("")

    if missing_license_files:
        out.append(subsep)
        out.append("CRATES WITHOUT PACKAGED LICENSE FILES IN CRATES.IO ARCHIVE")
        out.append(subsep)
        out.append("")
        out.append(
            "The following crates declare their SPDX license expression in Cargo.toml but do"
        )
        out.append(
            "not include a standalone LICENSE file in their published crates.io tarball. The"
        )
        out.append(
            "verbatim text of their declared license(s) is included in Section 3 above."
        )
        out.append("")
        for pkg in missing_license_files:
            authors = ", ".join(pkg.get("authors") or []) or "see crate metadata"
            url = pkg.get("repository") or pkg.get("homepage") or f"https://crates.io/crates/{pkg['name']}"
            out.append(
                f"- {pkg['name']} {pkg['version']} | {pkg.get('license')} | authors: {authors} | {url}"
            )
        out.append("")

    document = "\n".join(out).rstrip("\n") + "\n"
    manifest = {
        "schema_version": 1,
        "title": title,
        "packages": packages,
        "target": target,
        "third_party_crate_count": len(crates),
        "notice_file_count": len(all_notices),
        "unique_license_text_count": len(license_order),
        "crates": crate_records,
    }
    return document, manifest


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate THIRD_PARTY_NOTICES.txt from locked Cargo metadata and cached crate sources."
    )
    parser.add_argument(
        "--packages",
        default=None,
        help="Comma-separated list of workspace package names (e.g. local-sandbox-daemon,local-sandbox-cli)",
    )
    parser.add_argument(
        "--package",
        action="append",
        default=[],
        help="Workspace package name (may be repeated; alternative to --packages)",
    )
    parser.add_argument(
        "--manifest-path",
        default=None,
        help="Optional path to Cargo.toml passed to `cargo metadata --manifest-path`",
    )
    parser.add_argument(
        "--target",
        default=None,
        help="Optional target triple passed to `cargo metadata --filter-platform`",
    )
    parser.add_argument(
        "--output",
        required=True,
        help="Destination path for the generated notices text file",
    )
    parser.add_argument(
        "--manifest-json",
        default=None,
        help="Optional destination path for structured JSON inventory",
    )
    parser.add_argument(
        "--title",
        default="THIRD-PARTY SOFTWARE NOTICES AND LICENSES",
        help="Document header title",
    )
    parser.add_argument(
        "--upstream-header",
        default=None,
        help="Optional header text replacing the default first-party copyright attribution",
    )
    parser.add_argument(
        "--include-dev",
        action="store_true",
        help="Include dev-dependencies (disabled by default)",
    )
    parser.add_argument(
        "--no-default-features",
        action="store_true",
        help="Pass --no-default-features to cargo metadata",
    )
    parser.add_argument(
        "--features",
        default=None,
        help="Optional feature list passed to `cargo metadata --features`",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Pass --offline to cargo metadata",
    )
    return parser.parse_args(argv)


def main(argv: list[str]) -> int:
    args = parse_args(argv)
    raw_packages: list[str] = []
    if args.packages:
        raw_packages.extend(p.strip() for p in args.packages.split(",") if p.strip())
    for item in args.package:
        raw_packages.extend(p.strip() for p in item.split(",") if p.strip())
    packages = list(dict.fromkeys(raw_packages))
    if not packages:
        raise SystemExit(
            "error: must specify at least one workspace package via --packages or --package"
        )

    crates = load_third_party_crates(
        packages=packages,
        target=args.target,
        include_dev=args.include_dev,
        offline=args.offline,
        manifest_path=args.manifest_path,
        no_default_features=args.no_default_features,
        features=args.features,
    )
    document, manifest = format_notices_document(
        title=args.title,
        packages=packages,
        target=args.target,
        crates=crates,
        upstream_header=args.upstream_header,
    )

    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(document)

    if args.manifest_json:
        manifest_path = Path(args.manifest_json)
        manifest_path.parent.mkdir(parents=True, exist_ok=True)
        with manifest_path.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(json.dumps(manifest, indent=2, sort_keys=False) + "\n")

    sha256 = hashlib.sha256(document.encode("utf-8")).hexdigest()
    print(
        f"Generated {out_path} ({len(document.encode('utf-8'))} bytes, "
        f"crates={manifest['third_party_crate_count']}, "
        f"notices={manifest['notice_file_count']}, "
        f"unique_licenses={manifest['unique_license_text_count']}, "
        f"sha256={sha256})",
        file=sys.stderr,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
