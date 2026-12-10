#!/usr/bin/env python3
"""Unit tests for scripts/generate-third-party-notices.py."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPT_PATH = Path(__file__).resolve().parent / "generate-third-party-notices.py"


def load_module():
    spec = importlib.util.spec_from_file_location("generate_third_party_notices", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    import sys

    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


MOD = load_module()


class SpdxTokenTests(unittest.TestCase):
    def test_splits_or_and_slash_while_preserving_with_exception(self) -> None:
        self.assertEqual(MOD.spdx_tokens("MIT OR Apache-2.0"), ["MIT", "Apache-2.0"])
        self.assertEqual(MOD.spdx_tokens("MIT/Apache-2.0"), ["MIT", "Apache-2.0"])
        self.assertEqual(
            MOD.spdx_tokens("(MIT OR Apache-2.0) AND Unicode-3.0"),
            ["MIT", "Apache-2.0", "Unicode-3.0"],
        )
        self.assertEqual(
            MOD.spdx_tokens("Apache-2.0 WITH LLVM-exception"),
            ["Apache-2.0 WITH LLVM-exception"],
        )
        self.assertEqual(
            MOD.spdx_tokens("MIT OR Apache-2.0 WITH LLVM-exception"),
            ["MIT", "Apache-2.0 WITH LLVM-exception"],
        )

    def test_broadened_token_markers_cover_common_rust_licenses(self) -> None:
        cases = [
            ("MPL-2.0", "Mozilla Public License Version 2.0"),
            ("CC0-1.0", "CC0 1.0 Universal Creative Commons Legal Code"),
            (
                "Unlicense",
                "This is free and unencumbered software released into the public domain.",
            ),
            ("BSL-1.0", "Boost Software License - Version 1.0"),
            (
                "CDLA-Permissive-2.0",
                "Community Data License Agreement - Permissive - Version 2.0",
            ),
            (
                "Apache-2.0 WITH LLVM-exception",
                "Apache License Version 2.0 with LLVM Exception",
            ),
        ]
        for spdx, license_text in cases:
            with self.subTest(spdx=spdx):
                with tempfile.TemporaryDirectory() as tmpdir:
                    root = Path(tmpdir)
                    crate_a = root / "crate-a"
                    crate_b = root / "crate-b"
                    crate_a.mkdir()
                    crate_b.mkdir()
                    (crate_a / "Cargo.toml").write_text("[package]\nname='a'\n", encoding="utf-8")
                    (crate_a / "LICENSE").write_text(license_text + "\n", encoding="utf-8")
                    (crate_b / "Cargo.toml").write_text("[package]\nname='b'\n", encoding="utf-8")

                    crates = [
                        {
                            "id": "a 1.0.0",
                            "name": "a",
                            "version": "1.0.0",
                            "license": spdx,
                            "manifest_path": str(crate_a / "Cargo.toml"),
                        },
                        {
                            "id": "b 1.0.0",
                            "name": "b",
                            "version": "1.0.0",
                            "license": spdx,
                            "manifest_path": str(crate_b / "Cargo.toml"),
                        },
                    ]
                    doc, manifest = MOD.format_notices_document(
                        title="TEST NOTICES",
                        packages=["root"],
                        target="x86_64-pc-windows-msvc",
                        crates=crates,
                    )
                    self.assertIn("CRATES WITHOUT PACKAGED LICENSE FILES", doc)
                    self.assertEqual(manifest["third_party_crate_count"], 2)


class HeaderAndCliTests(unittest.TestCase):
    def test_default_header_preserves_vercel_attribution(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            crate_dir = Path(tmpdir) / "dep"
            crate_dir.mkdir()
            (crate_dir / "Cargo.toml").write_text("[package]\nname='dep'\n", encoding="utf-8")
            (crate_dir / "LICENSE").write_text(
                "Permission is hereby granted, free of charge.\n", encoding="utf-8"
            )
            doc, _ = MOD.format_notices_document(
                title="DEFAULT TITLE",
                packages=["local-sandbox-daemon"],
                target=None,
                crates=[
                    {
                        "id": "dep 0.1.0",
                        "name": "dep",
                        "version": "0.1.0",
                        "license": "MIT",
                        "manifest_path": str(crate_dir / "Cargo.toml"),
                    }
                ],
            )
            self.assertIn("Copyright (c) 2026 Vercel, Inc.", doc)

    def test_custom_upstream_header_replaces_default(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            crate_dir = Path(tmpdir) / "dep"
            crate_dir.mkdir()
            (crate_dir / "Cargo.toml").write_text("[package]\nname='dep'\n", encoding="utf-8")
            (crate_dir / "LICENSE").write_text(
                "Permission is hereby granted, free of charge.\n", encoding="utf-8"
            )
            doc, _ = MOD.format_notices_document(
                title="OPENVMM NOTICES",
                packages=["openvmm"],
                target="x86_64-pc-windows-msvc",
                crates=[
                    {
                        "id": "dep 0.1.0",
                        "name": "dep",
                        "version": "0.1.0",
                        "license": "MIT",
                        "manifest_path": str(crate_dir / "Cargo.toml"),
                    }
                ],
                upstream_header="Includes OpenVMM (Copyright (c) Microsoft Corporation).",
            )
            self.assertIn("Copyright (c) Microsoft Corporation", doc)
            self.assertNotIn("Copyright (c) 2026 Vercel, Inc.", doc)

    def test_manifest_path_runs_cargo_metadata_in_manifest_directory_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            ws = Path(tmpdir) / "openvmm"
            ws.mkdir()
            manifest = ws / "Cargo.toml"
            manifest.write_text("[workspace]\n", encoding="utf-8")

            fake_meta = {
                "workspace_members": ["openvmm 0.6.0"],
                "packages": [
                    {
                        "id": "openvmm 0.6.0",
                        "name": "openvmm",
                        "version": "0.6.0",
                        "source": None,
                        "manifest_path": str(ws / "openvmm" / "Cargo.toml"),
                    },
                    {
                        "id": "internal_path_dep 0.6.0",
                        "name": "internal_path_dep",
                        "version": "0.6.0",
                        "source": None,
                        "manifest_path": str(ws / "support" / "Cargo.toml"),
                    },
                    {
                        "id": "vendored_dep 1.2.3",
                        "name": "vendored_dep",
                        "version": "1.2.3",
                        "source": "registry+https://github.com/rust-lang/crates.io-index",
                        "license": "MIT",
                        "manifest_path": str(ws / "vendor" / "vendored_dep" / "Cargo.toml"),
                    },
                ],
                "resolve": {
                    "nodes": [
                        {
                            "id": "openvmm 0.6.0",
                            "deps": [
                                {"pkg": "internal_path_dep 0.6.0", "dep_kinds": [{"kind": None}]},
                                {"pkg": "vendored_dep 1.2.3", "dep_kinds": [{"kind": None}]},
                            ],
                        },
                        {"id": "internal_path_dep 0.6.0", "deps": []},
                        {"id": "vendored_dep 1.2.3", "deps": []},
                    ]
                },
            }

            with mock.patch.object(
                MOD.subprocess, "check_output", return_value=json.dumps(fake_meta)
            ) as mock_call:
                crates = MOD.load_third_party_crates(
                    packages=["openvmm"],
                    target="x86_64-pc-windows-msvc",
                    include_dev=False,
                    offline=True,
                    manifest_path=manifest,
                )

            self.assertEqual([c["name"] for c in crates], ["vendored_dep"])
            args, kwargs = mock_call.call_args
            cmd = args[0]
            self.assertIn("--locked", cmd)
            self.assertIn("--offline", cmd)
            self.assertIn("--manifest-path", cmd)
            self.assertIn(str(manifest.resolve()), cmd)
            self.assertIn("--filter-platform", cmd)
            self.assertIn("x86_64-pc-windows-msvc", cmd)
            self.assertEqual(kwargs["cwd"], ws.resolve())
            self.assertEqual(kwargs["encoding"], "utf-8")

    def test_parse_args_accepts_package_and_packages(self) -> None:
        args = MOD.parse_args(
            [
                "--package",
                "openvmm",
                "--manifest-path",
                "work/openvmm/Cargo.toml",
                "--offline",
                "--upstream-header",
                "Microsoft MIT",
                "--output",
                "dist/THIRD_PARTY_NOTICES.txt",
            ]
        )
        self.assertEqual(args.package, ["openvmm"])
        self.assertIsNone(args.packages)
        self.assertEqual(args.manifest_path, "work/openvmm/Cargo.toml")
        self.assertTrue(args.offline)
        self.assertEqual(args.upstream_header, "Microsoft MIT")


if __name__ == "__main__":
    unittest.main()
