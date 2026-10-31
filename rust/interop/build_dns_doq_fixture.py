#!/usr/bin/env python3
"""Build an independent DNS-over-QUIC (RFC 9250) fixture from the pinned Go module.

The original compared Go runtime and its reference manifest are never modified.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

import udp_reference

FIXTURE_SOURCE = Path(__file__).resolve().parent / "fixtures/dns_doq/main.go"


def build(go: Path, reference_manifest: Path, output: Path) -> Path:
    original = udp_reference.reference(go, reference_manifest)
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    manifest = output / "DNS-DOQ-FIXTURE-INFO.json"
    manifest.unlink(missing_ok=True)
    environment = {**os.environ, "CGO_ENABLED": "0"}
    with tempfile.TemporaryDirectory(prefix="xray-dns-doq-fixture-") as directory:
        staging = Path(directory)
        source = staging / "source"
        source.mkdir()
        archive = staging / "reference.tar"
        subprocess.run(["git", "archive", "--format=tar", f"--output={archive}",
                        udp_reference.REFERENCE_REVISION], cwd=udp_reference.ROOT, check=True)
        with tarfile.open(archive) as contents:
            contents.extractall(source, filter="data")
        fixture = source / "interop-dns-doq-fixture"
        fixture.mkdir()
        shutil.copyfile(FIXTURE_SOURCE, fixture / "main.go")
        toolchain = subprocess.check_output(["go", "version"], cwd=source, env=environment, text=True).strip()
        binary = output / ("dns-doq-fixture.exe" if os.name == "nt" else "dns-doq-fixture")
        flags = ["-mod=readonly", "-trimpath", "-buildvcs=false"]
        subprocess.run(["go", "build", *flags, "-o", str(binary), "./interop-dns-doq-fixture"],
                       cwd=source, env=environment, check=True)
    manifest.write_text(json.dumps({
        "reference_revision": udp_reference.REFERENCE_REVISION,
        "original_peer_sha256": original["sha256"],
        "fixture_source_sha256": udp_reference.sha256(FIXTURE_SOURCE),
        "fixture_binary_sha256": udp_reference.sha256(binary),
        "fixture_path": str(binary),
        "toolchain": toolchain,
        "build_flags": ["CGO_ENABLED=0", *flags],
        "quic_go": "github.com/apernet/quic-go v0.61.1-0.20260806010916-184d081eef3e",
        "mutation": "Independent owned DNS-over-QUIC fixture server: ALPN doq, one bidirectional stream per query, RFC 9250 two-byte length prefix. Original compared Go runtime and manifest unchanged.",
    }, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", type=Path, required=True)
    parser.add_argument("--reference-manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    print(build(args.go, args.reference_manifest, args.output))


if __name__ == "__main__":
    main()
