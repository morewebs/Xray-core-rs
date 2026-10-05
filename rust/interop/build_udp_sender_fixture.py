#!/usr/bin/env python3
"""Build only a raw-protobuf config maker from pinned Go source plus one fixture.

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


def build(go: Path, reference_manifest: Path, output: Path) -> Path:
    original = udp_reference.reference(go, reference_manifest)
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    manifest = output / "SENDER-REFERENCE-INFO.json"
    manifest.unlink(missing_ok=True)
    environment = {**os.environ, "CGO_ENABLED": "0"}
    with tempfile.TemporaryDirectory(prefix="xray-sender-config-maker-") as directory:
        staging = Path(directory)
        source = staging / "source"
        source.mkdir()
        archive = staging / "reference.tar"
        subprocess.run(["git", "archive", "--format=tar", f"--output={archive}",
                        udp_reference.REFERENCE_REVISION], cwd=udp_reference.ROOT, check=True)
        with tarfile.open(archive) as contents:
            contents.extractall(source, filter="data")
        fixture = source / "interop-sender-presence"
        fixture.mkdir()
        shutil.copyfile(udp_reference.SENDER_SOURCE, fixture / "main.go")
        toolchain = subprocess.check_output(["go", "version"], cwd=source, env=environment, text=True).strip()
        binary = output / ("sender-presence.exe" if os.name == "nt" else "sender-presence")
        flags = ["-mod=readonly", "-trimpath", "-buildvcs=false"]
        subprocess.run(["go", "build", *flags, "-o", str(binary), "./interop-sender-presence"],
                       cwd=source, env=environment, check=True)
    manifest.write_text(json.dumps({
        "reference_revision": udp_reference.REFERENCE_REVISION,
        "original_peer_sha256": original["sha256"],
        "fixture_source_sha256": udp_reference.sha256(udp_reference.SENDER_SOURCE),
        "maker_sha256": udp_reference.sha256(binary),
        "maker_path": str(binary),
        "toolchain": toolchain,
        "build_flags": ["CGO_ENABLED=0", *flags],
        "mutation": "serial.LoadJSONConfig; set only the primary outbound SenderSettings to nil for absent cases; proto.Marshal. No compared runtime change.",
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
