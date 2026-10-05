"""Validate pinned input provenance and complete process comparison evidence."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

REFERENCE_REVISION = "b032f4c645a97f3b0fd02d5946cddbe99e65cab3"
ROOT = Path(__file__).resolve().parents[2]
SENDER_SOURCE = ROOT / "rust/interop/fixtures/sender_presence/main.go"

if not __debug__:
    raise RuntimeError("UDP comparison helpers require assertions; do not run Python with -O")


def sha256(path: Path) -> str:
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def reference(binary: Path, manifest: Path) -> dict:
    evidence = json.loads(manifest.read_text(encoding="utf-8"))
    if evidence.get("reference_revision") != REFERENCE_REVISION:
        raise ValueError("Go reference manifest has the wrong source revision")
    peer = evidence.get("peers", {}).get("XRAY_GO_BINARY", {})
    if not binary.is_file() or sha256(binary) != peer.get("sha256"):
        raise ValueError("Go main peer does not match its pinned reference manifest")
    return peer


def sender_maker(binary: Path, manifest: Path, go_peer: dict) -> None:
    evidence = json.loads(manifest.read_text(encoding="utf-8"))
    if evidence.get("reference_revision") != REFERENCE_REVISION:
        raise ValueError("Sender config maker has the wrong source revision")
    if evidence.get("original_peer_sha256") != go_peer["sha256"]:
        raise ValueError("Sender config maker provenance names a different Go main peer")
    if evidence.get("fixture_source_sha256") != sha256(SENDER_SOURCE):
        raise ValueError("Sender config maker source differs from the checked fixture")
    if not binary.is_file() or evidence.get("maker_sha256") != sha256(binary):
        raise ValueError("Sender config maker does not match its build provenance")


def engines(go: Path, rust: Path | None, go_only: bool) -> list[tuple[str, Path]]:
    if not go_only and (rust is None or not rust.is_file()):
        raise ValueError("an existing --rust binary is required unless --go-only")
    if rust is not None and rust.resolve() == go.resolve() and not go_only:
        raise ValueError("Go and Rust inputs must be independent executables")
    return [("go", go.resolve())] + ([] if go_only else [("rust", rust.resolve())])


def complete(records: list[dict], cases: set[str], labels: set[str], packets: int,
             associations: int | None = 4) -> None:
    expected = {(engine, case) for engine in labels for case in cases}
    keys = [(record.get("engine"), record.get("case")) for record in records]
    if len(keys) != len(set(keys)) or set(keys) != expected:
        raise ValueError(f"incomplete or duplicate UDP evidence: expected {sorted(expected)}, got {keys}")
    for record in records:
        if record.get("packets") != packets:
            raise ValueError("UDP evidence omitted an expected packet exchange")
        if associations is not None and record.get("associations") != associations:
            raise ValueError("UDP evidence omitted an expected source association")
