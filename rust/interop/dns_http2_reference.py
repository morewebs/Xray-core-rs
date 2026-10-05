"""Validate independent HTTP/2 fixture provenance and complete DNS evidence."""
from __future__ import annotations

import json
from pathlib import Path

import udp_reference

FIXTURE_SOURCE = Path(__file__).resolve().parent / "fixtures/dns_http2/main.go"
CASES = {"routed_h2c_" + mode for mode in
         ("redirect307", "redirect302", "redirect_large", "refused", "goaway")}


def fixture(binary: Path, manifest: Path, go_peer: dict) -> None:
    evidence = json.loads(manifest.read_text(encoding="utf-8"))
    expected = {
        "reference_revision": udp_reference.REFERENCE_REVISION,
        "original_peer_sha256": go_peer["sha256"],
        "fixture_source_sha256": udp_reference.sha256(FIXTURE_SOURCE),
        "fixture_binary_sha256": udp_reference.sha256(binary),
    }
    for field, value in expected.items():
        if evidence.get(field) != value:
            raise ValueError(f"DNS HTTP/2 fixture provenance mismatch: {field}")


def complete(records: list[dict], labels: set[str]) -> None:
    expected = {(engine, case) for engine in labels for case in CASES}
    actual = [(record.get("engine"), record.get("case")) for record in records]
    if len(actual) != len(set(actual)) or set(actual) != expected:
        raise ValueError("DNS HTTP/2 evidence has duplicate or omitted engine/case records")
    for record in records:
        requests = 6 if record["case"].startswith("routed_h2c_redirect") else 4
        if (record.get("exchanges") != 3 or record.get("answers") != ["192.0.2.24"] * 3
                or record.get("decoy_queries") != 0 or record.get("requests") != requests
                or len(record.get("fixture_requests", [])) != requests):
            raise ValueError("DNS HTTP/2 evidence omitted an answer, routed exchange or HTTP request")
