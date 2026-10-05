"""Reject forged inputs and partial comparison grids before accepting evidence."""
import json
from pathlib import Path
import tempfile
import unittest

import udp_reference as reference


class ReferenceTests(unittest.TestCase):
    def test_peer_requires_exact_revision_and_binary_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "peer"
            binary.write_bytes(b"test peer")
            manifest = Path(directory) / "manifest.json"
            evidence = {"reference_revision": reference.REFERENCE_REVISION,
                        "peers": {"XRAY_GO_BINARY": {"sha256": reference.sha256(binary)}}}
            manifest.write_text(json.dumps(evidence))
            self.assertEqual(reference.reference(binary, manifest)["sha256"], reference.sha256(binary))
            binary.write_bytes(b"different peer")
            with self.assertRaises(ValueError):
                reference.reference(binary, manifest)
            evidence["reference_revision"] = "different source"
            manifest.write_text(json.dumps(evidence))
            with self.assertRaises(ValueError):
                reference.reference(binary, manifest)

    def test_maker_checks_source_peer_and_binary(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "maker"
            binary.write_bytes(b"config maker")
            manifest = Path(directory) / "manifest.json"
            peer = {"sha256": "original-peer"}
            evidence = {"reference_revision": reference.REFERENCE_REVISION,
                        "original_peer_sha256": peer["sha256"],
                        "fixture_source_sha256": reference.sha256(reference.SENDER_SOURCE),
                        "maker_sha256": reference.sha256(binary)}
            manifest.write_text(json.dumps(evidence))
            reference.sender_maker(binary, manifest, peer)
            for field in ("reference_revision", "original_peer_sha256", "fixture_source_sha256", "maker_sha256"):
                changed = {**evidence, field: "mismatch"}
                manifest.write_text(json.dumps(changed))
                with self.assertRaises(ValueError):
                    reference.sender_maker(binary, manifest, peer)

    def test_evidence_rejects_missing_direction_duplicate_case_and_missing_packets(self):
        records = [{"engine": engine, "case": "case", "packets": 8, "associations": 4}
                   for engine in ("go", "rust")]
        reference.complete(records, {"case"}, {"go", "rust"}, 8)
        for invalid in (records[:1], records + records[:1],
                        [records[0], {**records[1], "packets": 7}],
                        [records[0], {**records[1], "associations": 3}]):
            with self.assertRaises(ValueError):
                reference.complete(invalid, {"case"}, {"go", "rust"}, 8)

    def test_go_only_requires_exact_single_engine_grid(self):
        record = {"engine": "go", "case": "case", "packets": 8, "associations": 4}
        reference.complete([record], {"case"}, {"go"}, 8)
        with self.assertRaises(ValueError):
            reference.complete([record], {"case", "omitted"}, {"go"}, 8)


if __name__ == "__main__":
    unittest.main()
