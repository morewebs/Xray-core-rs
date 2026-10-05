import json
from pathlib import Path
import tempfile
import unittest

import dns_http2_reference as reference
import udp_reference


class DnsHttp2ReferenceTests(unittest.TestCase):
    def test_fixture_requires_exact_source_peer_binary_and_pin(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "fixture"
            binary.write_bytes(b"independent test fixture")
            manifest = Path(directory) / "manifest.json"
            peer = {"sha256": "original peer"}
            evidence = {
                "reference_revision": udp_reference.REFERENCE_REVISION,
                "original_peer_sha256": peer["sha256"],
                "fixture_source_sha256": udp_reference.sha256(reference.FIXTURE_SOURCE),
                "fixture_binary_sha256": udp_reference.sha256(binary),
            }
            manifest.write_text(json.dumps(evidence))
            reference.fixture(binary, manifest, peer)
            for field in evidence:
                manifest.write_text(json.dumps({**evidence, field: "mismatch"}))
                with self.assertRaises(ValueError):
                    reference.fixture(binary, manifest, peer)

    def test_evidence_requires_all_cases_and_both_engines(self):
        records = []
        for engine in ("go", "rust"):
            for case in reference.CASES:
                requests = 6 if "redirect" in case else 4
                records.append({"engine": engine, "case": case, "exchanges": 3,
                                "answers": ["192.0.2.24"] * 3, "decoy_queries": 0,
                                "requests": requests, "fixture_requests": [{}] * requests})
        reference.complete(records, {"go", "rust"})
        for invalid in (records[:-1], records + records[:1],
                        [{**record, "exchanges": 2} for record in records],
                        [{**record, "fixture_requests": []} for record in records],
                        [{**record, "decoy_queries": 1} for record in records]):
            with self.assertRaises(ValueError):
                reference.complete(invalid, {"go", "rust"})
        reference.complete([record for record in records if record["engine"] == "go"], {"go"})


if __name__ == "__main__":
    unittest.main()
