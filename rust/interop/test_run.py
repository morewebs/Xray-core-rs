"""The interoperability job must fail on missing, ignored or self-skipped tests."""

import subprocess
import json
from pathlib import Path
import unittest
from unittest import mock

import run


class EvidenceTests(unittest.TestCase):
    def dns_records(self):
        return [{"engine": engine, "case": case} for engine in ("reference-xray", "xray")
                for case in run.DNS_CASES]

    def check_dns(self, records, returncode=0):
        result = subprocess.CompletedProcess(["python"], returncode,
            "".join(json.dumps(record) + "\n" for record in records), "")
        with mock.patch.object(Path, "is_file", return_value=True), \
                mock.patch.object(run.subprocess, "run", return_value=result):
            run.test_dns(Path("reference-xray"), Path("xray"))

    def test_dns_rejects_missing_duplicate_or_unknown_case_evidence(self):
        records = self.dns_records()
        for malformed in ([], records[:-1], records + [records[0]],
                          records[:-1] + [{"engine": "xray", "case": "unexecuted"}]):
            with self.subTest(records=malformed):
                with self.assertRaisesRegex(ValueError, "nine actual DNS cases"):
                    self.check_dns(malformed)

    def test_dns_requires_every_case_and_propagates_process_failure(self):
        self.check_dns(self.dns_records())
        with self.assertRaises(subprocess.CalledProcessError):
            self.check_dns(self.dns_records(), returncode=1)

    def udp_records(self):
        return [{"engine": engine, "peer": peer, "case": case,
                 "associations": 4, "targets": 2, "packets": 8}
                for engine, peer in (("reference-xray", "xray"), ("xray", "reference-xray"))
                for case in run.UDP_CASES]

    def check_udp(self, records, returncode=0):
        result = subprocess.CompletedProcess(["python"], returncode,
            "".join(json.dumps(record) + "\n" for record in records), "")
        with mock.patch.object(Path, "is_file", return_value=True), \
                mock.patch.object(run.subprocess, "run", return_value=result):
            run.test_udp(Path("reference-xray"), Path("xray"))

    def test_udp_rejects_missing_duplicate_self_peer_or_incomplete_exchanges(self):
        records = self.udp_records()
        for malformed in ([], records[:-1], records + [records[0]],
                          [{**record, "peer": record["engine"]} for record in records],
                          [{**record, "packets": 7} for record in records],
                          [{**record, "associations": 3} for record in records],
                          [{**record, "targets": 1} for record in records]):
            with self.subTest(records=malformed):
                with self.assertRaisesRegex(ValueError, rf"{len(run.UDP_CASES)} actual UDP cases"):
                    self.check_udp(malformed)

    def test_udp_requires_every_cross_engine_case_and_propagates_process_failure(self):
        self.check_udp(self.udp_records())
        with self.assertRaises(subprocess.CalledProcessError):
            self.check_udp(self.udp_records(), returncode=1)

    def congestion_records(self):
        return [{"case": case, "direction": direction, "bytes": 512_000,
                 "seconds": 2.0, "dropped": [3, 4]}
                for case in run.HYSTERIA_CONGESTION_CASES
                for direction in ("native-go", "go-native")]

    def check_congestion(self, records, returncode=0):
        result = subprocess.CompletedProcess(["python"], returncode,
            "".join(json.dumps(record) + "\n" for record in records), "")
        with mock.patch.object(Path, "is_file", return_value=True), \
                mock.patch.object(run.subprocess, "run", return_value=result):
            run.test_hysteria_congestion(Path("reference-xray"), Path("xray"))

    def test_congestion_requires_every_direction_payload_and_independent_loss(self):
        records = self.congestion_records()
        for malformed in (records[:-1], records + [records[0]],
                          [{**record, "bytes": 511_999} for record in records],
                          [{**record, "dropped": [3, 0]} for record in records],
                          [{**record, "seconds": 0} for record in records]):
            with self.subTest(records=malformed):
                with self.assertRaisesRegex(ValueError, "16 actual Hysteria"):
                    self.check_congestion(malformed)

    def test_congestion_accepts_complete_evidence_and_propagates_failure(self):
        self.check_congestion(self.congestion_records())
        with self.assertRaises(subprocess.CalledProcessError):
            self.check_congestion(self.congestion_records(), returncode=1)

    def rebinding_records(self):
        return [{"case": case, "direction": direction, "same_tcp_stream": True,
                 "one_quic_connection": True, "metadata_checked": True,
                 "path_challenge_frames": 0,
                 "phases": [{"kind": kind, "bytes": 65_536, "fresh_stream_bytes": 16_384,
                             "packets": [2, 3], "admitted_source": "127.0.0.2:1234"}
                            for kind in ("initial", "new-port", "new-ip")]}
                for case in ("bbr-standard", "brutal")
                for direction in ("native-go", "go-native")]

    def test_rebinding_requires_all_changes_and_retained_connection(self):
        records = self.rebinding_records()
        for malformed in (records[:-1], records + [records[0]],
                          [{**record, "same_tcp_stream": False} for record in records],
                          [{**record, "path_challenge_frames": 1} for record in records],
                          [{**record, "phases": record["phases"][:-1]} for record in records]):
            with self.subTest(records=malformed), \
                    mock.patch.object(Path, "is_file", return_value=True), \
                    mock.patch.object(run, "comparison_records", return_value=malformed):
                with self.assertRaises(ValueError):
                    run.test_hysteria_rebinding(Path("reference-xray"), Path("xray"))
        with mock.patch.object(Path, "is_file", return_value=True), \
                mock.patch.object(run, "comparison_records", return_value=records):
            run.test_hysteria_rebinding(Path("reference-xray"), Path("xray"))

    def test_reno_requires_both_actual_directions_and_loss(self):
        records = [{"case": "source-reno", "direction": direction, "bytes": 512_000,
                    "dropped": [3, 4]} for direction in ("native-go", "go-native")]
        for index, evidence in enumerate((records, records[:1], records + [records[0]],
                [{**record, "dropped": [0, 4]} for record in records])):
            with self.subTest(index=index), \
                    mock.patch.object(Path, "is_file", return_value=True), \
                    mock.patch.object(run, "comparison_records", return_value=evidence):
                if index == 0:
                    run.test_hysteria_reno(Path("reference-xray"), Path("xray"))
                else:
                    with self.assertRaises(ValueError):
                        run.test_hysteria_reno(Path("reference-xray"), Path("xray"))

    def test_session_gate_requires_opposite_engines_and_sender_socket_counts(self):
        affinity = [{"engine": engine, "peer": peer, "case": case,
                     "packets": 8, "associations": 4, "targets": 2}
                    for engine, peer in (("go", "rust"), ("rust", "go"))
                    for case in run.udp_affinity_parity.CASES]
        sender = [{"engine": engine, "case": case, "packets": 8, "associations": 4,
                   "targets": 2, "route_reselection": False,
                   "echo_counts": [4, 4] if "sender_absent_" in case else [8, 0]}
                  for engine in ("go", "rust") for case in run.udp_sender_presence_parity.CASES]
        dynamic = [{"engine": engine, "case": "udp_handler_add_remove_retained_links",
                    "packets": 8, "associations": 5, "targets": 3, "mutations": 4,
                    "missing_tag_drops": 2, "api_client": "reference-xray"}
                   for engine in ("go", "rust")]
        cases = [(affinity, sender, dynamic),
                 ([{**record, "peer": record["engine"]} for record in affinity], sender, dynamic),
                 (affinity, [{**record, "echo_counts": [4, 4]} for record in sender], dynamic),
                 (affinity, sender, [{**record, "missing_tag_drops": 0} for record in dynamic])]
        for index, evidence in enumerate(cases):
            with self.subTest(index=index), \
                    mock.patch.object(Path, "is_file", return_value=True), \
                    mock.patch.object(Path, "read_text", return_value='{"maker_path":"maker"}'), \
                    mock.patch.object(run.udp_reference, "reference"), \
                    mock.patch.object(run.build_udp_sender_fixture, "build", return_value=Path("manifest")), \
                    mock.patch.object(run, "comparison_records", side_effect=evidence):
                if index == 0:
                    run.test_udp_sessions(Path("reference-xray"), Path("xray"))
                else:
                    with self.assertRaises(ValueError):
                        run.test_udp_sessions(Path("reference-xray"), Path("xray"))

    def test_runner_rejects_success_without_actual_exchange_evidence(self):
        for output in (
            "test result: ok. 0 passed; 0 failed; 0 ignored; 40 filtered out;\n",
            "test result: ok. 39 passed; 0 failed; 0 ignored; 0 filtered out;\n",
            "test result: ok. 40 passed; 0 failed; 1 ignored; 0 filtered out;\n",
            "SKIPPED interoperability: XRAY_GO_BINARY absent\n"
            "test result: ok. 40 passed; 0 failed; 0 ignored; 0 filtered out;\n",
        ):
            with self.subTest(output=output):
                result = subprocess.CompletedProcess(["cargo"], 0, output)
                with mock.patch.object(run.subprocess, "run", return_value=result):
                    with self.assertRaisesRegex(ValueError, "real passing tests"):
                        run.run_tests(["cargo"], {}, 40)

    def test_cargo_failure_is_propagated(self):
        result = subprocess.CompletedProcess(["cargo"], 101, "failed to compile\n")
        with mock.patch.object(run.subprocess, "run", return_value=result):
            with self.assertRaises(subprocess.CalledProcessError):
                run.run_tests(["cargo"], {}, 40)

    def test_all_test_targets_get_every_reference(self):
        peers = {variable: f"/fixtures/{name}" for variable, (name, _) in run.PEERS.items()}
        with mock.patch.object(run, "run_tests") as tests:
            run.test_peers(peers)
        self.assertEqual([call.args[2] for call in tests.call_args_list], [92, 6, 14, 33, 3, 1, 5])
        for call in tests.call_args_list:
            for variable, path in peers.items():
                self.assertEqual(call.args[1][variable], path)
            self.assertIn("--locked", call.args[0])
            self.assertIn("--test-threads=1", call.args[0])
        self.assertIn("protobuf_interop", tests.call_args_list[-4].args[0])
        self.assertIn("handler::handler_service_", tests.call_args_list[-3].args[0])
        self.assertIn("routing_service_", tests.call_args_list[-2].args[0])
        self.assertIn("--skip", tests.call_args_list[0].args[0])
        self.assertIn("handler::handler_service_", tests.call_args_list[0].args[0])
        self.assertNotIn("handler_service_", tests.call_args_list[0].args[0])
        for call in tests.call_args_list[-4:]:
            self.assertIn("--ignored", call.args[0])

    def test_runner_accepts_real_summary_and_future_additional_cases(self):
        for passed in (40, 41):
            result = subprocess.CompletedProcess(["cargo"], 0,
                f"test result: ok. {passed} passed; 0 failed; 0 ignored; 0 filtered out;\n")
            with mock.patch.object(run.subprocess, "run", return_value=result):
                run.run_tests(["cargo"], {}, 40)


if __name__ == "__main__":
    unittest.main()
