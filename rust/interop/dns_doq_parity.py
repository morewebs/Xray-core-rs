"""Actual RFC 9250 DNS-over-QUIC evidence: the native client against a pinned quic-go fixture server.

The fixture is built by build_dns_doq_fixture.py from the pinned reference tree;
its peer is the exact quic-go implementation the Go reference's DoQ client uses.
The fixture certificate is trusted only inside the native process through the
test-only `--fixture-root-ca` hook, so no system trust state is touched.

The Go *reference client* cannot be exercised against a loopback fixture without
modifying the user's certificate store (Windows Go ignores SSL_CERT_FILE and
xray's DoQ client hardcodes the system roots). `--go` therefore records a
clearly labelled `blocked-trust` record instead of pretending to pass.
"""
from __future__ import annotations

import argparse
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import time
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import udp_reference  # noqa: E402
import dns_http2_reference  # noqa: E402

spec = importlib.util.spec_from_file_location("dns_parity", ROOT / "rust/interop/dns_parity.py")
dns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dns)

DOQ_FIXTURE_SOURCE = ROOT / "rust/interop/fixtures/dns_doq/main.go"
NAME = "resolver.parity.test"
ANSWER = "192.0.2.24"
GOOD_CASES = ("bootstrap_hostname", "numeric_host")
STALL_CASE = "stall"


def certificates(directory: Path) -> None:
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Isolated Xray DoQ fixture root")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), True)
        .sign(ca_key, hashes.SHA256())
    )
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, NAME)]))
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=1))
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(NAME), x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]
            ),
            False,
        )
        .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .sign(ca_key, hashes.SHA256())
    )
    for name, data in [
        ("ca.pem", ca.public_bytes(serialization.Encoding.PEM)),
        ("leaf.pem", leaf.public_bytes(serialization.Encoding.PEM)),
        (
            "key.pem",
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            ),
        ),
    ]:
        (directory / name).write_bytes(data)


def stop(process: subprocess.Popen | None) -> None:
    if process is None:
        return
    process.terminate()
    try:
        process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)


def reserve_port() -> int:
    last: OSError | None = None
    for _ in range(64):
        socket_ = socket.socket()
        try:
            socket_.bind(("127.0.0.1", 0))
            return socket_.getsockname()[1]
        except OSError as error:  # Windows excluded port ranges
            last = error
        finally:
            socket_.close()
    raise RuntimeError(f"no free loopback port: {last}")


def start_fixture(fixture: Path, cert: Path, key: Path, mode: str, events: queue.Queue):
    """Start the DoQ fixture, retrying the ephemeral UDP bind."""
    for _ in range(5):
        process = subprocess.Popen(
            [str(fixture), str(cert), str(key), mode],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )

        def collect():
            for line in process.stdout:
                events.put(json.loads(line))

        threading.Thread(target=collect, daemon=True).start()
        try:
            first = events.get(timeout=5)
        except queue.Empty:
            stop(process)
            continue
        if "port" in first:
            return process, int(first["port"]), first
        stop(process)
    raise RuntimeError("the DoQ fixture could not bind a loopback port")


def drain(events: queue.Queue, idle: float = 1.0) -> list[dict]:
    """Collect fixture events until the stream goes quiet."""
    observed = []
    while True:
        try:
            observed.append(events.get(timeout=idle))
        except queue.Empty:
            return observed


def supports_fixture_root_ca(binary: Path) -> bool:
    """Probe the hidden test-only hook the way native_trust_fixture_manifest does."""
    with tempfile.TemporaryDirectory(prefix="xray-doq-hook-") as tmp:
        config = Path(tmp) / "config.json"
        config.write_text(
            json.dumps({
                "log": {"access": "none", "error": "none"},
                "outbounds": [{"tag": "direct", "protocol": "freedom"}],
            }),
            encoding="utf-8",
        )
        result = subprocess.run(
            [str(binary), "run", "-c", str(config), "--test",
             "--fixture-root-ca", str(Path(tmp) / "missing.pem")],
            capture_output=True,
            text=True,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
    diagnostic = result.stdout + result.stderr
    if "unexpected argument" in diagnostic and "--fixture-root-ca" in diagnostic:
        return False
    return "cannot read explicit fixture root CA" in diagnostic


def exercise_native(binary: Path, fixture: Path, case: str) -> dict:
    events: queue.Queue = queue.Queue()
    process = server = None
    decoy = dns.DnsFixture("192.0.2.99", tcp=True, reject=True)
    try:
        with tempfile.TemporaryDirectory(prefix="xray-dns-doq-") as tmp:
            directory = Path(tmp)
            certificates(directory)
            server, port, _ = start_fixture(
                fixture, directory / "leaf.pem", directory / "key.pem",
                STALL_CASE if case == STALL_CASE else "good", events,
            )
            inbound_port = reserve_port()
            address = (
                f"quic+local://{NAME}:{port}/#127.0.0.1"
                if case != "numeric_host"
                else f"quic+local://127.0.0.1:{port}/"
            )
            settings = {
                "log": {"access": "none", "error": "none"},
                "dns": {
                    "queryStrategy": "UseIPv4",
                    "servers": [{"address": address, "tag": "doq", "timeoutMs": 900}],
                },
                "inbounds": [
                    {
                        "tag": "edge",
                        "listen": "127.0.0.1",
                        "port": inbound_port,
                        "protocol": "dokodemo-door",
                        "settings": {"address": "1.1.1.1", "port": 53, "network": "tcp"},
                    }
                ],
                "outbounds": [{"tag": "dns", "protocol": "dns"}],
            }
            config = directory / "config.json"
            config.write_text(json.dumps(settings), encoding="utf-8")
            environment = dict(os.environ)
            for key in ("XRAY_LOCATION_CONFDIR", "xray.location.confdir"):
                environment.pop(key, None)
            process = subprocess.Popen(
                [str(binary), "run", "-c", str(config), "--fixture-root-ca", str(directory / "ca.pem")],
                env=environment,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
            deadline = time.monotonic() + 5
            while True:
                assert process.poll() is None, process.stderr.read().decode(errors="replace")
                try:
                    connection = socket.create_connection(("127.0.0.1", inbound_port), timeout=0.3)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.01)
            with connection:
                connection.settimeout(5)
                if case == STALL_CASE:
                    started = time.monotonic()
                    answer = dns.query(connection, f"{case}.query.parity.test", failure=True)
                    elapsed = time.monotonic() - started
                else:
                    answers = [dns.query(connection, f"{case}-{index}.query.parity.test")
                               for index in range(3)]
            assert decoy.queries == 0, "DoQ bypassed the configured nameserver"
            observed = drain(events)
            requests = [event for event in observed if event.get("event") == "request"]
            replies = [event for event in observed if event.get("event") == "reply"]
            connections = [event for event in observed if event.get("event") == "connection"]
            assert connections, f"the fixture accepted no QUIC connection: {observed}"
            assert len(connections) == 1, f"the client opened {len(connections)} QUIC connections"
            if case == STALL_CASE:
                assert answer == "denied/no-answer", answer
                assert len(requests) == 1, requests
                assert not replies, "a stalled DoQ exchange must not be answered"
                assert requests[0]["connection"] == connections[0]["connection"]
                # The client's own budget must cancel the stalled exchange: the
                # fixture observes the stream context ending instead of hanging.
                cancellations = [event for event in observed
                                 if event.get("event") == "stream-cancelled"]
                assert cancellations, f"the native client never cancelled the stalled stream: {observed}"
                return {"engine": "rust", "case": case, "answer": answer, "elapsed": elapsed,
                        "connections": 1, "requests": len(requests),
                        "cancellations": len(cancellations), "fixture_requests": requests}
            assert requests, "the fixture received no DoQ stream"
            assert len(requests) == 3, f"expected 3 DoQ queries, saw {len(requests)}"
            assert len({request["stream"] for request in requests}) == 3, requests
            assert all(request["connection"] == connections[0]["connection"] for request in requests)
            assert len(replies) == 3, f"the fixture answered {len(replies)} of 3 streams"
            assert all(reply["connection"] == connections[0]["connection"] for reply in replies)
            for request in requests:
                message = bytes.fromhex(request["query"])
                # RFC 9250 4.2.1: the DoQ wire message ID must be zero.
                assert message[:2] == b"\x00\x00", request["query"][:8]
            return {
                "engine": "rust",
                "case": case,
                "address": address,
                "answers": answers,
                "connections": 1,
                "requests": len(requests),
                "replies": len(replies),
                "fixture_requests": requests,
            }
    finally:
        stop(process)
        stop(server)
        decoy.close()


def exercise_go_blocked(binary: Path, fixture: Path, case: str = "bootstrap_hostname") -> dict:
    """Record why the Go reference client cannot verify a loopback DoQ fixture.

    Go on Windows only uses the machine certificate store, and xray's DoQ client
    hardcodes the default TLS configuration, so a fixture CA cannot be injected
    without modifying the user's trust state.
    """
    events: queue.Queue = queue.Queue()
    process = server = None
    try:
        with tempfile.TemporaryDirectory(prefix="xray-dns-doq-go-") as tmp:
            directory = Path(tmp)
            certificates(directory)
            server, port, _ = start_fixture(
                fixture, directory / "leaf.pem", directory / "key.pem", "good", events
            )
            inbound_port = reserve_port()
            settings = {
                "log": {"access": "none", "error": "none"},
                "dns": {
                    "queryStrategy": "UseIPv4",
                    "servers": [{"address": f"quic+local://{NAME}:{port}/", "tag": "doq", "timeoutMs": 900}],
                },
                "inbounds": [
                    {
                        "tag": "edge",
                        "listen": "127.0.0.1",
                        "port": inbound_port,
                        "protocol": "dokodemo-door",
                        "settings": {"address": "1.1.1.1", "port": 53, "network": "tcp"},
                    }
                ],
                "outbounds": [{"tag": "dns", "protocol": "dns"}],
            }
            config = directory / "config.json"
            config.write_text(json.dumps(settings), encoding="utf-8")
            environment = dict(os.environ)
            for key in ("XRAY_LOCATION_CONFDIR", "xray.location.confdir"):
                environment.pop(key, None)
            process = subprocess.Popen(
                [str(binary), "run", "-c", str(config)],
                env=environment,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            )
            deadline = time.monotonic() + 5
            while True:
                assert process.poll() is None, process.stderr.read().decode(errors="replace")
                try:
                    connection = socket.create_connection(("127.0.0.1", inbound_port), timeout=0.3)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.01)
            with connection:
                connection.settimeout(5)
                answer = dns.query(connection, f"{case}.query.parity.test", failure=True)
            stop(process)
            diagnostic = process.stderr.read().decode(errors="replace")
            record = {
                "engine": "go",
                "case": case,
                "status": "blocked-trust",
                "answer": answer,
                "reason": "the unmodified Go reference verifies with the Windows system store only; "
                          "Go ignores SSL_CERT_FILE on Windows and xray's DoQ client hardcodes the "
                          "default TLS configuration, so a loopback fixture CA cannot be injected "
                          "without modifying the user's trust store",
                "engine_diagnostic": next(
                    (line.strip() for line in diagnostic.splitlines()
                     if "certificate" in line.lower() or "x509" in line.lower()),
                    "",
                ),
            }
            if answer != "denied/no-answer":
                raise ValueError(f"the Go reference unexpectedly verified the fixture: {record}")
            return record
    finally:
        stop(process)
        stop(server)


def verify_fixture(binary: Path, manifest: Path) -> dict:
    evidence = json.loads(manifest.read_text(encoding="utf-8"))
    if evidence.get("reference_revision") != udp_reference.REFERENCE_REVISION:
        raise ValueError("DNS-over-QUIC fixture has the wrong source revision")
    if evidence.get("fixture_source_sha256") != udp_reference.sha256(DOQ_FIXTURE_SOURCE):
        raise ValueError("DNS-over-QUIC fixture source differs from the checked fixture")
    if not binary.is_file() or evidence.get("fixture_binary_sha256") != udp_reference.sha256(binary):
        raise ValueError("DNS-over-QUIC fixture does not match its build provenance")
    return evidence


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust", type=Path, required=True)
    parser.add_argument("--go", type=Path, help="Optional: record the blocked Go loopback leg")
    parser.add_argument("--reference-manifest", type=Path, required=True)
    parser.add_argument("--fixture", type=Path, required=True)
    parser.add_argument("--fixture-manifest", type=Path, required=True)
    args = parser.parse_args()

    provenance = verify_fixture(args.fixture.resolve(), args.fixture_manifest.resolve())
    reference = json.loads(args.reference_manifest.read_text(encoding="utf-8"))
    if provenance.get("original_peer_sha256") != reference["peers"]["XRAY_GO_BINARY"]["sha256"]:
        raise ValueError("the DoQ fixture was built against a different Go reference peer")

    rust = args.rust.resolve()
    if not rust.is_file():
        raise SystemExit(f"missing native binary: {rust}")
    if not supports_fixture_root_ca(rust):
        raise SystemExit(
            f"{rust} lacks the --fixture-root-ca test hook; "
            "build it with `cargo build -p xray --features interop-trust`"
        )
    records = []
    for case in (*GOOD_CASES, STALL_CASE):
        record = exercise_native(rust, args.fixture.resolve(), case)
        record["engine_binary_sha256"] = udp_reference.sha256(rust)
        record["fixture_binary_sha256"] = udp_reference.sha256(args.fixture.resolve())
        records.append(record)
        print(json.dumps(record), flush=True)
    if args.go:
        record = exercise_go_blocked(args.go.resolve(), args.fixture.resolve())
        record["engine_binary_sha256"] = udp_reference.sha256(args.go.resolve())
        records.append(record)
        print(json.dumps(record), flush=True)

    native = [record for record in records if record["engine"] == "rust"]
    assert {record["case"] for record in native} == {*GOOD_CASES, STALL_CASE}, native
    assert all(record["connections"] == 1 for record in native), native
    assert all(record.get("answers") == [ANSWER] * 3 for record in native if "answers" in record), native
    print(json.dumps({"summary": {
        "native_cases": [record["case"] for record in native],
        "answers": ANSWER,
        "go_reference_loopback": "blocked-trust" if args.go else "not attempted",
    }}), flush=True)


if __name__ == "__main__":
    main()
