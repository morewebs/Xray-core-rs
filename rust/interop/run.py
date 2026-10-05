#!/usr/bin/env python3
"""Build pinned historical Go test peers and execute actual Rust interoperability."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile

import build_udp_sender_fixture
import build_dns_http2_fixture
import dns_http2_reference
import udp_affinity_parity
import udp_reference
import udp_sender_presence_parity

ROOT = Path(__file__).resolve().parents[2]
REFERENCE_REVISION = "b032f4c645a97f3b0fd02d5946cddbe99e65cab3"
PEERS = {
    "XRAY_GO_BINARY": ("reference-xray", "./main"),
    "XRAY_REALITY_GO_SERVER": ("reality-reference-server", "./rust/xray-core/src/transport/reality/handshake/interop"),
    "XRAY_REALITY_GO_CLIENT": ("reality-reference-client", "./rust/xray-core/src/transport/reality/handshake/server/interop"),
    "XRAY_SS2022_GO_PEER": ("ss2022-reference", "./rust/xray-core/src/protocol/shadowsocks2022/fixtures/go-peer"),
    "XRAY_XDRIVE_GO_FIXTURE": ("xdrive-reference", "./rust/xray-core/src/transport/xdrive/interop"),
}
DNS_CASES = {
    "race", "priority", "fallback", "system", "routed_udp", "routed_tcp",
    "routed_domain_tcp", "local_tcp", "denied_doh",
}
UDP_CASES = {
    "legacy_aes128", "legacy_aes256", "legacy_chacha", "legacy_xchacha",
    "modern_aes128", "modern_aes256", "modern_chacha", "socks", "socks_auth", "trojan",
    "vless_udp", "vmess_aes_udp", "vmess_chacha_udp", "hysteria",
    "vless_xudp", "vmess_aes_xudp", "vmess_chacha_xudp", "vless_xudp_reconnect", "vless_mux_reconnect",
}
HYSTERIA_CONGESTION_CASES = {
    "bbr-conservative", "bbr-standard", "bbr-aggressive", "brutal-min-False",
    "brutal-min-True", "force-brutal", "auto-bbr", "auto-min",
}


def run(command: list[str], *, cwd: Path, env: dict[str, str] | None = None) -> None:
    print("+ " + " ".join(command), flush=True)
    subprocess.run(command, cwd=cwd, env=env, check=True)


def build_peers(output: Path) -> dict[str, str]:
    output = output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    manifest = output / "REFERENCE-INFO.json"
    # Remove stale success evidence before attempting a rebuild.
    manifest.unlink(missing_ok=True)
    revision = subprocess.check_output(
        ["git", "rev-parse", f"{REFERENCE_REVISION}^{{commit}}"], cwd=ROOT, text=True
    ).strip()
    if revision != REFERENCE_REVISION:
        raise ValueError("historical reference revision did not resolve exactly")
    environment = {**os.environ, "CGO_ENABLED": "0"}
    peers = {}
    with tempfile.TemporaryDirectory(prefix="xray-go-reference-") as temporary:
        staging = Path(temporary)
        archive = staging / "reference.tar"
        source = staging / "source"
        source.mkdir()
        run(["git", "archive", "--format=tar", f"--output={archive}", revision], cwd=ROOT)
        with tarfile.open(archive) as contents:
            contents.extractall(source, filter="data")
        go_module = source / "go.mod"
        go_version = next(line.split()[1] for line in go_module.read_text().splitlines() if line.startswith("go "))
        # Record the effective toolchain selected by the pinned module, not the
        # host version (GOTOOLCHAIN=auto may download a newer toolchain).
        toolchain = subprocess.check_output(["go", "version"], cwd=source, env=environment, text=True).strip()
        for variable, (name, package) in PEERS.items():
            binary = output / (name + (".exe" if os.name == "nt" else ""))
            run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-o", str(binary), package], cwd=source, env=environment)
            if not binary.is_file() or not binary.stat().st_size:
                raise ValueError(f"reference build produced no executable: {binary}")
            peers[variable] = str(binary)
    records = {}
    for variable, path in peers.items():
        with Path(path).open("rb") as binary:
            digest = hashlib.file_digest(binary, "sha256").hexdigest()
        records[variable] = {"path": path, "sha256": digest}
    manifest.write_text(json.dumps({
        "reference_revision": revision,
        "module_go_version": go_version,
        "toolchain": toolchain,
        "build_flags": ["CGO_ENABLED=0", "-mod=readonly", "-trimpath", "-buildvcs=false"],
        "peers": records,
        "purpose": "Independent test references only; never used by the native Rust executable.",
    }, indent=2) + "\n", encoding="utf-8")
    return peers


def run_tests(command: list[str], environment: dict[str, str], minimum: int) -> None:
    print("+ " + " ".join(command), flush=True)
    result = subprocess.run(command, cwd=ROOT, env=environment, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    print(result.stdout, end="", flush=True)
    result.check_returncode()
    summaries = re.findall(
        r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;", result.stdout
    )
    if ("SKIPPED" in result.stdout or len(summaries) != 1
            or int(summaries[0][0]) < minimum
            or any(int(count) for count in summaries[0][1:])):
        raise ValueError(f"expected at least {minimum} real passing tests without skips or ignored cases")


def test_peers(peers: dict[str, str]) -> None:
    # Always set all variables. Missing or failed peer builds must never turn
    # a CI interoperability run into green self-skipped tests.
    environment = {**os.environ, **peers, "CARGO_TERM_COLOR": "never"}
    for target, minimum in (("interop", 92), ("transport_interop", 6), ("xhttp_modes", 14)):
        command = ["cargo", "test", "--locked", "-p", "xray", "--test", target,
                   "--", "--nocapture", "--test-threads=1"]
        if target == "interop":
            command.extend(["--skip", "handler::handler_service_", "--skip", "routing_service_"])
        run_tests(command, environment, minimum)
    run_tests(["cargo", "test", "--locked", "-p", "xray", "--test", "protobuf_interop",
               "--", "--ignored", "--nocapture", "--test-threads=1"], environment, 33)
    run_tests(["cargo", "test", "--locked", "-p", "xray", "--test", "interop", "handler::handler_service_",
               "--", "--ignored", "--nocapture", "--test-threads=1"], environment, 3)
    run_tests(["cargo", "test", "--locked", "-p", "xray", "--test", "interop", "routing_service_",
               "--", "--ignored", "--nocapture", "--test-threads=1"], environment, 1)
    run_tests(["cargo", "test", "--locked", "-p", "xray-core", "--lib", "pinned_go",
               "--", "--ignored", "--nocapture", "--test-threads=1"], environment, 5)


def native_binary() -> Path:
    metadata = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version=1"], cwd=ROOT, text=True
    ))
    target = Path(metadata["target_directory"])
    if os.environ.get("CARGO_BUILD_TARGET"):
        target /= os.environ["CARGO_BUILD_TARGET"]
    return target / "debug" / ("xray.exe" if os.name == "nt" else "xray")


def test_dns(go_binary: Path, rust_binary: Path) -> None:
    go_binary, rust_binary = go_binary.resolve(), rust_binary.resolve()
    if not go_binary.is_file() or not rust_binary.is_file() or go_binary == rust_binary:
        raise ValueError("DNS comparison requires distinct existing Go and Rust executables")
    if go_binary.name == rust_binary.name:
        raise ValueError("DNS comparison executable names must identify each engine distinctly")
    command = [sys.executable, "-B", str(ROOT / "rust" / "interop" / "dns_parity.py"),
               "--go", str(go_binary), "--rust", str(rust_binary)]
    print("+ " + " ".join(command), flush=True)
    result = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    print(result.stdout, end="", flush=True)
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr, flush=True)
    result.check_returncode()
    records = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    expected = {(engine, case) for engine in (go_binary.name, rust_binary.name) for case in DNS_CASES}
    observed = [(record.get("engine"), record.get("case")) for record in records]
    if len(observed) != len(expected) or set(observed) != expected:
        raise ValueError("expected all nine actual DNS cases exactly once per Go/Rust engine")


def test_udp(go_binary: Path, rust_binary: Path) -> None:
    go_binary, rust_binary = go_binary.resolve(), rust_binary.resolve()
    if (not go_binary.is_file() or not rust_binary.is_file()
            or go_binary == rust_binary or go_binary.name == rust_binary.name):
        raise ValueError("UDP comparison requires distinct existing Go and Rust executables")
    command = [sys.executable, "-B", str(ROOT / "rust" / "interop" / "udp_parity.py"),
               "--go", str(go_binary), "--rust", str(rust_binary)]
    print("+ " + " ".join(command), flush=True)
    result = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    print(result.stdout, end="", flush=True)
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr, flush=True)
    result.check_returncode()
    records = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    expected = {(engine, peer, case)
                for engine, peer in ((go_binary.name, rust_binary.name),
                                     (rust_binary.name, go_binary.name))
                for case in UDP_CASES}
    observed = [(record.get("engine"), record.get("peer"), record.get("case")) for record in records]
    if (len(observed) != len(expected) or set(observed) != expected
            or any((record.get("associations"), record.get("targets"), record.get("packets"))
                   != (4, 2, 8) for record in records)):
        raise ValueError(f"expected all {len(UDP_CASES)} actual UDP cases exactly once per opposite Go/Rust pair, "
                         "each with four associations, two targets and eight packets")


def test_hysteria_congestion(go_binary: Path, rust_binary: Path) -> None:
    go_binary, rust_binary = go_binary.resolve(), rust_binary.resolve()
    if (not go_binary.is_file() or not rust_binary.is_file()
            or go_binary == rust_binary or go_binary.name == rust_binary.name):
        raise ValueError("Hysteria comparison requires distinct existing Go and Rust executables")
    command = [sys.executable, "-B", str(ROOT / "rust" / "interop" / "hysteria_congestion_parity.py"),
               "--go", str(go_binary), "--rust", str(rust_binary)]
    print("+ " + " ".join(command), flush=True)
    result = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    print(result.stdout, end="", flush=True)
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr, flush=True)
    result.check_returncode()
    records = [json.loads(line) for line in result.stdout.splitlines() if line.strip()]
    expected = {(case, direction) for case in HYSTERIA_CONGESTION_CASES
                for direction in ("native-go", "go-native")}
    observed = [(record.get("case"), record.get("direction")) for record in records]
    if (len(observed) != len(expected) or set(observed) != expected
            or any(record.get("bytes") != 512_000
                   or not isinstance(record.get("seconds"), (int, float))
                   or not 0 < record["seconds"] < 12
                   or not isinstance(record.get("dropped"), list)
                   or len(record["dropped"]) != 2
                   or not all(isinstance(count, int) and count > 0 for count in record["dropped"])
                   for record in records)):
        raise ValueError("expected all 16 actual Hysteria congestion cases with 512KB and bidirectional loss")


def comparison_records(script: str, arguments: list[str]) -> list[dict]:
    command = [sys.executable, "-B", str(ROOT / "rust" / "interop" / script), *arguments]
    print("+ " + " ".join(command), flush=True)
    result = subprocess.run(command, cwd=ROOT, text=True, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE)
    print(result.stdout, end="", flush=True)
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr, flush=True)
    result.check_returncode()
    return [json.loads(line) for line in result.stdout.splitlines() if line.strip()]


def test_udp_sessions(go_binary: Path, rust_binary: Path) -> None:
    go_binary, rust_binary = go_binary.resolve(), rust_binary.resolve()
    udp_reference.engines(go_binary, rust_binary, False)
    reference_manifest = go_binary.parent / "REFERENCE-INFO.json"
    udp_reference.reference(go_binary, reference_manifest)
    maker_manifest = build_udp_sender_fixture.build(
        go_binary, reference_manifest, go_binary.parent / "sender-fixture")
    maker = Path(json.loads(maker_manifest.read_text(encoding="utf-8"))["maker_path"])
    common = ["--go", str(go_binary), "--rust", str(rust_binary),
              "--reference-manifest", str(reference_manifest)]
    affinity = comparison_records("udp_affinity_parity.py", common)
    udp_reference.complete(affinity, set(udp_affinity_parity.CASES), {"go", "rust"}, 8)
    if len(affinity) != 30 or any(record.get("targets") != 2
            or record.get("peer") != {"go": "rust", "rust": "go"}[record["engine"]]
            for record in affinity):
        raise ValueError("expected 30 opposite-engine UDP affinity comparisons")
    sender = comparison_records("udp_sender_presence_parity.py", common + [
        "--maker", str(maker), "--maker-manifest", str(maker_manifest)])
    udp_reference.complete(sender, udp_sender_presence_parity.CASES, {"go", "rust"}, 8)
    if len(sender) != 8 or any(record.get("targets") != 2
            or record.get("route_reselection") is not False
            or record.get("echo_counts") != ([4, 4] if "sender_absent_" in record["case"] else [8, 0])
            for record in sender):
        raise ValueError("expected eight sender-presence comparisons with source socket affinity")
    dynamic = comparison_records("udp_dynamic_outbound_parity.py", common)
    udp_reference.complete(dynamic, {"udp_handler_add_remove_retained_links"},
                           {"go", "rust"}, 8, associations=5)
    if any(record.get("targets") != 3 or record.get("mutations") != 4
           or record.get("missing_tag_drops") != 2
           or record.get("api_client") != go_binary.name for record in dynamic):
        raise ValueError("expected retained UDP links through four handler mutations")


def test_hysteria_rebinding(go_binary: Path, rust_binary: Path) -> None:
    go_binary, rust_binary = go_binary.resolve(), rust_binary.resolve()
    udp_reference.engines(go_binary, rust_binary, False)
    records = comparison_records("hysteria_rebinding_parity.py", [
        "--go", str(go_binary), "--rust", str(rust_binary)])
    expected = {(case, direction) for case in ("bbr-standard", "brutal")
                for direction in ("native-go", "go-native")}
    observed = [(record.get("case"), record.get("direction")) for record in records]
    if len(observed) != 4 or set(observed) != expected:
        raise ValueError("expected four actual Hysteria rebinding comparisons")
    for record in records:
        phases = record.get("phases", [])
        if (record.get("same_tcp_stream") is not True
                or record.get("one_quic_connection") is not True
                or record.get("metadata_checked") is not True
                or record.get("path_challenge_frames") != 0
                or [phase.get("kind") for phase in phases] != ["initial", "new-port", "new-ip"]
                or any(phase.get("bytes") != 65_536 or phase.get("fresh_stream_bytes") != 16_384
                       or not phase.get("admitted_source")
                       or len(phase.get("packets", [])) != 2
                       or not all(isinstance(count, int) and count > 0 for count in phase["packets"])
                       for phase in phases)):
            raise ValueError("rebinding evidence must preserve the connection and verify each changed source")


def test_dns_http2(go_binary: Path, rust_binary: Path) -> None:
    go_binary, rust_binary = go_binary.resolve(), rust_binary.resolve()
    udp_reference.engines(go_binary, rust_binary, False)
    reference_manifest = go_binary.parent / "REFERENCE-INFO.json"
    manifest = build_dns_http2_fixture.build(
        go_binary, reference_manifest, go_binary.parent / "dns-http2-fixture")
    fixture = Path(json.loads(manifest.read_text(encoding="utf-8"))["fixture_path"])
    records = comparison_records("dns_http2_parity.py", [
        "--go", str(go_binary), "--rust", str(rust_binary),
        "--reference-manifest", str(reference_manifest), "--fixture", str(fixture),
        "--fixture-manifest", str(manifest)])
    dns_http2_reference.complete(records, {"go", "rust"})


def test_hysteria_reno(go_binary: Path, rust_binary: Path) -> None:
    go_binary, rust_binary = go_binary.resolve(), rust_binary.resolve()
    udp_reference.engines(go_binary, rust_binary, False)
    records = comparison_records("hysteria_reno_parity.py", [
        "--go", str(go_binary), "--rust", str(rust_binary)])
    observed = [(record.get("case"), record.get("direction")) for record in records]
    if (len(observed) != 2 or set(observed) != {("source-reno", "native-go"), ("source-reno", "go-native")}
            or any(record.get("bytes") != 512_000
                   or not isinstance(record.get("dropped"), list)
                   or len(record["dropped"]) != 2
                   or not all(isinstance(count, int) and count > 0 for count in record["dropped"])
                   for record in records)):
        raise ValueError("expected two actual source Reno comparisons with 512KB and bidirectional loss")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "target" / "go-reference")
    parser.add_argument("--build-only", action="store_true", help="build all peers without running Rust tests")
    parser.add_argument("--rust-binary", type=Path,
                        help="native CLI for DNS/UDP comparisons (default: Cargo debug output)")
    args = parser.parse_args(argv)
    peers = build_peers(args.output)
    if not args.build_only:
        test_peers(peers)
        rust_binary = args.rust_binary or native_binary()
        test_dns(Path(peers["XRAY_GO_BINARY"]), rust_binary)
        test_udp(Path(peers["XRAY_GO_BINARY"]), rust_binary)
        test_hysteria_congestion(Path(peers["XRAY_GO_BINARY"]), rust_binary)
        test_hysteria_reno(Path(peers["XRAY_GO_BINARY"]), rust_binary)
        test_hysteria_rebinding(Path(peers["XRAY_GO_BINARY"]), rust_binary)
        test_udp_sessions(Path(peers["XRAY_GO_BINARY"]), rust_binary)
        test_dns_http2(Path(peers["XRAY_GO_BINARY"]), rust_binary)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        print(f"interoperability failed: {error}", file=sys.stderr)
        sys.exit(1)
