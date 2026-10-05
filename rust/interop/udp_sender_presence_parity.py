"""Raw protobuf Sender presence: original Go peer versus independent SOCKS wire.

The fixture config maker uses pinned Go JSON Build then removes only SenderSettings
on the primary Freedom handler. It does not modify either compared core process.
"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
from contextlib import ExitStack
import udp_reference

spec = importlib.util.spec_from_file_location("udp", Path(__file__).resolve().with_name("udp_affinity_parity.py"))
fixture = importlib.util.module_from_spec(spec)
spec.loader.exec_module(fixture)


def run(binary, maker, engine, absent, disabled):
    case = f"socks_pb_sender_{'absent' if absent else 'present'}_{'disabled' if disabled else 'default'}_cone"
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="xray-pb-udp-origin-")))
        echoes = [fixture.Echo(), fixture.Echo()]
        for echo in echoes:
            stack.callback(echo.close)
        port = fixture.free_port()
        config = {
            "log": {"loglevel": "debug"},
            "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                          "settings": {"udp": True, "ip": "127.0.0.1"}}],
            "outbounds": [{"tag": "selected", "protocol": "freedom", "settings": {}},
                          {"tag": "changed-route", "protocol": "blackhole", "settings": {}}],
            "routing": {"rules": [{"network": "udp", "port": str(echoes[1].endpoint[1]),
                                   "outboundTag": "changed-route"}]},
        }
        source = directory / "config.json"
        source.write_text(json.dumps(config), encoding="utf-8")
        wire = directory / "config.pb"
        subprocess.run([str(maker), str(source), str(wire), "absent" if absent else "present"],
                       check=True, capture_output=True)
        environment = dict(os.environ)
        for key in ("XRAY_LOCATION_CONFDIR", "xray.location.confdir", "XRAY_CONE_DISABLED", "xray.cone.disabled"):
            environment.pop(key, None)
        if disabled:
            environment["XRAY_CONE_DISABLED"] = "true"
            environment["xray.cone.disabled"] = "true"
        log_path = directory / "process.log"
        logs = stack.enter_context(log_path.open("wb"))
        process = subprocess.Popen([str(binary), "run", "-format", "protobuf", "-c", str(wire)],
            env=environment, stdout=logs, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        def close():
            process.terminate()
            try: process.wait(timeout=3)
            except subprocess.TimeoutExpired: process.kill(); process.wait(timeout=3)
        stack.callback(close)
        try:
            deadline = time.monotonic() + 8
            while True:
                if process.poll() is not None:
                    raise AssertionError(f"peer exited {process.returncode}")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.2): break
                except OSError:
                    if time.monotonic() > deadline: raise
                    time.sleep(.05)
            count = 0
            for association in range(4):
                control = stack.enter_context(socket.create_connection(("127.0.0.1", port), timeout=3))
                control.sendall(b"\x05\x01\x00")
                assert fixture.read_exact(control, 2) == b"\x05\x00"
                control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
                assert fixture.read_exact(control, 3) == b"\x05\x00\x00"
                relay = fixture.read_address(control)
                sender = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                sender.bind(("127.0.0.1", 0)); sender.settimeout(3)
                for iteration in range(2):
                    requested = echoes[iteration].endpoint
                    expected = requested if absent else echoes[0].endpoint
                    payload = f"{engine}/{case}/{association}/{iteration}".encode()
                    sender.sendto(b"\x00\x00\x00" + fixture.address(requested) + payload, relay)
                    packet, source = sender.recvfrom(65535)
                    assert source == relay
                    assert packet == b"\x00\x00\x00" + fixture.address(expected) + payload, (packet, expected)
                    count += 1
            assert [len(echo.received) for echo in echoes] == ([4, 4] if absent else [8, 0])
            for echo in echoes:
                assert len(set(echo.sources.values())) == (4 if echo.received else 0), "one UDP socket per association required"
            if absent:
                assert set(echoes[0].sources.values()) == set(echoes[1].sources.values()), "changed target must reuse selected association socket"
            return {"engine": engine, "case": case, "associations": 4, "targets": 2,
                    "packets": count, "echo_counts": [len(echo.received) for echo in echoes],
                    "route_reselection": False}
        except BaseException:
            logs.flush()
            print(log_path.read_text(encoding="utf-8", errors="replace"))
            raise


CASES = {f"socks_pb_sender_{presence}_{cone}_cone" for presence in ("absent", "present") for cone in ("default", "disabled")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", type=Path, required=True)
    parser.add_argument("--reference-manifest", type=Path, required=True)
    parser.add_argument("--rust", type=Path)
    parser.add_argument("--maker", type=Path, required=True)
    parser.add_argument("--maker-manifest", type=Path, required=True)
    parser.add_argument("--go-only", action="store_true")
    options = parser.parse_args()
    go_peer = udp_reference.reference(options.go, options.reference_manifest)
    udp_reference.sender_maker(options.maker, options.maker_manifest, go_peer)
    engines = udp_reference.engines(options.go, options.rust, options.go_only)
    records = []
    for engine, binary in engines:
        for absent in (False, True):
            for disabled in (False, True):
                record = run(binary, options.maker.resolve(), engine, absent, disabled)
                records.append(record)
                print(json.dumps(record), flush=True)
    udp_reference.complete(records, CASES, {label for label, _ in engines}, 8)
    for record in records:
        expected = [4, 4] if "_absent_" in record["case"] else [8, 0]
        if record.get("echo_counts") != expected or record.get("route_reselection") is not False or record.get("targets") != 2:
            raise ValueError("Sender evidence omitted its target/route preservation proof")


if __name__ == "__main__": main()
