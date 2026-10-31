#!/usr/bin/env python3
"""Compare DNS policy races through real Go/Rust TCP proxy exchanges.

Uses freshly built executables provided by the caller; never builds either
implementation or contacts public DNS. All nameserver traffic stays on loopback.
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import tempfile
import threading
import time


class DnsFixture:
    def __init__(self, address: str, delay: float = 0, code: int = 0, tcp: bool = False, reject: bool = False):
        self.address, self.delay, self.code = address, delay, code
        self.tcp, self.reject = tcp, reject
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        if tcp:
            self.socket.listen()
        self.socket.settimeout(0.1)
        self.port = self.socket.getsockname()[1]
        self.queries = 0
        self.stop = threading.Event()
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while not self.stop.is_set():
            try:
                if self.tcp:
                    connection, peer = self.socket.accept()
                    connection.settimeout(2)
                    if self.reject:
                        self.queries += 1
                        connection.close()
                        continue
                    query = read_exact(connection, struct.unpack("!H", read_exact(connection, 2))[0])
                else:
                    query, peer = self.socket.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                return
            self.queries += 1
            offset = 12
            while query[offset]:
                offset += query[offset] + 1
            question = query[12:offset + 5]
            query_type = struct.unpack("!H", question[-4:-2])[0]
            answer = b""
            if self.code == 0 and query_type == 1:
                answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton(self.address)
            response = query[:2] + struct.pack("!HHHHH", 0x8180 | self.code, 1, int(bool(answer)), 0, 0) + question + answer
            if self.stop.wait(self.delay):
                return
            try:
                if self.tcp:
                    connection.sendall(struct.pack("!H", len(response)) + response)
                    connection.close()
                else:
                    self.socket.sendto(response, peer)
            except OSError:
                return

    def close(self):
        self.stop.set()
        self.socket.close()
        self.thread.join(timeout=1)


def read_exact(connection: socket.socket, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        chunk = connection.recv(count - len(chunks))
        if not chunk:
            raise EOFError("DNS proxy closed before its answer")
        chunks.extend(chunk)
    return bytes(chunks)


def query(connection: socket.socket, name: str, failure: bool = False) -> str:
    labels = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0"
    payload = struct.pack("!HHHHHH", 0x2a17, 0x100, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)
    connection.sendall(struct.pack("!H", len(payload)) + payload)
    try:
        response = read_exact(connection, struct.unpack("!H", read_exact(connection, 2))[0])
    except (TimeoutError, EOFError):
        if failure:
            return "denied/no-answer"
        raise
    _, flags, questions, answers, _, _ = struct.unpack("!HHHHHH", response[:12])
    if failure:
        assert answers == 0, "a denied DNS route must not return address records"
        return f"DNS-error-{flags & 15}"
    assert flags & 15 == 0 and questions == 1 and answers > 0, response.hex()
    offset = 12
    while response[offset]:
        offset += response[offset] + 1
    offset += 5
    for _ in range(answers):
        if response[offset] & 0xc0 == 0xc0:
            offset += 2
        else:
            while response[offset]:
                offset += response[offset] + 1
            offset += 1
        record_type, _, _, size = struct.unpack("!HHIH", response[offset:offset + 10])
        offset += 10
        if record_type == 1 and size == 4:
            return socket.inet_ntoa(response[offset:offset + size])
        offset += size
    raise AssertionError("proxy returned no IPv4 answer")


def exercise(binary: Path, case: str) -> dict:
    routed = case in ("routed_udp", "routed_tcp", "routed_domain_tcp", "local_tcp", "denied_doh")
    tcp = routed and case != "routed_udp"
    first = DnsFixture("192.0.2.1", 0 if routed else 0.12, 3 if case == "fallback" else 0, tcp, case == "denied_doh")
    second = DnsFixture("192.0.2.2", tcp=tcp)
    reservation = socket.socket()
    reservation.bind(("127.0.0.1", 0))
    port = reservation.getsockname()[1]
    reservation.close()
    same_policy = case == "race"
    tags = ["dns-a", "dns-a" if same_policy else "dns-b"]
    dns = {"enableParallelQuery": True, "queryStrategy": "UseIPv4", "servers": [
        {"address": "127.0.0.1", "port": fixture.port, "tag": tag, "timeoutMs": 1000}
        for fixture, tag in zip((first, second), tags)
    ]}
    if case == "system":
        dns = {"servers": [], "useSystemHosts": True}
    if routed:
        host = "resolver.invalid" if case == "routed_domain_tcp" else "127.0.0.1"
        scheme = "tcp+local" if case == "local_tcp" else "tcp"
        address = f"{scheme}://{host}:{first.port}" if tcp else "127.0.0.1"
        if case == "denied_doh":
            address = f"https://127.0.0.1:{first.port}/dns-query"
        dns = {"queryStrategy": "UseIPv4", "servers": [{"address": address, "port": first.port, "tag": "dns-a", "timeoutMs": 500}]}
    config = {
        "log": {"access": "none", "error": "none"}, "dns": dns,
        "inbounds": [{"tag": "edge", "listen": "127.0.0.1", "port": port,
                      "protocol": "dokodemo-door", "settings": {"address": "1.1.1.1", "port": 53, "network": "tcp"}}],
        "outbounds": [{"tag": "dns", "protocol": "dns", "settings": {}}, {"tag": "direct", "protocol": "freedom"}],
        "routing": {"rules": [{"inboundTag": ["dns-a", "dns-b"], "outboundTag": "direct"}]},
    }
    if routed:
        config["outbounds"][1] = ({"tag": "direct", "protocol": "blackhole"} if case == "denied_doh" else {"tag": "direct", "protocol": "freedom", "settings": {"redirect": f"127.0.0.1:{second.port}"}})
        config["routing"]["domainStrategy"] = "IPOnDemand"
    process = None
    try:
        with tempfile.TemporaryDirectory(prefix="xray-dns-parity-") as directory:
            config_path = Path(directory) / "config.json"
            config_path.write_text(json.dumps(config), encoding="utf-8")
            env = dict(os.environ)
            for key in ("XRAY_LOCATION_CONFDIR", "xray.location.confdir"):
                env.pop(key, None)
            process = subprocess.Popen([str(binary), "run", "-c", str(config_path)], env=env,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
            deadline = time.monotonic() + 5
            while True:
                if process.poll() is not None:
                    raise AssertionError(f"{binary.name} {case} exited during startup")
                try:
                    connection = socket.create_connection(("127.0.0.1", port), timeout=1)
                    break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.01)
            with connection:
                # Correctness probe, not a latency measurement: on a loaded host
                # the engine's first answer can exceed a tight budget with no
                # error anywhere in the chain. Wait generously; a real failure
                # still surfaces as a timeout.
                connection.settimeout(15)
                answer = query(connection, "localhost" if case == "system" else f"{case}.parity.test", failure=case == "denied_doh")
            if case == "denied_doh":
                assert first.queries == 0, "routed HTTPS must not bypass the blackhole"
            else:
                expected = "127.0.0.1" if case == "system" else "192.0.2.1" if case in ("priority", "local_tcp") else "192.0.2.2"
                assert answer == expected, (binary.name, case, answer, expected)
            if not routed and case != "system":
                assert first.queries and second.queries, "both policy groups must launch concurrently"
            if routed and case != "denied_doh":
                assert [first.queries, second.queries] == ([1, 0] if case == "local_tcp" else [0, 1]), "DNS transport must follow remote/local mode and selected outbound redirect"
            return {"engine": binary.name, "case": case, "answer": answer, "queries": [first.queries, second.queries]}
    finally:
        if process is not None:
            process.terminate()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=3)
        first.close()
        second.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--go", required=True, type=Path)
    parser.add_argument("--rust", required=True, type=Path)
    args = parser.parse_args()
    for binary in (args.go.resolve(), args.rust.resolve()):
        assert binary.is_file(), binary
        for case in ("race", "priority", "fallback", "system", "routed_udp", "routed_tcp", "routed_domain_tcp", "local_tcp", "denied_doh"):
            print(json.dumps(exercise(binary, case)), flush=True)


if __name__ == "__main__":
    main()
