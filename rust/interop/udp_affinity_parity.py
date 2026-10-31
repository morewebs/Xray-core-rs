#!/usr/bin/env python3
"""Independent SOCKS UDP client: cross Go/Rust nonmux proxy packet exchanges.

Never builds executables. Every family runs both outbound/inbound directions,
four associations across two independently bound echo destinations with repeated
payloads. All sockets and resolver names remain on loopback.
"""
from __future__ import annotations

import argparse
import base64
from contextlib import ExitStack
import errno
import hashlib
import json
import os
import random
import re
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

import udp_reference

CASES = ("vmess_aes_boundary_udp", "vmess_chacha_boundary_udp",
         "legacy_aes128_cone_disabled", "legacy_aes256_cone_disabled",
         "legacy_chacha_cone_disabled", "legacy_xchacha_cone_disabled",
         "modern_aes128_cone_disabled", "modern_aes256_cone_disabled",
         "modern_chacha_cone_disabled", "socks_cone_disabled",
         "socks_auth_cone_disabled", "trojan_cone_disabled",
         "vless_udp_cone_disabled", "vmess_aes_udp_cone_disabled",
         "vmess_chacha_udp_cone_disabled")


def hysteria_stream(server):
    # Reuse the repository's public, static interoperability certificate data.
    source = (Path(__file__).resolve().parents[1] / "xray/tests/interop.rs").read_text()
    def pem(name):
        fixture = re.search(r'const ' + name + r': &str = r#"(.*?)"#;', source, re.S)
        assert fixture is not None, f"missing TLS fixture {name}"
        return fixture.group(1).splitlines()
    certificate = pem("TEST_CERTIFICATE")
    tls = ({"certificates": [{"certificate": certificate, "key": pem("TEST_PRIVATE_KEY")}]} if server
           else {"serverName": "interop.xray.test", "pinnedPeerCertSha256": hashlib.sha256(
               base64.b64decode("".join(certificate[1:-1]))).hexdigest()})
    return {"network": "hysteria", "security": "tls", "tlsSettings": tls,
        "hysteriaSettings": {"version": 2, **({} if server else {"auth": "udp-parity-secret"})},
        "finalmask": {"quicParams": {"congestion": "reno"}}}


def read_exact(stream, count):
    result = bytearray()
    while len(result) < count:
        chunk = stream.recv(count - len(result))
        if not chunk:
            raise EOFError("proxy control closed before handshake response")
        result.extend(chunk)
    return bytes(result)


def read_address(stream):
    family = read_exact(stream, 1)[0]
    if family == 1:
        host = socket.inet_ntop(socket.AF_INET, read_exact(stream, 4))
    elif family == 4:
        host = socket.inet_ntop(socket.AF_INET6, read_exact(stream, 16))
    elif family == 3:
        host = read_exact(stream, read_exact(stream, 1)[0]).decode("ascii")
    else:
        raise AssertionError(f"invalid SOCKS address family {family}")
    return host, struct.unpack("!H", read_exact(stream, 2))[0]


def address(endpoint):
    return b"\x01" + socket.inet_aton(endpoint[0]) + struct.pack("!H", endpoint[1])


class Echo:
    def __init__(self):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.socket.bind(("127.0.0.1", 0))
        self.socket.settimeout(0.1)
        self.endpoint = self.socket.getsockname()
        self.stop = threading.Event()
        self.received = []
        self.sources = {}
        self.worker = threading.Thread(target=self.run, daemon=True)
        self.worker.start()

    def run(self):
        while not self.stop.is_set():
            try:
                payload, source = self.socket.recvfrom(65535)
                self.received.append(payload)
                self.sources[payload] = source
                self.socket.sendto(payload, source)
            except socket.timeout:
                continue
            except OSError:
                return

    def close(self):
        self.stop.set()
        self.socket.close()
        self.worker.join(timeout=1)


class CutRelay:
    """Transparent TCP carrier break: leaves SOCKS UDP source associations alive."""
    def __init__(self, endpoint):
        self.endpoint = endpoint
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.listener.settimeout(0.1)
        self.port = self.listener.getsockname()[1]
        self.stop = threading.Event()
        self.lock = threading.Lock()
        self.connections = []
        self.accepted = 0
        self.worker = threading.Thread(target=self.run, daemon=True)
        self.worker.start()

    def run(self):
        while not self.stop.is_set():
            try:
                client, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            try:
                remote = socket.create_connection(self.endpoint, timeout=3)
                remote.settimeout(None)
            except OSError:
                client.close()
                continue
            with self.lock:
                self.connections.append((client, remote))
                self.accepted += 1
            threading.Thread(target=self.copy, args=(client, remote), daemon=True).start()
            threading.Thread(target=self.copy, args=(remote, client), daemon=True).start()

    @staticmethod
    def copy(source, destination):
        try:
            while data := source.recv(65535):
                destination.sendall(data)
        except OSError:
            pass
        finally:
            for stream in (source, destination):
                try: stream.shutdown(socket.SHUT_RDWR)
                except OSError: pass

    def cut(self):
        with self.lock:
            connections, self.connections = self.connections, []
        for pair in connections:
            for stream in pair:
                try: stream.shutdown(socket.SHUT_RDWR)
                except OSError: pass
                stream.close()

    def close(self):
        self.stop.set()
        self.listener.close()
        self.cut()
        self.worker.join(timeout=1)


#: Windows hands out ephemeral ports consecutively while this host excludes long
#: runs of them inside the dynamic range (measured UDP runs of 398, 199, 135 and
#: 98 consecutive ports), so asking for an ephemeral port repeatedly can sit
#: entirely inside one excluded run and fail with WSAEACCES (10013). Sample the
#: range with a stride coprime to its size so consecutive attempts are thousands
#: of ports apart.
PORT_RANGE = (49152, 65536)
PORT_STRIDE = 7919


def free_port():
    """A port that is free for TCP and UDP at the same time."""
    span = PORT_RANGE[1] - PORT_RANGE[0]
    start = random.SystemRandom().randrange(span)
    for attempt in range(64):
        port = PORT_RANGE[0] + (start + attempt * PORT_STRIDE) % span
        endpoint = ("127.0.0.1", port)
        try:
            with socket.socket() as reservation:
                reservation.bind(endpoint)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as datagram:
                    datagram.bind(endpoint)
                    return port
        except OSError as error:
            if (error.errno not in (errno.EACCES, errno.EADDRINUSE)
                    and getattr(error, "winerror", None) not in (10013, 10048)):
                raise
    raise OSError("no candidate port was available for both TCP and UDP")


class Process:
    def __init__(self, binary, config, port, directory, name, cone_disabled=False):
        config = {**config, "log": {"loglevel": "debug"}}
        if config["inbounds"][0]["protocol"] == "hysteria":
            # QUIC has no TCP accept probe. An owned extra SOCKS listener proves
            # process startup without pretending that it is a QUIC handshake.
            port = free_port()
            config = {**config, "inbounds": [*config["inbounds"], {
                "tag": "readiness", "listen": "127.0.0.1", "port": port,
                "protocol": "socks", "settings": {"auth": "noauth"}}]}
        path = directory / (name + ".json")
        path.write_text(json.dumps(config), encoding="utf-8")
        environment = dict(os.environ)
        for key in ("XRAY_LOCATION_CONFDIR", "xray.location.confdir"):
            environment.pop(key, None)
        for key in ("XRAY_CONE_DISABLED", "xray.cone.disabled"):
            environment.pop(key, None)
        if cone_disabled:
            # These records exercise ordinary UDP command2, independently of
            # the default implicit XUDP path used by VLESS and VMess.
            environment["XRAY_CONE_DISABLED"] = "true"
            environment["xray.cone.disabled"] = "true"
        self.log_path = directory / (name + ".log")
        self.logs = self.log_path.open("wb")
        self.process = subprocess.Popen([str(binary), "run", "-c", str(path)], env=environment,
            stdout=self.logs, stderr=subprocess.STDOUT,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0)
        deadline = time.monotonic() + 5
        try:
            while True:
                if self.process.poll() is not None:
                    self.logs.flush()
                    raise AssertionError(f"{binary.name} startup exited: {(directory / (name + '.log')).read_text(errors='replace')}")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                        return
                except OSError:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.01)
        except BaseException:
            self.close()
            raise

    def report_failure(self, exc_type, exc, traceback):
        if exc_type is not None:
            self.logs.flush()
            print(f"UDP fixture {self.log_path.name}:\n{self.log_path.read_text(errors='replace')[-16384:]}", file=sys.stderr)
        return False

    def close(self):
        self.process.terminate()
        try:
            self.process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait(timeout=3)
        self.logs.close()


def configurations(case, proxy_port, entry_port):
    case = case.removesuffix("_cone_disabled").replace("_boundary_udp", "_udp")
    if case.startswith(("legacy_", "modern_")):
        methods = {"legacy_aes128": "aes-128-gcm", "legacy_aes256": "aes-256-gcm",
            "legacy_chacha": "chacha20-ietf-poly1305", "legacy_xchacha": "xchacha20-ietf-poly1305",
            "modern_aes128": "2022-blake3-aes-128-gcm", "modern_aes256": "2022-blake3-aes-256-gcm",
            "modern_chacha": "2022-blake3-chacha20-poly1305"}
        method = methods[case]
        password = base64.b64encode(bytes(range(16 if case == "modern_aes128" else 32))).decode() if case.startswith("modern_") else "udp-parity-password"
        protocol = "shadowsocks"
        inbound = {"method": method, "password": password, "network": "tcp,udp"}
        outbound = {"servers": [{"address": "127.0.0.1", "port": proxy_port, "method": method, "password": password}]}
    elif case.startswith("socks"):
        protocol = "socks"
        inbound = {"auth": "password" if case == "socks_auth" else "noauth", "udp": True, "ip": "127.0.0.1"}
        remote = {"address": "127.0.0.1", "port": proxy_port}
        if case == "socks_auth":
            inbound["accounts"] = [{"user": "udp-user", "pass": "udp-password"}]
            remote["users"] = inbound["accounts"]
        outbound = {"servers": [remote]}
    elif case == "hysteria":
        protocol = "hysteria"
        inbound = {"version": 2, "users": [{"auth": "udp-parity-secret"}]}
        outbound = {"version": 2, "address": "127.0.0.1", "port": proxy_port}
    elif case == "trojan":
        protocol = "trojan"
        inbound = {"clients": [{"password": "udp-parity-password"}]}
        outbound = {"servers": [{"address": "127.0.0.1", "port": proxy_port, "password": "udp-parity-password"}]}
    elif case.startswith(("vless_", "vmess_")):
        identity = "00112233-4455-6677-8899-aabbccddeeff"
        protocol = "vless" if case.startswith("vless_") else "vmess"
        inbound = {"clients": [{"id": identity}]}
        user = {"id": identity}
        if protocol == "vless":
            inbound["decryption"] = "none"
            user["encryption"] = "none"
        else:
            user["security"] = "aes-128-gcm" if case.startswith("vmess_aes_") else "chacha20-poly1305"
        outbound = {"vnext": [{"address": "127.0.0.1", "port": proxy_port, "users": [user]}]}
    else:
        raise AssertionError(f"unknown case {case}")
    common = {"log": {"access": "none", "error": "none"}, "policy": {"levels": {"0": {"connIdle": 5}}}}
    server = {**common, "dns": {"hosts": {"udp-echo.parity.test": "127.0.0.1"}},
        "inbounds": [{"listen": "127.0.0.1", "port": proxy_port, "protocol": protocol, "settings": inbound}],
        "outbounds": [{"protocol": "freedom", "settings": {"domainStrategy": "UseIPv4", "finalRules": [{"action": "allow", "network": "udp", "ip": ["127.0.0.1/32"]}]}}]}
    client = {**common, "inbounds": [{"listen": "127.0.0.1", "port": entry_port, "protocol": "socks", "settings": {"auth": "noauth", "udp": True, "ip": "127.0.0.1"}}],
        "outbounds": [{"protocol": protocol, "settings": outbound, "mux": {"enabled": False}}]}
    if case == "vless_mux_reconnect":
        client["outbounds"][0]["mux"] = {"enabled": True}
    if case == "hysteria":
        server["inbounds"][0]["streamSettings"] = hysteria_stream(True)
        client["outbounds"][0]["streamSettings"] = hysteria_stream(False)
    return server, client


def exercise(outbound_binary, inbound_binary, case):
    with ExitStack() as stack:
        directory = Path(stack.enter_context(tempfile.TemporaryDirectory(prefix="xray-udp-parity-")))
        echoes = [Echo(), Echo()]
        for echo in echoes:
            stack.callback(echo.close)
        proxy_port, entry_port = free_port(), free_port()
        server, client = configurations(case, proxy_port, entry_port)
        cut_relay = None
        if case.endswith("_reconnect"):
            cut_relay = CutRelay(("127.0.0.1", proxy_port))
            stack.callback(cut_relay.close)
            client["outbounds"][0]["settings"]["vnext"][0]["port"] = cut_relay.port
        for binary, config, port, name in ((inbound_binary, server, proxy_port, "server"), (outbound_binary, client, entry_port, "client")):
            process = Process(binary, config, port, directory, name, cone_disabled=case.endswith(("_udp", "_cone_disabled")))
            stack.callback(process.close)
            stack.push(process.report_failure)
        associations = []
        for _ in range(4):
            control = stack.enter_context(socket.create_connection(("127.0.0.1", entry_port), timeout=3))
            control.sendall(b"\x05\x01\x00")
            assert read_exact(control, 2) == b"\x05\x00", "entry authentication failed"
            control.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
            assert read_exact(control, 3) == b"\x05\x00\x00", "entry UDP ASSOCIATE failed"
            relay = read_address(control)
            if relay[0] == "0.0.0.0":
                relay = ("127.0.0.1", relay[1])
            sender = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
            sender.bind(("127.0.0.1", 0))
            sender.settimeout(3)
            associations.append((sender, relay))
        count = 0
        before_cut = None
        for iteration in range(2):
            if iteration == 1 and cut_relay is not None:
                before_cut = cut_relay.accepted
                cut_relay.cut()
                # Let the cancelled carrier publish EOF to its packet lease;
                # the association/source socket itself remains open.
                time.sleep(0.1)
            for association, (sender, relay) in enumerate(associations):
                destination = association % 2
                for echo in [echoes[destination]]:
                    payload = f"{case}/{association}/{destination}/{iteration}".encode()
                    if "_boundary_udp" in case:
                        payload = payload.ljust(8111, b"v")
                    if case == "hysteria":
                        # Exceeds QUIC's 1200-byte frame budget, yet fits Go's
                        # 2048-byte proxy buffers; both directions reassemble.
                        payload += bytes(range(256)) * 7
                    # Go's SOCKS outbound sends the target in UDP_ASSOCIATE.
                    # Its server treats domains as TCP-peer IP plus learned UDP
                    # port; numeric targets would pin the echo's port instead.
                    domain = b"udp-echo.parity.test"
                    requested = echoes[1 - destination] if iteration == 1 and (("xudp" in case and not case.endswith("_reconnect")) or case.endswith("_cone_disabled")) else echo
                    target = b"\x03" + bytes([len(domain)]) + domain + struct.pack("!H", requested.endpoint[1]) if case.startswith("socks") else address(requested.endpoint)
                    sender.sendto(b"\x00\x00\x00" + target + payload, relay)
                    packet, source = sender.recvfrom(65535)
                    assert source == relay, ("reply relay changed", source, relay)
                    assert packet[:3] == b"\x00\x00\x00", "invalid or fragmented reply"
                    class PacketReader:
                        def __init__(self, data): self.data = data
                        def recv(self, count):
                            result, self.data = self.data[:count], self.data[count:]
                            return result
                    reader = PacketReader(packet[3:])
                    host, port = read_address(reader)
                    assert port == echo.endpoint[1] and host in ("127.0.0.1", "udp-echo.parity.test"), ("reply target crossed associations", host, port, echo.endpoint)
                    assert reader.data == payload, ("reply payload crossed associations", reader.data, payload)
                    count += 1
        assert [len(echo.received) for echo in echoes] == [4, 4], "echo delivery missing or duplicated"
        if cut_relay is not None:
            assert cut_relay.accepted > before_cut, "carrier was not replaced after disconnect"
            for association in range(4):
                destination = association % 2
                echo = echoes[destination]
                first = f"{case}/{association}/{destination}/0".encode()
                second = f"{case}/{association}/{destination}/1".encode()
                assert echo.sources[first] == echo.sources[second], "globalID did not retain its UDP socket across carriers"
        return {"engine": outbound_binary.name, "peer": inbound_binary.name, "case": case,
            "associations": 4, "targets": 2, "packets": count}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--go", type=Path, required=True)
    parser.add_argument("--reference-manifest", type=Path, required=True)
    parser.add_argument("--rust", type=Path)
    parser.add_argument("--go-only", action="store_true")
    parser.add_argument("--case", choices=CASES, action="append", help="focused diagnosis; complete gate omits this option")
    args = parser.parse_args()
    udp_reference.reference(args.go, args.reference_manifest)
    engines = udp_reference.engines(args.go, args.rust, args.go_only)
    selected = args.case or CASES
    if len(selected) != len(set(selected)):
        parser.error("duplicate --case selection")
    records = []
    for case in selected:
        pairs = [(engines[0], engines[0])] if args.go_only else [(engines[0], engines[1]), (engines[1], engines[0])]
        for (engine, outbound), (peer, inbound) in pairs:
            record = exercise(outbound, inbound, case)
            record.update(engine=engine, peer=peer)
            records.append(record)
            print(json.dumps(record), flush=True)
    udp_reference.complete(records, set(selected), {label for label, _ in engines}, 8)


if __name__ == "__main__":
    main()
