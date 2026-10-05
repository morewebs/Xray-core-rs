"""Actual CLI DoH proof; fixture-only child trust, no system-store changes."""
from __future__ import annotations
import argparse
import hashlib
from datetime import datetime, timedelta, timezone
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import queue
import socket
import subprocess
import tempfile
import threading
import time
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

ROOT = next(p for p in Path(__file__).resolve().parents if (p / 'rust/interop/dns_parity.py').is_file())
spec = importlib.util.spec_from_file_location('dns_parity', ROOT / 'rust/interop/dns_parity.py')
dns = importlib.util.module_from_spec(spec)
spec.loader.exec_module(dns)

def certificates(directory):
    now = datetime.now(timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Isolated Xray DNS fixture root')])
    ca = x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.BasicConstraints(ca=True, path_length=0), True).sign(ca_key, hashes.SHA256())
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    leaf = x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'resolver.parity.test')])).issuer_name(ca_name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(days=1)).add_extension(x509.SubjectAlternativeName([x509.DNSName('resolver.parity.test'), x509.IPAddress(ipaddress.ip_address('127.0.0.1'))]), False).add_extension(x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), False).sign(ca_key, hashes.SHA256())
    for name, data in [('ca.pem', ca.public_bytes(serialization.Encoding.PEM)), ('leaf.pem', leaf.public_bytes(serialization.Encoding.PEM)), ('key.pem', key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))]:
        (directory/name).write_bytes(data)

def stop(process):
    if process is None: return
    process.terminate()
    try: process.wait(timeout=3)
    except subprocess.TimeoutExpired:
        process.kill(); process.wait(timeout=3)

def exercise(binary, fixture, engine, case, protocol_selector=False, environment_only=False):
    events = queue.Queue()
    process = server = None
    decoy = dns.DnsFixture('192.0.2.99', tcp=True, reject=True)
    try:
        with tempfile.TemporaryDirectory(prefix='xray-encrypted-dns-fixture-') as tmp:
            directory = Path(tmp)
            certificates(directory)
            server = subprocess.Popen([str(fixture), str(directory/'leaf.pem'), str(directory/'key.pem')], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
            def collect():
                for line in server.stdout: events.put(line.strip())
            threading.Thread(target=collect, daemon=True).start()
            tls_port = int(events.get(timeout=5))
            reservation = socket.socket()
            reservation.bind(('127.0.0.1', 0)); port = reservation.getsockname()[1]; reservation.close()
            trusted = case != 'routed_doh_untrusted' and not environment_only
            wrong_name = case == 'routed_doh_wrong_name'
            name = 'wrong.parity.test' if wrong_name else 'resolver.parity.test'
            settings = {
                'log': {'access': 'none', 'error': 'none'},
                'dns': {'queryStrategy': 'UseIPv4', 'servers': [{'address': f'https://{name}:{decoy.port}/dns-query', 'tag': 'dns-trusted', 'timeoutMs': 800}]},
                'inbounds': [{'tag': 'edge', 'listen': '127.0.0.1', 'port': port, 'protocol': 'dokodemo-door', 'settings': {'address': '1.1.1.1', 'port': 53, 'network': 'tcp'}}],
                'outbounds': [{'tag': 'dns', 'protocol': 'dns'}, {'tag': 'doh-route', 'protocol': 'freedom', 'settings': {'redirect': f'127.0.0.1:{tls_port}'}}],
                'routing': {'domainStrategy': 'IPOnDemand', 'rules': [{'inboundTag': ['dns-trusted'], 'domain': [f'full:{name}'], 'outboundTag': 'doh-route'}]},
            }
            if protocol_selector:
                settings['routing']['rules'][0]['protocol'] = ['https']
            config = directory/'config.json'; config.write_text(json.dumps(settings), encoding='utf-8')
            env = dict(os.environ)
            for key in ('XRAY_LOCATION_CONFDIR', 'xray.location.confdir', 'SSL_CERT_FILE', 'SSL_CERT_DIR', 'XRAY_INTEROP_CA_FILE'):
                env.pop(key, None)
            if environment_only:
                # Source Windows ignores both environment overrides. The good
                # DNS name still fails before HTTP reaches the fixture server.
                assert os.name == 'nt', 'Windows root-selection probe only'
                env['SSL_CERT_FILE'] = str(directory/'ca.pem')
                env['SSL_CERT_DIR'] = str(directory)
                env['GODEBUG'] = ','.join(item for item in env.get('GODEBUG', '').split(',') if item and not item.startswith('x509usefallbackroots='))
            elif engine == 'go':
                env['GODEBUG'] = ','.join(item for item in env.get('GODEBUG', '').split(',') if item and not item.startswith('x509usefallbackroots=')) + ',x509usefallbackroots=1'
                if trusted: env['XRAY_INTEROP_CA_FILE'] = str(directory/'ca.pem')
            command = [str(binary), 'run', '-c', str(config)]
            if engine == 'rust' and trusted: command += ['--fixture-root-ca', str(directory/'ca.pem')]
            process = subprocess.Popen(command, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
            deadline = time.monotonic()+5
            while True:
                assert process.poll() is None, process.stderr.read().decode(errors='replace')
                try: connection = socket.create_connection(('127.0.0.1', port), timeout=0.3); break
                except OSError:
                    if time.monotonic() >= deadline: raise
                    time.sleep(0.01)
            with connection:
                connection.settimeout(3)
                answer = dns.query(connection, f'{case}.query.parity.test', failure=not trusted or wrong_name)
            assert decoy.queries == 0, 'DoH bypassed selected configured Freedom redirect'
            if trusted and not wrong_name:
                assert answer == '192.0.2.23', answer
                event = json.loads(events.get(timeout=2))
                assert event['sni'] == name and event['authority'] == f'{name}:{decoy.port}', event
                assert event['protocol'] == 'HTTP/2.0' and event['path'] == '/dns-query', event
                assert events.empty(), 'unexpected duplicate DoH requests'
            else:
                time.sleep(0.1)
                assert events.empty(), 'invalid TLS identity/trust reached application DNS'
                event = None
            return {'engine': engine, 'case': case, 'answer': answer, 'decoy_queries': decoy.queries, 'fixture_request': event, 'protocol_selector': protocol_selector, 'environment_only': environment_only}
    finally:
        stop(process); stop(server); decoy.close()

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--go', type=Path, required=True)
    parser.add_argument('--rust', type=Path, required=True)
    parser.add_argument('--rust-production', type=Path, required=True)
    parser.add_argument('--rust-provenance', type=Path, required=True)
    parser.add_argument('--go-production', type=Path, help='Original reference for an additional Windows environment-negative comparison')
    parser.add_argument('--fixture', type=Path, default=ROOT/'target/go-reference-trusted/doh-fixture.exe')
    parser.add_argument('--case', action='append')
    parser.add_argument('--protocol-selector', action='store_true')
    args = parser.parse_args()
    from native_trust_fixture_manifest import verify_manifest
    native_provenance = verify_manifest(args.rust_provenance, args.rust.resolve(), args.rust_production.resolve())
    go_provenance = json.loads((args.go.resolve().parent/'REFERENCE-INFO.json').read_text(encoding='utf-8'))
    assert go_provenance['peers'][args.go.name]['sha256'] == hashlib.sha256(args.go.read_bytes()).hexdigest()
    fixture_provenance = json.loads((args.fixture.resolve().parent/'REFERENCE-INFO.json').read_text(encoding='utf-8'))
    assert fixture_provenance['peers'][args.fixture.name]['sha256'] == hashlib.sha256(args.fixture.read_bytes()).hexdigest()
    for engine, binary in [('go', args.go.resolve()), ('rust', args.rust.resolve())]:
        for case in args.case or ['routed_doh_success', 'routed_doh_untrusted', 'routed_doh_wrong_name']:
            record = exercise(binary, args.fixture.resolve(), engine, case, args.protocol_selector)
            manifest = json.loads((args.fixture.resolve().parent/'REFERENCE-INFO.json').read_text())
            record['reference_revision'] = manifest['reference_revision']
            record['fixture_trust_bootstrap_sha256'] = manifest['trust_bootstrap']['sha256']
            record['engine_binary_sha256'] = hashlib.sha256(binary.read_bytes()).hexdigest()
            record['fixture_binary_sha256'] = hashlib.sha256(args.fixture.read_bytes()).hexdigest()
            if engine == 'rust': record['native_fixture_provenance_sha256'] = hashlib.sha256(args.rust_provenance.read_bytes()).hexdigest()
            print(json.dumps(record), flush=True)
    if args.go_production:
        original = json.loads((args.go_production.resolve().parent/'REFERENCE-INFO.json').read_text(encoding='utf-8'))
        assert original['reference_revision'] == go_provenance['reference_revision']
        assert original['peers']['XRAY_GO_BINARY']['sha256'] == hashlib.sha256(args.go_production.read_bytes()).hexdigest()
        for engine, binary in [('go', args.go_production.resolve()), ('rust', args.rust_production.resolve())]:
            record = exercise(binary, args.fixture.resolve(), engine, 'routed_doh_environment_ignored', args.protocol_selector, environment_only=True)
            record['engine_binary_sha256'] = hashlib.sha256(binary.read_bytes()).hexdigest()
            record['reference_revision'] = original['reference_revision']
            record['native_fixture_used'] = False
            print(json.dumps(record), flush=True)
if __name__ == '__main__': main()
