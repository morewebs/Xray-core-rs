"""Record and verify an explicitly instrumented native fixture binary.

This script builds nothing and never changes a trust store. Build commands are
recorded alongside binary/source hashes, and both binaries' option boundaries
are checked before writing provenance.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile

ROOT = next(p for p in Path(__file__).resolve().parents if (p/'rust/interop/dns_parity.py').is_file())
SOURCES = ['Cargo.toml', 'rust/xray/Cargo.toml', 'rust/xray-core/Cargo.toml',
           'rust/xray/src/main.rs', 'rust/xray-core/src/transport/tls.rs',
           'rust/xray-core/src/transport/tls_roots.rs',
           'vendor/rustls-native-certs-0.8.4/src/lib.rs',
           'vendor/rustls-native-certs-0.8.4/src/windows.rs']

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def option_boundary(binary, instrumented):
    with tempfile.TemporaryDirectory(prefix='xray-native-trust-boundary-') as tmp:
        config = Path(tmp)/'config.json'
        config.write_text('{}', encoding='utf-8')
        env = dict(os.environ)
        for key in ('XRAY_LOCATION_CONFDIR', 'xray.location.confdir'):
            env.pop(key, None)
        result = subprocess.run([str(binary), 'run', '-c', str(config), '--test', '--fixture-root-ca', str(Path(tmp)/'missing.pem')],
                                env=env, capture_output=True, timeout=10,
                                creationflags=subprocess.CREATE_NO_WINDOW if os.name == 'nt' else 0)
        text = (result.stdout + result.stderr).decode(errors='replace')
        assert result.returncode != 0, text
        expected = 'cannot read explicit fixture root CA' if instrumented else "unexpected argument '--fixture-root-ca'"
        assert expected in text, text

def verify_manifest(manifest_path, fixture, production):
    manifest = json.loads(Path(manifest_path).read_text(encoding='utf-8'))
    assert manifest['features'] == ['interop-trust']
    assert manifest['default_enabled'] is False
    assert manifest['release_package_enabled'] is False
    assert manifest['fixture']['sha256'] == digest(fixture)
    assert manifest['production']['sha256'] == digest(production)
    assert manifest['fixture']['sha256'] != manifest['production']['sha256']
    for relative, sha in manifest['sources'].items():
        assert digest(ROOT/relative) == sha, relative
    option_boundary(fixture, True)
    option_boundary(production, False)
    return manifest

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rust', type=Path, required=True)
    parser.add_argument('--production', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    fixture, production = args.rust.resolve(), args.production.resolve()
    assert fixture != production
    option_boundary(fixture, True)
    option_boundary(production, False)
    manifest = {
        'purpose': 'Explicit fixture-only RootCertStore injection, no ambient production trust override',
        'features': ['interop-trust'], 'default_enabled': False, 'release_package_enabled': False,
        'fixture': {'path': str(fixture), 'sha256': digest(fixture)},
        'production': {'path': str(production), 'sha256': digest(production)},
        'fixture_build_command': 'cargo build -p xray --features interop-trust --locked',
        'production_build_command': 'cargo build -p xray --locked',
        'sources': {relative: digest(ROOT/relative) for relative in SOURCES},
        'trust_installation': '--fixture-root-ca <owned PEM>; immutable explicit API, unavailable in default binaries',
        'toolchain': subprocess.check_output(['rustc', '--version'], text=True).strip(),
    }
    args.output.write_text(json.dumps(manifest, indent=2)+'\n', encoding='utf-8')
    verify_manifest(args.output, fixture, production)
    print(json.dumps({'manifest': str(args.output), 'fixture_sha256': manifest['fixture']['sha256'], 'production_sha256': manifest['production']['sha256']}))

if __name__ == '__main__':
    main()
