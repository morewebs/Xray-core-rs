# Native Rust migration

This workspace is an active port of Xray-core, targeting full feature parity.
It is **not yet a complete replacement** for the Go executable. See
[MIGRATION.md](MIGRATION.md) for the work queue and completion requirements.
Unsupported configuration currently fails explicitly.

Build and run from the repository root:

```sh
cargo build --release --locked
cargo run -- run -c rust/examples/socks-direct.json -test
cargo run -- run -c rust/examples/socks-direct.json
cargo run -- uuid -i example
cargo run -- x25519
```

The executable is `target/release/xray` (`xray.exe` on Windows). No Go runtime,
Go subprocess, or Go FFI is used by the Rust implementation.

Integrated TCP proxy paths include SOCKS4/4a/5, HTTP CONNECT and basic forwarding,
dokodemo, base VLESS, VMess AEAD, Trojan and legacy Shadowsocks AEAD, with direct,
blackhole and proxy outbounds. TCP, TLS, WebSocket, HTTP Upgrade and HTTP/1.1
XHTTP are composed through stream settings. Freedom applies source-compatible
default private-address blocking and ordered `finalRules`, including checks on
resolved domain addresses. Owned loopback interoperability fixtures explicitly
allow only their test destination.

JSONC/YAML/TOML loading, source-derived merging, key/certificate/ECH CLI utilities,
level-zero policy timeouts, user/system traffic counters, online-user lifecycle,
and file/access logging are implemented. Configured DNS, FakeDNS pools,
observatories, routing balancers, management services, mux/reverse, proxy UDP,
MASQUE, Hysteria, WireGuard and optional TUN have native adapters with varying
mode and platform coverage. All preserved protobuf schemas generate Rust
messages and service bindings; configuration conversion rejects unsupported
fields explicitly, and bindings alone do not implement service behavior.

Tested library components additionally cover DNS, encrypted DNS, geodata, routing
balancers, UDP codecs, final masks, WireGuard packet processing, TUN primitives,
mux/reverse, Hysteria, and REALITY authentication and a strict native client.
Their runtime/configuration coverage varies; consult `notes/`,
[AGENT_WORK.md](AGENT_WORK.md), and the current
[migration audit](../Docs/MIGRATION_STATUS.md). Full REALITY fingerprint
behavior, all encryption/Vision and UDP combinations, advanced XHTTP,
complete HTTP proxy semantics, management/profile services and broad platform
support still require parity evidence. Some selectors are rejected with named
errors, including FakeDNS sniffing, automatic TUN route/DNS installation,
the geodata download scheduler and the metrics pprof endpoint.

Run validation:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

The tests include known protocol bytes, malformed input, authenticated local proxy
chains, large payloads, half-closed connections, cancellation and listener rollback.
Cross-implementation and cross-platform coverage must expand before claiming
full Go parity. Go production sources were retired; pinned test history remains.

Run all actual Go/Rust interoperability targets and fixture tests:

```sh
python -B rust/interop/run.py
```

Requires Python 3.12+, Git history containing pre-removal commit
`b032f4c645a97f3b0fd02d5946cddbe99e65cab3`, Go (the pinned module requires
1.27) and Cargo. The driver extracts that revision in a temporary directory,
builds the Go reference plus four peers using read-only module dependencies,
and supplies all five `XRAY_*GO*` variables. Provenance and executable hashes
are written to `target/go-reference/REFERENCE-INFO.json`.

Individual process tests accept `XRAY_GO_BINARY`; ignored component fixtures
additionally use `XRAY_REALITY_GO_SERVER`, `XRAY_REALITY_GO_CLIENT`,
`XRAY_SS2022_GO_PEER` and `XRAY_XDRIVE_GO_FIXTURE`. Without variables the
process tests print skips and component fixtures stay ignored. A normal
workspace test run alone does not demonstrate cross-implementation exchanges.
