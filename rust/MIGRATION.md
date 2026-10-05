# Rust migration

The goal is to replace the complete Go implementation with native Rust while
preserving configuration, protocol, CLI, and platform behavior. The Go sources
were removed from the production tree, but remain a reference in pinned git
history for independent tests. A buildable Rust workspace or source retirement
is not evidence of full feature parity. Full replacement is not yet established.

Baseline: commit `dcdfc57c`, 948 Go files, 137,610 nonblank lines counted by
PowerShell `Measure-Object -Line`. Source version: 26.9.9.

## Completion requirements

- All protocol and transport combinations supported by the reference work in Rust.
- JSON, JSONC, YAML, TOML, protobuf, config merging, and environment behavior match.
- DNS, routing, geodata, policy, stats, API, observatory, reverse, and lifecycle match.
- CLI commands and deployment artifacts use the native Rust executable.
- Windows, Linux, macOS, Android, and other supported platform paths have coverage.
- Compatibility fixtures and interoperability checks cover the migrated behavior.
- CI builds and tests Rust, and Go-only sources/dependencies can then be retired.

## Work queue

1. Shared protobuf bindings, address codecs, configuration, routing, lifecycle,
   CLI, and TCP SOCKS/HTTP/dokodemo to freedom/blackhole.
2. Proxy outbounds and UDP; VLESS, Trojan, Shadowsocks and VMess wire behavior.
3. TCP/TLS, WebSocket, HTTP upgrade, gRPC, XHTTP, REALITY, KCP, QUIC/Hysteria,
   XDRIVE, final masks, mux and XTLS/Vision.
4. DNS and geodata; complete routing, policy, logging, stats and management APIs.
5. WireGuard, TUN, platform integration, reverse, observation and complete CLI.
6. Cross-implementation testing, release migration and retirement of Go.

Unsupported options must fail explicitly; never silently downgrade security,
ignore routing conditions, or claim compatibility based only on parsing a field.

## Validation

Use `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`,
and `cargo test --workspace`. Live protocol tests use loopback sockets and bounded
timeouts. Preserve original protobuf files and golden wire bytes for compatibility.

The independent reference executable and four fixture peers are built from
pre-removal commit `b032f4c645a97f3b0fd02d5946cddbe99e65cab3`, using its pinned
Go module. They are never called by the production Rust implementation.

The opt-in integration harness uses `XRAY_GO_BINARY` and explicitly reports a
skip when it is absent. Historical bidirectional Go/Rust proxy cases cover
VMess AES-GCM/ChaCha, legacy Shadowsocks AEAD, SOCKS, HTTP, VLESS,
Trojan, TLS 1.2/1.3, and HTTP/1.1 XHTTP packet-up. See `notes/PARITY_AUDIT.md`.
The pinned fixture suites include native REALITY client/server, SS2022 TCP and
XDRIVE exchanges; those do not establish full transport or fingerprint parity.

Run `python -B rust/interop/run.py` with Python 3.12+, Git, Go and Cargo. The
driver builds all five independent references in a temporary source checkout,
sets every required environment variable, and runs the `interop` (91 unignored cases),
`transport_interop` (6), `xhttp_modes` (14), thirty-three ignored `protobuf_interop`
configuration cases, three explicit ignored HandlerService RPC/live-auth cases,
one ignored RoutingService comparison, and five ignored `pinned_go` fixture tests serially.
It then runs nine local DNS scenarios against both executables and requires
all eighteen engine/case records. These include denied routed DoH; successful
routed DoH and cleartext HTTP/2 DNS have separate trusted/owned-fixture evidence
in the current audit. A custom native
build location can be supplied with `--rust-binary`. Nineteen UDP cases run
in each opposite-engine direction, requiring thirty-eight distinct records with
eight exchanges, four associations and two targets each. These cover legacy
AEAD/XChaCha, SS2022 AES/ChaCha, SOCKS with/without authentication, Trojan,
VLESS and VMess AES/ChaCha, Hysteria fragmentation, implicit XUDP and retained
XUDP associations across reconnects. The latest strict checkpoint passed 147 actual
Cargo cases, 18 DNS records and 38 UDP records. The current driver additionally
requires sixteen BBR/Brutal loss/delay comparisons, four server-rebinding
comparisons, thirty UDP affinity comparisons, eight raw-protobuf Sender-presence
comparisons and two live outbound-manager comparisons. It builds a separate
pinned Go protobuf configuration maker for the Sender-presence cases; the
compared Go runtime remains unchanged. The current requirement is 153 Cargo
cases plus those process matrices; see the audit for executed
checkpoint results rather than treating required counts as a passing run.
`.github/workflows/rust.yml` runs the same driver on Linux.
Configured CI is pending execution until the job runs; local Windows passes
do not establish Linux, macOS, Android or other platform parity. The current
audit is [Docs/MIGRATION_STATUS.md](../Docs/MIGRATION_STATUS.md); September 19
pause handoffs remain historical records.
