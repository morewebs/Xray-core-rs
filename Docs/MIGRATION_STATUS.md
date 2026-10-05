# Migration audit — September 30, 2026

The production source tree is Rust, but **full Go feature and platform parity
is not complete**. The earlier Go source removal and root README completion
claim did not establish parity. This audit supersedes the September 19 pause
for current status; those handoffs are preserved as historical records.

## Delivery corrections

- Root build commands now build the native Cargo workspace; no nonexistent
  `./main` or production `go.mod` is required. Dependabot updates Cargo and
  Actions, with its obsolete Go-module entry removed.
- The Rust CI workflow again runs actual independent Go/Rust exchanges. Its
  driver builds the reference executable and all four fixture peers from
  pre-removal commit `b032f4c645a97f3b0fd02d5946cddbe99e65cab3` in a temporary
  directory with read-only Go dependencies. It sets every reference variable
  and runs all three process matrices, explicit protobuf and HandlerService cases, and
  five ignored component fixture tests. The driver rejects self-skip messages,
  empty/reduced test selections and ignored results even if Cargo exits
  successfully.
  It also runs nine bounded local DNS scenarios against each executable and
  nineteen UDP proxy cases in each opposite-engine direction. Missing,
  duplicate or incomplete exchange records fail the driver.
  CI configuration is not evidence that hosted jobs have run successfully.
- Native archives retain `partial` names and `full_go_parity: false` metadata.
  Five native CI targets are configured; Android, BSD, 32-bit and additional
  architectures remain explicitly unvalidated in `rust/packaging/targets.json`.
  Containers, signing, installers and broad OS-version coverage need separate
  validation. No release or deployment was published by this audit.

## Completed implementation in this audit

- Routing `domainStrategy` dispatch now uses the configured DNS resolver for
  address-dependent decisions. DNS waits participate in cancellation and idle
  budgets. Three routing regressions cover the bounded lookup/dispatch paths;
  they passed in the workspace checkpoint below.
- Native TLS now supports exact leaf pins, validated CA pins with complete
  served chains, alternate trusted verification names, client/server NSS key
  logging, CA issuance with bounded cache/renewal/reload, issuer-aware outbound
  client identities, and source-compatible certificate-directory resolution.
  All 20 TLS unit cases passed; six added real Go/Rust exchanges cover leaf
  pins, CA pins/full chains and alternate names in both directions. The
  [TLS note](../rust/notes/TLS.md) records supported behavior and limits.
- Protobuf conversion now carries supported DNS/FakeDNS, reverse/burst
  observatory apps, routing balancers, mux, sniffing exceptions, inbound port
  ranges, and expanded TLS/REALITY settings. Five actual Go configuration
  exchanges passed, covering the current apps in both directions and legacy
  reverse protobuf separately. Unsupported app/proxy/transport fields still
  produce named errors; this does not claim universal protobuf projection.

These changes close concrete migration gaps within their tested scope. The
validation rows below distinguish executed snapshots from pending gates.

## Resumed implementation work

After the first validated checkpoint below, the migration continued with code
changes. DNS policy-group parallel queries and system resolver/hosts discovery,
FakeDNS metadata/content sniffing, mutable proxy user accounts and expanded
protobuf projections passed a resumed strict comparison checkpoint: 88 Cargo
cases and eighteen DNS engine/case records. The previous package describes the
first source snapshot, and the current workspace cycle remains separate.

Protobuf now projects DNS modern/legacy rule policies, loopback sniffing,
WireGuard client/server account shapes, Hysteria auth/masquerade and supported
QUIC parameters, MASQUE endpoints/URI templates, the native TUN settings subset, TCP HTTP/noop header camouflage and every
socket-options protobuf field. Runtime guards still name socket/platform
selectors without connected behavior. DNS wire policy IDs (including zero) and ordered duplicate static-host
mappings survive conversion; system hosts are snapshotted when encoding.
JSON `fakedns+others` follows Go's builder alias to `fakedns`; direct protobuf
selectors preserve their original case and literal semantics through startup,
loopback and AddInbound typed projections. The CLI runtime loader retains the
typed protobuf model rather than erasing its origin through JSON serialization.
The checkpoint passed seventeen protobuf cases and three explicit
HandlerService comparisons, including live authentication before add, after
add/remove and after anonymous admission. TUN tests compile configuration
without opening privileged devices.

The next source increment adds native environment application before runtime
validation and protobuf conversion, using the Rust executable with a framed
configuration input and parent-liveness pipe. It also supports direct protobuf
HTTP headers with both request/response absent as identity codecs, legacy
Shadowsocks zero/multiple users and XChaCha, direct protobuf empty-password
accounts with source-compatible ignored IV flags, and expanded routing-service
reload behavior. These changes passed the current strict comparison gate:
102 Cargo cases, eighteen DNS records and twenty cross-engine UDP records,
including 160 actual UDP payload exchanges. The new workspace cycle remains
separate from the later checkpoint below. Windows UDP fixtures now reserve
both TCP and UDP before starting the process; production startup remains
unretried.

The next validated increment adds SS UDP-only listeners and ordered
NetworkList protobuf projections, legacy failure-authentication draining,
live outbound-manager changes, ordinary VLESS/VMess UDP adapters, and geodata
source schema/build/protobuf behavior. Geodata reloads without downloads now
share live matchers across routing, DNS and sniffing; a real two-core process
fixture checks scheduled reload, failed-file retention and recovery. HTTPS
asset downloads retain a named Chrome TLS handshake guard. Its full workspace
run passed 1,414 tests with zero failures and zero self-skips, followed by a
strict comparison run of 114 Cargo tests, eighteen DNS records and twenty-six
UDP records proving 208 payload exchanges. All 34 ordinarily ignored tests
were explicitly selected by the strict run. Formatting and strict Clippy
passed. The release archive below predates this increment.

The preceding strict checkpoint passed 124 Cargo cases, eighteen DNS records and
thirty-eight opposite-engine UDP records proving 304 payload exchanges, with
zero failures, ignored results or self-skips. It covers SS2022 AES multi-user
EIH chains and live user management, implicit VLESS/VMess XUDP, retained XUDP
associations across reconnects, Windows filesystem Unix listeners for HTTP,
VLESS, VMess and Trojan, and Hysteria fragmented UDP in both directions.
Native Hysteria regressions also cover cached-connection redial, session-ID
generation ownership and cancellation of child pumps. The full workspace
passed 1,442 tests with zero failures and self-skips across 41 summaries;
all 34 ignored tests were explicitly selected by the strict checkpoint.
Formatting and workspace/all-targets Clippy with warnings denied also passed.

Independent trusted-CA DNS fixtures additionally passed six actual Go/Rust
records for routed encrypted DNS and certificate/hostname rejection. This
proof uses process-local fixture trust; it does not change the Windows trust
store or the main reference executable. DNS h2c/pooling, native SS2022 relay,
VLESS/Trojan fallbacks, VMess packet-boundary corrections, routing protocol
prefix selectors and advanced XHTTP were subsequently integrated as the next
source increment. Its workspace/all-targets compile passed before the further
fallback alias/service-port additions. Focused core validation subsequently
passed 260 cases, with one component test left for the explicit strict run;
36 focused actual-process cases passed, including both relay engines, all
fallback families, tokenish padding, HTTP/2 stream-one and six fallback protobuf
exchanges. Thirty additional checked wire records passed: trusted/routed DNS,
h2c with gzip/redirects/pooling/cancellation and actual EDNS padding, VMess
8,111-byte packets and source-compatible oversized-packet drop state.
The integrated source passed 1,482 workspace tests with zero failures or self-skips
across 41 summaries. The strict driver passed 89 ordinary process, 6 transport,
12 XHTTP, 31 protobuf, 3 HandlerService, 1 RoutingService and 5 component tests
(147 Cargo cases), plus 18 DNS records and 38 UDP records proving 304 payloads.
All 40 tests ignored by the ordinary workspace run were explicitly executed by
the strict gate. Formatting and workspace/all-targets Clippy with warnings
denied passed after equivalent expression/type cleanup. Focused DNS validation
found and corrected a missing cancellation link
between `NetworkDns` shutdown and its pooled HTTP/2 client; all 101 focused
DNS cases subsequently passed. Runtime-generated DoH queries now use the
endpoint's EDNS padding policy, verified by actual TLS/H2 and independent Go/Rust
wire assertions. These results describe this validated source checkpoint;
the next congestion increment is outside that checkpoint. Native BBR/Brutal
controllers and the narrowly extended, original-licensed Quinn 0.11.12/
quinn-proto 0.11.18 crates are now integrated. Its baseline passed 19 native
auth/lifecycle tests and 16 actual CLI loss/delay records. Subsequent UDP affinity,
raw protobuf Sender presence, plaintext HTTP/2 and server rebinding are integrated
and passed locked workspace/all-targets compilation. The core passed 1,133 tests
(5 ignored component tests remain for the strict gate), five real QUIC controller
tests and eighteen proxy tests passed, and fourteen XHTTP process comparisons
passed. The public startup facade now erases its internal future layout, validated
with an ordinary downstream proxy crate. All 44 additional process records passed:
four Hysteria rebinding comparisons, thirty UDP affinity comparisons, eight raw
protobuf Sender-presence comparisons and two live outbound-manager comparisons,
including 320 additional UDP payload exchanges. The production BBR/Brutal event
driver matched the independently built pinned Go helper in all 143 cases and
237,083 controller events. Two deterministic vendor rebinding tests exposed
incorrect cumulative-counter/zero-latency fixture assumptions; their test-only
repair is applied and its rerun remains pending. Removed-handler retirement and
remote HTTP/Unix loader corrections are now integrated and passed workspace/
all-targets compilation. Their lockfile adjustment adds only existing `flate2`
and `httparse` dependencies to the CLI. Seven retirement tests passed; one
Hysteria default-restoration fixture failed and remains under investigation.
WireGuard equal-settings engine sharing was found inconsistent with the source's
per-handler devices and is being corrected. The remote process comparison,
declared Rust 1.89 minimum and next full workspace/strict/lint gate remain pending.
The remote comparison subsequently passed all 34 CLI validations. Routing
webhooks, cross-origin DNS redirects/retry, cached platform TLS-root selection
and source Reno are now integrated for central validation. The isolated Reno
engine matched 38 independently executed Go scenarios, 6,900 events and 194,264
state fields; production adapter/lifecycle evidence is still pending. Rust 1.89
was installed without changing the default toolchain; its workspace check remains
pending. The current strict driver requires 153 Cargo tests and the additional
session/congestion matrices. Required counts describe the gate, not a fresh pass.

## Validation boundary

Use `cargo fmt --all -- --check`,
`cargo clippy --workspace --all-targets --locked -- -D warnings`, and
`cargo test --workspace --locked` for the current native workspace. Missing
reference variables make the process interoperability tests self-skip; five
component, thirty-one protobuf, three HandlerService and one RoutingService interoperability tests remain ignored without a
separate run.

Use `python -B rust/interop/run.py` for actual historical-reference builds and
exchanges. It currently requires 89 unignored `interop`, six `transport_interop`, twelve `xhttp_modes`
cases, thirty-one ignored `protobuf_interop` configuration cases, three explicitly selected
HandlerService RPC/live-auth cases, one RoutingService comparison, and five `pinned_go`
library tests. `transport_interop` uses some Rust
library transports rather than CLI transport setup; fixture evidence does not
prove full configuration, security fingerprint or operating-system parity.
The same driver runs `dns_parity.py` and requires eighteen records for nine
scenarios per engine: policy races, priority/fallback, system lookup, routed
UDP/TCP/domain TCP, local TCP, and denied routed DoH. These checks use owned
loopback fixtures rather than public DNS. The denied-DoH case establishes that
blackhole routing prevents upstream connections. Successful routed encrypted
DNS has separate trusted-fixture evidence outside this main DNS matrix.
The current UDP helper requires thirty-eight distinct opposite-engine/case records covering
legacy AES128/AES256/ChaCha/XChaCha, SS2022 AES128/AES256/ChaCha, SOCKS with and
without authentication, Trojan, VLESS, VMess AES/ChaCha, Hysteria, default
implicit XUDP and XUDP/mux reconnects. Each record proves eight payload exchanges
across four source associations and two targets; source-compatible associations
retain a fixed destination. The initial Go-to-Go fixture baseline is separate
from the actual Go/Rust comparison, which passed all thirty-eight records in the
latest checkpoint. Ordinary VLESS/VMess command 2 and default implicit XUDP
have separate cases. Reconnect cases verify the retained NAT source; Hysteria
cases use packets large enough to require fragmentation.

The delivery audit executed these local Windows checks:

| Check | Result | Boundary |
|---|---|---|
| `python -B rust/interop/run.py --build-only` | All five pinned references built | Go 1.27.0, exact pre-removal revision, read-only module dependencies; no Rust exchange claimed by a build |
| Packaging Python contract suite | 8 passed | Fixture archives, host/compiler rejection, provenance/digests and failure propagation; no platform certification |
| Interoperability evidence-gate Python suite | 8 passed | Rejects self-skips/empty selections, ignored counts, missing/duplicate DNS or UDP records, self-peer UDP records and incomplete UDP exchanges; propagates process failures and checks every Cargo target receives all references. Gate tests do not execute process scenarios |
| Latest strict comparison checkpoint (migration lead) | 147 passed, 0 failed, 0 ignored; zero self-skips, plus 18 DNS and 38 UDP records; exit 0 | 89 process + 6 transport + 12 XHTTP + 31 protobuf + 3 HandlerService + 1 RoutingService + 5 component cases. Adds SS2022 relay, VLESS/Trojan fallback families, source service ports/aliases and tokenish/TLS HTTP2 stream-one. UDP records prove 304 payload exchanges. Log: `target/migration-relay-fallback-dns-xhttp-gate.log`; subsequent lint cleanup preserves behavior |
| Previous strict comparison checkpoint (migration lead) | 124 passed, 0 failed, 0 ignored; zero self-skips, plus 18 DNS and 38 UDP records; exit 0 | Log: `target/migration-eih-xudp-hysteria-gate.log`; historical snapshot |
| Previous strict comparison checkpoint (migration lead) | 114 passed, 0 failed, 0 ignored; zero self-skips, plus 18 DNS and 26 UDP records; exit 0 | 66 process + 6 transport + 8 XHTTP + 25 protobuf + 3 HandlerService + 1 RoutingService + 5 component cases. UDP records prove 208 payload exchanges. Log: `target/migration-foundation-gate3.log`; historical snapshot, no current release rebuild claimed |
| Latest validated formatting and strict Clippy (migration lead) | Both passed | `target/migration-eih-xudp-hysteria-fmt2.log`, `target/migration-eih-xudp-hysteria-clippy2.log`; workspace/all-targets with warnings denied; next integrated increment requires fresh checks |
| Latest complete workspace checkpoint (migration lead) | 1,482 passed, 0 failed, 40 ignored; exit 0 across 41 summaries; zero self-skips | All five pinned references configured. The 40 ignored tests are the four management, thirty-one protobuf and five component tests explicitly executed by the strict checkpoint. Log: `target/migration-relay-fallback-dns-xhttp-workspace6.log`. Formatting and strict Clippy logs: `target/migration-relay-fallback-dns-xhttp-fmt2.log`, `target/migration-relay-fallback-dns-xhttp-clippy2.log` |
| Previous complete workspace checkpoint (migration lead) | 1,442 passed, 0 failed, 34 ignored; exit 0 across 41 summaries; zero self-skips | Log: `target/migration-eih-xudp-hysteria-workspace5.log`; historical snapshot |
| Previous complete workspace checkpoint (migration lead) | 1,414 passed, 0 failed, 34 ignored; exit 0 across 40 summaries; zero self-skips | `target/migration-foundation-workspace5.log`; historical source snapshot |
| Previous strict comparison checkpoint | 102 passed, 0 failed, 0 ignored; zero self-skips, plus 18 DNS and 20 UDP records | 58 process + 6 transport + 8 XHTTP + 21 protobuf + 3 HandlerService + 1 RoutingService + 5 component cases. Environment asset loading/conversion/parent lifetime, both-absent HTTP headers, legacy mixed/empty wire accounts/XChaCha and routing reloads passed. UDP records prove 160 payload exchanges; historical source snapshot |
| Isolated Windows safe Rust AF_UNIX I/O and listener-readiness probes (delivery agent) | Both passed; exit0 | Offline separate mini-crate using cached socket2 0.5.10/Tokio 1.53.1/Mio 1.2.3: actual listener/client, bidirectional payloads, cancelled read/accept recovery, eight queued accepts via Tokio readiness without polling/missed wakeups, half-close EOF, drop and cleanup. No unsafe repository code or production adapter changes; full Go/Rust integration remains pending |
| Exact production Unix transport on Linux (delivery agent) | Isolated musl compile and WSL1 execution passed; exit0 | Two safe std-to-Tokio address conversions fixed real Linux compile failures. Actual filesystem/abstract I/O, half-close, ownership cleanup and exact 107-byte abstract padding were verified. Evidence: `target/linux-unix-audit-probe/EVIDENCE.json`. This is transport-only evidence; whole-workspace Linux, Android and other Unix platforms remain unvalidated |
| Corrected production Unix transport on Linux (delivery agent) | 10 unit and 10 integration tests passed; 0 failed/ignored | Exact applied production source cross-compiled to musl and ran on WSL1. Actual cancellable lock waiting/resume, leading-NUL abstract dialing, Go FileMode conversion and previous socket I/O/cleanup passed. Evidence: `target/migration-unix-platform-stage/NATIVE-EVIDENCE.json`. Non-Linux Unix `@` filesystem handling is applied but unexecuted on those platforms |
| Resumed-source actual DNS process probe (migration lead; log independently audited) | All 18 engine/case records passed | Nine owned loopback scenarios per Go/Rust executable, including no upstream connection for blackholed DoH. Successful routed encrypted-server dialing is not claimed; fresh complete driver remains pending |
| Resumed strict complete driver (migration lead; log independently audited) | 88 passed, 0 failed, 0 ignored; zero self-skips, plus 18 DNS records | 49 proxy/sniffing/attribute + 6 transport + 8 XHTTP + 17 protobuf + 3 HandlerService + 5 component cases. Includes corrected noop ConnectionConfig, FakeDNS JSON/raw protobuf origin and VMess AUTO account canonicalization; subsequent environment/HTTP identity/legacy-user changes need fresh validation |
| Resumed Clippy (migration lead; log independently audited) | Passed | Prior to the next environment/HTTP identity/legacy-user increment |
| First frozen-source workspace (migration lead; log independently audited) | 1,303 passed, 0 failed, 10 ignored; exit 0 across 37 summaries | `XRAY_GO_BINARY` set, zero self-skips; includes 40 proxy/TLS, 6 transport and 8 XHTTP real exchanges, all 20 TLS tests, both browser lifecycle tests and all 3 routing DNS-budget regressions |
| First frozen-source formatting and Clippy (migration lead) | Both passed | Same frozen production source after protobuf DNS policy-ID correction |
| Actual protobuf configuration exchanges after correction (migration lead) | 5 passed, 0 failed; exit 0 | Four bidirectional cases for current Go apps; one Rust-to-Go protobuf legacy-reverse case. Current Go JSON no longer accepts the legacy reverse root object, so a Go-JSON-to-Rust reverse exchange is not claimed |
| Strict complete interoperability driver (migration lead) | 64 passed, 0 failed, 0 ignored; exit 0, zero self-skips | 40 proxy/TLS + 6 transport + 8 XHTTP + 5 protobuf + 5 REALITY/SS2022/XDRIVE fixture tests; all five references rebuilt from the exact pin using Go 1.27 |
| First frozen-source Windows x86-64 release package (delivery agent) | Optimized locked build and packaged/extracted CLI smoke passed | ZIP CRC, embedded binary SHA256, partial metadata and archive SHA256 sidecar verified. Extracted executable reports Rust and validates the bundled config. Other platform/container builds remain unexecuted here |

The protobuf fixture run exposed Go-generated serial-DNS policy IDs and Go's
rejection of legacy reverse JSON configuration. The lead corrected the serial
DNS projection, split reverse protobuf validation into its own fifth case, and
passed all five cases. The complete strict driver then passed all 64 selected
tests without self-skips or ignored results. Frozen-source Windows release
packaging and actual extracted-package verification also passed. Hosted
Linux/macOS/platform jobs and container builds have not run here.

The local archive is
`target/rust-dist-20260929-final/Xray-rust-partial-0.1.0-x86_64-pc-windows-msvc.zip`.
Its SHA256 is
`3004b41f69bd383dc083c12ed1962e70d13c1c88b0f2b20004cb985e40888291`.
The adjacent `PACKAGE-VERIFICATION.json` records actual integrity and extracted
smoke results. These ignored build artifacts are local outputs, not published
releases. Their `full_go_parity` metadata remains false.
Historical results in `rust/notes/PARITY_AUDIT.md` remain scoped to their dates
and snapshots.

## Outstanding full replacement requirements

Native configuration/runtime adapters now cover DNS and FakeDNS pools,
observatories, mux/reverse, proxy UDP, MASQUE, Hysteria and WireGuard, alongside
the established TCP proxy paths. Complete coverage of every source combination
is still required for encryption/Vision, REALITY fingerprints, advanced XHTTP,
UDP/mux/reverse modes, management services, HTTP proxy semantics, and platform
networking. Tested components and partial runtime wiring do not establish all
source configurations or operating-system behaviors.

Concrete runtime gaps and named rejections remain in the current source:

| Missing behavior | Source boundary | Required completion work |
|---|---|---|
| Fallback service-provider platform coverage | `config/proxies.rs` | VLESS/Trojan fallback and SS2022 relay passed the full workspace and strict checkpoint. Service ports use the conventional services file/builtins; custom Winsock/NSS providers remain a platform gap |
| XHTTP `xmux`, `downloadSettings`, session tables/lengths and remaining HTTP/2/HTTP/3 selection | `transport/xhttp.rs`, `transport.rs` | Tokenish padding and TLS HTTP/2 stream-one passed full workspace and strict validation. Plaintext dual HTTP/1 and HTTP/2 admission passed fourteen process comparisons. HTTP/2 packet-up/stream-up, HTTP/3 and source pooling/download policy remain |
| Remaining Hysteria congestion and QUIC lifecycle fidelity | `transport/hysteria.rs` | BBR/Brutal passed 19 auth/lifecycle tests, sixteen CLI loss/delay comparisons and the production 143-case/237,083-event trace. Four server-rebinding CLI comparisons passed. Source Reno is integrated after its isolated 38-case trace passed; production callback/lifecycle validation remains pending. Chrome QUIC/TLS fields, client socket hopping, logging and mask-chain behavior remain separate gaps |
| Remaining encrypted DNS modes and HTTP behavior | `dns/app.rs`, `dns/encrypted.rs` | Routed DoH, h2c, pooling/cancellation, gzip, same-origin redirects and runtime EDNS padding passed workspace/strict validation and thirty extra checked wire records with VMess boundaries. Cross-origin redirect routing, stale-connection retry, browser fingerprints, DoQ and HTTP/3 remain due |
| Transparent HTTP/original-destination redirection and TUN OS DNS/routes/interface binding/descriptors | `config.rs`, `runtime/tun_inbound.rs` | Platform socket/device adapters and privileged runtime tests |
| Remaining Unix socket combinations | `transport/unix_listener.rs` | Windows filesystem listener/dial helper, safe readiness, ownership and readonly behavior are implemented; five actual process comparisons passed. Windows leading `@`/`@@` retains a named guard because safe socket2 constructs a different sockaddr from Go1.27. Fallback dial integration passed focused process validation. Linux lock waiting, NUL abstract dial and chmod passed 20 native tests; non-Linux `@` filesystem changes require actual platform evidence. Webhook/remote-config paths and broader platform coverage remain due. Source SOCKS/Shadowsocks do not advertise Unix workers |
| Geodata routed HTTPS downloads and metrics pprof | `geodata/update.rs`, `config.rs` | Chrome TLS-compatible routed download connector and transactional runtime proof; no-download matcher scheduler passed current validation. Native profiling application remains absent |
| Remaining UDP association and outbound lifetime combinations | `runtime/mux_runtime.rs`, `runtime/native_udp.rs` | Implicit XUDP, retained global associations, source context and default-cone/reconnect exchanges passed the latest gate. Changed-target ordinary UDP first-link behavior, live UDP outbound mutations and eventual resource collection for removed handlers still require evidence/corrections |
| Browser fingerprints, REALITY camouflage options, ECH, OCSP stapling, MITM values and legacy TLS details | `config/reality.rs`, `transport/tls.rs` | Compatible handshake/backend behavior and independent exchanges |
| Remaining protobuf projection shapes | `config/protobuf.rs`, `config/protobuf_encode.rs` | Transformed encryption/reverse protocol options, one-sided HTTP header nil-message cases and other advanced shapes require matching runtime semantics/conversion plus independent fixtures; both-absent HTTP headers and raw legacy SS account origins passed current validation |

The pinned Go RoutingService registration passes a nil statistics channel to
`NewRoutingServer`; its configured service therefore rejects subscriptions
with "Routing statistics not enabled." Native registration now matches that
behavior. A custom embedded statistics channel is a separate library surface.
Routing configuration replacement/append, response field selectors and retained
balancer overrides have an actual Go/Rust process comparison; their expanded
IP-list and DNS-response cases passed the current strict gate.

These limitations are distinct from implemented modes awaiting broader
evidence. Closing CI, documentation and package delivery does not implement
these missing behaviors.

Every supported platform/target needs build and runtime evidence. Independent
interoperability must cover each claimed mode. Unsupported selectors must fail
explicitly. A green build, generated protobuf bindings, source retirement or
limited loopback matrices alone cannot close these requirements.
