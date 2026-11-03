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

## October 31, 2026 — verification baseline repaired

The tree at `2822fa78` did **not** pass its own declared gates. This section
records what was broken, the premises the Go oracle overturned, and the state
that is now verified. It adds no interoperability evidence and moves no
inventory row.

### Starting state (measured here, not reported)

| Gate | State at `2822fa78` |
|---|---|
| `cargo test --workspace --locked` | **10 failing tests across 6 targets** |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | **34+ error sites**, every one pre-existing |
| `cargo fmt --all -- --check` | clean |

The clippy failures are toolchain drift, not code regressions: the toolchain on
this host is `rustc 1.99.1 (2026-10-13)`, newer than the checkpoint whose
"clippy clean" claim this document recorded. New lints (`chunks_exact` with a
constant size, `map_entry`, `collapsible_if`, `manual_range_patterns`,
`items_after_test_module`, `byte_char_slices`) fired in files nobody had
touched. A green test run on an older toolchain does not survive a newer one;
the gate now holds on 1.99.1.

### Failures repaired

1. **Byte-exact fixtures were corrupted by the Windows checkout.** The
   Go-captured fixtures (`mlkem768-*.txt`, `mldsa65-*.txt`, `ech-sequence.txt`,
   `ca.pem`) are read with `include_str!`/`include_bytes!`, so whatever line
   endings sit in the working tree become the expected value. `core.autocrlf=true`
   rewrote them to CRLF on checkout while the committed blobs are LF, and four
   byte-for-byte assertions failed although the Rust output was correct. A new
   `.gitattributes` pins `**/fixtures/**` and `*.pem` to `-text`, and the 20
   affected files were re-materialised as LF.
2. **`webhook::routing_webhook_packet_session_metadata_matches_go` panicked** on
   an absent `XRAY_GO_BINARY` instead of self-skipping, unlike the other ~60
   reference-gated tests. It now prints `SKIPPED` and returns, so a run without
   the reference binary is honest about what did not execute.
3. **Three stale expectations, reconciled against the Go source at `b032f4c6`**
   (the pre-removal tree remains the oracle):
   - hysteria `config_rejects_unsupported_hysteria_shapes` still demanded the BBR
     named rejection after native BBR/Brutal/Reno landed. Replaced by
     `config_congestion_contract_matches_source`, which asserts Go's accepted
     spellings and exact messages, that the default resolves to pinned
     `Bbr(Standard)` for a zero *and* a nonzero peer rate, and — with a negative
     control on a real QUIC connection — that the production seam
     `NativeCongestion::apply_authenticated` installs `BbrController` instead of
     silently keeping Quinn's own controller.
   - headers `go_test_connection_inv_path_answers_404_and_closes` raced a Windows
     RST: a payload write landing after the peer closed makes Windows reset the
     connection and **discard the already-buffered 404**, so
     `read_to_end().unwrap()` failed intermittently (15/15 in isolation). Go's
     own test only asserts that the read errored, never the bytes. The test now
     sends request and body in one write, tolerates EOF *or* reset, and asserts
     the exact `resp404` block, its terminator, and that the body was never
     relayed — stronger than the five `contains` checks it replaced.
   - DNS `no_implicit_system_bootstrap_...` failed here because
     `resolver.invalid` outlived the 5s query budget, surfacing
     `DnsError::Timeout` instead of the dial error. The endpoint is now a hostname
     on a closed loopback port (immediate `ConnectionRefused`, no external DNS),
     and the security property is proved directly: `dial_target()` is Local with
     an empty bootstrap list, the error chain carries `ConnectionRefused`,
     `connect_bootstrap` refuses a hostname with no bootstrap rather than dialing,
     a routed endpoint still refuses `query()`, and a pre-cancelled query yields a
     typed `Interrupted` with the dialer never called.
4. **The suite could not be run twice.** Two failures appeared only under the full
   parallel suite and passed in isolation: `start_on_free_port` chose a TCP
   ephemeral port and then required UDP on the same number (a TCP-chosen port is
   often unbindable for UDP on Windows) and also raced the gap before
   `Server::start`; `handler_runtime`'s `AddInbound` bound a port picked and
   dropped earlier (`os error 10048`). Both are now UDP-first, hold their probes
   until the bind, and retry only on bind conflicts through a shared
   `tests/common/mod.rs`. Scaffolding only — no assertion and no production path
   changed. Three consecutive full-suite runs were green.

### Premises the oracle overturned (nothing was changed)

Two proposed production changes were withdrawn after checking the Go source.
Recording them matters because applying either would have been a parity
regression:

- **SOCKS UDP reply destination.** A test expected the resolved IP where a domain
  was requested. Go replies with the destination it admitted:
  `proxy/socks/server.go` uses `payload.UDP` when present, freedom's
  `NewPacketReader` maps the response source back to `InitUnchangedAddr`, and the
  SOCKS outbound forwards `buffer.UDP = &dest`. A domain returns as a domain. The
  expectation was corrected; the runtime was already faithful.
- **"JSON freedom pins UDP links" was reported as a Rust defect and is Go
  behaviour.** `infra/conf/xray.go`'s `OutboundDetourConfig.Build` always packs a
  `SenderConfig`, so a JSON outbound always builds a non-nil
  `MemoryStreamConfig` whose `FinalMask` wrapper pins the dial endpoint, and
  freedom then falls back to `buf.SequentialWriter`, which ignores `b.UDP`. Only
  a raw-protobuf outbound with absent `SenderSettings` reaches
  `internet.DialSystem` and its unconnected `PacketConnWrapper` — exactly what
  `wire_sender_settings_absent` selects. No production change was made; a
  regression test now pins the Go behaviour so a future "fix" cannot diverge
  from it: `json_freedom_link_pins_the_first_admitted_udp_endpoint_like_go`.

### Coverage and documentation added

- `rust/xray-core/tests/masque_congestion.rs` (3 tests) pins Go's shared
  `quicParams` value set for a MASQUE outbound — including `"reno"` and
  `"force-brutal"`, which Go's MASQUE switch does accept — plus the named
  `h2-only ALPN` rejection for the unported HTTP/3 branch.
- `rust/notes/HYSTERIA.md` was rewritten: it still claimed BBR/Brutal were
  unported, that `supported_native_controller()` rejected them, and that no
  native inbound listener existed. All three are false; every corrected claim now
  cites the implementing file, and only limits that were re-verified survive.

### Verified state of this session

| Check | Result |
|---|---|
| `cargo test --workspace --locked --no-fail-fast` | **44 target summaries, 1556 passed, 0 failed, 42 ignored** |
| `cargo clippy --workspace --all-targets --locked -- -D warnings` | exit 0 |
| `cargo fmt --all -- --check` | exit 0 |

The 42 ignored are the reference-gated process, protobuf and component tests that
need `XRAY_GO_BINARY` or a separate explicit run.

**Not claimed:** no Go reference binary was built in this session, so the process
interoperability matrices (`interop` 89, `transport_interop` 6, `xhttp_modes` 12,
`protobuf_interop` 31, HandlerService/RoutingService, the five pinned fixtures),
the DNS/UDP parity scripts, and the platform/release checks were **not** re-run.
The inventory rows and earlier dated ledgers remain the authority for
interoperability evidence. A green native suite is not parity.

One residual difference recorded while checking (unchanged, deliberate): Go's
pinned UDP path reads from an *unconnected* socket, so a response from a
different source is accepted and labelled with the first destination; the native
direct relay uses a connected socket and filters responses by the admitted
endpoint (`runtime/udp.rs` documents this tightening). Send-side behaviour is
identical.

## October 31, 2026 — the Go reference runs again: first real cross-language evidence

The Go toolchain was absent on this host, so every earlier "interop" claim was
unverifiable here. Go 1.27.3 was installed outside the repository
(`C:\Users\moreweb\toolchains\go1.27.3`, matching the pinned module's `go 1.27`),
and `python -B rust/interop/run.py --build-only` built all five peer binaries
from the pre-removal revision `b032f4c6`. Their digests, the exact toolchain and
the build flags are recorded in `target/go-reference/REFERENCE-INFO.json`. The
`xray.exe` this produces is the real Xray 26.9.9 binary, used only as a test
peer.

### Evidence obtained (all executed here today)

| Matrix | Result |
|---|---|
| `interop` (proxy/transport/API process cases) | **92 passed, 0 failed, 4 ignored** — the 4 are the separately-driven HandlerService/RoutingService cases |
| `transport_interop` | 6 passed |
| `xhttp_modes` | 14 passed |
| `protobuf_interop --ignored` | 33 passed |
| HandlerService / RoutingService (`--ignored`) | 3 passed / 1 passed |
| pinned component fixtures (`pinned_go`) | 5 passed |
| `dns_parity.py` | 18 records |
| `udp_parity.py` | 38 records |

`interop` was clean on three consecutive runs after the port fix and on the
twelve consecutive runs recorded below, including two deliberately loaded runs.

### Defects the reference found, and their disposition

1. **`webhook::routing_webhook_packet_session_metadata_matches_go` injected
   `"clients": null` into a SOCKS inbound.** The test read
   `settings["clients"].as_array_mut()`, and `serde_json`'s index operator
   inserts a null for a missing key. Go ignores unknown JSON fields; the strict
   native decoder rejects them, so the process exited 23. The test now probes the
   map instead of indexing it. Strictness was not relaxed: rejecting unknown
   fields is the documented posture, and the fixture, not the decoder, was wrong.
2. **The FakeDNS "recovered target" panic was a fixture-observability artifact,
   not a behaviour difference.** This host routes `198.18.0.0/15` through a
   sing-box TUN, so a *preserved* fake target still connected back to the local
   echo — the old fixture could not distinguish preserved from overridden, and
   whichever binary ran first was blamed. The fixture now routes the fake pool to
   the blackhole so a preserved address is dropped deterministically; every
   assertion is unchanged. A new config-level regression test pins that wire
   selectors bypass Go's JSON-only `fakedns+others` alias folding.
   **Separately found and still open:** a wire-origin protobuf config whose DNS
   app carries a `fakedns` nameserver but no `FakeDnsPool` app is rejected by Go
   (`core: not all dependencies are resolved`, exit 23) and accepted here
   (`Configuration OK.`). Closing it needs a config-level wire-origin marker so
   Go's JSON-only default-injection stages can be skipped and fail closed.
3. **Port allocation was the dominant harness flake.** Windows excludes ranges
   inside the dynamic range 49152-65535 for both protocols; measured UDP runs
   were 398, 199, 135 and 98 consecutive ports, while the OS hands out ephemeral
   ports consecutively — so a 64-attempt "ask for `:0` again" loop could sit
   entirely inside one excluded run (WSAEACCES, os error 10013). The Rust
   fixtures now share `rust/xray/tests/interop/ports.rs` and reserve
   dual-protocol ports by sampling the range with a stride coprime to its size;
   the Python parity harness's `free_port()` received the same treatment.
4. **The SS2022 "raw protobuf relay" failure was not a connect and not a
   deadline problem.** `os error 10060` is Windows' text for *any* timeout and
   was the fixture's own 3 s UDP read. Under CPU saturation a loopback UDP
   datagram is occasionally lost — legal UDP behaviour — and a retransmission
   through the same association and the same processes is answered (events read
   `datagram 1 unanswered … datagrams=0 replies=0, fault=none`, never a hop
   error). The probe now derives every wait from the case deadline, retransmits
   within it, and prints a visible `NOTE UDP event/detail`; the assertion is
   unchanged and 12 consecutive full-suite runs were clean, including loaded runs
   that absorbed events. **No production defect was proven and none was
   changed** — this is recorded as a fixture-robustness fix, not a parity claim.

### Open, with evidence

- **`dns_http2_parity.py`, case `routed_h2c_goaway`, Rust engine: times out.**
  The Go engine passes the same case, and `redirect307`, `redirect302`,
  `redirect_large`, `refused` and the Go engine's `goaway` all pass here. This is
  the native DNS-over-h2 client's GOAWAY handling and is the next concrete
  parity target.
- The harness is not yet green end-to-end: the last full run reached the DNS
  matrix and stopped at the case above.

### Register and gates

- `rust/notes/PARITY_GAP_REGISTER.md` is new: 103 verified fail-closed
  rejections with exact message, `file:line`, the Go implementation they stand in
  for, and a class — 66 are Go features genuinely missing, 37 are deliberate
  platform/security refusals. It also lists the sites that are *not* gaps
  (unreachable adapters, stale diagnostics) so a later audit does not
  rediscover them.
- `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets
  --locked -- -D warnings` clean; `cargo test --workspace --locked` **44 target
  summaries, 1557 passed, 0 failed, 42 ignored**.

**Not claimed:** the complete driver is not green (the DNS-h2 case above), no
platform/release evidence was produced, and every inventory row outside the
matrices listed here remains as previously recorded.

## October 31, 2026 (later) — the complete driver passes; three parity defects closed

`python -B rust/interop/run.py` — build the five pinned peers, run every
interoperability matrix, then the DNS and UDP parity scripts — **exits 0**. This
is the first end-to-end green driver recorded in this document. Stage by stage:

| Stage | Result |
|---|---|
| `interop` | 92 passed, 0 failed (4 filtered = the separately-driven service cases) |
| `transport_interop` | 6 passed (GrpcTun, GrpcTunMulti, KCP in both directions, 270,338 bytes each way) |
| `xhttp_modes` | 14 passed |
| `protobuf_interop --ignored` | 33 passed |
| HandlerService / RoutingService | 3 passed / 1 passed |
| `pinned_go` component fixtures | 5 passed |
| `dns_parity.py` | 18 records |
| `udp_parity.py` | 38 records |

### 1. DNS-over-h2 GOAWAY (real protocol defect, fixed)

The h2 client never saw the GOAWAY. `h2` 0.4.19's client handshake returns as
soon as the *client preface* is written and queues the peer-SETTINGS
**acknowledgement** for the connection future, so the pool published the session
immediately and the request frames always reached the wire first
(`SETTINGS, HEADERS, DATA`, ack trailing). The interop fixture closes as soon as
it answers, so the late ack hit a closed socket, Windows sent RST, and **an RST
discards the reader's receive buffer** — destroying the GOAWAY that had already
arrived. The client then saw only `Io(ConnectionReset)`, which Go's
`canRetryError` correctly refuses to retry, so the query was dropped and the
probe timed out.

Go's read loop acknowledges SETTINGS the moment the frame arrives
(`x/net/http2` `handleSettings` → `writeSettingsAck` from the reader goroutine),
so the ack precedes any request. The native client now does the same: a new
connection is not published until the connection future has consumed the peer's
SETTINGS, and that poll flushes the queued ack. Wire order becomes
`SETTINGS, SETTINGS ACK, HEADERS, DATA`; the peer closes gracefully, the GOAWAY
survives, and the existing Go-shaped retry (7 attempts, immediate first retry,
then 1 s/2 s/4 s + 10 % jitter) retires the session and replays the identical
query. No retry was added for raw mid-flight resets, because Go does not retry
those. Hermetic regression test
`goaway_on_an_unprocessed_dns_request_retires_and_retries_on_a_new_connection`:
8/8 red before the fix, 8/8 green after; parity 10/10 on both engines across 5
runs, with the Rust `goaway` record now showing 4 requests over 2 connections.

### 2. Wire-origin FakeDNS configs now fail closed (fail-open divergence, fixed)

A wire-origin protobuf config whose DNS app carries a `fakedns` nameserver but no
`FakeDnsPool` app was accepted here (`Configuration OK.`, exit 0) and rejected by
Go (`core: not all dependencies are resolved.`, exit 23). Go's
`FakeDNSPostProcessingStage` — the only registered post-processing stage at
`b032f4c6` — injects the default pools, and it runs **only** in `conf.Config.Build`,
which the protobuf loader never reaches.

`Config` now carries `#[serde(skip)] wire_origin`, set only by
`config::protobuf::from_bytes`. Go's JSON-only default injection is gated on it
in `Config::compile` and in the DNS app builder; the wire path fails closed with
`a "fakedns" DNS nameserver requires a FakeDnsPool app in a protobuf
configuration: the FakeDNSEngine dependency is unresolved`. JSON behaviour is
unchanged (the default is still injected, pinned by a test), and a wire config
*with* the pool app still compiles. Both engines now exit 23 on the bad shape.

**Found while doing it, still open:** `xray convert pb` does not materialise the
defaults Go's `Build` would have injected before marshaling, so a Rust-encoded
`.pb` produced from a JSON config that relies on the FakeDNS default pool has no
pool app and is rejected by *both* engines. Fixing it needs
`config/protobuf_encode.rs` (apply the JSON defaults before encoding). Also
noted, not changed: Go adds the mandatory dispatcher/proxyman apps in `Build`; the
native model always has them, so its decoder cannot reproduce that failure.

### 3. CLI parity against the real binary (72-case differential)

`reference-xray.exe` and the native binary were diffed across 72 command shapes
(help, unknown commands, flags, defaults, arity, exit codes). Before: **78
distinct issues**; after: **0 exit-code mismatches** and 30 text-only
differences, each recorded with a reason (clap's help layout vs Go's flag
template, native identity line in `version`, random keys/UUIDs, and the
deliberate `Failed to start:` on stderr).

Implemented, all against real RPCs rather than stubs: the 8 missing `api`
subcommands (`lso`, `ado`, `rmo`, `adu`, `rmu`, `bi`, `bo`, `sib`), Go's
unknown-command text and exit 2, Go's single-dash long-flag spellings,
`convert pb -t/--type` plus its output-extension guard and message ordering,
`convert json` optional input, `tls ping` optional domain, `lsi --isOnlyTags`
spelling, `-version`/`-h` v4 rewrites, and the stdout/exit-0 input handling for
`uuid`/`x25519`/`wg`. One real bug was fixed on the way: `adrules` sent a bare
`RoutingRule` where the service requires `xray.app.router.Config`, and sent one
request per rule instead of per file.

### Gates

- `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets
  --locked -- -D warnings` clean.
- `cargo test --workspace --locked` **44 target summaries, 1576 passed, 0 failed,
  42 ignored** (+19 tests this increment).

**Not claimed:** platform/release evidence; every inventory row outside these
matrices remains as previously recorded; the two items in §2 are open.

## October 31, 2026 (later) — finalmask chains, DoQ, and convert-pb defaults

Three further parity gaps closed; the complete driver still exits 0.

### 1. finalmask TCP/UDP mask chains (the gap register's top item)

`finalmask.tcp` and `finalmask.udp` were named rejections, so every Go
camouflage config that uses them could not run at all, although the codecs
existed. They now parse, compile and install.

- **Config** (`transport/finalmask.rs`): Go's `Int32Range` (an integer or an
  `"a-b"` string, normalised so `from <= to`), the `{"type","settings"}` entry
  loader, packet byte decoding (`""/"array"|"str"|"hex"|"base64"`), and full
  compilation of `fragment` (TCP), `noise` and `salamander` (UDP) with Go's
  defaults and error texts. `compile()` still returns `quicParams`; a new
  `compile_chain()` returns the installed chain.
- **Installation** (`transport/finalmask/chain.rs`, previously a stub): TCP masks
  wrap the **raw** transport stream *below* TLS/REALITY, on both the dial
  (`open_tcp_tls`) and the accept (`InboundListener::accept`) side; UDP masks are
  a datagram encoder/decoder on the proxy UDP dial path and on the
  Shadowsocks-2022 inbound listener (startup and `AddInbound`). Composition is
  Go's: the first-declared mask is outermost, writes traverse declaration order,
  reads reverse, and a mask's own emissions travel through the masks declared
  after it.
- **Fail-closed everywhere else**: `header-custom` (codec exists, adapter not
  wired), `sudoku`, `xmc`, `mkcp-legacy`, `xdns`, `xicmp`, `realm`, `udphop`,
  `salamander.packetSize`/Gecko, and any transport/protocol path without an
  installed packet path are rejected **by name** — never silently unmasked.
- **Proof that the mask is really applied** (`tests/finalmask_runtime.rs`, 2
  tests, two native runtimes plus a loopback tap): with Salamander on both sides
  the tapped datagram is exactly the control wire **+ 8 bytes** (the salt) and
  decodes back to the control length; with TCP `fragment(length 2, delay 15ms)`
  the tap sees at least four chunks with a ≥5 ms gap while the payload
  round-trips. A no-op chain cannot satisfy either assertion.

### 2. DNS-over-QUIC (`quic+local`)

Go's contract, read from `app/dns/nameserver_quic.go` and `nameserver.go` at the
pinned revision: only `quic+local` (case-insensitive), default port 853, UDP
destination, ALPN offered as `["http/1.1","h2","doq"]`, the zero TLS config with
`ServerName` = host, an 8 s handshake idle timeout, quic-go's default 30 s idle,
**message ID always 0** (RFC 9250), one bidirectional stream per query with the
two-byte length prefix (write → FIN → read), a cached connection while active,
and one dial retry.

`dns/doq.rs` implements that on `quinn`, wired through `config/dns.rs`,
`dns/network.rs`, `dns/resolver.rs` and `dns/app.rs`. A bare `quic://` is still
rejected, as in Go. The native no-implicit-system-bootstrap rule is preserved: a
hostname needs explicit pins or a runtime dialer.

**Evidence**: `rust/interop/fixtures/dns_doq/main.go` is a real RFC 9250 server
built from the pinned tree and its pinned quic-go (manifest sha-pins the source,
binary, toolchain and reference revision), i.e. the same QUIC stack Go's own DoQ
client uses. `rust/interop/dns_doq_parity.py` proves the native client against
it — 3 answers, **1 QUIC connection, 3 streams, 3 replies, wire ID `0000`** — on
a hostname-plus-pin and a numeric endpoint, plus a stall case where the fixture
observes the client cancelling the stream inside its 900 ms budget. Three
consecutive runs green.

**Open, deliberately:** the **Go reference client** leg cannot run against a
loopback fixture without installing a CA into the user's trust store (Go on
Windows ignores `SSL_CERT_FILE`, and xray's DoQ client hardcodes the default TLS
configuration). That is a change to the user's security boundary, so it was not
done autonomously. The script records the leg as `blocked-trust` and fails if it
ever silently becomes green. What a user could authorize later:
`certutil -user -addstore Root <run-dir>\ca.pem`, run the Go leg, then
`certutil -user -delstore Root <thumbprint>`; the script would install and remove
it in a `try/finally`.

### 3. `xray convert pb` now writes Go's post-processed defaults

Go's `convert pb` runs `conf.Config.Build`, whose only registered
post-processing stage at `b032f4c6` injects the FakeDNS default pools for a
`fakedns` nameserver with no root `fakeDns`. The native encoder read
`Config.fake_dns`, which stays `None` until compile, so a Rust-encoded `.pb` from
such a config had no pool app and was rejected by **both** engines.

The encoder now applies exactly that stage before marshaling, guarded by the
`wire_origin` flag so a config decoded from protobuf never gains a default it did
not carry. Measured on this host with the pinned Go binary:

| encoder / validator | Go `run -test` | Rust `run -test` |
|---|---|---|
| Go `convert pb` | exit 0 | exit 0 |
| Rust `convert pb` | **exit 0** (was 23) | **exit 0** (was 23) |

The two encoded files are 443 bytes each and both engines accept both; they are
not byte-identical (protobuf field ordering differs), which is not a parity
requirement since neither side's marshaling is canonical.

One committed test had to change with it: the round-3
`wire_fakedns_nameserver_without_a_pool_app_fails_closed` built its "no pool app"
fixture through the encoder, which now legitimately writes the app. It now
strips the app explicitly, with a comment saying why, so the decoder's
fail-closed behaviour is still exercised.

### Gates

- `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets
  --locked -- -D warnings` clean.
- `cargo test --workspace --locked` **45 target summaries, 1587 passed, 0 failed,
  42 ignored** (+11 tests this increment).
- `python -B rust/interop/run.py` **exit 0** (all matrices plus the DNS and UDP
  parity scripts).

**Not claimed:** the DoQ Go-client leg above; platform/release evidence; every
inventory row outside these matrices remains as previously recorded; the
`header-custom` adapter and the mask types listed in §1 are still rejections.

## October 31, 2026 (later) — sockopt dial path, XHTTP xmux, header-custom

Three more register items closed; the complete driver still exits 0.

### 1. sockopt dial path (register C2–C7)

- **`sockopt.domainStrategy` implemented.** The dial path now runs Go's
  `DialSystem` order: `addressPortStrategy` first, then `LookupForIP` with the
  source-dependent family selection and fallback retry, `ForceIP`'s error versus
  the system-dial fallback, `dice.Roll` when racing is impossible, otherwise
  `TcpRaceDial`. The runtime injects a `DialResolver` backed by the configured
  DNS app into both startup and live HandlerService outbound transports.
  Proven twice: proxy server name resolvable only by that app now dials and
  relays (the fixture records exactly one query), while an `AsIs` control neither
  resolves nor relays; and a **circular** config (the proxy outbound resolving
  its own server name through its own queries) now fails closed with a named
  re-entrancy error — before the guard it aborted the process with
  `STATUS_STACK_OVERFLOW` (`0xc00000fd`). A user hitting that needs a routing
  rule sending the `dns` inbound tag direct.
- **`sockopt.happyEyeballs` implemented** with Go's `TcpRaceDial` semantics:
  RFC 8305 `sortIPs` interleave, `tryDelayMs` stagger, `maxConcurrentTry`, first
  success wins, and a failure frees its slot immediately (Go's `timer.Reset(0)`).
  Proven with five consecutive fresh dials against
  `[127.0.0.2 dead, 127.0.0.3 dead, 127.0.0.1 live]` where a refused loopback
  connect costs ~2 s — a random-pick implementation would pass five times with
  probability (1/3)^5 — plus paused-clock unit tests for stagger, first-success
  and the failure-slot acceleration.
- **Still named rejections, with reasons:** `addressPortStrategy` (no SRV/TXT
  resolver in std/tokio; the DNS app is A/AAAA only), `trustedXForwardedFor`
  (native HTTP adapters do not surface request headers; metadata carries only
  SNI/ALPN), `penetrate` (only XHTTP `downloadSettings`/`dialerProxy` consume it),
  and sockopt on `kcp`/`mkcp`/`hysteria`/`masque`/`xdrive` (those transports
  create their own sockets outside the shared dialer/listener). Every prior
  platform-limit rejection (SO_MARK, TCP_FASTOPEN, tproxy, interface, mptcp,
  customSockopt, dialerProxy) is untouched.

### 2. XHTTP `xmux` and `downloadSettings` (register C#4)

A verbatim port of Go's `XmuxManager`/`XmuxClient` (`transport/xhttp/xmux.rs`):
range spellings and Go's error text, `maxConnections`/`maxConcurrency` mutual
exclusion, the all-zero defaults (3-3 / 600-900 / 1800-3000), seeding, prune
rules, eager connections, the per-client concurrency filter, uniform pick,
`leftUsage`, request budgets and `UnreusableAt`, never blocking. The policy is
shared through a global registry keyed like Go's `globalDialerMap`, with RAII
running slots and per-request rotation. `downloadSettings` parses the nested full
`StreamConfig` and opens a **separate downlink client with its own manager**,
with Go's `Can not use "downloadSettings" in "stream-one" mode.`

Evidence is counting, not acceptance: the manager fixture matches Go's
`mux_test.go` (8 acquisitions → 4 clients at `maxConnections 4-4`; 64 with
`cMaxReuseTimes 2-2` → 32; 64 with `maxConcurrency 2-2` → 32 with no client
above 2), and a real tap shows four concurrent sessions producing
`client_count()==2`, `running()==[2,2]`, ≥4 TCP connections and slots returning
to 0 on drop; the downlink GET appears only with the download client's Host.
The encoder was updated too (see §4), so `xray convert pb` now carries both
shapes. Nested `address`/`port`/`security`/`tlsSettings`/`realitySettings`/
`sockopt`/`finalmask` stay named rejections: the native facade receives a single
`Connector`, and a second destination/TLS/socket/mask needs transport plumbing.

### 3. finalmask `header-custom`

Parser and role-aware adapters for Go's direction-typed mask:
`clients`/`servers`/`errors` sequences with `delay`, `rand`, `randRange`,
`capture`, `type` (`array`/`str`/`hex`/`base64`), `reuse`, `transform`
(`op`/`args`) and `packet`, Go's validation texts and ordering, plus a parity fix
in the shared byte-slice parser (a bare string `packet` is base64, as Go's
`json.Unmarshal` into `[]byte` decodes it). Role-less entry points fail closed
naming the role-aware one, and the TCP chain refuses a `header-custom` combined
with other masks (Go would route its header through them).

The loaders now **accept** the mask, and the four install points pass the
direction: `transport.rs` accept → `wrap_tcp_server`, dial → `wrap_tcp_client`,
`native_udp.rs` → `wrap_client`, `ss2022_udp_runtime.rs` → `new_server`. Wire
proof: a loopback tap shows `X-HELLO:` + reused `X-HELLO:` + payload and
`ACK:` + the captured value + payload (so capture/reuse really travelled), and
the UDP datagram really starts with the 4-byte client header. UDP `standalone`
mode and `delay` on a UDP item remain named rejections.

### 4. `xray convert pb` defaults and shapes

The FakeDNS default-pool materialisation from the previous increment now has its
unit matrix (default, `UseIPv4`/`UseIPv6`/aliases, advanced form, explicit root
wins, no server), a wire-origin round-trip proof (no invented pool), and a
paired `protobuf_interop` case that loads in both engines. The `xmux` /
`downloadSettings` encoder hunks landed in the same commit, so the decoder and
encoder accept the same shapes; only the nested-connector limitations are named
on both sides.

### Gates

- `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets
  --locked -- -D warnings` clean.
- `cargo test --workspace --locked` **47 target summaries, 1628 passed, 0 failed,
  44 ignored** (+41 tests this increment).
- `python -B rust/interop/run.py` **exit 0**: `interop` 92, `transport_interop` 6,
  `xhttp_modes` 14, `protobuf_interop` 35, HandlerService 3, RoutingService 1,
  pinned fixtures 5, plus the DNS and UDP parity records.

**Not claimed:** platform/release evidence; the named rejections listed above;
the DoQ Go-client leg from the previous increment; every inventory row outside
these matrices remains as previously recorded.

## October 31, 2026 (later) — session IDs, HTTP proxy request parity, and the h3 dependency

Two items landed and two large ones converged at a recorded design rather than
half-wired code. The driver still exits 0.

### 1. XHTTP custom session IDs (landed)

`sessionIDTable`/`sessionIDLength` are no longer rejected. The parser takes Go's
`Int32Range` syntax, resolves its nine predefined tables
(`ALPHABET/Alphabet/BASE36/Base62/HEX/alphabet/base36/hex/number`), and validates
exactly like `SplitHTTPConfig.Build`: the `>= 2<<30` room check
(`sessionIDTable or sessionIDLength is too small`), `sessionIDLength.from must be
greater than 0`, `sessionIDTable must contain only ASCII characters`, and an
empty table falling back to UUIDs. The room check is computed without iterating
attacker-sized ranges while preserving Go's `0^0 = 1` semantics.
`Config::generate_session_id()` mirrors `GenerateSessionID` (half-open
`RandBetween`, uniform draws from the resolved table) and feeds the existing
path/query/header/cookie placement. The protobuf decoder and encoder carry both
fields with a JSON→pb→JSON→native round-trip test.

### 2. HTTP proxy request-side parity (landed, measured against the binary)

The request side now matches Go byte for byte, with the expectations **captured
by running both binaries against the same raw request** rather than read off the
source:

- non-transparent origin-form → Go's exact 400
  (`Connection: close` + `Proxy-Connection: close` + `Content-Length: 0`);
- `allowTransparent` forwards origin-form to the `Host` authority;
- URL authority wins over `Host`, and the scheme default port is 80, or **443 for
  an `https` URL** (Go still forwards plaintext);
- `RemoveHopByHopHeaders` is now applied to the **upstream write** as well —
  previously `Proxy-Authenticate`, `TE`, `Trailers`, `Upgrade` and
  Connection-named headers leaked upstream;
- 407 is Go's exact `Proxy-Authenticate: Basic realm="proxy"` block;
- **no `X-Forwarded-For` is added** on this path, because Go does not (XFF exists
  only on the sockopt `trustedXForwardedFor` path) — confirmed by grep, not
  assumed.

**Open, with the design in the tree:** the keepalive loop itself — per-request
routing on one client connection, response framing (`Connection: keep-alive`,
`Keep-Alive: timeout=60`, `Proxy-Connection: keep-alive` when Content-Length is
known, close otherwise), and 503 on an unreadable response. The measurements
show the remaining gap precisely: the native upstream bytes are already
identical to Go's, but the reply is relayed verbatim (leaking the origin's hops)
and the client connection closes after one response.
`rust/xray-core/src/protocol/http_inbound.rs` now carries that contract, the
measured oracle bytes and the three additive seams (`handshake_with_keep_alive`,
`http_forward_exchange` wrapping `dispatch_common` unchanged, and the
`Inbound::Http` + `Reply::HttpForward` route in `handle_stream`) as module
documentation only — the stub's pre-existing `#[allow(dead_code)]` was removed.
That loop is the next round's first item.

### 3. The `h3` dependency: vendored, one additive patch

Both HTTP/3 items (XHTTP h3 and MASQUE h3) turned out to be blocked on the crate,
not on the design, and the research is worth recording because it changes what a
config can even express:

- Go has **no `httpVersion` setting**. The XHTTP version is derived only from the
  TLS ALPN list: exactly `["h3"]` → HTTP/3, no TLS or exactly `["http/1.1"]` →
  1.1, anything else (and REALITY) → 2. The server selects h3 iff
  `NextProtos == ["h3"]`. No mode/version combination is refused.
- The Go reference really does serve XHTTP/3: a live run with
  `tlsSettings.alpn: ["h3"]` logs `listening QUIC for XHTTP/3` and binds UDP, so
  a Go-server ↔ Rust-client h3 interop case is feasible.
- Go has **no MASQUE inbound** (`proxy/masque` is outbound only), so MASQUE
  evidence must be the native transport-level `Hub` + client loopback proof.
- `h3` 0.0.8 is the newest published version and exposes neither a `connect-ip`
  protocol value nor HTTP/3 datagrams — the two things MASQUE-over-h3 needs.

So `vendor/h3-0.0.8/` was added (pristine 0.0.8, licence and
`.cargo_vcs_info.json` kept) with a **one-file, purely additive** patch:
`src/ext.rs` gains a `connect-ip` `Protocol` value, `as_str` and `FromStr` arms.
No QPACK, control-stream, request-path or webtransport/connect-udp change;
`h3-quinn` stays pristine because HTTP/3 datagram framing will live in
`transport/masque.rs` over quinn's own DATAGRAM API. `SOURCE-PROVENANCE.json`
records upstream 0.0.8, the archive size (124,655 B), its sha256
(`10872b55…b3be`), the patched-file list and the purpose. `Cargo.toml` gained one
`exclude` entry and one `[patch.crates-io]` line; `Cargo.lock` changed only the
`h3` stanza (path source instead of registry+checksum). The vendored crate is
excluded from the workspace, so `clippy -D warnings` does not lint it (same as
the long-standing vendored quinn crates), and upstream's own test target is not
runnable from a standalone copy because the published crate `#[path]`-includes
sibling `h3-quinn` source — the patch was verified with the workspace build.

### 4. Recorded but not landed: HTTP/3 for XHTTP and MASQUE

Both were scoped, researched and stopped at the evidence bar rather than landed
untested. The remaining work is specified in-tree:

- **XHTTP/3**: `transport/xhttp/http3.rs` — a quinn connector owned by the
  caller (endpoint/TLS/quicParams/packet masks), one reused QUIC connection for
  the downlink GET and all upload streams, h3 request/response streaming for all
  three modes, an ALPN assertion
  (`HandshakeData.protocol == "h3"`), plus the `transport.rs` hook replacing
  today's `native XHTTP HTTP/3 is not implemented` rejection and the Go-server
  h3 relay test (the reference serves it, so that evidence is available).
- **MASQUE/3**: `transport/masque/h3_impl.rs` (client dial with forced `h3` ALPN,
  datagram-enabled QUIC, extended CONNECT carrying `connect-ip` +
  `Capsule-Protocol: ?1`, per-target path template reuse, duplex bridge, RFC 9297
  datagrams with the quarter-stream-id from `RequestStream::send_id()` on accept
  and the client's request ordinal), the h2/h3 dispatch in `masque.rs`,
  `Hub::bind_h3`, and the loopback counting-tap test. Go's contract for all of it
  is recorded above.

### Gates

- `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets
  --locked -- -D warnings` clean (vendored h3 excluded, as designed).
- `cargo test --workspace --locked` **47 target summaries, 1640 passed, 0 failed,
  44 ignored** (+12 tests this increment).
- `python -B rust/interop/run.py` **exit 0**: `interop` 92, `transport_interop` 6,
  `xhttp_modes` 14, `protobuf_interop` 35, HandlerService 3, RoutingService 1,
  pinned fixtures 5, plus the DNS and UDP parity records.

**Not claimed:** the keepalive loop, HTTP/3 for either transport, the DoQ
Go-client leg, platform/release evidence, and any inventory row outside these
matrices.

## October 31, 2026 (later) — the keepalive loop, XHTTP/3 and MASQUE/3

All three designs recorded last increment were implemented and evidenced. The
driver exits 0 and `interop` grew to 93 cases.

### 1. HTTP proxy keepalive loop (landed)

`protocol/http_inbound::serve` now runs Go's per-request loop: it reads one
request per iteration, dispatches **each request to its own destination**, and
frames each response independently — hop-by-hop stripped, `Content-Length` first,
then `Connection: keep-alive` + `Keep-Alive: timeout=60` +
`Proxy-Connection: keep-alive` **replacing** the origin's values (Go's
`Header.Set`), else `Connection: close`; 1xx verbatim; Go's 503 for an unreadable
response; the loop continues only while the client sent
`Proxy-Connection: keep-alive` **and** the response stayed keep-alive.

The runtime seam ended up smaller than granted: one
`InboundHandshake::HttpForward(Request, bool)` variant, its construction, and one
`handle_stream` arm. The planned `http_forward_exchange` helper was unnecessary
(the loop takes a callback) and would have forced a visibility widening, so it
was dropped and `dispatch_common` is untouched.

**Narrowed and documented:** a request whose body bytes are still on the wire
(`Content-Length` beyond the read-ahead, or any `Transfer-Encoding: chunked`,
which is unconditionally one-shot) keeps the one-shot path and the connection
closes with the response.

**Evidence:** committed
`http_attrs::plain_http_keepalive_serves_two_destinations_on_one_connection` —
two origins, one client connection, two absolute-URI requests with different
targets, driven through both binaries with **byte-identical replies**, printing
`INTEROP PASSED plain HTTP keepalive: two targets on one connection in both
cores, replies byte-identical`. Writing it exposed two real defects in the new
loop, both fixed: `read_head` swallowed body bytes that arrived in the same read
as the response head (now replayed through a `Replayed` reader, including across
a 1xx head), and the response head emitted `\n` instead of CRLF and appended
rather than replaced the keep-alive headers.

### 2. XHTTP over HTTP/3 — outbound complete (landed)

`transport/xhttp/http3.rs` implements Go's contract: a caller-owned quinn
connector built from the **compiled** `tlsSettings` + `quicParams` (ALPN forced
`["h3"]`, early data off, flow-control windows, idle timeout, keepalive, stream
limits, PMTU switch, `reno`/`bbr` congestion), exactly one QUIC connection per
XHTTP session reused for the downlink GET and every upload stream across
packet-up, stream-up and stream-one, Xmux running slots/rotation and
`downloadSettings` honoured, and an ALPN assertion
(`HandshakeData.protocol == "h3"`). Every non-honorable case is a named error
(`force-brutal`, non-standard BBR profiles, missing compiled settings, TLS/QUIC
build failures) — no silent h1/h2 fallback.

**Evidence:** `tests/xhttp_h3_go.rs` runs the **real Go reference as an XHTTP/3
server** (`listening QUIC for XHTTP/3` verified in its log): a 120,000-byte
packet-up VLESS session and a 60,000-byte stream-one session, each asserting ALPN
`h3` and `connections_opened == 1` for the downlink GET plus all uploads (a
second session opens exactly one more connection). 2 passed.

**Inbound h3 remains a named rejection** — `native XHTTP HTTP/3 inbound is not
implemented; remove h3 from the inbound ALPN list (the source serves it over
QUIC)`. A native QUIC/h3 listener feeding the existing session machinery is the
recorded next step.

### 3. MASQUE over HTTP/3 (landed, with a documented teardown gap)

Using the vendored `h3` patch: `transport/masque/h3_impl.rs` provides the h3
client (forced `h3` ALPN, datagram-enabled QUIC, extended CONNECT carrying
`connect-ip` + `Capsule-Protocol: ?1`, per-target path template, duplex bridges)
and the `H3Hub` server half with the real `quinn::Connection` plumbed through,
quarter-stream-id from `RequestStream::send_id().index()` on accept and from the
client's request ordinal, and an RFC 9297 datagram tunnel over
`quinn::Connection::send_datagram/read_datagram`. `masque.rs` gained the h2/h3
dispatch on Go's `usesHTTP2` rule, the capsule-vs-datagram `DatagramTunnel`, and
`Hub::bind_h3`.

**Evidence (`tests/masque_h3_transport.rs`, 2 passed):** native `MasqueClient`
over h3 against native `Hub::bind_h3`; a TCP target relays a payload over the h3
request stream, a UDP target sends an RFC 9297 datagram and receives the echo, a
UDP tap counts datagrams both ways, and the hub counters show **1 QUIC
connection** carrying **2 CONNECT requests**. It is explicitly **not** a
two-runtime test (there is no MASQUE inbound in this tree) and **not** Go interop
(the reference has no MASQUE listener).

**Known gap, reported not papered over:** h3 stream teardown is not prompt — a
client FIN completes a server-side bridge only when the QUIC connection closes or
idles out, so the arm test aborts the hub bridge after the exchange while
datagram tunnels close explicitly. A prompt FIN/close path mirroring Go's
`Conn.Close` is the recorded follow-up.

### 4. A silent masque ALPN divergence, fixed

`config.rs` used to inject `alpn: ["h2"]` for masque when the list was absent and
to reject anything else with `gRPC/MASQUE TLS requires h2-only ALPN`. Go does
neither: it sets `NextProtocol` only when the JSON list is present and non-empty,
and its masque dialer takes the QUIC branch whenever the list lacks h2 **or**
contains h3. So an absent list silently produced HTTP/2 here where the reference
produces HTTP/3. The gRPC rule is now gRPC-only, and masque neither injects nor
restricts ALPN — the transport owns the selection, matching
`infra/conf/transport_security.go` and `usesHTTP2`.

### 5. Two stale tests repaired (not by the agents who wrote them)

- `tests/proxy.rs::http_forward_rewrites_target_and_keeps_credentials_private`
  observed the rewrite through a reflecting echo, which the new response framing
  correctly turns into a 503; it now captures the **upstream** request and
  asserts the rewrite there, plus a properly framed `200` with
  `Connection: keep-alive`.
- `tests/masque_congestion.rs::masque_http3_branch_is_a_named_rejection` asserted
  the h3 refusal that is now implemented; it is now a positive acceptance test of
  Go's h3 ALPN shape.

### Gates

- `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets
  --locked -- -D warnings` clean (vendored h3 stays lint-capped).
- `cargo test --workspace --locked` **48 target summaries, 1648 passed, 0 failed,
  44 ignored** (+8 tests this increment).
- `python -B rust/interop/run.py` **exit 0**: `interop` **93**, `transport_interop`
  6, `xhttp_modes` 14, `protobuf_interop` 35, HandlerService 3, RoutingService 1,
  pinned fixtures 5, plus the DNS and UDP parity records.

**Not claimed:** inbound XHTTP/3, prompt h3 stream teardown, the DoQ Go-client
leg, platform/release evidence, and any inventory row outside these matrices.

## November 1, 2026 — inbound XHTTP/3, MASQUE teardown, gRPC keepalive

The two follow-ups recorded last increment landed, plus one more class-A gap
found by a fresh rejection inventory. The driver still exits 0.

### 1. Inbound XHTTP over HTTP/3 (landed, Go-client evidence)

`transport/xhttp/http3.rs` gained the inbound half: a quinn **server** endpoint
built from the compiled `tlsSettings` (ALPN forced `["h3"]`) and `quicParams`,
accepting h3 connections and bridging **each h3 request into the existing
`xhttp::Server::accept`** over an in-memory HTTP/1.1 duplex (request head/body
written as `Content-Length` or chunked, response head/body parsed back and
re-emitted as h3 frames). There is no second request handler — packet-up,
stream-up, stream-one, padding, CORS and session bookkeeping all run through the
same code HTTP/1.1 uses. `transport.rs` gained `InboundTransport.tls_settings` /
`quic`, an `InboundListener::H3` variant wired into `bind`/`accept`/`local_addr`/
`close`, and selects h3 exactly when `tlsSettings.alpn == ["h3"]`; the old
inbound rejection is gone. `config.rs` supplies the compiled settings and passes
`tls: None` for the h3 inbound, because TLS already happened at the QUIC layer
and the accept path must not run it twice.

**Evidence — the Go client against the native server**, not a fallback:
`tests/xhttp_h3_inbound_go.rs` drives the reference binary as an XHTTP/3 client
(through its real SOCKS inbound) at the native h3 inbound, for packet-up and
stream-one, with a 30,000-byte transformed payload end to end, the server log
asserting `listening QUIC for XHTTP/3`, exactly **1** inbound QUIC connection per
session and `alpn=h3` on every connection. Native client ↔ native server guards
(`transport::h3_inbound_tests`) stay as the direct ALPN/counter check.

**Honest boundary:** inbound h3 with `sockopt` and with `finalmask` UDP masks are
named rejections (neither is applied to the QUIC socket yet); Go's `hub.go` uses
`ListenEarly` (0-RTT) and this endpoint does not enable early data, so 0-RTT
resumption is not served — a client retrying without it succeeds, so there is no
silent fallback.

### 2. MASQUE h3 prompt teardown (fixed) and a rejection audit

The teardown stall was **self-inflicted, not an h3 limitation**: the bridge used
`tokio::join!(to_peer, from_peer)`, and `join!` keeps a completed future — with
everything it captured — alive until the other pump finishes, so when the peer's
FIN ended `from_peer` its duplex writer stayed open and the caller never saw EOF
until connection close or the 30 s idle timeout. Instrumentation showed the FIN
itself arriving (`c to_peer ended`, `s from_peer ended`, then nothing). The pumps
are now `async move` and drop their endpoint inside the future, so EOF reaches the
caller immediately: the arm test went from a 5 s timeout to a clean close in
0.02 s, and the loopback test asserts the hub-side bridge completes on the client
FIN (2 passed).

Go's contract, for the record: `connectip.Conn.Close` queues a stream **FIN**,
waits for the write loop, then `CancelRead(NO_ERROR)`; the peer's read loop sees
EOF and queues its own FIN. The h3 crate supplies the same primitives.

**Rejection audit (every named refusal in `transport/masque.rs`):** one stale
refusal fixed — the `HTTP/3-only keys` message; those knobs (`congestion`,
`bbrProfile`, windows, keepalive, `maxIdleTimeout`, GSO/PMTU) are **not**
`masqueSettings` fields in Go at all, they arrive via `streamSettings.quicParams`
in `dialer.go`, so the message now names the real reason. The module header that
claimed "HTTP/2 branch only" is fixed. Everything else is honest and kept with
its Go citation (path/header/host validation, the URI-template and `connect-ip`
flow refusals, h2 extended-CONNECT, status/oversize/capsule errors), and two
deliberate deviations are now documented rather than hidden: this port's
per-target CONNECT model requires the `*` placeholders Go sends verbatim, and it
does not request `RequestAddresses`.

### 3. gRPC HTTP/2 keepalive (implemented)

The blanket refusal is gone; all three Go fields are implemented with their exact
gates and clamps: spellings `idle_timeout`, `health_check_timeout`,
`permit_without_stream` (`infra/conf/transport_method.go`, whose `Build` only
normalises negatives and validates nothing); the client applies them iff
`idle > 0 || health > 0 || permit_without_stream`, the server iff either timeout
is set, `permit_without_stream` being client-only; and grpc-go's library
semantics are reproduced — client `Time` minimum **10 s**, server `Time` minimum
**1 s**, `Timeout` defaulting to **20 s**.

**Observable evidence, not acceptance:** a PING-counting HTTP/2 peer proves the
schedule — with `permit_without_stream=false`, zero pings while no RPC is open
and ≥1 within ~1 s of opening one; with `true`, pings with no RPC at all. A 1.2 s
idle period with both roles configured survives and a fresh stream still relays
end to end. Writing those tests caught two real defects in the implementation
(`idle_time()` returned the stored timestamp instead of time-since-activity, so a
never-touched connection never pinged; and a sequential-handshake deadlock in the
test).

**One documented gap:** grpc-go's server-side `EnforcementPolicy` (default 5 min
`MinTime`, GOAWAY for stream-less pings) is not expressible with `h2` 0.4.19,
which auto-acks peer PINGs inside the connection task and never surfaces them.
It is not Xray-configurable (`hub.go` passes only Time/Timeout), so no
configurable behaviour is lost.

### 4. Two stale tests repaired (Lead)

The gRPC change invalidated two committed expectations, both repaired to pin the
new contract: `protobuf_encode::rejects_outside_the_decoder_envelope` no longer
lists gRPC keepalive as an encoder rejection, and `grpc_runtime`'s
misplaced-settings test now asserts that the three Go keepalive fields **validate**
while misplaced settings and non-h2 ALPN still fail.

### Gates

- `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets
  --locked -- -D warnings` clean.
- `cargo test --workspace --locked` **49 target summaries, 1655 passed, 0 failed,
  44 ignored** (+7 tests this increment).
- `python -B rust/interop/run.py` **exit 0**: `interop` 93, `transport_interop` 6,
  `xhttp_modes` 14, `protobuf_interop` 35, HandlerService 3, RoutingService 1,
  pinned fixtures 5, plus the DNS and UDP parity records.

**Not claimed:** MASQUE `quicParams` application (task-27 on the board), inbound
h3 with sockopt/finalmask, h3 0-RTT, grpc-go's `EnforcementPolicy`, the DoQ
Go-client leg, platform/release evidence, and any inventory row outside these
matrices.

## November 3, 2026 — masquerade, MASQUE QUIC parameters, and 0-RTT plumbing

The three items scoped after the last increment are landed and verified; the
complete driver still exits 0. One of them exposed a dependency-level mapping
defect worth recording.

### 1. Hysteria masquerade `file` and `proxy` (landed, evidenced)

Both Go masquerade types were named rejections; they now work on the existing
masquerade plumbing (no second server stack), selected exactly as `hub.go` does.

- **`file`** (`http.FileServer(http.Dir(dir))`): percent-decoded path, refuses the
  platform separator and NUL like Go's `http.Dir` (a real Windows parity detail),
  canonicalises and checks the root prefix so `..`, encoded traversal and symlink
  escapes cannot leave the root, 301 for a directory without a trailing slash,
  `index.html`, extension content types, `Content-Length`, RFC 1123
  `Last-Modified`, HEAD without a body, 404/403.
- **`proxy`** (`httputil.ReverseProxy`): hop-by-hop stripped, the client `Host`
  kept unless `rewriteHost`, `X-Forwarded-For`/`-Host`/`-Proto` only when
  `xForwarded` (XFF appended to an existing value), https upstreams over rustls
  with `insecure` mapping to a no-verify verifier, upstream failure → Go's empty
  **502**, responses bounded at 8 MiB (Go streams; recorded limit).

**Evidence:** `--lib transport::hysteria` 13 passed — a temp-dir file test that
serves index/nested/CSS content and refuses five traversal forms
(`/../`, `/%2e%2e/`, `/nested/../../`, `/..\`, `/%5c..%5c`) with no bytes while a
real file outside the root stays unread; a proxy test whose loopback upstream
observes the rewritten `Host` and the three `X-Forwarded-*` headers, the
no-flags case, and the dead-upstream 502. `--test hysteria_runtime` 15 passed.

**Recorded gaps:** Go's automatic directory *listing* (when `index.html` is
absent) answers 403 here; `url: unix://<path>` / a bare path (Go dials the URL
path as a unix socket) stays a **named platform rejection** — no Windows
equivalent.

### 2. MASQUE now applies `streamSettings.quicParams` (task-27 closed)

The parameters are compiled in `config.rs` onto the outbound transport, carried
through `transport.rs` into `MasqueClient::dial` and `Hub::bind_h3`, and applied
in `h3_impl::quic_transport`: the four receive windows, `MaxIdleTimeout` (30 s
when 0), `KeepAlivePeriod` (Go's 10 s when 0), `InitialPacketSize 1350`, the
stream limit, datagrams, the path-MTU switch, and the congestion mapping (Go's
switch verbatim — `reno` default, `""|bbr|brutal` → BBR with profile,
`force-brutal` → Brutal, unknown → named rejection) installed through the
hysteria BBR/Brutal factories on the vendored quinn.

**The investigation found a real dependency-level defect:** Go hardcodes
`MaxIncomingStreams: -1` (unlimited); mapping that to a concrete value near
`u32::MAX` **stalls the h3 handshake** in this quinn/h3 pair. The port therefore
advertises 1,048,576 concurrent bidirectional streams (documented in
`h3_impl.rs`), which is unlimited for any reachable use and keeps the handshake
healthy.

**Evidence:** `tests/masque_h3_transport.rs` gained
`h3_quic_params_reach_the_connection` — a hub and client built with
`force-brutal`, 4 MiB/12 MiB windows, a 4 s idle timeout and PMTU discovery
disabled, asserting the applied values through `applied_quic()` on both sides and
relaying payloads, plus the existing relay/datagram/ALPN tests (3 passed) and
`masque_transport` 5 / `masque_congestion` 3.

### 3. QUIC 0-RTT for XHTTP/3 (plumbing landed; accepted-early-data unproven)

Go's `hub.go` uses `ListenEarly`, so the reference *serves* 0-RTT — but it never
enables `tlsSettings.MaxEarlyData` and installs no client session cache, so in
practice its own client does not attempt it. The native side now matches and goes
slightly further: the inbound accepts early data, the client installs an
in-memory session store and attempts `into_0rtt`, a bodyless downlink GET may be
opened in the early epoch, and the refusal path is explicit — quinn resets every
early stream, so the h3 client is rebuilt at 1-RTT and the idempotent GET is
replayed; a stream-one request that carries the tunnel body is never written in
the early epoch. `ZeroRtt::{NotAttempted, Accepted, Rejected}` is exposed through
`connect_observed`.

**Honest status:** the *accepted* branch is **not proven**. In this harness the
quinn/rustls pair hands the client no resumable session ticket, so `into_0rtt()`
returns `Err` on every attempt. Two guards pin that state rather than pretending:
`zero_rtt_attempt_is_replay_safe_without_a_cached_ticket` (two consecutive
sessions both report `NotAttempted`, both relay a 5 KB transformed payload, ALPN
`h3`, exactly two QUIC connections) and
`raw_quinn_resumption_is_unavailable_in_this_harness`, which fails the day a
ticket becomes available and points at the code to extend. Closing it needs a
client session store that actually absorbs `insert_tls13_ticket` for this
quinn+rustls combination, after which the accepted and refused phases are already
written.

### Gates

- `cargo fmt --all -- --check` clean; `cargo clippy --workspace --all-targets
  --locked -- -D warnings` clean.
- `cargo test --workspace --locked` **49 target summaries, 1662 passed, 0 failed,
  44 ignored** (+7 tests this increment).
- `python -B rust/interop/run.py` **exit 0** after rebuilding the five reference
  peers from `b032f4c6`: `interop` 93, `transport_interop` 6, `xhttp_modes` 14,
  `protobuf_interop` 35, HandlerService 3, RoutingService 1, pinned fixtures 5,
  plus the DNS and UDP parity records.

**Not claimed:** accepted-early-data 0-RTT, Go's 0-RTT client behaviour (which
the reference does not exercise either), masquerade directory listing and the
unix-socket proxy scheme, inbound h3 with sockopt/finalmask, grpc-go's
`EnforcementPolicy`, the DoQ Go-client leg, platform/release evidence, and any
inventory row outside these matrices.
