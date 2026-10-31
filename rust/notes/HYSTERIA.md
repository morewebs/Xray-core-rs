# Hysteria 2 migration package 20

The implementation is in `xray-core/src/protocol/hysteria.rs` (wire codecs),
`xray-core/src/protocol/hysteria_runtime.rs` (inbound dispatch, outbound session
manager, user validator), `xray-core/src/transport/hysteria.rs` (HTTP/3
authentication, native Quinn client, stream wrappers),
`xray-core/src/transport/hysteria_endpoint.rs` (QUIC listener, server options,
masquerade, routed HTTP/3 stream hijacker, client dialer) and
`xray-core/src/transport/hysteria_congestion/` (native BBR, Brutal and Reno
controllers plus their Quinn hooks). It follows the Go reference preserved in git
history at commit b032f4c6 (`proxy/hysteria/`,
`transport/internet/hysteria/`); the Go tree itself was removed from the working
tree in f400f67b. Go pins `github.com/apernet/quic-go
v0.61.1-0.20260806010916-184d081eef3e`; this port runs on the vendored patched
Quinn (`vendor/quinn-0.11.12`, `vendor/quinn-proto-0.11.18`, wired through
`[patch.crates-io]` in the workspace `Cargo.toml`), whose staged congestion-hook
API is implemented by `hysteria_congestion/`.

## Implemented

- QUIC varints, including acceptance of legal non-minimal encodings and bounded
  reads of variable-length fields.
- TCP request bodies, the `0x401` bidirectional-stream prefix, and TCP response
  status/message/padding. Decoders preserve following application bytes.
- Complete raw QUIC UDP datagram frames: big-endian session ID and packet ID,
  fragment index/count, varint address, and payload. The Go proxy serializer
  intentionally leaves the session ID for `InterConn.Write`; this Rust encoder
  emits the complete wire packet in one operation.
- Datagram fragmentation with a 255-fragment cap and a bounded assembler keyed
  by session ID, packet ID, and address. It accepts out-of-order identical
  retransmissions, rejects conflicting counts or duplicate contents, limits
  pending packets/bytes/fragments/packet size, and expires incomplete packets
  from their original arrival time. Instantiate an assembler per authenticated
  QUIC connection; the runtime must call `expire` during idle periods as well.
- Hysteria HTTP/3 POST authentication at `https://hysteria/auth`, exact success
  status 233 (`AUTH_STATUS`), authentication/UDP/bandwidth/padding headers, and
  source padding length ranges. Authentication secrets are redacted from debug
  output (`AuthRequest` has a manual `Debug`).
- The per-connection server authentication state (`ConnectionAuth` in
  `hysteria_endpoint.rs`): repeated authentication never renegotiates, and
  unauthenticated or non-auth requests receive the compiled masquerade
  response. Masquerade covers Go's `404` and `string` types.
- Exact congestion-policy negotiation: Auto/Brutal uses the lesser of local
  transmit and peer receive rates, falls back to BBR when either is zero, and
  ForceBrutal ignores the peer rate. Rates are bytes per second. Invalid numeric
  bandwidth headers become zero, as in the pinned Go code.
- Native source controllers (`hysteria_congestion/`): Go's pinned BBR profiles
  (`bbr.rs`, conservative/standard/aggressive with the sampler, window filter,
  pacer and MTU high-water behavior), Brutal pacing and loss compensation
  (`brutal.rs`), and source Reno (`reno.rs`). `quinn_bridge.rs` and
  `reno_bridge.rs` install them on a live Quinn connection through the one-time
  `set_congestion_controller_factory` hook, preserving transport RTT and
  admitted in-flight packets. `NegotiatedCongestion::supported_native_controller()`
  accepts every family; it only rejects Brutal with a zero transmit rate.
- A real native Quinn client which verifies TLS using the supplied rustls
  configuration, negotiates `h3`, sends the HTTP/3 authentication request, and
  returns an authenticated wrapper only after validating status 233. It retains
  the HTTP/3 driver and request sender for the session lifetime. TLS early data
  is disabled. It opens proxy TCP streams and sends/receives UDP wire fragments.
- TCP stream wrappers implement Tokio AsyncRead/AsyncWrite and retain shared
  ownership of the authenticated session. The caller can drop its connection
  handle after opening a stream. Explicit `close()` closes the shared session;
  dropping the final connection handle/stream closes it and aborts the driver.
- The inbound QUIC listener and HTTP/3 stream hijacker
  (`hysteria_endpoint.rs`): `HysteriaEndpointListener::bind/accept` owns the UDP
  socket and applies `finalmask.quicParams`; `RoutedConnection` intercepts
  `poll_accept_bidi`, diverts streams headed by frame `0x401` to the proxy TCP
  queue, and replays every other stream verbatim to h3. `serve_connection`
  authenticates once, applies the negotiated congestion policy, and emits TCP
  and UDP-session events.
- Runtime wiring: `config.rs` compiles both `hysteria` proxy arms;
  `runtime/hysteria_seam.rs` binds the listener (`bind_inbound`/`serve`), runs
  every accepted stream and UDP session through the same dispatcher as other
  inbounds (routing, sniffing, accounting, relay), and keeps one shared
  authenticated QUIC session per outbound (`HysteriaPool`, Go's clientManager
  cache). `protocol/hysteria_runtime.rs` owns session-ID allocation, the UDP
  session router, the user validator (`HysteriaUserValidator`) and the
  `HysteriaInbound`/`HysteriaOutbound` managers.

## Integration contract

The modules are already registered: `protocol.rs` and `transport.rs` expose
`hysteria*`, and the workspace `Cargo.toml` carries `h3`, `h3-quinn` and
`quinn`. Normal use needs no manual wiring - a `hysteria` inbound or outbound
config with `tlsSettings`, `hysteriaSettings` and `finalmask.quicParams` is
compiled and served like any other proxy.

For direct use, derive the congestion choice from the compiled QUIC parameters
instead of hard-coding a controller:

```rust
// Go's nil-quicParams defaults when the object is absent; the runtime uses the
// same compiled value for the listener and the dialer.
let quic = FinalMaskSettings::from_value(&finalmask_json)?.compile()?;
let congestion = NativeCongestion::from_quic_params(&quic)?; // Policy: applied only after auth
let dialer = client_dialer(&server, "sni", tls, "auth", quic.brutal_down_bps, congestion)
    .with_quic_params(quic);
```

`NativeCongestion::QuinnNewReno` and `NativeCongestion::QuinnBbr` remain
explicit opt-ins for Quinn's own controllers. Unless one of those is selected,
the endpoint and the client both start on the pre-auth source-Reno bridge; after
the 233 response each side calls `apply_authenticated(connection, peer_rx)`
exactly once, which resolves the policy against the authenticated peer's
`Hysteria-CC-RX` header and installs `BbrFactory`/`BrutalFactory` (a resolved
Reno policy keeps that bridge). A failed or repeated authentication never
renegotiates. No controller is ever silently substituted: the `""`/`brutal`
modes fall back to BBR only where the source does (no negotiated bandwidth),
while `force-brutal` without `brutalUp`, and a resolved Brutal with a zero
transmit rate, are named rejections.

The runtime owns session-ID allocation, session idle expiry
(`UDP_CLEAN_INTERVAL` sweeper in `hysteria_endpoint.rs`), packet routing, and
connection reuse; fragmentation chooses a random nonzero packet ID when required
and the caller provided zero.

## Intentional validation differences

The Rust codecs require UTF-8 destination strings, valid nonzero fragment counts,
fragment IDs below the declared count, nonempty UDP payloads, and reassembled
payloads no larger than 65,535 bytes. Go strings can carry non-UTF-8 bytes and its
`Defragger` treats counts zero and one identically (`FragCount <= 1`); it also
discards pending state when the packet ID changes mid-packet. These stricter
inputs do not change valid destination-string packets. Address/message/padding
limits follow the source (2048/2048/4096 bytes). The Rust `UdpReassembler`
supports interleaving, where the Go helper remembers just one packet ID at a
time.

## Remaining work and limits

- `quicParams.debug` is a named rejection (`transport/finalmask.rs`): there is no
  `HYSTERIA_BBR_DEBUG`/`HYSTERIA_BRUTAL_DEBUG` tracing in `hysteria_congestion/`.
- `disableGSO` and `disableStatelessReset` are named rejections: quinn-udp
  applies GSO automatically, and quinn never sends stateless resets.
- `finalmask.tcp`/`finalmask.udp` mask chains are named rejections; the mask
  codecs exist, but no transport installs a chain on a socket yet.
- Masquerade supports Go's `404` and `string` types only; `file` and `proxy`/URL
  masquerading are named "not ported" rejections (`hysteria_endpoint.rs`).
- No Chrome QUIC fingerprint imitation, zero-length CID policy, pinned quic-go
  path-manager behavior, or custom quic-go transport-parameter imitation. In
  particular the Go client omits its datagram-size parameter after September 1,
  2026 (`dialer.go`, `OmitMaxDatagramFrameSize`); Quinn performs standard
  datagram negotiation.
- The client caps Hysteria application datagrams at 1200 bytes and also honors
  Quinn's smaller negotiated maximum. It creates one bound UDP endpoint for one
  remote SocketAddr; the runtime reuses one authenticated session per outbound
  (`HysteriaPool`).
- Not every quic-go receive-window/packet-network setting has a Quinn mapping:
  quinn exposes one stream and one connection window, so Go's separate init/max
  values must agree (`finalmask.rs`), and `disablePathMTUDiscovery` is the only
  path-MTU knob.
- No end-to-end run against a Go Hysteria peer: the Go implementation is only
  available at commit b032f4c6. Cross-checking uses the independent Python
  parity scripts (`rust/interop/hysteria_congestion_parity.py`,
  `hysteria_reno_parity.py`, `hysteria_rebinding_parity.py`).

## Validation

`cargo test -p xray-core --test hysteria_runtime` runs 15 end-to-end tests over
real loopback TLS/QUIC/HTTP3: TCP and UDP relay through the runtime seam,
two-runtime SOCKS to hysteria to freedom relaying, cached-connection redial and
session reuse, live user-validator swaps, masquerade rejection, and the
congestion contract (the default resolves to native BBR on a live connection,
every accepted spelling maps to its own controller, and unsupported shapes are
named rejections). `cargo test -p xray-core --lib hysteria` runs 21 unit tests:
varints, TCP/UDP record layouts, truncation and field limits, fragmentation,
out-of-order and conflicting reassembly, expiry, auth headers and state,
bandwidth negotiation, padding, and endpoint congestion mapping.
`cargo test -p xray-core --test hysteria_congestion_hooks` runs 5 real-QUIC
tests (per-packet accounting, Brutal pacing, injected-loss recovery for each
pinned BBR profile, MTU high-water), and `--test hysteria_reno_hooks` adds 2 for
the source Reno event ordering.
