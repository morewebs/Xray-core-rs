# FakeDNS sniffing

Reference: Go `b032f4c645a97f3b0fd02d5946cddbe99e65cab3`,
`infra/conf/xray.go` and `app/dispatcher/{default,sniffer,fakednssniffer}.go`.

Inbound sniffing accepts both `fakedns` and `fakedns+others` in `destOverride`
and compiles both JSON spellings to `fakedns`, as Go's config builder does.
Enabled sniffing consults the shared DNS engine's leases before content parsing.
A successful lease supplies the domain; matching HTTP/TLS/QUIC content supplies
its routing protocol. If content fails, times out, or closes early, the metadata
result survives. `metadataOnly` never reads payload. Disabled sniffing performs
no lease recovery.

Domain exclusions match the recovered domain case-insensitively; IP exclusions
match the original target. An override replaces routing and dialing targets
when the domain protocol is FakeDNS or the original IP lies inside a configured
fake pool, including with `routeOnly`. Elsewhere `routeOnly` changes routing only.
For a missing lease, either JSON spelling may recover a content domain from a
fake-pool target, except BitTorrent. The actual Go process comparison caught an
initial incorrect expectation that `fakedns+others` would preserve the fake IP;
the native normalization and regression expectation now include Go's config
builder alias behavior.

Direct protobuf input preserves its literal override strings without JSON alias
normalization or lowercasing. In particular, a raw `fakedns+others` selector has
different missing-lease behavior: the pinned composite content sniffer has no
TCP/UDP network match, so ordinary content does not match that selector. Internal
wire metadata retains this distinction for startup, loopback and API inbounds.

TCP sniffing replays every cached byte unchanged. QUIC header unprotection uses
a copy, preserving the original protected bytes. UDP ingestion paths (SOCKS,
Trojan, legacy and 2022 Shadowsocks, dokodemo, Mux/XUDP, Hysteria, WireGuard and
TUN) expose payload to the same metadata/content decision and route the resulting
protocol/domain. XUDP leases retain their admitted destination on every packet.
Dynamic inbound registrations use the same mutable UDP sniffing registry.

Regression coverage added 2026-09-29: eight focused metadata, composite,
exclusion, missed-lease, QUIC replay and mutable UDP registration cases, plus
five actual-process Rust/pinned-Go comparisons for missing-lease recovery,
metadata-only, disabled sniffing, and the composite JSON alias. The first central
interop run passed the three other cases but exposed the alias mismatch; the
corrected alias and new direct-protobuf case await the fresh central run. Test
existence is not passing evidence.

BitTorrent/UTP detectors now match the pinned Go handshake, ST_SYN timestamp,
complete extension-chain and no-trailing-payload checks, including a DNS txid
collision regression. HTTP routing attributes are now compiled and carried through native dispatch,
DNS routing passes, protobuf config and management TestRoute/AddRule. Header
names fold to lowercase, values retain case, all regex fields must match, and
Go ASCII Perl classes/boundaries are preserved. HTTP sniffing retains last
duplicates plus raw :method/:path even without a domain result. PlainHTTP seeds
its original decoded URL path, first duplicate headers and empty User-Agent;
content sniffing preserves those seed values. New attribute unit/runtime/API
regressions and two real Rust/Go process probes await central execution.
Go regexp quoted-literal syntax remains an uncommon matcher syntax gap. UDP content parsing currently sees each datagram's bounded
payload; cross-datagram reassembly of an incomplete QUIC ClientHello is not
implemented by the native packet seam.
