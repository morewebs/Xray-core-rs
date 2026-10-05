This owned fixture uses the exact pinned Go module dependencies to serve two
independent cleartext HTTP/2 origins and raw REFUSED_STREAM/GOAWAY responses.
It runs beside the compared processes; it does not modify the Go runtime.

Build with `python rust/interop/build_dns_http2_fixture.py --go GO_BINARY
--reference-manifest REFERENCE_INFO --output FIXTURE_OUTPUT`. The builder
verifies the original peer digest, exports the exact pinned commit, overlays
only this fixture, and records fixture source/binary hashes, toolchain and flags
in `DNS-HTTP2-FIXTURE-INFO.json`. Custom output paths are supported.

Run `python rust/interop/dns_http2_parity.py --go GO_BINARY --rust RUST_BINARY
--reference-manifest REFERENCE_INFO --fixture FIXTURE_BINARY --fixture-manifest
DNS_HTTP2_FIXTURE_INFO`. `--go-only` records the source baseline explicitly.
The reciprocal gate requires five cases per engine: 10 records, 30 DNS answers
and 52 HTTP requests. It rejects omitted/duplicate keys, lost answers and any
DNS traffic at the decoy destination. Each fixture asserts routed origin
selection, connection reuse, redirect method/body/header behavior or retry
question preservation. TLS behavior requires separate trusted TLS fixtures.
