# Native Shadowsocks 2022 TCP and UDP

The implementation lives in `protocol/shadowsocks2022.rs` and its `codec`,
`stream`, and `tests` submodules. Wire behavior is derived from the repository's
pinned `github.com/sagernet/sing-shadowsocks v0.2.7`, specifically
`shadowaead_2022/{protocol,service}.go` and `shadowaead/aead.go`. Address handling
also uses the main module's `github.com/sagernet/sing v0.5.1` metadata serializer.

Current source supports single-account AES128/AES256/ChaCha TCP and UDP:
`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`, and
`2022-blake3-chacha20-poly1305`. Colon-separated identity key chains, EIH and
2022 multi-user service/relay remain explicitly unsupported. Legacy Shadowsocks
has separate account, cipher and runtime adapters. Native sessions use no Go
subprocesses or FFI.

## Integration

Export `pub mod shadowsocks2022;` from the parent protocol module. All dependencies
are already available: aes-gcm, blake3, base64, sha2, subtle, rand, zeroize,
anyhow, and Tokio.

Construct `Account::new(kind, base64_psk, email)` once per configured listener or
remote; clones share replay state. `Account::from_key` accepts decoded PSKs.
Like the pinned Go constructors, keys longer than the cipher key size use
SHA256 truncated to 16/32 bytes; shorter keys fail. Base64 CR/LF are ignored as
in Go. Debug output excludes the key.

- `accept(BoxStream, &Account) -> Result<(BoxStream, Request)>` authenticates the
  request, timestamp, destination, padding, and first variable record before
  returning. `Reply::None` is used. `initial_payload` is empty because any
  application bytes in the first variable record remain buffered in the returned
  stream. The encrypted response starts on first application write, flush, or
  shutdown, so accept/read alone cannot signal routing success.
- `connect(BoxStream, &Account, &Destination) -> Result<BoxStream>` emits a fresh
  request with salt and nonempty padding. It returns without waiting for a
  response. The first read validates response type, timestamp, echoed request
  salt, AEAD tags, and response-salt replay before exposing plaintext.

The caller supplies handshake deadlines and connection/socket policy. Following
the pinned server, the salt plus fixed request record must arrive in one initial
transport read; a short initial read fails. A generic BoxStream cannot implement
socket linger, probe draining, or traffic-shape camouflage. Cancellation of an
owning accept/connect future drops the transport. Once established, partial
read/write/flush/shutdown offsets persist in the stream. Pending writes are also
driven while reading without blocking the incoming direction on outgoing
backpressure.

## Wire and validation

TCP session subkeys use BLAKE3 derive-key context `shadowsocks 2022 session subkey`
over `PSK || salt`. AES-GCM and ChaCha TCP use a 12-byte little-endian nonce counter, initially
zero, with no associated data. Counters never wrap. Request fixed and variable
records consume nonces 0 and 1; ordinary length/payload records start at 2.
Response fixed records include the request salt. Records carry a full 16-bit
length, supporting up to 65,535 plaintext bytes. Buffers are bounded accordingly.

Timestamp acceptance is inclusive at +/-30 seconds. Replay caches fail closed
at 65,536 entries and do not evict live salts to admit new sessions. Unlike the
pinned server's pre-authentication insertion, received salts are inserted only
after complete first-record authentication and validation. Retention is 61
seconds rather than 60, covering the inclusive timestamp window's whole-second
rounding. Generated salts are independently checked for local reuse.

Clean transport EOF is accepted only between complete ordinary records. EOF
inside any salt, fixed header, length record, or payload record is a terminal
truncation error. Authentication errors remain terminal across read/write/flush/
shutdown. Zero-length authenticated body records do not become application EOF.
An empty first response includes the empty AES-GCM tag expected by the pinned
client's `ReadWithLength(0)`; the pinned Go server omits that tag on a zero-byte
initial Write, so this implementation follows the receiving layout in that case.
Domain destinations require valid UTF-8 through the existing Rust address API;
port zero is rejected. Literal and bracketed IPs are normalized on reception.

## Validation status

Twelve literal BLAKE3/AES-GCM request, response, empty-response, and subsequent
record fixtures were independently computed and rechecked with Python blake3
and cryptography. Module tests cover both ciphers, PSK/EIH validation, timestamps,
replay capacity/expiry, first payload preservation, request/response binding,
tampering, every truncated first-response/body-record prefix, maximum-size
records, half-close, and one-byte transport I/O interrupted by Pending and
cancelled operations. Those literal fixtures record the original AES module
validation; current source also contains ChaCha and UDP adapters.

The resumed strict migration checkpoint passed actual TCP exchanges with an
independent historical Go peer in both directions for all three current ciphers,
including writes spanning multiple 65,535-byte records. Its combined evidence
was 88 Cargo interoperability cases and eighteen DNS engine/case records.
The current native UDP runtime increment has a ten-case comparison helper
covering all three SS2022 ciphers among other proxy families. Its Go-to-Go
fixture baseline passed. The subsequent actual Go/Rust gate passed all twenty
UDP records across the ten families, including every SS2022 cipher in both
directions, with eight payload exchanges per record. That complete process gate
also passed 102 Cargo cases and eighteen DNS records. See
[the current audit](../../Docs/MIGRATION_STATUS.md)
for snapshot boundaries rather than treating this note as full parity evidence.

Run the strict historical-reference driver from the repository root:

```powershell
python -B rust/interop/run.py
```

It archives pinned pre-removal commit
`b032f4c645a97f3b0fd02d5946cddbe99e65cab3` into a temporary directory and builds
the reference CLI and four peers with read-only Go dependencies. The SS2022
peer imports the independent pinned implementation directly; it is used only
by explicit interoperability tests and never by native sessions. No production
Go source checkout or Go subprocess is required by the Rust executable.
