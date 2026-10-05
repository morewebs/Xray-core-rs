# Native TLS transport

`rust/xray-core/src/transport/tls.rs` implements TLS over the common `BoxStream`
interface. `TlsSettings` deserializes Xray TLS JSON with unknown-field rejection.
Call `build_client_config` / `build_server_config` at configuration compilation,
or retain `TlsClient` / `TlsServer` wrappers and call their asynchronous stream
methods. The caller owns connection and handshake timeouts.

Implemented:

- TLS 1.2 and TLS 1.3, with explicit minimum/maximum version validation.
- Certificate chain, validity, hostname/IP SAN, and handshake signature
  verification through rustls. `serverName` overrides the destination name.
  `verifyPeerCertByName` accepts a comma-separated list of alternate verification
  names independently of SNI; at least one name must validate against a trusted
  chain.
- `pinnedPeerCertSha256` accepts comma-separated SHA256 hashes of the complete
  DER certificate, including OpenSSL colon-separated hex. An exact leaf pin
  authenticates the certificate independently of public roots, validity, and
  names, matching Go's leaf-pin policy. A supplied CA pin requires a valid
  signed chain and a matching `serverName` or alternate verification name. CA
  validity, signing key usage, and path-length restrictions are retained.
  Every mode verifies TLS handshake signatures with the leaf public key.
- Native operating-system roots, explicit `usage: verify` certificates, and
  `disableSystemRoot`. Mozilla WebPKI roots are available on targets without
  Unix/Windows native stores. An empty/failed native store never silently falls
  back to a larger public trust store.
- PEM certificate chains and unencrypted PKCS#1, PKCS#8, or SEC1 private keys,
  either inline arrays or files. Key/certificate mismatches are rejected before
  accepting connections. Absolute file paths are used directly. Relative paths
  use `xray.location.cert`, then `XRAY_LOCATION_CERT`, then the executable
  directory; a present empty environment value selects the working directory
  and overrides fallback values. Debug output omits inline private-key contents.
- Multiple inbound identities, certificate SAN selection for SNI,
  `rejectUnknownSni`, and first usable certificate fallback when allowed.
- Multiple outbound client identities for servers requesting client
  authentication, selected by acceptable issuer hints and compatible signature
  schemes.
- `usage: issue` CA identities issue certificates for DNS SNI names. The CA
  certificate, private key, signing key usage, and validity are checked before
  accepting connections. `buildChain` includes the supplied CA chain after the
  issued leaf. Leaves last at most one hour, never outlive the CA, and are
  renewed within two minutes of expiry. The cache is limited to 1,024 names;
  case variants share an entry. Missing, malformed, and IP SNI do not trigger
  issuance. Issuing authorities apply only to inbound TLS.
- Hourly lazy certificate reload for file-based identities and issuing CAs unless
  `oneTimeLoading` is true; reloads retain the last valid certificate/key pair
  on malformed or partially replaced files. Reload reads happen on the first
  handshake after the hour elapses. A changed issuing CA clears its cached
  leaves. Verification roots are configuration-time snapshots.
- ALPN, including Xray's `h2`, `http/1.1` default and array/comma-string input.
- TLS session resumption controlled by `enableSessionResumption`.
- `masterKeyLog` appends client/server secrets in NSS key-log format to an
  explicitly configured file. Empty and `none` disable logging. Opening the
  configured file must succeed; new files use owner-only permissions on Unix.
- Ring-supported TLS 1.2 cipher selection and X25519/P-256/P-384 preferences.
  TLS 1.3 cipher selection follows rustls defaults, as Go's `CipherSuites`
  setting applies only to TLS 1.2.

Not complete parity: browser/uTLS fingerprints, TLS 1.0/1.1, unsupported legacy
ciphers, P-521/post-quantum groups, ECH, MITM values, and automatic OCSP fetching
and stapling remain explicit configuration errors. REALITY is implemented in
its separate transport module; it is not a mode of this TLS adapter. Native
name selection uses modern SAN verification; legacy common-name-only identity
matching is not implemented. Pinned CA path-length validation conservatively
counts supplied non-self-issued intermediate CAs other than the pinned CA,
so unrelated extra CA certificates can cause stricter rejection than Go.
`allowInsecure` remains rejected because the reference Go implementation removed
that option. A transport adapter needing metadata such as
negotiated ALPN should use the returned rustls configuration directly instead
of erasing the concrete stream through `BoxStream`.

Dependencies: `tokio-rustls = 0.26` with default features disabled and `ring`,
`tls12` enabled; `rustls-pemfile = 2`; `rustls-native-certs = 0.8`;
`webpki-roots = 1`; `sha2 = 0.10`; `subtle = 2`; `x509-parser = 0.18`;
`rcgen = 0.14` with `x509-parser` enabled for CA reconstruction; and `time = 0.3`
for issuance validity periods. No global crypto provider is installed. The
workspace requires Rust 1.88.

The module's tests cover both TLS versions and data exchange, ALPN negotiation,
trust and hostname rejection, ALPN/version mismatch, SNI certificate selection,
outbound client-certificate issuer selection, key mismatch, configuration
rejection, IP names, reload rollback, and one-time loading. Added coverage
includes leaf and CA pins, alternate names, signed-chain and expired-CA
rejection, client/server key-log append, CA issuance with and without a chain,
cached-certificate renewal, CA signing/path-length constraints, and certificate
directory resolution without mutating process environment variables.

First frozen-source validated checkpoint — September 29, 2026:

The migration lead's frozen-source Windows workspace run passed all 20 TLS
tests, including issuance, CA constraints and certificate-directory resolution.
Both browser-dialer lifecycle tests also passed. Formatting and Clippy passed
on the same production-source snapshot. The actual Go/Rust process matrix
passed 40 cases, including six new bidirectional leaf-pin, CA-pin/full-chain
and alternate-name cases. The workspace total was 1,303 passed, zero failed,
and ten separately selected interoperability tests ignored; those ignored
tests are tracked in [the current audit](../../Docs/MIGRATION_STATUS.md).

This validates the named modes on Windows. It does not establish browser
fingerprint/ECH/OCSP parity or cross-platform TLS behavior.

Primary API references:

- https://github.com/rustls/tokio-rustls/blob/v/0.26.4/Cargo.toml
- https://docs.rs/rustls/0.23.35/rustls/struct.ClientConfig.html
- https://docs.rs/rustls/0.23.35/rustls/struct.ServerConfig.html
- https://docs.rs/rustls-native-certs/0.8.2/rustls_native_certs/
- https://github.com/rustls/rustls/blob/v/0.23.35/rustls/src/webpki/verify.rs

Go comparison sources: `infra/conf/transport_security.go`,
`transport/internet/tls/config.go`, `transport/internet/tls/pin.go`,
`common/protocol/tls/cert/cert.go`, `common/platform/platform.go`,
`common/platform/others.go`, `common/platform/windows.go`,
`common/platform/filesystem/file.go`, and platform trust-store implementations in
that directory, inspected at `b032f4c645a97f3b0fd02d5946cddbe99e65cab3`.
