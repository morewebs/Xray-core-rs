# Parity gap register — fail-closed rejections in the native tree

Generated 2026-10-31 from the Rust tree at commit `4c6d7936` (`main`, clean tree).
Go oracle: the pre-removal Go tree at `b032f4c645a97f3b0fd02d5946cddbe99e65cab3`
(read with `git show b032f4c6:<path>`; its `go.mod` pins the third-party Go code
quoted below, and that module source was read from the local Go module cache).

## Method

1. Every `bail!` / `ensure!` / `anyhow!` / `Err(unsupported(..))` site in
   `rust/xray-core/src/config.rs`, `config/`, `runtime/`, `transport/`,
   `protocol/`, `dns/` and `rust/xray/src/` was read and checked against its
   callers. A site is listed only when a user configuration (or a CLI/API
   command) can actually reach it. Sites that turned out to be test-only, dead
   adapters or diagnostics for malformed input were dropped; those are recorded
   in "Not gaps / not reachable" with the evidence, so a later audit does not
   rediscover them as gaps.
2. For each surviving site the pinned Go implementation was read to establish
   what the reference does with the same selector.
3. Class **a** = Go implements the feature and the native runtime genuinely
   lacks it. Class **b** = the native runtime refuses on purpose (platform,
   crypto-provider or safety limit, or "refuse rather than silently drop"),
   with the reason named either in the message or in the module documentation.
4. Reach path is named by the section a row lives in: JSON configuration,
   protobuf envelope (`xray run --format pb` / `xray convert`), runtime/API
   (HandlerService user management), or CLI (`xray api ...`).

Messages are quoted as the string literal produces them; `{...}` are the
format placeholders the code interpolates. A message spread over several source
lines is joined.

## config (JSON configuration layer)

| # | Trigger | Exact message | file:line | Go implementation | Class | What implementing it takes |
|---|---|---|---|---|---|---|
| C1 | root `metrics` (`metrics` object) | `the metrics pprof endpoint is not integrated in this runtime build` | `rust/xray-core/src/config.rs:1506` | `app/metrics/metrics.go`, `infra/conf/metrics.go` (pprof HTTP server with tag/listen) | a | Add a metrics app that serves `net/http/pprof`-equivalent handlers on the configured listen address. |
| C2 | any `sockopt` object on network `kcp`/`mkcp`/`hysteria`/`masque`/`xdrive` | `sockopt for transport {:?} is not integrated` | `rust/xray-core/src/config.rs:382` | `transport/internet/sockopt.go` is applied by every dialer/listener regardless of transport | a | Plumb the compiled sockopt into the KCP/Hysteria/MASQUE/XDRIVE socket creation paths. |
| C3 | `sockopt.domainStrategy` non-`AsIs` | `sockopt.domainStrategy DNS dialing is not integrated` | `rust/xray-core/src/config.rs:387` | `infra/conf/transport_sockopt.go:50`, `transport/internet/sockopt.go` (destination resolved before dial) | a | Resolve the destination via the routing/DNS layer inside the dial path before socket creation. |
| C4 | `sockopt.addressPortStrategy` other than `None` | `sockopt.addressPortStrategy DNS dialing is not integrated` | `rust/xray-core/src/config.rs:391` | `infra/conf/transport_sockopt.go:63` (`SrvPortOnly`/`SrvAddressOnly`) | a | Carry the strategy through the dialer so only address or port is taken from the resolved endpoint. |
| C5 | `sockopt.happyEyeballs` non-default | `sockopt.happyEyeballs racing is not integrated` | `rust/xray-core/src/config.rs:397` | `transport/internet/happy_eyeballs.go` | a | Implement dual-family racing with the configured inter-attempt delay. |
| C6 | `sockopt.trustedXForwardedFor` non-empty | `sockopt.trustedXForwardedFor transport metadata is not integrated` | `rust/xray-core/src/config.rs:401` | `infra/conf/transport_sockopt.go:65`, `common/protocol/http/headers.go` (X-Forwarded-For trust list) | a | Parse the trusted XFF metadata and propagate it into transport session metadata. |
| C7 | `sockopt.penetrate` true | `sockopt.penetrate download inheritance is not integrated` | `rust/xray-core/src/config.rs:405` | `infra/conf/transport_sockopt.go:57` (`Penetrate`) | a | Mark the connection so a `dialerProxy` dial reuses the inherited socket options. |
| C8 | `sockopt.receiveOriginalDestAddress` true | ``sockopt `receiveOriginalDestAddress` is explicitly unsupported on this build: native original-destination socket receive is not integrated`` | `rust/xray-core/src/transport/sockopt.rs:211` | `transport/internet/sockopt_linux.go` (SO_ORIGINAL_DST), used by transparent inbounds | b | Linux-only syscall work (SO_ORIGINAL_DST) plus the transparent-inbound wiring; names the platform limit today. |
| C9 | `sockopt.mark` nonzero | ``sockopt `mark` is explicitly unsupported on this build: SO_MARK is Linux-only ... socket2 (0.5, default features) exposes no set_mark`` | `rust/xray-core/src/transport/sockopt.rs:246` | `transport/internet/sockopt_linux.go` | b | Needs SO_MARK (Linux) and a socket2 `all`/libc route; Go itself no-ops off Linux. |
| C10 | `sockopt.tcpFastOpen` enabled | ``sockopt `tcpFastOpen` ... TCP_FASTOPEN ... has no setter in socket2 0.5`` | `rust/xray-core/src/transport/sockopt.rs:253` | `transport/internet/sockopt*.go` (TFO listener/dialer) | b | Socket-level TFO setter is unavailable in the pinned socket2 feature set. |
| C11 | `sockopt.tproxy` other than off | ``sockopt `tproxy` ... IP_TRANSPARENT is Linux-only ...`` | `rust/xray-core/src/transport/sockopt.rs:260` | `transport/internet/sockopt_linux.go` | b | Linux-only transparent-proxy socket options (and the inbound side). |
| C12 | `sockopt.dialerProxy` non-empty | ``sockopt `dialerProxy` ... requires the tagged-dialer runtime ... which this dial path does not provide`` | `rust/xray-core/src/transport/sockopt.rs:267` | `transport/internet/tagged/dialer.go` (dial through another registered outbound) | a | Register the tagged dialer registry and route the dial through the named outbound. |
| C13 | `sockopt.tcpCongestion` non-empty | ``sockopt `tcpCongestion` ... TCP_CONGESTION is Linux-only ...`` | `rust/xray-core/src/transport/sockopt.rs:275` | `transport/internet/sockopt_linux.go` | b | Linux TCP_CONGESTION setter. |
| C14 | `sockopt.tcpWindowClamp` > 0 | ``sockopt `tcpWindowClamp` ... TCP_WINDOW_CLAMP is Linux-only ...`` | `rust/xray-core/src/transport/sockopt.rs:282` | `transport/internet/sockopt_linux.go` | b | Linux TCP_WINDOW_CLAMP setter. |
| C15 | `sockopt.tcpMaxSeg` > 0 | ``sockopt `tcpMaxSeg` ... TCP_MAXSEG is Linux-only ...`` | `rust/xray-core/src/transport/sockopt.rs:289` | `transport/internet/sockopt_linux.go` | b | Linux TCP_MAXSEG setter. |
| C16 | `sockopt.tcpUserTimeout` > 0 | ``sockopt `tcpUserTimeout` ... TCP_USER_TIMEOUT is Linux-only ...`` | `rust/xray-core/src/transport/sockopt.rs:296` | `transport/internet/sockopt_linux.go` | b | Linux TCP_USER_TIMEOUT setter. |
| C17 | `sockopt.interface` non-empty | ``sockopt `interface` ... needs SO_BINDTODEVICE (Linux) or IP_UNICAST_IF/IPV6_UNICAST_IF (Windows) ...`` | `rust/xray-core/src/transport/sockopt.rs:303` | `transport/internet/sockopt*.go` (interface binding) | b | Bind-to-device/unicast-interface setters are missing from the pinned socket2 features. |
| C18 | `sockopt.tcpMptcp` true | ``sockopt `tcpMptcp` ... SetMultipathTCP ...`` | `rust/xray-core/src/transport/sockopt.rs:310` | Go `net.Dialer.SetMultipathTCP` used by `transport/internet` | b | No MPTCP toggle in socket2/tokio at the pinned versions. |
| C19 | `sockopt.customSockopt` non-empty | ``sockopt `customSockopt[0]` ... raw setsockopt ... needs libc, which is not a workspace dependency, and `unsafe` is a forbidden workspace lint`` | `rust/xray-core/src/transport/sockopt.rs:317` | `transport/internet/sockopt.go` custom `setsockopt` support | b | Raw `setsockopt` needs libc/unsafe, which the workspace forbids. |
| C20 | TLS `alpn` on `grpc`/`masque` that is not `h2`-only | `gRPC/MASQUE TLS requires h2-only ALPN` | `rust/xray-core/src/config.rs:601` | `transport/internet/grpc/dial.go` offers the configured ALPN list and lets the handshake pick | b | Native client verifies the negotiated protocol; it refuses a list it cannot guarantee resolves to h2 rather than accepting a possible http/1.1 outcome. |
| C21 | TLS `alpn` on `ws`/`httpupgrade` other than `http/1.1` | `this native HTTP transport currently requires HTTP/1.1 ALPN` | `rust/xray-core/src/config.rs:613` | WebSocket/HTTPUpgrade run over http/1.1 in Go with whatever ALPN is configured | b | Same refuse-rather-than-negotiate posture; remove once the HTTP layer can detect the negotiated protocol. |
| C22 | HTTP inbound `allowTransparent: true` | `transparent HTTP is not migrated yet` | `rust/xray-core/src/config.rs:1608` | `proxy/http/server.go` (allowTransparent handler) | a | Accept origin-form requests and forward them using the request target instead of requiring CONNECT. |
| C23 | dokodemo-door `followRedirect: true` | `transparent socket redirection is not migrated yet` | `rust/xray-core/src/config.rs:1623` | `proxy/dokodemo/dokodemo.go` + Linux original-destination | a | Linux SO_ORIGINAL_DST receive plus the dokodemo dispatch path. |
| C24 | dokodemo-door `network: "udp"` only | `udp-only dokodemo-door is not supported; use tcp,udp` | `rust/xray-core/src/config.rs:1643` | `proxy/dokodemo/dokodemo.go` (NetworkList, pure-UDP listener) | a | Run the UDP relay without opening/requiring a TCP listener for the inbound. |
| C25 | VLESS outbound `seed` non-empty | `VLESS seed flow is not migrated yet` | `rust/xray-core/src/config/proxies.rs:56` | `infra/conf/vless.go` parses `seed` but leaves `account.Seed = c.Seed` commented out (ignored) | b | Go itself ignores the field; native names the ignored setting instead of silently dropping it. |
| C26 | VMess user `alterId` != 0 | `legacy VMess alterId authentication is not supported` | `rust/xray-core/src/config/vmess.rs:25` | `infra/conf/vmess.go` `VMessAccount` has no alterId field (JSON ignored; AEAD only) | b | Go silently ignores a legacy auth knob; native refuses rather than pretend it took effect. |
| C27 | VMess user `experiments` non-empty | `VMess experiments are not migrated yet` | `rust/xray-core/src/config/vmess.rs:29` | `infra/conf/vmess.go` → `TestsEnabled` (changes auth-length behaviour) | a | Carry `experiments` into the account and implement the length-test paths. |
| C28 | VMess inbound `settings.default.level` != 0 | `VMess default policy levels are not migrated yet` | `rust/xray-core/src/config/vmess.rs:58` | `proxy/vmess/inbound/inbound.go:35,119` (`DefaultConfig.Level` for unmatched users) | a | Assign the default level to users that do not name one. |
| C29 | VMess `security` outside `auto`/`aes-128-gcm`/`chacha20-poly1305` | `unsupported VMess security {:?}` | `rust/xray-core/src/config/vmess.rs:38` | `infra/conf/vmess.go:27-35` maps every unknown value to `AUTO` | b | Go silently downgrades to AUTO; native refuses rather than change cipher semantics silently. |
| C30 | REALITY client `fingerprint` other than `"native"` (`chrome`, `firefox`, `safari`, …) | `REALITY requires fingerprint="native"; browser fingerprint emulation is not migrated` | `rust/xray-core/src/config/reality.rs:26` | `infra/conf/transport_security.go:310,354-357` + `transport/internet/reality` uTLS fingerprints | a | REALITY ClientHello impersonation; shares the uTLS gap T1. |
| C31 | REALITY client `spiderX` non-empty | `REALITY spider camouflage is not migrated` | `rust/xray-core/src/config/reality.rs:30` | `infra/conf/transport_security.go:51,218` + REALITY spider path | a | Apply the spider-X camouflage path to REALITY requests. |
| C32 | REALITY client `masterKeyLog` non-empty | `REALITY masterKeyLog is not migrated` | `rust/xray-core/src/config/reality.rs:34` | `infra/conf/transport_security.go:28,313` (writes the master key for ECH use) | a | Log/emit the REALITY master key in Go's format. |
| C33 | REALITY client `show: true` | `REALITY show diagnostics are not migrated` | `rust/xray-core/src/config/reality.rs:36` | `infra/conf/transport_security.go:29,57` (`Show` prints handshake diagnostics) | a | Print the REALITY handshake diagnostic output. |
| C34 | REALITY server `mldsa65Seed` non-empty | `"mldsa65Seed" is not migrated: the native REALITY server does not sign with ML-DSA-65` | `rust/xray-core/src/transport/reality_inbound.rs:218` | `infra/conf/transport_security.go:40,154-159`, `transport/internet/reality` ML-DSA-65 signing | a | ML-DSA-65 certificate signing in the REALITY server handshake. |
| C35 | REALITY server `limitFallbackUpload`/`limitFallbackDownload` non-zero | `"limitFallbackUpload"/"limitFallbackDownload" are not migrated: this wrapper performs no fallback forwarding` | `rust/xray-core/src/transport/reality_inbound.rs:239` | `infra/conf/transport_security.go:42,171-174`, REALITY fallback rate limits | a | Fallback forwarding with the token-bucket limits. |
| C36 | REALITY server `show: true` | `"show" diagnostics are not migrated` | `rust/xray-core/src/transport/reality_inbound.rs:241` | `infra/conf/transport_security.go:29,57` | a | Same diagnostic path as C33 on the server side. |
| C37 | REALITY server `masterKeyLog` other than empty/`none` | `"masterKeyLog" key logging is not migrated` | `rust/xray-core/src/transport/reality_inbound.rs:244` | `infra/conf/transport_security.go:28,313,359`, `transport/internet/reality/config.go:62-68` | a | Append the REALITY master key to the configured log file. |

## protobuf envelope (`xray run --format pb`, `xray convert`)

| # | Trigger | Exact message | file:line | Go implementation | Class | What implementing it takes |
|---|---|---|---|---|---|---|
| P1 | root `metrics` in a JSON→pb conversion, or `xray.app.metrics.Config` in pb input | `"metrics" has no representation in the protobuf decoder envelope (the pprof app is not integrated)` / `protobuf app {other:?} is not integrated` | `rust/xray-core/src/config/protobuf_encode.rs:39`, `rust/xray-core/src/config/protobuf.rs:117` | `app/metrics/config.proto`, `infra/conf/metrics.go` | a | Same app as C1 plus its protobuf projection. |
| P2 | root `version` in JSON→pb, or `xray.app.version.Config` in pb input | `"version" has no representation in the protobuf decoder envelope (the version app is not integrated)` / `protobuf app {other:?} is not integrated` | `rust/xray-core/src/config/protobuf_encode.rs:44`, `rust/xray-core/src/config/protobuf.rs:117` | `app/version/*.go`, `infra/conf/version.go` (root key becomes an app) | a | Project the inline version guard as the Go version app. |
| P3 | pb `core.Config.extension` non-empty | `protobuf extensions are not integrated` | `rust/xray-core/src/config/protobuf.rs:46` | `core/config.proto:30-31`: Go documents extensions as ignored during initialisation | b | Go ignores extensions; native names them instead of silently dropping config. |
| P4 | inbound receiver `receive_original_destination` | `protobuf inbound original destination is not integrated` | `rust/xray-core/src/config/protobuf.rs:393` | `app/proxyman` inbound receiver + Linux original destination | a | Same platform work as C8/C23, wired into the receiver model. |
| P5 | pb `StreamConfig.protocol_name` other than the twelve accepted names (notably `xdrive`) | `protobuf transport {protocol:?} is not integrated` | `rust/xray-core/src/config/protobuf.rs:960` | `transport/internet/xdrive` is a registered Go transport | a | Add `xdrive` (and any future transport) to the decoder whitelist. |
| P6 | pb transport `masque` or `hysteria` | `protobuf transport {other:?} is not integrated` | `rust/xray-core/src/config/protobuf.rs:1182` | `transport/internet/masque`, `transport/internet/hysteria` | a | Add the missing `transport()` match arms (JSON supports both). |
| P7 | pb HTTP header config with only request or only response set | `protobuf HTTP nil request has no native camouflage configuration` / `... nil response ...` | `rust/xray-core/src/config/protobuf.rs:1131,1134` | `transport/internet/headers/http` (Go builds a one-sided codec) | a | Accept one-sided camouflage by filling the absent side with Go's default header set. |
| P8 | JSON `allowTransparent` → pb conversion | `allowTransparent is not carried by the protobuf decoder envelope (transparent HTTP is not migrated)` | `rust/xray-core/src/config/protobuf_encode.rs:419` | `infra/conf/http.go` / `proxy/http` | a | Mirrors C22 in the converter. |
| P9 | JSON dokodemo `followRedirect` → pb conversion | `dokodemo followRedirect is not carried by the protobuf decoder envelope (transparent socket redirection is not migrated)` | `rust/xray-core/src/config/protobuf_encode.rs:438` | `infra/conf/dokodemo.go` | a | Mirrors C23 in the converter. |
| P10 | dokodemo `network` containing `unix` → pb conversion | `dokodemo network entry "unix" is not carried by the protobuf decoder envelope (Network_UNIX is not integrated)` | `rust/xray-core/src/config/protobuf_encode.rs:473` | `common/net.Network_UNIX` in `proxy/dokodemo` config proto | a | Project the Unix network entry instead of refusing. |
| P11 | udp-only dokodemo → pb conversion | `udp-only dokodemo-door is not supported; use tcp,udp` | `rust/xray-core/src/config/protobuf_encode.rs:480` | `infra/conf/dokodemo.go` NetworkList | a | Mirrors C24 in the converter. |
| P12 | VLESS outbound `seed` → pb conversion | `VLESS seed flow is not migrated yet` | `rust/xray-core/src/config/protobuf_encode.rs:511` | `infra/conf/vless.go` (ignored field) | b | Same posture as C25. |
| P13 | freedom `redirect` without a port, in pb input | `address-only freedom redirects are not integrated` | `rust/xray-core/src/config/protobuf.rs:752` | `proxy/freedom` DestinationOverride requires a full address; Go dials port 0 | b | Go has no working address-only redirect either; native names the shape. |
| P14 | TLS certificate `usage` outside the four accepted values → pb conversion | `TLS certificate usage {other:?} is not supported` | `rust/xray-core/src/config/protobuf_encode.rs:2449` | `infra/conf/transport_security.go:279-285` defaults every unknown usage to `ENCIPHERMENT` | b | Go silently defaults; native refuses. |
| P15 | TLS certificate `ocspStapling` nonzero → pb conversion | `TLS certificate ocspStapling is not implemented in the native TLS transport` | `rust/xray-core/src/config/protobuf_encode.rs:2453` | `infra/conf/transport_security.go` + `transport/internet/tls` stapled OCSP | a | Mirrors T8 in the converter. |
| P16 | VMess user `experiments` → pb conversion | `VMess experiments are not migrated yet` | `rust/xray-core/src/config/protobuf_encode.rs:629` | `infra/conf/vmess.go` `TestsEnabled` | a | Mirrors C27 in the converter. |
| P17 | VMess inbound `settings.default.level` → pb conversion | `VMess default policy levels are not migrated yet` | `rust/xray-core/src/config/protobuf_encode.rs:650` | `proxy/vmess/inbound` DefaultConfig | a | Mirrors C28 in the converter. |

## transport

| # | Trigger | Exact message | file:line | Go implementation | Class | What implementing it takes |
|---|---|---|---|---|---|---|
| T1 | `tlsSettings.fingerprint` non-empty | `TLS fingerprint impersonation is not implemented in the native Rust TLS transport` | `rust/xray-core/src/transport/tls.rs:121` | `transport/internet/tls` + `refraction-networking/utls` (uTLS fingerprints) | a | Adopt a uTLS-equivalent ClientHello builder (the largest single item here). |
| T2 | `tlsSettings.echServerKeys` / `echConfigList` / `echSockOpt` set | `TLS ECH is not implemented` | `rust/xray-core/src/transport/tls.rs:129` | `transport/internet/tls` ECH support | a | Implement ECH client/server config and the handshake integration. |
| T3 | `tlsSettings.serverName: "fromMitm"` | `TLS serverName fromMitm requires MITM support, which is not implemented` | `rust/xray-core/src/transport/tls.rs:133` | Go's MITM fingerprint mode (serverName from the intercepted ClientHello) | a | MITM interception mode for the TLS layer. |
| T4 | `tlsSettings.alpn` containing `fromMitm` | `TLS ALPN fromMitm is not implemented` | `rust/xray-core/src/transport/tls.rs:144` | same MITM feature | a | Same as T3. |
| T5 | `tlsSettings.minVersion`/`maxVersion` `1.0`/`1.1` | `TLS versions below 1.2 are not supported by rustls` | `rust/xray-core/src/transport/tls.rs:183` | Go `crypto/tls` accepts MinVersion 1.0/1.1 | b | rustls has no TLS 1.0/1.1 backend; documented platform limit. |
| T6 | `tlsSettings.curvePreferences` with a group outside X25519/P-256/P-384 | `TLS curvePreferences group {name:?} is not supported by the ring provider` | `rust/xray-core/src/transport/tls.rs:209` | Go `crypto/tls` CurvePreferences (incl. hybrid groups) | b | The ring provider exposes only those three groups. |
| T7 | `certificates[].usage` outside `""`/`encipherment`/`verify`/`issue` | `TLS certificate usage {:?} is not supported` | `rust/xray-core/src/transport/tls.rs:610` | `infra/conf/transport_security.go` defaults unknown usage to encipherment | b | Refuse-rather-than-silently-default. |
| T8 | `certificates[].ocspStapling` nonzero | `TLS certificate ocspStapling is not implemented` | `rust/xray-core/src/transport/tls.rs:615` | `transport/internet/tls` stapled OCSP | a | Load and staple the configured OCSP response. |
| T9 | `tlsSettings.allowInsecure: true` | `TLS allowInsecure has been removed; configure a trusted certificate instead` | `rust/xray-core/src/transport/tls.rs:117` | Go accepts `allowInsecure` | b | Deliberate security refusal (the native TLS layer never skips verification). |
| T10 | gRPC `idle_timeout`/`health_check_timeout` > 0 or `permit_without_stream` | `gRPC HTTP/2 keepalive is not implemented; idle_timeout, health_check_timeout, and permit_without_stream must be disabled` | `rust/xray-core/src/transport/grpc.rs:61` | `transport/internet/grpc/dial.go` keepalive params | a | Send HTTP/2 PING keepalives with idle/health timeouts. |
| T11 | `kcpSettings.seed` | `legacy KCP seed obfuscation is not supported` | `rust/xray-core/src/transport/kcp/adapter.rs:98` | `infra/conf/transport_method.go` parses `seed` and never applies it | b | Go ignores the field; native names it instead of silently dropping it. |
| T12 | `kcpSettings.header.type` != `none` | `legacy KCP header {:?} is not supported` | `rust/xray-core/src/transport/kcp/adapter.rs:103` | `infra/conf/transport_method.go` reads `header` and never applies it | b | Same posture as T11. |
| T13 | `xhttpSettings.xmux` / `downloadSettings` / `sessionIDTable` / `sessionIDLength` non-default | `native XHTTP {key} is not implemented` | `rust/xray-core/src/transport/xhttp.rs:256` | `infra/conf/transport_method.go` (XmuxConfig, DownloadSettings, SessionIDTable/Length) | a | Implement connection pooling (xmux), download-side stream settings and custom session-ID tables. |
| T14 | `xhttpSettings.headers.Accept-Encoding` other than `identity` | `XHTTP compressed HTTP response bodies are not implemented` | `rust/xray-core/src/transport/xhttp.rs:330` | Go's XHTTP uses `http.Client`, which only decompresses the gzip offer it inserts itself; a user-set encoding is not a documented capability (`transport/internet/splithttp/dialer.go`) | b | Native refuses an encoding it cannot decode instead of handing compressed bytes to the stream layer. |
| T15 | XHTTP over HTTP/3 (`alpn` h3 / TLS version selecting 3) | `native XHTTP HTTP/3 is not implemented` | `rust/xray-core/src/transport.rs:337` | `transport/internet/splithttp` H3 dialer (quic-go) | a | HTTP/3 client path for XHTTP. |
| T16 | XHTTP over HTTP/2 with mode `packet-up`/`stream-up` | `native XHTTP HTTP/2 packet-up/stream-up is not implemented` | `rust/xray-core/src/transport.rs:340` | `transport/internet/splithttp` H2 modes | a | H2 request/response polling modes beyond stream-one. |
| T17 | `masqueSettings` with TLS ALPN `h3` (or no `h2`) | `MASQUE over HTTP/3 (h3/QUIC) is not implemented; use HTTP/2 by removing h3 from the TLS ALPN nextProtocol list` | `rust/xray-core/src/transport/masque.rs:560` | `transport/internet/masque/dialer.go` QUIC branch (`usesHTTP2`) | a | MASQUE over QUIC (connect-ip on HTTP/3). |
| T18 | `masqueSettings` containing an HTTP/3-only QUIC key (congestion, brutalUp, keepAlivePeriod, …) | `MASQUE option "{key}" is HTTP/3-only (QUIC); HTTP/2 MASQUE does not support it` | `rust/xray-core/src/transport/masque.rs:254` | Go carries these under `streamSettings.quicParams`, not `masqueSettings` | b | The key is misplaced in Go too; native names it instead of ignoring it. |
| T19 | `xdriveSettings.service: "Google Drive"` | `native XDRIVE {service} storage backend is not implemented` | `rust/xray-core/src/transport/xdrive.rs:77` | `transport/internet/xdrive` Google Drive backend (client secret/refresh token) | a | OAuth2 + Drive API storage backend. |
| T20 | hysteria `masquerade.type: "file"` | `hysteria masquerade type "file" is not ported; serve static files with a real server` | `rust/xray-core/src/transport/hysteria_endpoint.rs:100` | `transport/internet/hysteria` hub file-server masquerade | a | Static file handler for the hysteria HTTP/3 masquerade. |
| T21 | hysteria `masquerade.type: "proxy"` | `hysteria masquerade type "proxy" is not ported; terminate masqueraded virtual hosts with a real server` | `rust/xray-core/src/transport/hysteria_endpoint.rs:103` | hysteria hub reverse-proxy masquerade | a | Reverse-proxy mode for masqueraded virtual hosts. |
| T22 | `finalmask.tcp` / `finalmask.udp` non-empty (pb: `tcpmasks`/`udpmasks` in `StreamConfig`, refused by the generic `contains unsupported protobuf settings` guard) | `finalmask mask chains are not wired into the transports yet; remove them to run the unmasked transport` | `rust/xray-core/src/transport/finalmask.rs:336` | `transport/internet/finalmask` (mask chain manager installed on TCP/UDP; proto `StreamConfig.tcpmasks/udpmasks`) | a | Install the existing native mask codecs (`noise`, `salamander`, `fragment`, `custom`) as chains on the transports and project them. |
| T23 | `finalmask.quicParams.debug: true` | `quicParams debug requires the HYSTERIA_BBR_DEBUG/HYSTERIA_BRUTAL_DEBUG trace hooks, which the native congestion controllers do not implement` | `rust/xray-core/src/transport/finalmask.rs:204` | Go sets env vars consumed by the BBR/Brutal controllers | b | Native controllers have no trace surface; refuse rather than accept a flag with no effect. |
| T24 | `finalmask.quicParams.disableGSO: true` | `disableGSO cannot be honored: quinn-udp applies GSO automatically` | `rust/xray-core/src/transport/finalmask.rs:208` | Go/quic-go can disable GSO | b | quinn-udp always applies GSO. |
| T25 | `finalmask.quicParams.disableStatelessReset: true` | `disableStatelessReset cannot be honored: quinn never sends stateless resets` | `rust/xray-core/src/transport/finalmask.rs:212` | Go/quic-go sends stateless resets unless disabled | b | quinn never sends them, so the knob is meaningless. |
| T26 | `quicParams.init*ReceiveWindow` != `max*ReceiveWindow` | `quinn exposes one {name} receive window; the init and max values must match` | `rust/xray-core/src/transport/finalmask.rs:228` | Go/quic-go separates initial and maximum windows | b | quinn exposes a single window. |
| T27 | Windows inbound `listen` beginning `@`/`@@` (abstract unix socket) | `Windows abstract unix socket addresses require the exact Go NUL-prefixed sockaddr representation, which is not integrated` | `rust/xray-core/src/transport/unix_listener.rs:65` | `transport/internet/system_listener.go` (Go-on-Windows NUL-prefixed `RawSockaddrUnix`) | b | Safe socket2 cannot reproduce Go's exact Windows sockaddr; filesystem unix listeners work. |

## proxy / protocol

| # | Trigger | Exact message | file:line | Go implementation | Class | What implementing it takes |
|---|---|---|---|---|---|---|
| X1 | tun inbound `desc` non-empty | ``tun `desc` (the interface description) is not implemented by the native adapter`` | `rust/xray-core/src/runtime/tun_inbound.rs:134` (serve-time duplicate `rust/xray-core/src/protocol/tun.rs:116`) | `proxy/tun/tun_*.go` device name/description | a | Pass a description to the platform device constructor. |
| X2 | tun `mtu` < 1280 | ``tun `mtu` {mtu} is below the netstack's 1280 dual-stack minimum`` | `rust/xray-core/src/runtime/tun_inbound.rs:127` | Go accepts the platform MTU range | b | Named deviation of the shared netstack; accept-by-refusing rather than truncate. |
| X3 | tun `gateway` lists more than one IPv4 address | ``tun `gateway` lists more than one IPv4 interface address; the native adapter supports one`` | `rust/xray-core/src/runtime/tun_inbound.rs:149` | Go adds every gateway prefix to the interface | b | netstack limit: one IPv4 interface address. |
| X4 | tun `dns` non-empty | ``tun `dns` (installing the interface resolver) is not implemented`` | `rust/xray-core/src/runtime/tun_inbound.rs:153` (`protocol/tun.rs:97`) | Go installs the interface DNS resolver | a | Platform DNS configuration for the created interface. |
| X5 | tun `autoSystemRoutingTable` non-empty | ``tun `autoSystemRoutingTable` (installing OS routes) is not implemented`` | `rust/xray-core/src/runtime/tun_inbound.rs:157` (`protocol/tun.rs:102`) | Go installs OS routes for the TUN prefixes | a | Route-table manipulation per platform. |
| X6 | tun `autoOutboundsInterface` non-empty | ``tun `autoOutboundsInterface` (binding outbounds to a physical interface) is not implemented`` | `rust/xray-core/src/runtime/tun_inbound.rs:164` | Go binds outbound dials to the physical interface | a | Interface binding integrated with the outbound dial path. |
| X7 | env `xray.tun.fd` / `XRAY_TUN_FD` set | `tun inherited device descriptors ({key}) are not implemented; let the runtime create its own interface` | `rust/xray-core/src/runtime/tun_inbound.rs:289` | Go accepts an inherited TUN fd | a | Adopt an inherited device descriptor instead of creating the interface. |
| X8 | VLESS `encryption`/`decryption` with XOR mode (`xorpub`/`random`) | `VLESS {field} XOR mode "{mode}" (disguising relay keys with AES-CTR) is not supported by the native session profile` | `rust/xray-core/src/protocol/vless_encryption.rs:171` | `proxy/vless/encryption/xor.go` | a | AES-CTR XOR of relay keys in the session profile. |
| X9 | VLESS `encryption`/`decryption` with nonzero ticket seconds (`0rtt`) | `VLESS {field} {seconds_label} (ticket-based session resumption) is not supported by the native 1-RTT session profile` | `rust/xray-core/src/protocol/vless_encryption.rs:176` | `proxy/vless/encryption/{client,server}.go` 0-RTT tickets | a | Ticket resumption / 0-RTT session state. |
| X10 | VLESS `encryption`/`decryption` with a padding schedule | `VLESS {field} configured padding schedule "{padding}" is not supported by the native session profile` | `rust/xray-core/src/protocol/vless_encryption.rs:182` | `proxy/vless/encryption/common.go` ParsePadding + application | a | Apply the parsed padding groups on the session. |
| X11 | HandlerService `AddUser` on a VLESS inbound with account `encryption`/`reverse`/`testseed`/`testpre`/`xorMode`/`seconds`/`padding` | `VLESS inbound user encryption/reverse/test settings are not integrated` | `rust/xray-core/src/runtime/user_management.rs:292` | `proxy/vless` account fields via `infra/conf/vless.go` | a | Same features as X8–X10 plus reverse/test account state. |
| X12 | HandlerService `AddUser` on a VMess inbound with `testsEnabled` | `VMess experiments are not integrated` | `rust/xray-core/src/runtime/user_management.rs:416` | `proxy/vmess` `TestsEnabled` | a | Same as C27 on the runtime user-management path. |
| X13 | TUN netstack receives an IPv4 fragment | `IPv4 fragment reassembly is not implemented` | `rust/xray-core/src/protocol/tun/packet.rs:126` | gVisor stack in `proxy/tun/stack_gvisor.go` handles fragments | b | Netstack scope limit; named instead of dropping fragments silently. |
| X14 | TUN netstack receives IPv6 extension headers/fragments | `IPv6 extension headers and fragment reassembly are not implemented` | `rust/xray-core/src/protocol/tun/packet.rs:150` | gVisor stack | b | Same netstack scope limit. |
| X15 | `dns` inbound/outbound `settings.userLevel` != 0 | `user policy levels are not migrated yet` | `rust/xray-core/src/protocol/dns_proxy.rs:263` | `infra/conf/dns_proxy.go` `UserLevel` → `dns.Config.UserLevel` | a | Attach the user level to the DNS proxy's sessions. |
| X16 | `dns` forwarding `network`/`rewriteNetwork: "unix"` | `unix forward network is not migrated yet` | `rust/xray-core/src/protocol/dns_proxy.rs:844` | `infra/conf/common.go` `Network.Build` maps `unix` to `Network_UNIX`; `proxy/dns` forwards over it | a | Unix-socket forwarding for DNS upstream traffic (the code comment claiming Go fails on `unix` is wrong). |

## app (dns / observatory / geodata)

| # | Trigger | Exact message | file:line | Go implementation | Class | What implementing it takes |
|---|---|---|---|---|---|---|
| A1 | DNS nameserver `quic://` / `quic+local://` | `DNS nameserver scheme {scheme:?} (DNS-over-QUIC) is rejected by design; use https or tls` | `rust/xray-core/src/dns/app.rs:390` | `app/dns/nameserver.go` `NewQUICNameServer` (quic+local) | a | DoQ client on quinn; note the message says "by design" but the project's own status doc still lists DoQ as pending. |
| A2 | burst observatory `pingConfig.connectivity` non-empty | `burst pingConfig connectivity check is not supported: it requires a direct non-outbound dialer; clear "connectivity" to disable the network-down check` | `rust/xray-core/src/features/observatory_burst.rs:203` | `infra/conf/router_strategy.go:49,65` (`Connectivity`) + burst `NewHealthPing` | a | Direct (non-outbound) dialer for the network-down probe. |
| A3 | `geodata.assets` with a non-empty `cron` | `geodata HTTPS asset downloads require the source Chrome TLS handshake, which is not integrated` | `rust/xray-core/src/geodata/update.rs:105` | `app/geodata` + `infra/conf/geodata.go` asset download over HTTPS | a | HTTPS fetch with the Chrome-compatible TLS handshake (shares the uTLS gap T1). |

## cli

| # | Trigger | Exact message | file:line | Go implementation | Class | What implementing it takes |
|---|---|---|---|---|---|---|
| L1 | `xray api ado` / `rmo` / `lso` | `API command {name:?} requires HandlerService; this CLI integration is not implemented` | `rust/xray/src/commands/api.rs:244` | `main/commands/all/api/outbounds_{add,remove,list}.go` | a | Bind the existing HandlerService AlterOutbound/ListOutbounds RPCs to the CLI. |
| L2 | `xray api adu` / `rmu` | `API command {name:?} requires HandlerService; this CLI integration is not implemented` | `rust/xray/src/commands/api.rs:244` | `main/commands/all/api/inbound_user_{add,remove}.go` (the core user-management path exists, `runtime/user_management.rs`) | a | CLI-side config parsing for user JSON plus calls to the implemented RPCs. |
| L3 | `xray api bi` / `bo` / `sib` | `API command {name:?} requires RoutingService; this CLI integration is not implemented` | `rust/xray/src/commands/api.rs:244` | `main/commands/all/api/balancer_{info,override}.go`, `source_ip_block.go` | a | Bind the balancer/source-IP RPCs (the router side exists, `router/balancer.rs`). |

## Counts

| Area | Class a | Class b | Total |
|---|---|---|---|
| config (JSON) | 21 | 16 | 37 |
| protobuf envelope | 13 | 4 | 17 |
| transport | 14 | 13 | 27 |
| proxy / protocol | 12 | 4 | 16 |
| app (dns/observatory/geodata) | 3 | 0 | 3 |
| cli | 3 | 0 | 3 |
| **total** | **66** | **37** | **103** |

## Five highest-value gaps

1. **T22 — finalmask TCP/UDP mask chains** (`transport/finalmask.rs:336`). Every
   modern Go camouflage configuration uses `finalmask`; the native codecs are
   already written and tested in isolation, so this is wiring rather than new
   protocol work, and until it exists a whole class of current configs refuses
   to start.
2. **T1 + C30 — TLS/REALITY fingerprint impersonation (uTLS)** (`transport/tls.rs:121`,
   `config/reality.rs:26`). It is the single reason a large share of real-world
   client configs (fingerprint `chrome`/`firefox`/`safari`, including the
   REALITY variants) cannot run, and A3 (geodata HTTPS downloads) needs the same
   machinery.
3. **C2–C7/C12 — sockopt DNS dialing, happyEyeballs, trustedXForwardedFor,
   penetrate, dialerProxy and per-transport sockopt.** These are common
   production settings; `dialerProxy` in particular is a routing feature users
   rely on for chained outbounds. Each is a contained change in the dial path.
4. **T13/T15/T16 — XHTTP `xmux`, download settings, session-ID tables and the
   HTTP/2/3 modes.** The migration already advertises XHTTP parity; the
   remaining modes are exactly what current Dolphin/XHTTP-style configs set.
5. **A1 + X4–X7 — DoQ nameserver and the TUN OS-integration options.** TUN
   without interface DNS/routes/interface binding is usable only with manual
   routing, and DoQ is a documented Go nameserver scheme; both are bounded,
   platform-specific work items.

## Not gaps / not reachable (verified, so a later audit does not re-list them)

These sites carry "unsupported/not integrated" text but cannot reject a user
configuration today, or refusing is exactly what Go does:

- **`config/dns.rs` is a dead duplicate adapter.** Its messages `UseSystem DNS
  query strategy requires system-route discovery, which is not integrated`
  (line 132), `enableParallelQuery requires policy-group racing, which is not
  integrated` (333), `useSystemHosts is not integrated` (337) and `explicit DNS
  servers are required; the implicit localhost resolver is not integrated`
  (341) are reachable only from `dns/network.rs`, whose `NetworkDns` is
  constructed in tests only. The live DNS app (`dns/app.rs`, built by
  `config.rs:1262`) implements all of them: `use_system_hosts` at 833-835,
  the implicit `localhost` server at 845-850, `UseSystem` route families at
  637/1119, parallel queries at 1022/1141, and the localhost system-resolver
  test at 2083. Do **not** record these four as gaps.
- **`config/dns.rs:172` / `dns/app.rs:356` (`localhost`/`fakedns` nameserver
  rejected)**: the app path intercepts `localhost` before `parse_upstream`
  (`dns/app.rs:862`) and supplies the FakeDNS engine for `fakedns`
  (`dns/app.rs:358-366`, engine defaults at 806-822). The `parse_upstream`
  bail is unreachable from configuration.
- **`rust/xray/src/config_loader.rs:238,246` (remote HTTP/Unix-socket
  configuration sources rejected)**: remote sources are fetched before this
  guard (`config_loader.rs:199-204` format inference, `365-366`
  `remote::fetch`); the message remains as defence in depth and a test asserts
  remote sources are "fetched, no longer rejected" (`config_loader.rs:1340`).
- **`transport/kcp.rs:54,57` (`KCP UDP masks`/`KCP custom socket settings`)**:
  `StreamOptions::validate` is never reached with non-default options; all
  production callers pass `StreamOptions::default()` (`kcp/adapter.rs:192,277`).
- **`ss2022_udp.rs:140` (chacha unsupported for multi-user)** — parity: the
  pinned Go dependency rejects it too (`sing-shadowsocks@v0.2.7`
  `shadowaead_2022/service_multi.go:51-55` accepts only the two AES methods).
- **`unix_listener.rs:60` (unix transport requires a unix build)** — build
  guard for non-unix/non-Windows targets, not reachable on any shipped target.
- **Unknown-value diagnostics that match Go's own rejection**: `transport {:?}
  is not migrated yet` and `security {:?} is not migrated yet`
  (`config.rs:429,434`), `inbound/outbound protocol ... is not migrated yet`
  (`config.rs:1430,1757`), `loopback is an outbound protocol only`
  (`config.rs:1755`), `unsupported domain strategy` (`protocol/freedom.rs:102`;
  every Go strategy is implemented), protobuf `event/unknown log destination`
  (`config/protobuf.rs:1396`; Go registers no Event handler either),
  `protobuf transport ... is not integrated` for unknown names, and the
  URL-shape validations in `dns/encrypted.rs` (fragments/userinfo/scoped IP)
  and the observatory/burst probe URL checks.
- **Rust-only tightenings for shapes Go's own builder never emits or silently
  ignores** (there is no Go capability left to implement, so they are not
  rows): `unsupported routing rule type` (`router.rs:715`; Go's `RouterRule`
  has no `type` field and ignores it), `multiple/inactive protobuf security
  settings` (`protobuf.rs:997,1002`; Go's builder always emits exactly one),
  protobuf `udpmasks`/`tcpmasks` (the same feature as T22, reached through the
  generic `contains unsupported protobuf settings` guard), and XDRIVE's
  unknown-service error (`transport/xdrive.rs:83`, Go's own bare "unsupported
  service").
- **Internal seams and wire-level errors** that are not configuration
  selectors: `selected outbound has no native UDP adapter`
  (`runtime/native_udp.rs:233`), `outbound ... does not support native UDP`
  (`runtime/udp_routing.rs:510`), `nested Mux.Cool carriers are not supported`
  (`runtime/mux_runtime.rs:609`), `protobuf groups are unsupported in reverse
  Control` (`reverse/control.rs:80`), gRPC compression errors
  (`transport/grpc.rs:496,721`), and XDRIVE's unknown-service error
  (`transport/xdrive.rs:83`, Go's own bare "unsupported service").
- **WireGuard oversized datagrams** (`protocol/wireguard_netstack.rs:539`):
  parity — the module documents that Go's netstack never fragments inside the
  tunnel either (`wireguard_netstack.rs:12-15`).

## Silent divergences found while verifying (not rejections)

- **QUIC Chrome fingerprint.** Go's Hysteria/XHTTP dialers set
  `ChromeParrot: !quicParams.DisableChromeParrot`
  (`transport/internet/hysteria/dialer.go:90,143`,
  `splithttp/dialer.go:173,224`), i.e. Chrome-parroting is the **default**.
  The native transport accepts `disableChromeParrot` as a no-op
  (`transport/finalmask.rs:266-268`, "quinn never parrots the Chrome QUIC
  fingerprint"). A default config therefore produces a different QUIC
  fingerprint with no error — the one place checked here where a Go feature is
  silently absent instead of named. `MIGRATION_STATUS.md:269` lists this as a
  remaining gap, so at minimum it should fail closed until implemented.
- **Two contradictory DNS adapters.** `config/dns.rs` (dead, see above) still
  asserts four DNS features are unimplemented while `dns/app.rs` implements
  them and `MIGRATION_STATUS.md:57` says they passed a checkpoint. The source
  contradicts itself; an audit that greps for "not integrated" will report
  false gaps.

## Documentation contradictions found

- `Docs/MIGRATION_STATUS.md:167` says "cross-origin DNS redirects/retry ... are
  now integrated" while its own gap table at line 270 still lists
  "Cross-origin redirect routing, stale-connection retry ... remain due". The
  source agrees with line 167: `dns/http2.rs:149,294-348` implements
  cross-origin redirects (up to ten) and `:396-438` implements the retry with
  backoff. Line 270 is stale.
- `rust/notes/PARITY_AUDIT.md:286` records SS2022 UDP as "remain unproven or
  unsupported". That is stale: `protocol/ss2022_udp.rs` and
  `runtime/ss2022_udp_runtime.rs` implement it, and
  `MIGRATION_STATUS.md:106` claims the SS2022 UDP cases passed.
- `Docs/MIGRATION_STATUS.md:269` (Chrome QUIC/TLS fields remain gaps) is true,
  but the code does not fail closed for `disableChromeParrot` (see above), so
  the document's naming of the gap is more honest than the runtime's behaviour.
- `rust/notes/DNS.md:94-104` ("Not implemented here") is a module-scope
  historical note. Most of its entries are now implemented in the app layer:
  DoT, FakeDNS, system/`localhost` resolution, parallel racing, `UseSystem`
  family selection and per-server policy all appear in `dns/app.rs` (see the
  "Not gaps" section). It must not be read as current status. The genuine
  remaining DNS gap is DoQ/HTTP3 (A1).
- `rust/notes/HYSTERIA.md` was re-checked against the source and is accurate:
  BBR/Brutal/Reno controllers and the finalmask/masquerade rejections it names
  match `transport/hysteria.rs`, `hysteria_congestion/`,
  `transport/finalmask.rs:336` and `hysteria_endpoint.rs:100,103`.
- `rust/notes/AGENT_WORK.md` is Go-tree history only; no current claim checked
  there conflicts with the native source.

---

## Status refresh — 2026-11-03 (commit `2ca80bbb`, clean tree)

The inventory above was taken on 2026-10-31 at `4c6d7936`. Six increments have
landed since, so this section re-measures the rejections against the current
source and records what closed. The original rows are kept for their Go
citations; where a row below says "closed", the feature is implemented and
evidenced (see `Docs/MIGRATION_STATUS.md` for the dated entry).

### Closed since the first register

| Area | What closed | Evidence pointer |
| --- | --- | --- |
| TLS fingerprints | *not* closed — see the open table | — |
| Hysteria congestion | BBR/Brutal/Reno implemented and wired; the default resolves to pinned `Bbr(Standard)` | `--test hysteria_runtime` (15), config contract test |
| Hysteria masquerade | `file` and `proxy` handlers (traversal-safe file tree, rewriteHost / X-Forwarded-* / insecure proxy, empty 502) | `--lib transport::hysteria` (13), `--test hysteria_runtime` (15) |
| finalmask chains | `fragment` (TCP), `noise` and `salamander` (UDP) parse, compile and install on both directions, including under Shadowsocks-2022 UDP; `header-custom` TCP and UDP-prefix installed with role-typed adapters | `--lib transport::finalmask` (33), `--test finalmask_custom` (3), `--test finalmask_runtime` (2) |
| XHTTP | `xmux` policy, `downloadSettings`, custom `sessionIDTable`/`sessionIDLength`, HTTP/3 outbound **and** inbound (Go client ↔ native server), HTTP/2 keepalive plumbing via the loop's shared handler | `--lib transport::xhttp` (70), `xhttp_modes` (14), `xhttp_h3_go` (2), `xhttp_h3_inbound_go` (2) |
| MASQUE | HTTP/3 branch (`, :protocol connect-ip`, RFC 9297 datagrams), prompt h3 teardown, and `streamSettings.quicParams` applied (windows, idle, keepalive, packet size, stream limit, PMTU, congestion mapping) | `--lib transport::masque` (26), `masque_h3_transport` (3), `masque_transport` (5), `masque_congestion` (3) |
| DoQ | `quic+local://` nameserver implemented and evidenced against a pinned quic-go server fixture (the Go *client* leg stays blocked on a user-authorized trust anchor) | `dns_doq_parity.py`, `--lib transport::dns` |
| gRPC | HTTP/2 keepalive (`idle_timeout`, `health_check_timeout`, `permit_without_stream`) with Go's gates, clamps and defaults | `--lib transport::grpc` (26), PING-counting tests |
| HTTP proxy | per-request keepalive loop, response framing, `allowTransparent`, URL/Host precedence, hop-by-hop on the upstream write, exact 400/407 bytes, no X-Forwarded-For | `http_attrs::plain_http_keepalive_*`, `--lib protocol::http` (15) |
| sockopt | `domainStrategy` (Go DialSystem order, resolver injected from the DNS app) and `happyEyeballs` (TcpRaceDial) implemented; circular-DNS configs fail closed instead of aborting | `--test sockopt_dial_runtime` (3), `--lib transport` (442) |
| Config/protobuf | wire-origin FakeDNS fails closed; `convert pb` materialises Go's post-processed defaults; CLI surface matched against the reference (0 exit-code mismatches over a 72-case differential) | `protobuf_interop` (35), `--test protobuf_interop`, CLI differential |

### Open rejections at `2ca80bbb`

Class **a** = Go implements it and the native runtime lacks it; class **b** =
deliberate platform/security refusal with the reason named.

| # | Area | Trigger | Message / site | Class | Note |
| --- | --- | --- | --- | --- | --- |
| O1 | sockopt | `sockopt` on kcp/mkcp/hysteria/masque/xdrive | `config.rs:394` "that transport creates its own sockets…" | a | Go applies `SocketConfig` in every dialer/listener. |
| O2 | sockopt | `domainStrategy`, `addressPortStrategy` non-None | `config.rs:401` needs SRV/TXT resolution | a | no SRV/TXT resolver in std/tokio; the DNS app is A/AAAA only. |
| O3 | sockopt | `trustedXForwardedFor` | `config.rs:407` native HTTP adapters do not surface headers | a | XFF trust list only meaningful where Go applies it. |
| O4 | sockopt | `penetrate` | `config.rs:413` only XHTTP downloadSettings/dialerProxy consume it | a | those two paths are not wired to inherit socket options. |
| O5 | app | root `metrics` (pprof) | `config.rs:1631` | a | no profiler surface; the encoder also refuses it. |
| O6 | API | an unregistered service tag | `config.rs:99` "API service {service:?} is not integrated yet" | a | per-service; the registered set is what the CLI/interop exercise. |
| O7 | DNS | `queryStrategy: UseSystem` | `config/dns.rs:133` needs system-route discovery | a | |
| O8 | DNS | some nameserver address kinds | `config/dns.rs:179`, `:236` classic-DNS hostname bootstrap | a | a hostname without explicit bootstrap is refused by design (no implicit system DNS). |
| O9 | DNS | `enableParallelQuery`, `useSystemHosts`, empty `servers` | `config/dns.rs:381/385/389` | a | under active work this increment. |
| O10 | protobuf | app / inbound / outbound / transport / security / API service / log destination / extensions / freedom address-only redirects / dokodemo `unix` / original-destination | `config/protobuf.rs:46,117,394,601,753,825,961,1023,1183,1438,1552`; `config/protobuf_encode.rs:40,45,433,532,1031` | a | projection breadth; each fails closed with the named type. |
| O11 | TUN | `dns`, `autoSystemRoutingTable`, `autoOutboundsInterface`, `desc`, inherited descriptors | `protocol/tun.rs:97,102,116`; `protocol/tun/native.rs:342`; `runtime/tun_inbound.rs:134,153,157,164,289` | a/b | OS plumbing; the platform limits are named on this build. |
| O12 | TUN packet | IPv4 fragment reassembly; IPv6 extension headers + reassembly | `protocol/tun/packet.rs:126,150` | a | needs a reassembly implementation before TUN carries fragmented traffic. |
| O13 | fallback | a fallback entry with `network` | `runtime/fallback.rs:169` | a | |
| O14 | XHTTP | inbound h3 with `sockopt` or `finalmask` UDP masks | `transport.rs:175,181` | a | neither is applied to the QUIC socket yet. |
| O15 | XHTTP | packet-up / stream-up over HTTP/2 | `transport.rs:406` | a | under active work this increment. |
| O16 | XHTTP | compressed response bodies | `transport/xhttp.rs:377`, `http2.rs:488` | a | gzip/deflate on the response path. |
| O17 | finalmask | `header-custom` UDP `standalone` | `transport/finalmask.rs:900` | a | under active work this increment. |
| O18 | finalmask | `sudoku`, `xmc`, `mkcp-legacy`, `xdns`, `xicmp`, `realm`, `udphop`, `salamander.packetSize` | `transport/finalmask.rs:950,981` | a | no native codec for these types. |
| O19 | KCP | UDP masks, custom socket settings, legacy header/seed | `transport/kcp.rs:54,57,66` | a | |
| O20 | TLS | `fingerprint` impersonation, ECH, `ocspStapling`, server-side `fromMitm` name/ALPN | `transport/tls.rs:121,129,133,144,615`; `config/protobuf_encode.rs:2558` | a | rustls has no uTLS/ECH/OCSP-stapling surface; this is the largest single class. |
| O21 | REALITY | HelloRetryRequest | `transport/reality/handshake/server/hello.rs:174` | a | HRR/PSK resumption. |
| O22 | sockopt | original-destination socket receive | `transport/sockopt.rs:214` | b | `SO_ORIGINAL_DST` is Linux-only and needs transparent-inbound wiring. |
| O23 | unix | abstract unix sockets on Windows | `transport/unix_listener.rs:65` | b | Go's NUL-prefixed sockaddr has no Windows equivalent. |
| O24 | XDRIVE | a storage backend | `transport/xdrive.rs:77` | a | requires the external storage service. |
| O25 | hysteria | masquerade proxy over a unix socket | `transport/hysteria_endpoint.rs:1634` | b | Go dials the URL path as a unix socket; no Windows equivalent. |
| O26 | geodata | HTTPS asset downloads | `geodata/update.rs:105` | a | blocked on the TLS fingerprint class (O20). |
| O27 | users | VLESS encryption/reverse/test settings; VMess experiments | `runtime/user_management.rs:292,416` | a | user-management surface breadth. |
| O28 | masque | address assignment / per-target CONNECT deviation | module docs in `transport/masque.rs` | b | documented deviation, not a rejection: this port encodes the target in the path and does not request `RequestAddresses`. |
| O29 | xhttp h3 | 0-RTT accepted branch | `transport/xhttp/http3.rs` module docs | n/a | plumbing landed; unproven because this harness issues no resumable session ticket (two guard tests pin it). |

### Stale diagnostics to fix (not gaps)

- `transport.rs:296` still says "native XHTTP HTTP/3 inbound is not implemented"
  in the **TCP** accept path. Inbound h3 *is* implemented (over QUIC, via the
  `InboundListener::H3` variant); the branch only means an h3 ALPN cannot arrive
  on a TCP socket. The message should say that instead — a wording fix, not a
  feature.

### Totals

Open rejections: **29 rows** — 24 class **a**, 4 class **b**, 1 unproven-but-
plumbed. The largest remaining classes are the TLS family (O20, which also
blocks O26), the protobuf projection breadth (O10), TUN OS integration (O11/O12)
and sockopt's remaining dial-path knobs (O1–O4).
