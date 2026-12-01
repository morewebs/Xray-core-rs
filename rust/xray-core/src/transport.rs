//! Composable asynchronous byte streams shared by proxies and transports.
pub mod browser_dialer;
pub mod finalmask;
pub mod grpc;
pub mod headers;
pub mod http_unix;
pub mod httpupgrade;
pub mod hysteria;
pub mod hysteria_congestion;
pub mod hysteria_endpoint;
pub mod kcp;
pub mod masque;
pub mod masque_connectip;
pub mod proxy_protocol;
pub mod proxy_protocol_runtime;
pub mod reality;
pub mod reality_inbound;
pub mod sockopt;
pub mod tls;
pub mod unix_listener;
pub mod websocket;
pub mod xdrive;
pub mod xhttp;
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}
pub type BoxStream = Box<dyn Stream>;

pub(crate) enum AcceptedTransport {
    Single(
        Option<BoxStream>,
        crate::runtime::fallback::SecurityMetadata,
    ),
    Grpc(grpc::Server),
    XhttpH2(xhttp::http2::Server),
}

/// Owns the socket and, for KCP, every accepted UDP conversation. The runtime
/// closes this listener before draining its per-connection tasks.
pub(crate) enum InboundListener {
    Tcp(
        tokio::net::TcpListener,
        Option<std::sync::Arc<sockopt::CompiledSockopt>>,
        Option<std::sync::Arc<finalmask::chain::FinalMaskChain>>,
    ),
    Kcp(kcp::KcpListener),
    Unix(unix_listener::UnixListener),
    Xdrive(xdrive::stream::XdriveListener),
    /// Inbound HTTP/3 (QUIC) listener; each accepted item is a bridged request
    /// stream for the ordinary accept path.
    H3(xhttp::http3::Inbound),
}

impl InboundListener {
    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        match self {
            Self::Tcp(listener, _, _) => listener.local_addr(),
            Self::Kcp(listener) => Ok(listener.local_addr()),
            Self::H3(listener) => Ok(listener.local_addr()),
            // Go's UnixConnWrapper masks both peers as 0.0.0.0 addresses;
            // the socket path itself is not a SocketAddr.
            Self::Unix(_) => Ok(std::net::SocketAddr::new(
                std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                0,
            )),
            Self::Xdrive(listener) => Ok(listener.local_addr()),
        }
    }

    pub async fn accept(
        &mut self,
    ) -> io::Result<(BoxStream, std::net::SocketAddr, std::net::SocketAddr)> {
        match self {
            Self::Tcp(listener, options, masks) => {
                let (stream, source) = listener.accept().await?;
                stream.set_nodelay(true)?;
                if let Some(options) = options {
                    options.apply_keepalive(&socket2::SockRef::from(&stream))?;
                }
                let bound = stream.local_addr()?;
                // Go's tcp hub wraps each accepted connection with the
                // streamSettings FinalMask before TLS/REALITY see it
                // (transport/internet/tcp/hub.go + TCPListener.Accept).
                let mut stream: BoxStream = Box::new(stream);
                if let Some(chain) = masks.as_deref().filter(|chain| chain.has_tcp()) {
                    stream = chain.wrap_tcp_server(stream);
                }
                Ok((stream, source, bound))
            }
            Self::Kcp(listener) => {
                let (stream, source) = listener.accept().await?;
                let bound = stream.local_addr();
                Ok((Box::new(stream), source, bound))
            }
            Self::Unix(listener) => {
                // Go's UnixConnWrapper masks the unix peer as 0.0.0.0:0; the
                // dokodemo handler forwards it as an ordinary TCP stream.
                let (stream, _peer, _bound) = listener.accept().await?;
                let masked = std::net::SocketAddr::new(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED),
                    0,
                );
                Ok((stream, masked, masked))
            }
            Self::Xdrive(listener) => {
                // The object store is the channel; the endpoint address is
                // the engine's placeholder (Go's placeholderAddr).
                let (stream, source) = listener.accept().await?;
                Ok((stream, source, xdrive::stream::PLACEHOLDER_ADDR))
            }
            Self::H3(listener) => listener.accept().await,
        }
    }

    pub async fn close(self) -> io::Result<()> {
        match self {
            Self::Tcp(..) => Ok(()),
            Self::Kcp(listener) => listener.close().await,
            Self::Unix(listener) => listener.close(),
            Self::Xdrive(listener) => listener.close().await,
            Self::H3(listener) => {
                listener.close();
                Ok(())
            }
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct InboundTransport {
    pub sockopt: Option<std::sync::Arc<sockopt::CompiledSockopt>>,
    pub tls: Option<tls::TlsServer>,
    /// Compiled `tlsSettings`; the inbound HTTP/3 listener needs the ALPN list
    /// and certificate material to build its QUIC endpoint.
    pub tls_settings: Option<tls::TlsSettings>,
    /// Compiled `quicParams` for the inbound HTTP/3 listener.
    pub quic: finalmask::QuicParams,
    /// The `tcpSettings.header` obfuscation (Go's tcp.Config header
    /// authenticator): applied inside the accept, after TLS.
    pub tcp_header: Option<headers::HeaderCodec>,
    /// The `xdriveSettings` object: compiled into the object-store
    /// listener at bind time (the storage constructors are async).
    pub xdrive: Option<xdrive::stream::XdriveSettings>,
    /// REALITY replaces the TLS accept: the handshake authenticates the
    /// client against `realitySettings` and decrypts the application stream.
    pub reality: Option<reality_inbound::InboundConfig>,
    pub xhttp: Option<xhttp::Server>,
    pub websocket: Option<websocket::Config>,
    pub httpupgrade: Option<httpupgrade::HttpUpgradeConfig>,
    pub grpc: Option<grpc::Config>,
    pub kcp: Option<kcp::Config>,
    /// The compiled streamSettings `finalmask` chain: TCP masks wrap every raw
    /// accepted transport stream before TLS/REALITY, and UDP masks wrap the
    /// inbound packet listeners (Go's FinalMask.Listen/ListenPacket).
    pub finalmask: Option<std::sync::Arc<finalmask::chain::FinalMaskChain>>,
}

impl InboundTransport {
    pub async fn bind(&self, address: std::net::SocketAddr) -> io::Result<InboundListener> {
        // Go's XHTTP hub derives `isH3` from `tlsSettings.alpn == ["h3"]` and
        // serves QUIC instead of TCP; TLS already completed at the QUIC layer.
        if let Some(settings) = &self.tls_settings
            && settings.alpn == ["h3"]
            && self.xhttp.is_some()
        {
            if self.sockopt.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "XHTTP HTTP/3 inbound with sockopt is not implemented; remove sockopt for this inbound",
                ));
            }
            if self.finalmask.as_ref().is_some_and(|chain| chain.has_udp()) {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "XHTTP HTTP/3 inbound with finalmask UDP masks is not implemented; remove them for this inbound",
                ));
            }
            return xhttp::http3::serve_inbound(address, settings, &self.quic)
                .await
                .map(InboundListener::H3);
        }
        if let Some(settings) = &self.xdrive {
            // The object store is the channel; the address is advisory
            // (Go's Serve ignores it the same way).
            let end = xdrive::stream::XdriveStream::compile(settings)
                .await
                .map_err(io::Error::other)?;
            let listener = xdrive::stream::serve(&end, address)
                .await
                .map_err(io::Error::other)?;
            return Ok(InboundListener::Xdrive(listener));
        }
        match &self.kcp {
            Some(config) => Ok(InboundListener::Kcp(
                kcp::KcpListener::bind(address, config.clone(), kcp::StreamOptions::default())
                    .await?,
            )),
            None => {
                let socket = socket2::Socket::new(
                    socket2::Domain::for_address(address),
                    socket2::Type::STREAM,
                    Some(socket2::Protocol::TCP),
                )?;
                socket.set_nonblocking(true)?;
                #[cfg(unix)]
                socket.set_reuse_address(true)?;
                if let Some(options) = &self.sockopt {
                    let network = if address.is_ipv4() {
                        sockopt::SocketNet::Tcp4
                    } else {
                        sockopt::SocketNet::Tcp6
                    };
                    options.apply_inbound(network, &socket2::SockRef::from(&socket))?;
                } else {
                    socket.set_keepalive(false)?;
                }
                socket.bind(&address.into())?;
                socket.listen(1024)?;
                let listener = tokio::net::TcpListener::from_std(socket.into())?;
                Ok(InboundListener::Tcp(
                    listener,
                    self.sockopt.clone(),
                    self.finalmask.clone(),
                ))
            }
        }
    }

    pub async fn accept(&self, stream: BoxStream) -> anyhow::Result<AcceptedTransport> {
        if let Some(config) = &self.reality {
            // REALITY sits exactly where the TLS accept would; a failed
            // exchange closes the connection with no plaintext fallback.
            let (stream, info) = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                reality_inbound::accept_stream(config, stream),
            )
            .await??;
            let metadata = info
                .map(|info| crate::runtime::fallback::SecurityMetadata {
                    server_name: info.server_name,
                    alpn: info.tls.alpn.unwrap_or_default(),
                    ..Default::default()
                })
                .unwrap_or_default();
            return self.accept_inner(stream, metadata).await;
        }
        self.accept_inner(stream, Default::default()).await
    }

    async fn accept_inner(
        &self,
        mut stream: BoxStream,
        mut metadata: crate::runtime::fallback::SecurityMetadata,
    ) -> anyhow::Result<AcceptedTransport> {
        if let Some(tls) = &self.tls {
            (stream, metadata) = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                tls.accept_with_metadata(stream, self.grpc.as_ref().map(|_| b"h2".as_slice())),
            )
            .await??;
        }
        if let Some(codec) = &self.tcp_header {
            // Go's tcp hub wraps the (TLS-wrapped) connection in the header
            // authenticator before the proxy handshake: a mismatch is a
            // camouflage answer followed by a drop.
            stream = headers::accept_side(codec.clone(), stream).await?;
            if codec.kind() != headers::HeaderKind::Noop {
                metadata = Default::default();
            }
        }
        if let Some(config) = &self.grpc {
            return Ok(AcceptedTransport::Grpc(
                tokio::time::timeout(
                    std::time::Duration::from_secs(30),
                    grpc::Server::handshake(stream, config.clone()),
                )
                .await??,
            ));
        }
        if let Some(xhttp) = &self.xhttp {
            let plaintext_h2 = if self.tls.is_none() && self.reality.is_none() {
                let detected = xhttp::preface::detect(stream).await?;
                stream = detected.0;
                detected.1
            } else {
                false
            };
            anyhow::ensure!(
                metadata.alpn != b"h3",
                "native XHTTP HTTP/3 inbound is not implemented; remove h3 from the inbound ALPN list (the source serves it over QUIC)"
            );
            if metadata.alpn == b"h2" || plaintext_h2 {
                let server = xhttp::http2::Server::handshake(stream, xhttp.config()).await?;
                return Ok(AcceptedTransport::XhttpH2(server));
            }
            return Ok(AcceptedTransport::Single(
                xhttp.accept(stream).await?,
                Default::default(),
            ));
        }
        if let Some(config) = &self.websocket {
            stream = tokio::time::timeout(
                std::time::Duration::from_secs(30),
                websocket::server(stream, config.clone()),
            )
            .await??;
            metadata = Default::default();
        }
        if let Some(config) = &self.httpupgrade {
            stream = httpupgrade::server_upgrade(stream, config).await?;
            metadata = Default::default();
        }
        Ok(AcceptedTransport::Single(Some(stream), metadata))
    }
}

/// The outbound side of a streamSettings stack, assembled by config.rs and
/// dialed by the runtime's `establish`. Public so the transport-level
/// integration tests (tests/masque_transport.rs) can build one directly;
/// nothing outside the crate is expected to construct it by hand.
#[derive(Clone, Default)]
pub struct OutboundTransport {
    pub sockopt: Option<std::sync::Arc<sockopt::CompiledSockopt>>,
    pub tls: Option<tls::TlsClient>,
    pub reality: Option<reality::handshake::ClientConfig>,
    /// The `tcpSettings.header` obfuscation: applied on the dial side after
    /// the transport connect (Go's tcp dialer wraps before the first write).
    pub tcp_header: Option<headers::HeaderCodec>,
    /// The `xdriveSettings` object: compiled and dialed per connect.
    pub xdrive: Option<xdrive::stream::XdriveSettings>,
    pub server_name: String,
    /// MASQUE transport settings; the transport opens one extended-CONNECT
    /// tunnel per dialed stream (HTTP/2 or HTTP/3, chosen by `usesHTTP2`).
    pub masque: Option<masque::Settings>,
    pub masque_tls: Option<tls::TlsSettings>,
    /// Compiled `streamSettings.quicParams` for the MASQUE h3 branch: Go's
    /// `dialer.go` reads every QUIC knob from them; the HTTP/2 branch has no
    /// QUIC layer and ignores them exactly like Go.
    pub masque_quic: finalmask::QuicParams,
    pub xhttp: Option<xhttp::Config>,
    pub websocket: Option<websocket::Config>,
    pub httpupgrade: Option<httpupgrade::HttpUpgradeConfig>,
    pub grpc: Option<grpc::Config>,
    pub kcp: Option<kcp::Config>,
    /// The compiled streamSettings `finalmask` chain (see
    /// [InboundTransport::finalmask]).
    pub finalmask: Option<std::sync::Arc<finalmask::chain::FinalMaskChain>>,
    /// The routing/DNS resolver behind `sockopt.domainStrategy` (Go's
    /// package-level dnsClient in transport/internet/dialer.go). Injected by
    /// the runtime; a missing resolver uses the system resolver.
    pub dial_resolver: Option<std::sync::Arc<dyn sockopt::DialResolver>>,
}

impl OutboundTransport {
    pub async fn connect(
        &self,
        destination: &crate::address::Destination,
    ) -> anyhow::Result<(BoxStream, std::net::SocketAddr)> {
        self.connect_resolved(destination, None).await
    }

    pub async fn connect_resolved(
        &self,
        destination: &crate::address::Destination,
        resolved: Option<&[std::net::SocketAddr]>,
    ) -> anyhow::Result<(BoxStream, std::net::SocketAddr)> {
        if let Some(settings) = &self.xdrive {
            let end = xdrive::stream::XdriveStream::compile(settings).await?;
            return xdrive::stream::dial(&end, destination).await;
        }
        if let Some(settings) = &self.masque {
            return self.connect_masque(settings, destination, resolved).await;
        }
        if let Some(config) = &self.kcp {
            anyhow::ensure!(
                self.reality.is_none(),
                "KCP does not support REALITY security"
            );
            let (mut stream, bound) =
                kcp::connect_destination(destination, resolved, config.clone()).await?;
            if let Some(tls) = &self.tls {
                stream = tls
                    .connect(stream, &destination.address.to_string())
                    .await?;
            }
            return Ok((stream, bound));
        }
        if let Some(config) = &self.xhttp {
            // Go selects the HTTP version from configured ALPN; REALITY always
            // selects HTTP/2. Require the actual negotiation before sending H2.
            let version = if self.reality.is_some() {
                "2"
            } else {
                self.tls
                    .as_ref()
                    .map_or("1.1", tls::TlsClient::xhttp_version)
            };
            if version == "3" {
                // Go decides HTTP/3 from `tlsSettings.alpn == ["h3"]` and never
                // refuses a mode for it: the same handler serves packet-up,
                // stream-up and stream-one over QUIC.
                let tls = config.client_tls().cloned().ok_or_else(|| {
                    anyhow::anyhow!(
                        "native XHTTP HTTP/3 requires the compiled tlsSettings and quicParams; the stream layer did not supply them"
                    )
                })?;
                let server_name = if self.server_name.is_empty() {
                    destination.address.to_string()
                } else {
                    self.server_name.clone()
                };
                let remote = format!("{}:{}", destination.address, destination.port);
                let connector = xhttp::http3::connector(remote, server_name, &tls, config.quic())?;
                return Ok((
                    xhttp::http3::connect(config.clone(), connector).await?,
                    std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
                ));
            }
            let require_h2 = version == "2";
            let authority = if self.server_name.is_empty() {
                destination.to_string()
            } else {
                self.server_name.clone()
            };
            let config = config
                .clone()
                .with_authority(authority, self.tls.is_some() || self.reality.is_some())?;
            // Go's dialer resolves an empty/"auto" mode before dispatching:
            // REALITY implies stream-one (stream-up with downloadSettings),
            // otherwise packet-up.
            let config = if self.reality.is_some() && config.mode() == xhttp::Mode::Auto {
                let stream_up = config.download().is_some();
                config.with_mode(if stream_up {
                    xhttp::Mode::StreamUp
                } else {
                    xhttp::Mode::StreamOne
                })
            } else {
                config
            };
            let remote = destination.clone();
            let tls = self.tls.clone();
            let reality = self.reality.clone();
            let sockopt = self.sockopt.clone();
            let finalmask = self.finalmask.clone();
            let resolver = self.dial_resolver.clone();
            let resolved = resolved.map(|addresses| {
                std::sync::Arc::<[std::net::SocketAddr]>::from(addresses.to_vec())
            });
            let connector: xhttp::Connector = std::sync::Arc::new(move || {
                let remote = remote.clone();
                let tls = tls.clone();
                let reality = reality.clone();
                let sockopt = sockopt.clone();
                let finalmask = finalmask.clone();
                let resolver = resolver.clone();
                let resolved = resolved.clone();
                Box::pin(async move {
                    let operation = async {
                        open_tcp_tls(TcpDial {
                            destination: &remote,
                            tls: tls.as_ref(),
                            reality: reality.as_ref(),
                            resolved: resolved.as_deref(),
                            require_h2,
                            options: sockopt.as_deref(),
                            finalmask: finalmask.as_deref(),
                            resolver: resolver.as_deref(),
                        })
                        .await
                        .map(|(stream, _)| stream)
                        .map_err(io::Error::other)
                    };
                    tokio::time::timeout(std::time::Duration::from_secs(16), operation)
                        .await
                        .map_err(|_| {
                            io::Error::new(io::ErrorKind::TimedOut, "XHTTP connector timed out")
                        })?
                })
            });
            return Ok((
                if require_h2 {
                    xhttp::http2::connect(config, connector).await?
                } else {
                    xhttp::connect(config, connector).await?
                },
                std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
            ));
        }
        let (mut stream, bound) = open_tcp_tls(TcpDial {
            destination,
            tls: self.tls.as_ref(),
            reality: self.reality.as_ref(),
            resolved,
            require_h2: self.grpc.is_some(),
            options: self.sockopt.as_deref(),
            finalmask: self.finalmask.as_deref(),
            resolver: self.dial_resolver.as_deref(),
        })
        .await?;
        if let Some(config) = &self.grpc {
            let authority = config.authority_for(
                destination,
                self.tls.as_ref().map(|_| self.server_name.as_str()),
                self.reality.is_some(),
            );
            // Each outbound dial owns a fresh H2 connection for now. Tunnel
            // retains its driver after this short-lived Client handle drops.
            let client = grpc::Client::handshake(stream, config.clone(), &authority).await?;
            stream = client.open().await?.boxed();
        }
        if let Some(config) = &self.websocket {
            // Go's websocket dialer routes through the browser dialer when
            // armed (XRAY_BROWSER_DIALER): the browser performs the TCP+WS
            // dial and relays the established data channel. Early data (the
            // `ed` subprotocol) is not carried through the browser path Ã¢â‚¬â€
            // documented in PARITY_AUDIT.
            if crate::transport::browser_dialer::has_browser() {
                let protocol = if self.tls.is_some() { "wss" } else { "ws" };
                let host = if !config.host.is_empty() {
                    config.host.clone()
                } else if !self.server_name.is_empty() {
                    self.server_name.clone()
                } else {
                    destination.address.to_string()
                };
                let host = match destination.port {
                    80 if protocol == "ws" => host,
                    443 if protocol == "wss" => host,
                    _ => format!("{host}:{}", destination.port),
                };
                let uri = format!("{protocol}://{host}{}", config.normalized_path());
                return Ok((
                    crate::transport::browser_dialer::dial(&uri).await?,
                    std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
                ));
            }
            stream = websocket::client(
                stream,
                &destination.address.to_string(),
                Some(&self.server_name),
                config.clone(),
            )
            .await?;
        }
        if let Some(config) = &self.httpupgrade {
            let fallback = if self.server_name.is_empty() {
                destination.address.to_string()
            } else {
                self.server_name.clone()
            };
            stream = httpupgrade::client_upgrade(stream, config, &fallback).await?;
        }
        Ok((stream, bound))
    }

    /// The MASQUE arm of [Self::connect_resolved].
    ///
    /// Go reference (transport/internet/masque/dialer.go): the masque dialer
    /// is registered via `internet.RegisterTransportDialer(protocolName,
    /// Dial)` and receives the *outbound's* destination Ã¢â‚¬â€ the proxy-server
    /// address the runtime is dialing, never the inner protocol's final
    /// target. `dialHTTP2` forces `dest.Network = TCP`, dials TCP+TLS+h2 to
    /// that destination, and establishes the CONNECT-IP tunnel with the
    /// server reached there using `authority(config, serverName, dest.Port)`.
    /// The proxied protocol then runs inside the tunnel and addresses its
    /// real target at the protocol level (proxy/masque/client.go wraps the
    /// returned tunnel in a wireguard TUN netstack and dials the final target
    /// through it: `t.tnet.Dial("tcp", ob.Target.NetAddr())`). The
    /// composition for a generic proxy over the masque transport is therefore
    /// that the tunneled target IS the destination Ã¢â‚¬â€ the proxy server itself
    /// Ã¢â‚¬â€ and the masque server connects to exactly that address; the inner
    /// protocol carries its real destination inside. This port's per-target
    /// stream model (transport/masque.rs) encodes that destination in the
    /// extended-CONNECT path, so the runtime needs no TUN netstack here.
    async fn connect_masque(
        &self,
        settings: &masque::Settings,
        destination: &crate::address::Destination,
        resolved: Option<&[std::net::SocketAddr]>,
    ) -> anyhow::Result<(BoxStream, std::net::SocketAddr)> {
        // `usesHTTP2` selects the branch from the ALPN list, so the transport
        // may run over HTTP/2 or QUIC here; a hand-built transport without the
        // TLS settings fails instead of dialing plaintext.
        let tls = self.masque_tls.as_ref().ok_or_else(|| {
            anyhow::anyhow!("the masque transport requires \"security\": \"tls\"")
        })?;
        // The HTTP authority / TLS SNI fallback, derived like the xhttp
        // arm's authority and Go's authority(): the configured TLS server
        // name wins, else the destination host. masque::Settings::authority
        // appends the dialed port itself, so only the host is passed on.
        let host = if self.server_name.is_empty() {
            destination.address.to_string()
        } else {
            self.server_name.clone()
        };
        let addresses = masque_dial_addresses(destination, resolved).await?;
        let client =
            dial_masque_client(&addresses, &host, settings, tls, &self.masque_quic).await?;
        // The tunnel target is the destination itself: the proxy server
        // being dialed through the tunnel (see the method doc above).
        let stream = client
            .connect_stream(&masque::Target::tcp(
                destination.address.to_string(),
                destination.port,
            ))
            .await?;
        // The stream must keep the tunnel alive after this frame returns:
        // only the MasqueClient owns the h2 connection driver, so it rides
        // along inside MasqueTunnel. The placeholder matches the xhttp arm:
        // the real socket lives inside the client, not on this stream.
        Ok((
            Box::new(MasqueTunnel {
                stream,
                _client: client,
            }),
            std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
        ))
    }
}

/// Everything one TCP transport dial needs beyond the transport itself.
struct TcpDial<'a> {
    destination: &'a crate::address::Destination,
    tls: Option<&'a tls::TlsClient>,
    reality: Option<&'a reality::handshake::ClientConfig>,
    resolved: Option<&'a [std::net::SocketAddr]>,
    require_h2: bool,
    options: Option<&'a sockopt::CompiledSockopt>,
    finalmask: Option<&'a finalmask::chain::FinalMaskChain>,
    resolver: Option<&'a dyn sockopt::DialResolver>,
}

async fn open_tcp_tls(dial: TcpDial<'_>) -> anyhow::Result<(BoxStream, std::net::SocketAddr)> {
    let TcpDial {
        destination,
        tls,
        reality,
        resolved,
        require_h2,
        options,
        finalmask,
        resolver,
    } = dial;
    // The `resolved` override wins (admission already answered the freedom
    // strategy); otherwise the dial follows Go's `DialSystem` order:
    // addressPortStrategy (a named rejection at config) then domainStrategy.
    let stream = match resolved {
        Some(addresses) => tokio::net::TcpStream::connect(addresses).await?,
        None => dial_target(destination, options, resolver).await?,
    };
    stream.set_nodelay(true)?;
    let network = if stream.peer_addr()?.is_ipv4() {
        sockopt::SocketNet::Tcp4
    } else {
        sockopt::SocketNet::Tcp6
    };
    if let Some(options) = options {
        options.apply_outbound(network, &socket2::SockRef::from(&stream))?;
    } else {
        sockopt::SockoptSettings::default()
            .compile()?
            .apply_outbound(network, &socket2::SockRef::from(&stream))?;
    }
    let bound = stream.local_addr()?;
    // Go's tcp dialer wraps the raw socket with streamSettings FinalMask before
    // TLS/REALITY (transport/internet/tcp/dialer.go: FinalMask.DialTCP first).
    let mut stream: BoxStream = if let Some(chain) = finalmask.filter(|chain| chain.has_tcp()) {
        chain.wrap_tcp_client(Box::new(stream))
    } else {
        Box::new(stream)
    };
    if let Some(tls) = tls {
        stream = if require_h2 {
            tls.connect_with_alpn(stream, &destination.address.to_string(), b"h2")
                .await?
        } else {
            tls.connect(stream, &destination.address.to_string())
                .await?
        };
    }
    if let Some(reality) = reality {
        let mut config = reality.clone();
        if config.server_name.is_empty() {
            config.server_name = destination.address.to_string();
        }
        stream = if require_h2 {
            let (stream, info) = reality::handshake::client(stream, config).await?;
            anyhow::ensure!(
                info.alpn.as_deref() == Some(b"h2".as_slice()),
                "REALITY peer did not negotiate required h2 ALPN"
            );
            Box::new(stream)
        } else {
            reality::handshake::client_boxed(stream, config).await?
        };
    }
    Ok((stream, bound))
}

// Marks a task that is already resolving a `sockopt.domainStrategy` name. The
// DNS app's own queries are dispatched through the outbound manager, so a
// proxy outbound whose *server name* needs that same DNS app would resolve
// itself forever Ã¢â‚¬â€ the native analog of Go's `SkipDNSResolve` cycle guard.
tokio::task_local! {
    static DOMAIN_STRATEGY_RESOLVING: ();
}

/// Go's `DialSystem` destination handling for one TCP connection: the
/// `domainStrategy` lookup (addressPortStrategy is a named rejection at config
/// because std/tokio expose no SRV/TXT system lookups) and, when configured,
/// the happy-eyeballs race. A domain with no strategy, or a non-force lookup
/// failure, dials through the system resolver exactly like Go.
async fn dial_target(
    destination: &crate::address::Destination,
    options: Option<&sockopt::CompiledSockopt>,
    resolver: Option<&dyn sockopt::DialResolver>,
) -> anyhow::Result<tokio::net::TcpStream> {
    use crate::address::Address;
    if let (Some(options), Address::Domain(host)) = (options, &destination.address)
        && options.domain_strategy.has_strategy()
    {
        if DOMAIN_STRATEGY_RESOLVING.try_with(|()| ()).is_ok() {
            // Fail closed with a named error instead of recursing until the
            // stack dies: the DNS query this lookup needs is itself routed
            // through the outbound being dialed.
            anyhow::bail!(
                "sockopt.domainStrategy resolution of {host} re-entered itself: the DNS app's \
                 own queries route through the outbound whose server name is being resolved; \
                 add a routing rule that sends the dns inbound tag to a direct outbound"
            );
        }
        match DOMAIN_STRATEGY_RESOLVING
            .scope((), resolve_dial_addresses(host, options, resolver))
            .await
        {
            Ok(ips) => {
                let happy = options.happy_eyeballs;
                // Go: one random answer when racing is disabled or impossible.
                if happy.try_delay_ms == 0 || happy.max_concurrent_try == 0 || ips.len() < 2 {
                    let index = {
                        use rand::Rng as _;
                        rand::thread_rng().gen_range(0..ips.len())
                    };
                    return Ok(
                        tokio::net::TcpStream::connect((ips[index], destination.port)).await?,
                    );
                }
                let ips = sort_ips(ips, happy.prioritize_ipv6, happy.interleave);
                return race_tcp_dial(ips, destination.port, options).await;
            }
            Err(error) if !options.domain_strategy.is_force() => {
                // Go logs and lets the dialer resolve the name itself.
                tracing::debug!(
                    %error,
                    host,
                    "sockopt.domainStrategy lookup failed; dialing the name with the system resolver"
                );
            }
            Err(error) => return Err(error),
        }
    }
    Ok(match &destination.address {
        Address::Ip(ip) => tokio::net::TcpStream::connect((*ip, destination.port)).await?,
        Address::Domain(host) => {
            tokio::net::TcpStream::connect((host.as_str(), destination.port)).await?
        }
    })
}

/// Go `LookupForIP`: the preferred families, then the configured fallback
/// families when the first answer is empty or failed (nil source only); an
/// empty final answer is an error (`dns.ErrEmptyResponse`).
async fn resolve_dial_addresses(
    host: &str,
    options: &sockopt::CompiledSockopt,
    resolver: Option<&dyn sockopt::DialResolver>,
) -> anyhow::Result<Vec<std::net::IpAddr>> {
    let strategy = options.domain_strategy;
    // The outbound gateway (Go's `src`) is not bound on this dial path.
    let source = None;
    let mut answer = lookup_dial(host, strategy.families(source), resolver).await;
    let retry = answer.as_ref().is_err() || answer.as_ref().is_ok_and(|ips| ips.is_empty());
    if retry && let Some(families) = strategy.fallback_families(source) {
        answer = lookup_dial(host, families, resolver).await;
    }
    let ips = answer?;
    if ips.is_empty() {
        anyhow::bail!("sockopt.domainStrategy lookup returned no addresses for {host}");
    }
    Ok(ips)
}

async fn lookup_dial(
    host: &str,
    families: sockopt::Families,
    resolver: Option<&dyn sockopt::DialResolver>,
) -> anyhow::Result<Vec<std::net::IpAddr>> {
    match resolver {
        Some(resolver) => Ok(resolver.resolve(host.to_owned(), families).await?),
        None => Ok(tokio::net::lookup_host((host, 0))
            .await?
            .map(|address| address.ip())
            .filter(|ip| families.keeps(*ip))
            .collect()),
    }
}

/// Go `sortIPs` (RFC 8305): interleave the two families; a single-family
/// answer keeps its resolver order unchanged. `interleave == 0` consumes one
/// family fully before the other, exactly like the Go loop.
fn sort_ips(
    mut ips: Vec<std::net::IpAddr>,
    prioritize_ipv6: bool,
    interleave: u32,
) -> Vec<std::net::IpAddr> {
    let (ip4, ip6): (Vec<_>, Vec<_>) = ips.drain(..).partition(|ip| ip.is_ipv4());
    if ip4.is_empty() || ip6.is_empty() {
        return ip4.into_iter().chain(ip6).collect();
    }
    let interleave = interleave as usize;
    let mut out = Vec::with_capacity(ip4.len() + ip6.len());
    let (mut v4, mut v6) = (0usize, 0usize);
    let mut v4_turn = !prioritize_ipv6;
    let mut turn = 0usize;
    loop {
        if v4_turn {
            out.push(ip4[v4]);
            v4 += 1;
            if v4 == ip4.len() {
                out.extend(ip6[v6..].iter().copied());
                break;
            }
        } else {
            out.push(ip6[v6]);
            v6 += 1;
            if v6 == ip6.len() {
                out.extend(ip4[v4..].iter().copied());
                break;
            }
        }
        turn += 1;
        if interleave > 0 && turn == interleave {
            v4_turn = !v4_turn;
            turn = 0;
        }
    }
    out
}

type RaceFuture<T> = std::pin::Pin<Box<dyn std::future::Future<Output = io::Result<T>> + Send>>;

async fn wait_for_start(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// Go `TcpRaceDial` core, generic over the attempt so the inter-attempt delay,
/// ordering, concurrency cap and first-success-wins semantics are directly
/// testable with a blackholed family.
async fn race_attempts<T, F>(
    ips: Vec<std::net::IpAddr>,
    try_delay: std::time::Duration,
    max_concurrent: usize,
    dial: F,
) -> io::Result<T>
where
    T: Send + 'static,
    F: Fn(std::net::IpAddr) -> RaceFuture<T> + Send + Sync + Clone + 'static,
{
    if ips.is_empty() {
        return Err(io::Error::other(
            "happy eyeballs requires at least one address",
        ));
    }
    let max_concurrent = max_concurrent.max(1).min(ips.len());
    let mut joins = tokio::task::JoinSet::new();
    let mut next = 0usize;
    let mut active = 0usize;
    let mut last_error = None;
    let mut next_start: Option<tokio::time::Instant> = Some(tokio::time::Instant::now());
    loop {
        let started_at = next_start.unwrap_or_else(tokio::time::Instant::now);
        tokio::select! {
            _ = wait_for_start(next_start), if next_start.is_some() => {
                next_start = None;
                if next < ips.len() && active < max_concurrent {
                    let ip = ips[next];
                    next += 1;
                    active += 1;
                    let dial = dial.clone();
                    joins.spawn(async move { dial(ip).await });
                    if next < ips.len() && active < max_concurrent {
                        next_start = Some(started_at + try_delay);
                    }
                }
            }
            joined = joins.join_next(), if active > 0 => {
                let Some(joined) = joined else { break };
                active -= 1;
                match joined {
                    Ok(Ok(value)) => {
                        joins.abort_all();
                        return Ok(value);
                    }
                    Ok(Err(error)) => {
                        last_error = Some(error);
                        // Go: a failed attempt frees its slot and the next
                        // attempt starts immediately (timer.Reset(0)).
                        if next < ips.len() && active < max_concurrent {
                            next_start = Some(tokio::time::Instant::now());
                        }
                    }
                    Err(error) => last_error = Some(io::Error::other(error)),
                }
                if active == 0 && next >= ips.len() {
                    break;
                }
            }
        }
    }
    Err(last_error.unwrap_or_else(|| io::Error::other("happy eyeballs: no attempt ran")))
}

async fn race_tcp_dial(
    ips: Vec<std::net::IpAddr>,
    port: u16,
    options: &sockopt::CompiledSockopt,
) -> anyhow::Result<tokio::net::TcpStream> {
    let happy = options.happy_eyeballs;
    let options = std::sync::Arc::new(options.clone());
    let stream = race_attempts(
        ips,
        std::time::Duration::from_millis(happy.try_delay_ms),
        usize::try_from(happy.max_concurrent_try).unwrap_or(usize::MAX),
        move |ip| {
            let options = options.clone();
            Box::pin(async move {
                let stream = tokio::net::TcpStream::connect((ip, port)).await?;
                stream.set_nodelay(true)?;
                options.apply_outbound(
                    sockopt::SocketNet::tcp_for(ip.is_ipv6()),
                    &socket2::SockRef::from(&stream),
                )?;
                Ok(stream)
            })
        },
    )
    .await?;
    Ok(stream)
}

/// The MASQUE dial candidates, mirroring how [open_tcp_tls] resolves the
/// destination: the `resolved` override wins, an IP destination dials its
/// literal, and a domain destination resolves through `lookup_host` Ã¢â‚¬â€ the
/// same resolver `TcpStream::connect((host, port))` uses in the TCP arm.
async fn masque_dial_addresses(
    destination: &crate::address::Destination,
    resolved: Option<&[std::net::SocketAddr]>,
) -> anyhow::Result<Vec<std::net::SocketAddr>> {
    use crate::address::Address;
    let addresses = if let Some(addresses) = resolved {
        addresses.to_vec()
    } else {
        match &destination.address {
            Address::Ip(ip) => vec![std::net::SocketAddr::new(*ip, destination.port)],
            Address::Domain(host) => tokio::net::lookup_host((host.as_str(), destination.port))
                .await?
                .collect(),
        }
    };
    anyhow::ensure!(
        !addresses.is_empty(),
        "no address resolved for the MASQUE transport dial"
    );
    Ok(addresses)
}

/// Dials the MASQUE server across the candidates in order, like
/// `TcpStream::connect(&addresses)` in the TCP arm: the first handshake that
/// succeeds wins, and the last failure surfaces when none do.
async fn dial_masque_client(
    addresses: &[std::net::SocketAddr],
    host: &str,
    settings: &masque::Settings,
    tls: &tls::TlsSettings,
    quic: &masque::QuicParams,
) -> anyhow::Result<masque::MasqueClient> {
    let mut last = None;
    for address in addresses {
        match masque::MasqueClient::dial(*address, host, settings, tls, quic).await {
            Ok(client) => return Ok(client),
            Err(error) => last = Some(error),
        }
    }
    let error = last.unwrap_or_else(|| io::Error::other("no MASQUE dial address"));
    Err(anyhow::Error::new(error).context("MASQUE transport dial failed"))
}

/// One MASQUE extended-CONNECT tunnel bound to the client that owns its
/// HTTP/2 connection.
///
/// Unlike the gRPC transport Ã¢â‚¬â€ where the `Tunnel` returned by
/// `grpc::Client::open` retains the connection driver itself, letting the
/// short-lived `Client` handle drop after `connect_resolved` Ã¢â‚¬â€
/// `masque::H2Stream` does not hold the driver: only
/// [masque::MasqueClient] keeps it, and its `Driver` aborts the h2
/// connection task when the last client drops (the component's own tests
/// hold the client beside the stream for exactly this reason). The stream
/// this arm returns must outlive `connect_resolved`'s stack frame, so the
/// wrapper carries the client alongside the stream. Dropping it resets the
/// CONNECT stream first (field declaration order: `stream` before
/// `_client`), then drops the client and aborts the driver task, tearing
/// the tunnel down without a panic or leak.
struct MasqueTunnel {
    stream: BoxStream,
    /// Dropped after `stream` so the h2 stream is reset before the
    /// connection driver aborts.
    _client: masque::MasqueClient,
}

impl AsyncRead for MasqueTunnel {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for MasqueTunnel {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

pub struct Joined<R, W> {
    pub reader: R,
    pub writer: W,
}

impl<R: AsyncRead + Unpin, W: Unpin> AsyncRead for Joined<R, W> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.reader).poll_read(cx, buf)
    }
}

impl<R: Unpin, W: AsyncWrite + Unpin> AsyncWrite for Joined<R, W> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.writer).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.writer).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod socket_runtime_tests {
    use super::*;

    #[tokio::test]
    async fn listener_and_accepted_socket_apply_keepalive() {
        for enabled in [false, true] {
            let options = sockopt::SockoptSettings::from_value(&serde_json::json!({
                "tcpKeepAliveIdle": if enabled { 30 } else { -1 },
                "tcpKeepAliveInterval": if enabled { 15 } else { -1 }
            }))
            .unwrap()
            .compile()
            .unwrap();
            let transport = InboundTransport {
                sockopt: Some(std::sync::Arc::new(options)),
                ..Default::default()
            };
            let mut listener = transport.bind(([127, 0, 0, 1], 0).into()).await.unwrap();
            let address = listener.local_addr().unwrap();
            let InboundListener::Tcp(raw, _, _) = &listener else {
                unreachable!()
            };
            assert_eq!(socket2::SockRef::from(raw).keepalive().unwrap(), enabled);
            let client = tokio::net::TcpStream::connect(address).await.unwrap();
            let InboundListener::Tcp(raw, options, _) = &mut listener else {
                unreachable!()
            };
            let (accepted, _) = raw.accept().await.unwrap();
            options
                .as_ref()
                .unwrap()
                .apply_keepalive(&socket2::SockRef::from(&accepted))
                .unwrap();
            assert_eq!(
                socket2::SockRef::from(&accepted).keepalive().unwrap(),
                enabled
            );
            drop(client);
            listener.close().await.unwrap();
        }
    }

    #[tokio::test]
    async fn v6only_is_applied_before_listener_bind() {
        let options = sockopt::SockoptSettings::from_value(&serde_json::json!({"v6only":true}))
            .unwrap()
            .compile()
            .unwrap();
        let transport = InboundTransport {
            sockopt: Some(std::sync::Arc::new(options)),
            ..Default::default()
        };
        let listener = transport
            .bind(([0, 0, 0, 0, 0, 0, 0, 0], 0).into())
            .await
            .unwrap();
        let InboundListener::Tcp(raw, _, _) = &listener else {
            unreachable!()
        };
        assert!(socket2::SockRef::from(raw).only_v6().unwrap());
        listener.close().await.unwrap();
        assert!(transport.bind(([127, 0, 0, 1], 0).into()).await.is_err());
    }

    fn addresses(values: &[&str]) -> Vec<std::net::IpAddr> {
        values.iter().map(|value| value.parse().unwrap()).collect()
    }

    #[test]
    fn sort_ips_interleaves_families_rfc8305() {
        let mixed = addresses(&["192.0.2.1", "192.0.2.2", "2001:db8::1", "2001:db8::2"]);
        // v4 first with interleave 1.
        assert_eq!(
            sort_ips(mixed.clone(), false, 1),
            addresses(&["192.0.2.1", "2001:db8::1", "192.0.2.2", "2001:db8::2"])
        );
        // prioritizeIpv6 starts the v6 family.
        assert_eq!(
            sort_ips(mixed, true, 1),
            addresses(&["2001:db8::1", "192.0.2.1", "2001:db8::2", "192.0.2.2"])
        );
        // interleave 2 consumes two of a family per turn.
        let six = addresses(&[
            "192.0.2.1",
            "192.0.2.2",
            "192.0.2.3",
            "2001:db8::1",
            "2001:db8::2",
        ]);
        assert_eq!(
            sort_ips(six, false, 2),
            addresses(&[
                "192.0.2.1",
                "192.0.2.2",
                "2001:db8::1",
                "2001:db8::2",
                "192.0.2.3"
            ])
        );
        // A single-family answer keeps the resolver order unchanged.
        let only_v4 = addresses(&["192.0.2.2", "192.0.2.1"]);
        assert_eq!(sort_ips(only_v4.clone(), true, 3), only_v4);
        // interleave 0 consumes one family fully, like the Go loop.
        assert_eq!(
            sort_ips(
                addresses(&["192.0.2.1", "192.0.2.2", "2001:db8::1"]),
                false,
                0
            ),
            addresses(&["192.0.2.1", "192.0.2.2", "2001:db8::1"])
        );
    }

    #[tokio::test(start_paused = true)]
    async fn race_starts_attempts_after_the_try_delay_and_wins_on_first_success() {
        use std::time::Duration;
        let v6: std::net::IpAddr = "2001:db8::1".parse().unwrap();
        let v4: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let attempts = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = attempts.clone();
        let result = race_attempts(vec![v6, v4], Duration::from_millis(100), 2, move |ip| {
            recorded
                .lock()
                .unwrap()
                .push((ip, tokio::time::Instant::now()));
            Box::pin(async move {
                if ip.is_ipv6() {
                    // The blackholed family never answers; the race must
                    // not wait for it once the other attempt succeeds.
                    std::future::pending::<()>().await;
                }
                Ok(ip)
            })
        })
        .await
        .unwrap();
        assert_eq!(result, v4);
        let attempts = attempts.lock().unwrap();
        assert_eq!(attempts.len(), 2, "{attempts:?}");
        assert_eq!(attempts[0].0, v6);
        assert_eq!(attempts[1].0, v4);
        assert_eq!(
            attempts[1].1.duration_since(attempts[0].1),
            Duration::from_millis(100)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn race_starts_the_next_attempt_immediately_after_a_failure() {
        use std::time::Duration;
        let ips = addresses(&["192.0.2.1", "192.0.2.2", "192.0.2.3"]);
        let attempts = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let recorded = attempts.clone();
        let result = race_attempts(ips.clone(), Duration::from_millis(1000), 2, move |ip| {
            recorded
                .lock()
                .unwrap()
                .push((ip, tokio::time::Instant::now()));
            Box::pin(async move { Err::<std::net::IpAddr, _>(io::Error::other("refused")) })
        })
        .await;
        assert!(result.is_err());
        let attempts = attempts.lock().unwrap();
        assert_eq!(attempts.len(), 3, "{attempts:?}");
        // Two start together; the failure frees a slot and the third starts
        // without waiting the 1s try delay (Go's timer.Reset(0)).
        assert_eq!(attempts[0].1, attempts[1].1);
        assert_eq!(attempts[2].1.duration_since(attempts[0].1), Duration::ZERO);
    }
}

#[cfg(test)]
mod h3_inbound_tests {
    use super::*;
    use std::sync::atomic::Ordering;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn pem_lines(pem: &str) -> Vec<String> {
        pem.lines().map(str::to_owned).collect()
    }

    async fn relay(mode: &str, size: usize) {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let certificate = cert.pem();
        let key = signing_key.serialize_pem();
        let server_tls: tls::TlsSettings = serde_json::from_value(serde_json::json!({
            "alpn": ["h3"],
            "certificates": [{"certificate": pem_lines(&certificate), "key": pem_lines(&key)}],
        }))
        .unwrap();
        let client_tls: tls::TlsSettings = serde_json::from_value(serde_json::json!({
            "serverName": "127.0.0.1",
            "disableSystemRoot": true,
            "alpn": ["h3"],
            "certificates": [{"certificate": pem_lines(&certificate), "usage": "verify"}],
        }))
        .unwrap();
        let settings = serde_json::json!({
            "mode": mode,
            "path": "/h3",
            "scMaxEachPostBytes": 8192,
            "scMinPostsIntervalMs": 1,
        });
        let transport = InboundTransport {
            tls_settings: Some(server_tls),
            xhttp: Some(xhttp::Server::new(
                xhttp::Config::from_json(&settings).unwrap(),
            )),
            ..Default::default()
        };
        let mut listener = transport.bind(([127, 0, 0, 1], 0).into()).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (connections, alpn) = match &listener {
            InboundListener::H3(listener) => listener.counters(),
            _ => panic!("xhttp h3 inbound must bind a QUIC listener"),
        };
        let serving = tokio::spawn(async move {
            loop {
                let Ok((stream, _, _)) = listener.accept().await else {
                    break;
                };
                let transport = transport.clone();
                tokio::spawn(async move {
                    if let Ok(AcceptedTransport::Single(Some(mut tunnel), _)) =
                        transport.accept(stream).await
                    {
                        let mut buffer = [0; 8192];
                        loop {
                            match tunnel.read(&mut buffer).await {
                                Ok(0) | Err(_) => break,
                                Ok(count) => {
                                    if tunnel.write_all(&buffer[..count]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });
            }
        });
        let config = xhttp::Config::from_json(&settings)
            .unwrap()
            .with_authority(format!("127.0.0.1:{port}"), true)
            .unwrap()
            .with_transport_settings(Some(client_tls.clone()), finalmask::QuicParams::default());
        let connector = xhttp::http3::connector(
            format!("127.0.0.1:{port}"),
            "127.0.0.1".into(),
            &client_tls,
            &finalmask::QuicParams::default(),
        )
        .unwrap();
        let tunnel = xhttp::http3::connect(config, connector).await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(tunnel);
        let payload: Vec<u8> = (0..size).map(|n| (n % 251) as u8).collect();
        let expected = payload.clone();
        let sending = tokio::spawn(async move {
            writer.write_all(&payload).await.unwrap();
        });
        let mut output = vec![0; expected.len()];
        reader.read_exact(&mut output).await.unwrap();
        sending.await.unwrap();
        assert_eq!(
            output, expected,
            "inbound {mode} h3 relay changed the payload"
        );
        assert_eq!(
            connections.load(Ordering::SeqCst),
            1,
            "one XHTTP session over one QUIC connection"
        );
        let negotiated = alpn.lock().unwrap().clone();
        assert!(
            negotiated.iter().all(|protocol| protocol == "h3"),
            "inbound connection ALPN must be h3: {negotiated:?}"
        );
        serving.abort();
    }

    #[tokio::test]
    async fn inbound_h3_packet_up_feeds_existing_handler() {
        relay("packet-up", 40_000).await;
    }

    #[tokio::test]
    async fn inbound_h3_stream_one_feeds_existing_handler() {
        relay("stream-one", 20_000).await;
    }
}
