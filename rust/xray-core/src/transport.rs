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
}

impl InboundListener {
    pub fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        match self {
            Self::Tcp(listener, _, _) => listener.local_addr(),
            Self::Kcp(listener) => Ok(listener.local_addr()),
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
                    stream = chain.wrap_tcp(stream);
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
        }
    }

    pub async fn close(self) -> io::Result<()> {
        match self {
            Self::Tcp(..) => Ok(()),
            Self::Kcp(listener) => listener.close().await,
            Self::Unix(listener) => listener.close(),
            Self::Xdrive(listener) => listener.close().await,
        }
    }
}

#[derive(Clone, Default)]
pub(crate) struct InboundTransport {
    pub sockopt: Option<std::sync::Arc<sockopt::CompiledSockopt>>,
    pub tls: Option<tls::TlsServer>,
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
    /// MASQUE transport settings; the transport opens one HTTP/2
    /// extended-CONNECT tunnel per dialed stream.
    pub masque: Option<masque::Settings>,
    pub masque_tls: Option<tls::TlsSettings>,
    pub xhttp: Option<xhttp::Config>,
    pub websocket: Option<websocket::Config>,
    pub httpupgrade: Option<httpupgrade::HttpUpgradeConfig>,
    pub grpc: Option<grpc::Config>,
    pub kcp: Option<kcp::Config>,
    /// The compiled streamSettings `finalmask` chain (see
    /// [InboundTransport::finalmask]).
    pub finalmask: Option<std::sync::Arc<finalmask::chain::FinalMaskChain>>,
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
            anyhow::ensure!(version != "3", "native XHTTP HTTP/3 is not implemented");
            anyhow::ensure!(
                version != "2" || config.mode() == xhttp::Mode::StreamOne,
                "native XHTTP HTTP/2 packet-up/stream-up is not implemented"
            );
            let require_h2 = version == "2";
            let authority = if self.server_name.is_empty() {
                destination.to_string()
            } else {
                self.server_name.clone()
            };
            let config = config
                .clone()
                .with_authority(authority, self.tls.is_some() || self.reality.is_some())?;
            let remote = destination.clone();
            let tls = self.tls.clone();
            let reality = self.reality.clone();
            let sockopt = self.sockopt.clone();
            let finalmask = self.finalmask.clone();
            let resolved = resolved.map(|addresses| {
                std::sync::Arc::<[std::net::SocketAddr]>::from(addresses.to_vec())
            });
            let connector: xhttp::Connector = std::sync::Arc::new(move || {
                let remote = remote.clone();
                let tls = tls.clone();
                let reality = reality.clone();
                let sockopt = sockopt.clone();
                let finalmask = finalmask.clone();
                let resolved = resolved.clone();
                Box::pin(async move {
                    let operation = async {
                        open_tcp_tls(
                            &remote,
                            tls.as_ref(),
                            reality.as_ref(),
                            resolved.as_deref(),
                            require_h2,
                            sockopt.as_deref(),
                            finalmask.as_deref(),
                        )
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
        let (mut stream, bound) = open_tcp_tls(
            destination,
            self.tls.as_ref(),
            self.reality.as_ref(),
            resolved,
            self.grpc.is_some(),
            self.sockopt.as_deref(),
            self.finalmask.as_deref(),
        )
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
            // `ed` subprotocol) is not carried through the browser path —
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
    /// Dial)` and receives the *outbound's* destination — the proxy-server
    /// address the runtime is dialing, never the inner protocol's final
    /// target. `dialHTTP2` forces `dest.Network = TCP`, dials TCP+TLS+h2 to
    /// that destination, and establishes the CONNECT-IP tunnel with the
    /// server reached there using `authority(config, serverName, dest.Port)`.
    /// The proxied protocol then runs inside the tunnel and addresses its
    /// real target at the protocol level (proxy/masque/client.go wraps the
    /// returned tunnel in a wireguard TUN netstack and dials the final target
    /// through it: `t.tnet.Dial("tcp", ob.Target.NetAddr())`). The
    /// composition for a generic proxy over the masque transport is therefore
    /// that the tunneled target IS the destination — the proxy server itself
    /// — and the masque server connects to exactly that address; the inner
    /// protocol carries its real destination inside. This port's per-target
    /// stream model (transport/masque.rs) encodes that destination in the
    /// extended-CONNECT path, so the runtime needs no TUN netstack here.
    async fn connect_masque(
        &self,
        settings: &masque::Settings,
        destination: &crate::address::Destination,
        resolved: Option<&[std::net::SocketAddr]>,
    ) -> anyhow::Result<(BoxStream, std::net::SocketAddr)> {
        // config.rs pairs network "masque" with security "tls" (h2-only
        // ALPN); a hand-built transport without the TLS settings fails here
        // instead of dialing plaintext.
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
        let client = dial_masque_client(&addresses, &host, settings, tls).await?;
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

async fn open_tcp_tls(
    destination: &crate::address::Destination,
    tls: Option<&tls::TlsClient>,
    reality: Option<&reality::handshake::ClientConfig>,
    resolved: Option<&[std::net::SocketAddr]>,
    require_h2: bool,
    options: Option<&sockopt::CompiledSockopt>,
    finalmask: Option<&finalmask::chain::FinalMaskChain>,
) -> anyhow::Result<(BoxStream, std::net::SocketAddr)> {
    use crate::address::Address;
    let stream = if let Some(addresses) = resolved {
        tokio::net::TcpStream::connect(addresses).await?
    } else {
        match &destination.address {
            Address::Ip(ip) => tokio::net::TcpStream::connect((*ip, destination.port)).await?,
            Address::Domain(host) => {
                tokio::net::TcpStream::connect((host.as_str(), destination.port)).await?
            }
        }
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
        chain.wrap_tcp(Box::new(stream))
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

/// The MASQUE dial candidates, mirroring how [open_tcp_tls] resolves the
/// destination: the `resolved` override wins, an IP destination dials its
/// literal, and a domain destination resolves through `lookup_host` — the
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
/// `TcpStream::connect(&addresses)` in the TCP arm: the first TLS+h2
/// handshake that succeeds wins, and the last failure surfaces when none do.
async fn dial_masque_client(
    addresses: &[std::net::SocketAddr],
    host: &str,
    settings: &masque::Settings,
    tls: &tls::TlsSettings,
) -> anyhow::Result<masque::MasqueClient> {
    let mut last = None;
    for address in addresses {
        match masque::MasqueClient::dial(*address, host, settings, tls).await {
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
/// Unlike the gRPC transport — where the `Tunnel` returned by
/// `grpc::Client::open` retains the connection driver itself, letting the
/// short-lived `Client` handle drop after `connect_resolved` —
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
}
