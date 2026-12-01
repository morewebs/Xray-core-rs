//! FinalMask chain installation: the compiled mask lists applied to a stream or
//! packet socket, in Go's `transport/internet/finalmask/finalmask.go` order.
//!
//! Go reverses the declared lists in `NewFinalMask` and then wraps the socket,
//! so the **first declared mask is the outermost transform**: writes pass
//! through it first and reads are decoded by the last declared mask first. A
//! mask's own emissions (noise bursts) travel through the masks declared after
//! it, exactly like Go's `noiseConn.WriteTo` calling its inner `PacketConn`.

use std::{
    io,
    net::SocketAddr,
    time::{Duration, Instant},
};

use rand::rngs::OsRng;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    time::sleep,
};

use super::{
    SampleRange, custom,
    fragment::{Config as FragmentConfig, Fragmenter, WriteSegment},
    noise::{Item as NoiseItem, Noise},
    salamander::Salamander,
};
use crate::transport::{BoxStream, Joined};

/// Which end of a masked socket this chain wraps.
///
/// Go's custom header mask is direction-typed: `WrapConnClient` writes the
/// `clients` sequences and reads the `servers` replies, `WrapConnServer` reads
/// the `clients` sequences and writes `servers`/`errors`
/// (`transport/internet/finalmask/header/custom/tcp.go`). The install point
/// therefore has to say whether it wrapped a dialed or an accepted socket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaskRole {
    Client,
    Server,
}

/// One TCP wire mask.
#[derive(Clone, Debug)]
pub enum TcpMask {
    /// Split caller writes into `fragment`'s planned segments.
    Fragment(FragmentConfig),
    /// Go's `header/custom` mask: a handshake sequence before the payload.
    /// Direction-typed; install through [`FinalMaskChain::wrap_tcp_client`] or
    /// [`FinalMaskChain::wrap_tcp_server`].
    HeaderCustom(custom::TcpConfig),
}

/// One UDP wire mask, in declaration order.
#[derive(Clone, Debug)]
pub enum UdpMask {
    /// Salt-prefixed BLAKE2b-256 XOR framing (salamander/conn.go).
    Salamander(Salamander),
    /// Per-peer noise bursts before the first payload and after an idle reset.
    Noise {
        items: Vec<NoiseItem>,
        reset: SampleRange,
    },
    /// Go's `header/custom` UDP mode: a per-peer header prefixed to every
    /// datagram. Direction-typed; install through
    /// [`MaskedUdpSocket::wrap_client`] or [`MaskedUdpSocket::wrap_server`].
    HeaderCustom {
        client: Vec<custom::Item>,
        server: Vec<custom::Item>,
    },
    /// Go's `header/custom` UDP `standalone` mode: one handshake per peer
    /// (request = the `client` sequence, response = the `server` sequence),
    /// then headerless payloads. Like `HeaderCustom` it is direction-typed and
    /// needs the socket to answer the handshake, so it is installed only
    /// through [`MaskedUdpSocket::wrap_client`] / [`MaskedUdpSocket::wrap_server`].
    HeaderCustomStandalone {
        client: Vec<custom::Item>,
        server: Vec<custom::Item>,
    },
}

/// The compiled `finalmask.tcp`/`finalmask.udp` chains.
#[derive(Clone, Debug, Default)]
pub struct FinalMaskChain {
    pub(crate) tcp: Vec<TcpMask>,
    pub(crate) udp: Vec<UdpMask>,
}

impl FinalMaskChain {
    pub fn new(tcp: Vec<TcpMask>, udp: Vec<UdpMask>) -> Self {
        Self { tcp, udp }
    }

    pub fn is_empty(&self) -> bool {
        self.tcp.is_empty() && self.udp.is_empty()
    }

    pub fn has_tcp(&self) -> bool {
        !self.tcp.is_empty()
    }

    pub fn has_udp(&self) -> bool {
        !self.udp.is_empty()
    }

    pub fn tcp_masks(&self) -> &[TcpMask] {
        &self.tcp
    }

    pub fn udp_masks(&self) -> &[UdpMask] {
        &self.udp
    }

    /// Wrap a stream with the TCP chain. Masks sit on the raw transport stream
    /// (Go wraps the socket before TLS/REALITY), and the write side is driven
    /// through a duplex pair so the fragmenter's write/delay plan can await.
    ///
    /// This role-less entry point serves the mask kinds that do not depend on
    /// direction (`fragment`). A direction-typed mask fails closed here and
    /// must be installed through [`Self::wrap_tcp_client`] /
    /// [`Self::wrap_tcp_server`].
    pub fn wrap_tcp(&self, stream: BoxStream) -> BoxStream {
        if self
            .tcp
            .iter()
            .any(|mask| matches!(mask, TcpMask::HeaderCustom(_)))
        {
            return Box::new(FailingStream {
                message: "finalmask header-custom is direction-typed and needs a client/server role: install it through FinalMaskChain::wrap_tcp_client or wrap_tcp_server",
            });
        }
        self.wrap_tcp_fragmenters(stream)
    }

    /// Wrap a **dialed** stream: Go's `FinalMask.DialTCP` (custom `WrapConnClient`).
    pub fn wrap_tcp_client(&self, stream: BoxStream) -> BoxStream {
        self.wrap_tcp_role(stream, MaskRole::Client)
    }

    /// Wrap an **accepted** stream: Go's `TCPListener.Accept` (custom
    /// `WrapConnServer`).
    pub fn wrap_tcp_server(&self, stream: BoxStream) -> BoxStream {
        self.wrap_tcp_role(stream, MaskRole::Server)
    }

    fn wrap_tcp_role(&self, stream: BoxStream, role: MaskRole) -> BoxStream {
        if self
            .tcp
            .iter()
            .any(|mask| matches!(mask, TcpMask::HeaderCustom(_)))
        {
            // Go wraps a chain's masks in reverse order, so a header-custom
            // mask mixed with another mask would have to route its own
            // handshake bytes through the inner masks. Only the single-mask
            // chain is installed natively; anything else stays a named
            // failure rather than silently changing bytes on the wire.
            let [TcpMask::HeaderCustom(config)] = self.tcp.as_slice() else {
                return Box::new(FailingStream {
                    message: "finalmask header-custom must be the only tcp mask in a chain; combining it with other masks is not installed natively",
                });
            };
            return wrap_header_custom(stream, config.clone(), role);
        }
        self.wrap_tcp_fragmenters(stream)
    }

    fn wrap_tcp_fragmenters(&self, stream: BoxStream) -> BoxStream {
        if self.tcp.is_empty() {
            return stream;
        }
        let mut fragmenters = Vec::with_capacity(self.tcp.len());
        for mask in &self.tcp {
            let TcpMask::Fragment(config) = mask else {
                return Box::new(FailingStream {
                    message: "finalmask tcp mask is not installable from a role-less chain",
                });
            };
            // Fragmenter::new only rejects configurations the config layer has
            // already validated; an arithmetic impossibility here is a bug.
            let Ok(fragmenter) = Fragmenter::new(config.clone()) else {
                return Box::new(FailingStream {
                    message: "finalmask fragment configuration failed to install",
                });
            };
            fragmenters.push(fragmenter);
        }
        let (mut real_read, mut real_write) = tokio::io::split(stream);
        let (out_client, mut out_server) = tokio::io::duplex(64 * 1024);
        let (in_client, mut in_server) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 32 * 1024];
            let mut rng = OsRng;
            loop {
                let count = match out_server.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(count) => count,
                };
                for segment in plan_segments(&mut fragmenters, &buffer[..count], &mut rng) {
                    if real_write.write_all(&segment.bytes).await.is_err() {
                        return;
                    }
                    if !segment.delay_after.is_zero() {
                        sleep(segment.delay_after).await;
                    }
                }
            }
            let _ = real_write.shutdown().await;
        });
        tokio::spawn(async move {
            let mut buffer = vec![0u8; 32 * 1024];
            loop {
                let count = match real_read.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(count) => count,
                };
                if in_server.write_all(&buffer[..count]).await.is_err() {
                    return;
                }
            }
        });
        Box::new(Joined {
            reader: in_client,
            writer: out_client,
        })
    }
}

/// Install Go's `header/custom` TCP mask: run the direction's handshake
/// sequence on the raw socket, then pump application bytes through the duplex
/// pair exactly like the fragment wrapper does.
///
/// The handshake writes the header first, so the caller's buffered first write
/// still reaches the wire after it - mirroring `tcpCustomClientConn.Write`
/// (client) and `tcpCustomServerConn.Read` (server). Endpoint metadata is not
/// available on an erased [`BoxStream`], so `transform` expressions referencing
/// `src_ip4_u32`/`dst_port_u16`/... fail closed at evaluation instead of
/// guessing.
fn wrap_header_custom(stream: BoxStream, config: custom::TcpConfig, role: MaskRole) -> BoxStream {
    let (read_half, write_half) = tokio::io::split(stream);
    let (out_client, mut out_server) = tokio::io::duplex(64 * 1024);
    let (in_client, mut in_server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let mut joined = tokio::io::join(read_half, write_half);
        let mut context = custom::Context::default();
        let mut rng = OsRng;
        let handshake = match role {
            MaskRole::Client => {
                config
                    .client_handshake(&mut joined, &mut context, &mut rng)
                    .await
            }
            MaskRole::Server => {
                config
                    .server_handshake(&mut joined, &mut context, &mut rng)
                    .await
            }
        };
        if handshake.is_err() {
            // Go's wrappers report "header auth failed" on the next read/write;
            // closing both duplex ends surfaces that as end-of-stream here.
            return;
        }
        let (mut real_read, mut real_write) = tokio::io::split(joined);
        let to_socket = async move {
            let mut buffer = vec![0u8; 32 * 1024];
            loop {
                let count = match out_server.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(count) => count,
                };
                if real_write.write_all(&buffer[..count]).await.is_err() {
                    break;
                }
            }
            let _ = real_write.shutdown().await;
        };
        let from_socket = async move {
            let mut buffer = vec![0u8; 32 * 1024];
            loop {
                let count = match real_read.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(count) => count,
                };
                if in_server.write_all(&buffer[..count]).await.is_err() {
                    break;
                }
            }
        };
        tokio::join!(to_socket, from_socket);
    });
    Box::new(Joined {
        reader: in_client,
        writer: out_client,
    })
}

/// Apply every fragmenter to one caller write, outermost mask first, keeping
/// each mask's delay attached to the last segment it produced.
fn plan_segments(
    fragmenters: &mut [Fragmenter],
    input: &[u8],
    rng: &mut OsRng,
) -> Vec<WriteSegment> {
    let mut segments = vec![WriteSegment {
        bytes: input.to_vec(),
        delay_after: Duration::ZERO,
    }];
    for fragmenter in fragmenters {
        let mut next = Vec::with_capacity(segments.len());
        for segment in segments {
            let planned = fragmenter.plan(&segment.bytes, rng);
            let mut planned = planned;
            if let Some(last) = planned.last_mut() {
                last.delay_after += segment.delay_after;
            }
            next.extend(planned);
        }
        segments = next;
    }
    segments
}

/// Placeholder stream for a configuration that validated but cannot install.
/// It never silently passes bytes through unmasked.
struct FailingStream {
    message: &'static str,
}

impl tokio::io::AsyncRead for FailingStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buffer: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            self.message,
        )))
    }
}

impl tokio::io::AsyncWrite for FailingStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
        _buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::task::Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            self.message,
        )))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            self.message,
        )))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::task::Poll::Ready(Err(io::Error::new(
            io::ErrorKind::InvalidData,
            self.message,
        )))
    }
}

/// The mutable per-call state of a UDP mask chain: one instance per socket.
pub struct UdpMaskState {
    masks: Vec<UdpMaskStateItem>,
}

enum UdpMaskStateItem {
    Salamander(Salamander),
    Noise(Noise),
    HeaderCustom(custom::UdpHeaders),
    HeaderCustomStandalone(custom::UdpStandalone),
}

/// One received datagram's fate in the mask chain: the application payload, or
/// handshake bytes the receiver must write back (the server side of a
/// `standalone` header-custom mask), already passed through the masks that
/// follow the one that produced them.
pub enum Decoded {
    Payload(Vec<u8>),
    Handshake(Vec<(Vec<u8>, Duration)>),
}

impl UdpMaskState {
    /// Role-less state for masks that do not depend on direction.
    /// `header-custom` fails closed here; use [`Self::new_client`] or
    /// [`Self::new_server`].
    pub fn new(masks: &[UdpMask]) -> io::Result<Self> {
        Self::with_role(masks, None)
    }

    /// State for a **dialed** socket: Go's `NewConnClientUDP` writes the
    /// `client` header and matches the `server` header on receive.
    pub fn new_client(masks: &[UdpMask]) -> io::Result<Self> {
        Self::with_role(masks, Some(MaskRole::Client))
    }

    /// State for a **listening** socket: Go's `NewConnServerUDP` reads the
    /// `client` header and writes the `server` header.
    pub fn new_server(masks: &[UdpMask]) -> io::Result<Self> {
        Self::with_role(masks, Some(MaskRole::Server))
    }

    fn with_role(masks: &[UdpMask], role: Option<MaskRole>) -> io::Result<Self> {
        let mut state = Vec::with_capacity(masks.len());
        for mask in masks {
            state.push(match mask {
                UdpMask::Salamander(codec) => UdpMaskStateItem::Salamander(codec.clone()),
                UdpMask::Noise { items, reset } => {
                    UdpMaskStateItem::Noise(Noise::new(items.clone(), *reset)?)
                }
                UdpMask::HeaderCustom { client, server } => {
                    let Some(role) = role else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "finalmask header-custom is direction-typed and needs a client/server role: install it through MaskedUdpSocket::wrap_client or wrap_server",
                        ));
                    };
                    UdpMaskStateItem::HeaderCustom(custom::UdpHeaders::new(
                        client.clone(),
                        server.clone(),
                        role == MaskRole::Server,
                    )?)
                }
                UdpMask::HeaderCustomStandalone { client, server } => {
                    let Some(role) = role else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "finalmask header-custom standalone is direction-typed and needs the socket to answer its handshake: install it through MaskedUdpSocket::wrap_client or wrap_server",
                        ));
                    };
                    UdpMaskStateItem::HeaderCustomStandalone(custom::UdpStandalone::new(
                        client.clone(),
                        server.clone(),
                        role == MaskRole::Server,
                    )?)
                }
            });
        }
        Ok(Self { masks: state })
    }

    pub fn is_empty(&self) -> bool {
        self.masks.is_empty()
    }

    /// Encode one caller datagram into the datagrams actually sent, in order,
    /// with the delays each mask planned between them. `handshake` is true when
    /// a `standalone` header-custom mask emitted its handshake request instead
    /// of the payload: the caller must wait for the response and then encode
    /// the same payload again (now established) before writing it.
    fn encode(
        &mut self,
        payload: &[u8],
        local: SocketAddr,
        peer: SocketAddr,
        rng: &mut OsRng,
    ) -> io::Result<EncodedDatagrams> {
        let mut out = Vec::new();
        let mut handshake = false;
        let mut masks = std::mem::take(&mut self.masks);
        apply_masks(
            &mut masks,
            0,
            payload.to_vec(),
            &mut MaskPass {
                local,
                peer,
                rng,
                out: &mut out,
                handshake: &mut handshake,
            },
        );
        self.masks = masks;
        if out.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "finalmask chain dropped the datagram",
            ));
        }
        Ok((out, handshake))
    }

    /// Is this peer's `standalone` handshake still pending (or expired)?
    fn handshake_pending(&self, peer: SocketAddr) -> bool {
        self.masks.iter().any(|mask| match mask {
            UdpMaskStateItem::HeaderCustomStandalone(codec) => {
                !codec.established(peer, Instant::now())
            }
            _ => false,
        })
    }

    /// Decode one received datagram through the chain, innermost mask first.
    /// `peer` is the source address; the per-peer custom header needs it, and
    /// the `standalone` server needs `local` to build its handshake response.
    fn decode(&mut self, packet: &[u8], peer: SocketAddr, local: SocketAddr) -> Option<Decoded> {
        let mut current = packet.to_vec();
        let mut masks = std::mem::take(&mut self.masks);
        let mut failed = false;
        let mut result = None;
        for index in (0..masks.len()).rev() {
            match &mut masks[index] {
                UdpMaskStateItem::Salamander(codec) => match codec.decode(&current) {
                    Ok(decoded) => current = decoded,
                    Err(_) => {
                        failed = true;
                        break;
                    }
                },
                UdpMaskStateItem::Noise(_) => {}
                UdpMaskStateItem::HeaderCustom(codec) => {
                    match codec.decode_from(&current, peer, Instant::now()) {
                        Ok(rest) => current = rest.to_vec(),
                        Err(_) => {
                            failed = true;
                            break;
                        }
                    }
                }
                UdpMaskStateItem::HeaderCustomStandalone(codec) => {
                    if codec.established(peer, Instant::now()) {
                        // Established peers send headerless payloads.
                        continue;
                    }
                    if codec.is_server() {
                        match codec.accept_request(
                            peer,
                            &current,
                            local,
                            Instant::now(),
                            &mut OsRng,
                        ) {
                            Ok(Some(response)) => {
                                let mut datagrams = Vec::new();
                                let mut handshake = false;
                                apply_masks(
                                    &mut masks[index + 1..],
                                    0,
                                    response,
                                    &mut MaskPass {
                                        local,
                                        peer,
                                        rng: &mut OsRng,
                                        out: &mut datagrams,
                                        handshake: &mut handshake,
                                    },
                                );
                                result = Some(Decoded::Handshake(datagrams));
                                break;
                            }
                            Ok(None) => {}
                            Err(_) => {
                                failed = true;
                                break;
                            }
                        }
                    } else if codec.accept_response(peer, &current, Instant::now()) {
                        // The response was consumed; nothing is delivered.
                        result = Some(Decoded::Handshake(Vec::new()));
                        break;
                    }
                }
            }
        }
        self.masks = masks;
        if failed {
            return None;
        }
        Some(result.unwrap_or(Decoded::Payload(current)))
    }

    /// Forget per-peer noise and header state (socket teardown or peer expiry).
    pub fn forget_peer(&mut self, peer: SocketAddr) {
        for mask in &mut self.masks {
            match mask {
                UdpMaskStateItem::Noise(noise) => noise.forget_peer(peer),
                UdpMaskStateItem::HeaderCustom(codec) => codec.forget_peer(peer),
                UdpMaskStateItem::HeaderCustomStandalone(codec) => codec.forget_peer(peer),
                UdpMaskStateItem::Salamander(_) => {}
            }
        }
    }
}

/// One encoded payload: the datagrams to write in order (with the delays each
/// mask planned between them) and whether they are a `standalone` handshake
/// request that must be acknowledged before the payload itself is written.
pub type EncodedDatagrams = (Vec<(Vec<u8>, Duration)>, bool);

/// The per-datagram state one `apply_masks` pass threads through the chain.
struct MaskPass<'a> {
    local: SocketAddr,
    peer: SocketAddr,
    rng: &'a mut OsRng,
    out: &'a mut Vec<(Vec<u8>, Duration)>,
    handshake: &'a mut bool,
}

fn apply_masks(
    masks: &mut [UdpMaskStateItem],
    index: usize,
    datagram: Vec<u8>,
    pass: &mut MaskPass<'_>,
) {
    if index == masks.len() {
        pass.out.push((datagram, Duration::ZERO));
        return;
    }
    let local = pass.local;
    let peer = pass.peer;
    let mut produced: Vec<(Vec<u8>, Duration)> = Vec::new();
    match &mut masks[index] {
        UdpMaskStateItem::Salamander(codec) => {
            match codec.encode(&datagram, pass.rng) {
                Ok(bytes) => produced.push((bytes, Duration::ZERO)),
                // Go's packet manager logs and drops an oversized datagram.
                Err(_) => return,
            }
        }
        UdpMaskStateItem::Noise(noise) => {
            let now = Instant::now();
            for emission in noise.before_payload(peer, now, pass.rng) {
                produced.push((emission.packet, emission.delay_after));
            }
            if noise.record_payload(peer, now, pass.rng).is_err() {
                return;
            }
            produced.push((datagram, Duration::ZERO));
        }
        UdpMaskStateItem::HeaderCustom(codec) => {
            match codec.encode_to(&datagram, local, peer, Instant::now(), pass.rng) {
                Ok(bytes) => produced.push((bytes, Duration::ZERO)),
                // Go logs and drops a datagram the header cannot fit.
                Err(_) => return,
            }
        }
        UdpMaskStateItem::HeaderCustomStandalone(codec) => {
            let now = Instant::now();
            if codec.established(peer, now) || codec.is_server() {
                // After the handshake - and always on the server side, whose
                // `WriteTo` is a plain passthrough - payloads carry no header.
                produced.push((custom::UdpStandalone::payload(&datagram), Duration::ZERO));
            } else {
                match codec.request(local, peer, now, pass.rng) {
                    Ok(bytes) => {
                        produced.push((bytes, Duration::ZERO));
                        // The payload itself is written by the caller after the
                        // response arrives (Go's blocking `WriteTo`).
                        *pass.handshake = true;
                    }
                    Err(_) => return,
                }
            }
        }
    }
    for (bytes, delay) in produced {
        let before = pass.out.len();
        apply_masks(masks, index + 1, bytes, pass);
        if pass.out.len() > before
            && !delay.is_zero()
            && let Some(last) = pass.out.last_mut()
        {
            last.1 += delay;
        }
    }
}

/// A UDP socket with the chain installed on both directions. Connected sockets
/// use `send`/`recv`; listeners use `send_to`/`recv_from`.
pub struct MaskedUdpSocket {
    socket: UdpSocket,
    state: UdpMaskState,
    connected_peer: Option<SocketAddr>,
    /// Payloads that arrived while a `standalone` handshake was in flight; the
    /// application receives them from `recv`/`recv_from` before new datagrams
    /// (Go's `udpCustomStandaloneClientConn.queue`).
    pending: std::collections::VecDeque<(SocketAddr, Vec<u8>)>,
}

impl MaskedUdpSocket {
    /// Role-less wrap for mask kinds that do not depend on direction.
    /// `header-custom` fails closed here; use [`Self::wrap_client`] or
    /// [`Self::wrap_server`].
    pub fn wrap(socket: UdpSocket, masks: &[UdpMask], connected: bool) -> io::Result<Self> {
        Self::wrap_with_role(socket, masks, connected, None)
    }

    /// Wrap a **dialed** socket (Go's `FinalMask.DialUDP` / `NewConnClientUDP`).
    pub fn wrap_client(socket: UdpSocket, masks: &[UdpMask], connected: bool) -> io::Result<Self> {
        Self::wrap_with_role(socket, masks, connected, Some(MaskRole::Client))
    }

    /// Wrap a **listening** socket (Go's `FinalMask.ListenPacket` /
    /// `NewConnServerUDP`).
    pub fn wrap_server(socket: UdpSocket, masks: &[UdpMask], connected: bool) -> io::Result<Self> {
        Self::wrap_with_role(socket, masks, connected, Some(MaskRole::Server))
    }

    fn wrap_with_role(
        socket: UdpSocket,
        masks: &[UdpMask],
        connected: bool,
        role: Option<MaskRole>,
    ) -> io::Result<Self> {
        let connected_peer = if connected {
            Some(socket.peer_addr()?)
        } else {
            None
        };
        Ok(Self {
            socket,
            state: UdpMaskState::with_role(masks, role)?,
            connected_peer,
            pending: std::collections::VecDeque::new(),
        })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    pub fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.socket.peer_addr()
    }

    pub async fn send(&mut self, payload: &[u8]) -> io::Result<usize> {
        let peer = self.connected_peer.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "masked socket is not connected",
            )
        })?;
        self.send_to(payload, peer).await
    }

    pub async fn send_to(&mut self, payload: &[u8], peer: SocketAddr) -> io::Result<usize> {
        let local = self.socket.local_addr()?;
        let (datagrams, handshake) = self.state.encode(payload, local, peer, &mut OsRng)?;
        self.write(datagrams, peer).await?;
        if handshake {
            // Go's `WriteTo` blocks on the response before writing the payload.
            self.await_handshake(peer).await?;
            let (datagrams, _) = self.state.encode(payload, local, peer, &mut OsRng)?;
            self.write(datagrams, peer).await?;
        }
        Ok(payload.len())
    }

    async fn write(
        &mut self,
        datagrams: Vec<(Vec<u8>, Duration)>,
        peer: SocketAddr,
    ) -> io::Result<()> {
        for (bytes, delay) in datagrams {
            if self.connected_peer.is_some() {
                self.socket.send(&bytes).await?;
            } else {
                self.socket.send_to(&bytes, peer).await?;
            }
            if !delay.is_zero() {
                sleep(delay).await;
            }
        }
        Ok(())
    }

    /// Wait for this peer's `standalone` handshake response, exactly like Go's
    /// blocking `WriteTo`: payloads that arrive meanwhile are queued for the
    /// application, and there is no timeout or retry - a lost handshake stalls
    /// this peer's writer until the socket fails, as in the reference.
    async fn await_handshake(&mut self, peer: SocketAddr) -> io::Result<()> {
        let local = self.socket.local_addr()?;
        let mut buffer = vec![0u8; crate::transport::finalmask::UDP_SIZE];
        loop {
            let (count, from) = self.socket.recv_from(&mut buffer).await?;
            match self.state.decode(&buffer[..count], from, local) {
                None => {}
                Some(Decoded::Payload(payload)) => self.pending.push_back((from, payload)),
                Some(Decoded::Handshake(datagrams)) => {
                    self.write(datagrams, from).await?;
                }
            }
            if !self.state.handshake_pending(peer) {
                return Ok(());
            }
        }
    }

    pub async fn recv(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let peer = self.connected_peer.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "masked socket is not connected",
            )
        })?;
        if let Some((_, payload)) = self.take_pending(peer) {
            let size = payload.len().min(buffer.len());
            buffer[..size].copy_from_slice(&payload[..size]);
            return Ok(size);
        }
        let local = self.socket.local_addr()?;
        loop {
            let count = self.socket.recv(buffer).await?;
            match self.state.decode(&buffer[..count], peer, local) {
                Some(Decoded::Payload(payload)) => {
                    let size = payload.len().min(buffer.len());
                    buffer[..size].copy_from_slice(&payload[..size]);
                    return Ok(size);
                }
                Some(Decoded::Handshake(datagrams)) => self.write(datagrams, peer).await?,
                None => {}
            }
        }
    }

    pub async fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        if let Some((peer, _)) = self.pending.front().map(|(peer, payload)| (*peer, payload)) {
            let (_, payload) = self.take_pending(peer).expect("front entry is pending");
            let size = payload.len().min(buffer.len());
            buffer[..size].copy_from_slice(&payload[..size]);
            return Ok((size, peer));
        }
        let local = self.socket.local_addr()?;
        loop {
            let (count, peer) = self.socket.recv_from(buffer).await?;
            match self.state.decode(&buffer[..count], peer, local) {
                Some(Decoded::Payload(payload)) => {
                    let size = payload.len().min(buffer.len());
                    buffer[..size].copy_from_slice(&payload[..size]);
                    return Ok((size, peer));
                }
                Some(Decoded::Handshake(datagrams)) => self.write(datagrams, peer).await?,
                None => {}
            }
        }
    }

    fn take_pending(&mut self, peer: SocketAddr) -> Option<(SocketAddr, Vec<u8>)> {
        let index = self
            .pending
            .iter()
            .position(|(queued, _)| *queued == peer)?;
        self.pending.remove(index)
    }

    pub fn forget_peer(&mut self, peer: SocketAddr) {
        self.state.forget_peer(peer);
        self.pending.retain(|(queued, _)| *queued != peer);
    }
}

/// A shareable mask state for listeners whose socket is owned by several
/// tasks: the state is only borrowed for the synchronous encode/decode step.
#[derive(Clone)]
pub struct SharedUdpMasks {
    state: std::sync::Arc<std::sync::Mutex<UdpMaskState>>,
}

impl SharedUdpMasks {
    /// Role-less state for mask kinds that do not depend on direction.
    /// `header-custom` fails closed here; use [`Self::new_server`].
    pub fn new(masks: &[UdpMask]) -> io::Result<Self> {
        reject_standalone(masks)?;
        Ok(Self {
            state: std::sync::Arc::new(std::sync::Mutex::new(UdpMaskState::new(masks)?)),
        })
    }

    /// Shareable state for a **listening** socket: Go's `ListenPacket` path
    /// installs the server side of a direction-typed mask
    /// (`NewConnServerUDP` reads the `client` header and writes `server`).
    pub fn new_server(masks: &[UdpMask]) -> io::Result<Self> {
        reject_standalone(masks)?;
        Ok(Self {
            state: std::sync::Arc::new(std::sync::Mutex::new(UdpMaskState::new_server(masks)?)),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty()
    }

    pub fn decode(&self, packet: &[u8], peer: SocketAddr) -> Option<Vec<u8>> {
        let local = SocketAddr::from(([0, 0, 0, 0], 0));
        match self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .decode(packet, peer, local)
        {
            Some(Decoded::Payload(payload)) => Some(payload),
            // A shared listener state cannot answer a handshake; standalone
            // masks are refused in `new`/`new_server`.
            Some(Decoded::Handshake(_)) | None => None,
        }
    }

    /// The datagrams one payload turns into, in order, with the delays each
    /// mask planned between them. The local address is not available on this
    /// shareable listener state, so a `header-custom` mask is refused here and
    /// installed through [`MaskedUdpSocket::wrap_client`] / [`MaskedUdpSocket::wrap_server`]
    /// instead.
    pub fn encode(&self, payload: &[u8], peer: SocketAddr) -> io::Result<Vec<(Vec<u8>, Duration)>> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .encode(
                payload,
                SocketAddr::from(([0, 0, 0, 0], 0)),
                peer,
                &mut OsRng,
            )
            .map(|(datagrams, _)| datagrams)
    }

    pub fn forget_peer(&self, peer: SocketAddr) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .forget_peer(peer);
    }
}

/// `header-custom` `standalone` needs to write its handshake response from the
/// socket's receive loop, which a shareable listener state cannot do (it has no
/// socket and no local address). Refuse it by name instead of installing a
/// mask that would never complete its handshake.
fn reject_standalone(masks: &[UdpMask]) -> io::Result<()> {
    if masks
        .iter()
        .any(|mask| matches!(mask, UdpMask::HeaderCustomStandalone { .. }))
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "finalmask header-custom UDP \"standalone\" cannot be installed on a shared listener state: its handshake response must be written from the socket's receive loop (install it through MaskedUdpSocket::wrap_client or wrap_server)",
        ));
    }
    Ok(())
}

/// Send one payload through a shared mask chain on an unconnected socket.
pub async fn send_masked(
    socket: &UdpSocket,
    masks: &SharedUdpMasks,
    payload: &[u8],
    peer: SocketAddr,
) -> io::Result<usize> {
    for (bytes, delay) in masks.encode(payload, peer)? {
        socket.send_to(&bytes, peer).await?;
        if !delay.is_zero() {
            sleep(delay).await;
        }
    }
    Ok(payload.len())
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Arc, Mutex},
        task::Poll,
        time::Duration,
    };

    use rand::rngs::OsRng;
    use tokio::{
        io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf},
        net::UdpSocket,
        time::timeout,
    };

    use super::*;
    use crate::transport::finalmask::noise::Payload;

    /// Records every `poll_write` chunk so a mask's wire plan is visible.
    struct RecordingStream {
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
    }

    impl AsyncRead for RecordingStream {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for RecordingStream {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buffer: &[u8],
        ) -> Poll<io::Result<usize>> {
            self.writes.lock().unwrap().push(buffer.to_vec());
            Poll::Ready(Ok(buffer.len()))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    /// The payload of a decoded datagram (test helper: masks never handshake here).
    fn payload_of(decoded: Decoded) -> Vec<u8> {
        match decoded {
            Decoded::Payload(payload) => payload,
            Decoded::Handshake(datagrams) => panic!("unexpected handshake bytes: {datagrams:?}"),
        }
    }
    fn salamander() -> Salamander {
        Salamander::new(b"password").unwrap()
    }

    #[tokio::test]
    async fn fragment_chain_splits_caller_writes_before_the_socket() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let chain = FinalMaskChain::new(
            vec![TcpMask::Fragment(FragmentConfig {
                packets_from: 0,
                packets_to: 0,
                lengths: vec![SampleRange::fixed(2)],
                delays_ms: vec![SampleRange::fixed(0)],
                max_split: SampleRange::fixed(0),
            })],
            Vec::new(),
        );
        let mut wrapped = chain.wrap_tcp(Box::new(RecordingStream {
            writes: writes.clone(),
        }));
        wrapped.write_all(b"abcdefgh").await.unwrap();
        wrapped.flush().await.unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let chunks = writes.lock().unwrap().clone();
            if chunks.len() == 4 {
                assert_eq!(
                    chunks,
                    vec![
                        b"ab".to_vec(),
                        b"cd".to_vec(),
                        b"ef".to_vec(),
                        b"gh".to_vec()
                    ],
                    "the fragmenter must hand the socket its planned segments"
                );
                return;
            }
            assert!(
                Instant::now() < deadline,
                "fragment chain did not split the write: {chunks:?}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[test]
    fn udp_chain_follows_declaration_order_and_reverses_for_decode() {
        let local: SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let peer: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let burst = b"noise-burst".to_vec();
        let noise = || UdpMask::Noise {
            items: vec![NoiseItem {
                payload: Payload::Packet(burst.clone()),
                delay_ms: SampleRange::fixed(0),
            }],
            reset: SampleRange::fixed(0),
        };
        // [salamander, noise]: the burst is written by the inner mask and
        // bypasses salamander, exactly like Go's noiseConn inner PacketConn.
        let mut state = UdpMaskState::new(&[UdpMask::Salamander(salamander()), noise()]).unwrap();
        let (datagrams, handshake) = state.encode(b"payload", local, peer, &mut OsRng).unwrap();
        assert!(!handshake, "no standalone mask is installed");
        assert_eq!(datagrams.len(), 2);
        assert_eq!(datagrams[0].0, burst);
        assert_ne!(datagrams[1].0.as_slice(), b"payload".as_slice());
        assert_eq!(
            payload_of(state.decode(&datagrams[1].0, peer, local).unwrap()),
            b"payload"
        );
        // [noise, salamander]: the burst travels through salamander too.
        let mut state = UdpMaskState::new(&[noise(), UdpMask::Salamander(salamander())]).unwrap();
        let (datagrams, handshake) = state.encode(b"payload", local, peer, &mut OsRng).unwrap();
        assert!(!handshake, "no standalone mask is installed");
        assert_eq!(datagrams.len(), 2);
        assert_ne!(datagrams[0].0, burst);
        assert_eq!(
            payload_of(state.decode(&datagrams[0].0, peer, local).unwrap()),
            burst
        );
        assert_eq!(
            payload_of(state.decode(&datagrams[1].0, peer, local).unwrap()),
            b"payload"
        );
    }

    #[tokio::test]
    async fn masked_udp_sockets_hide_plaintext_and_round_trip() {
        let masks = vec![UdpMask::Salamander(salamander())];
        let listener = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let mut server = MaskedUdpSocket::wrap(listener, &masks, false).unwrap();
        let raw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // A raw (unmasked) datagram shorter than the salt is dropped, not
        // delivered as plaintext.
        raw.send_to(b"abc", endpoint).await.unwrap();
        let mut buffer = [0u8; 64];
        assert!(
            timeout(Duration::from_millis(150), server.recv_from(&mut buffer))
                .await
                .is_err(),
            "the masked listener delivered an unmasked datagram"
        );

        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.connect(endpoint).await.unwrap();
        let client_address = client.local_addr().unwrap();
        let mut client = MaskedUdpSocket::wrap(client, &masks, true).unwrap();
        client.send(b"payload").await.unwrap();
        let (count, from) = timeout(Duration::from_secs(2), server.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..count], b"payload");
        assert_eq!(from, client_address);
    }
}
