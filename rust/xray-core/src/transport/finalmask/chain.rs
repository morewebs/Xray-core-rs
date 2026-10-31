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
    SampleRange,
    fragment::{Config as FragmentConfig, Fragmenter, WriteSegment},
    noise::{Item as NoiseItem, Noise},
    salamander::Salamander,
};
use crate::transport::{BoxStream, Joined};

/// One TCP wire mask. Only `fragment` is installable natively today.
#[derive(Clone, Debug)]
pub enum TcpMask {
    /// Split caller writes into `fragment`'s planned segments.
    Fragment(FragmentConfig),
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
    pub fn wrap_tcp(&self, stream: BoxStream) -> BoxStream {
        if self.tcp.is_empty() {
            return stream;
        }
        let mut fragmenters = Vec::with_capacity(self.tcp.len());
        for mask in &self.tcp {
            let TcpMask::Fragment(config) = mask;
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
}

impl UdpMaskState {
    pub fn new(masks: &[UdpMask]) -> io::Result<Self> {
        let mut state = Vec::with_capacity(masks.len());
        for mask in masks {
            state.push(match mask {
                UdpMask::Salamander(codec) => UdpMaskStateItem::Salamander(codec.clone()),
                UdpMask::Noise { items, reset } => {
                    UdpMaskStateItem::Noise(Noise::new(items.clone(), *reset)?)
                }
            });
        }
        Ok(Self { masks: state })
    }

    pub fn is_empty(&self) -> bool {
        self.masks.is_empty()
    }

    /// Encode one caller datagram into the datagrams actually sent, in order,
    /// with the delays each mask planned between them.
    fn encode(
        &mut self,
        payload: &[u8],
        peer: SocketAddr,
        rng: &mut OsRng,
    ) -> io::Result<Vec<(Vec<u8>, Duration)>> {
        let mut out = Vec::new();
        let mut masks = std::mem::take(&mut self.masks);
        apply_masks(&mut masks, 0, payload.to_vec(), peer, rng, &mut out);
        self.masks = masks;
        if out.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "finalmask chain dropped the datagram",
            ));
        }
        Ok(out)
    }

    /// Decode one received datagram through the chain, innermost mask first.
    /// `peer` is the source address; the installed masks do not need it, but a
    /// per-peer mask (custom UDP headers) will.
    fn decode(&mut self, packet: &[u8], _peer: SocketAddr) -> Option<Vec<u8>> {
        let mut current = packet.to_vec();
        for index in (0..self.masks.len()).rev() {
            match &mut self.masks[index] {
                UdpMaskStateItem::Salamander(codec) => {
                    current = codec.decode(&current).ok()?;
                }
                UdpMaskStateItem::Noise(_) => {}
            }
        }
        Some(current)
    }

    /// Forget per-peer noise state (socket teardown or peer expiry).
    pub fn forget_peer(&mut self, peer: SocketAddr) {
        for mask in &mut self.masks {
            if let UdpMaskStateItem::Noise(noise) = mask {
                noise.forget_peer(peer);
            }
        }
    }
}

fn apply_masks(
    masks: &mut [UdpMaskStateItem],
    index: usize,
    datagram: Vec<u8>,
    peer: SocketAddr,
    rng: &mut OsRng,
    out: &mut Vec<(Vec<u8>, Duration)>,
) {
    if index == masks.len() {
        out.push((datagram, Duration::ZERO));
        return;
    }
    let mut produced: Vec<(Vec<u8>, Duration)> = Vec::new();
    match &mut masks[index] {
        UdpMaskStateItem::Salamander(codec) => {
            match codec.encode(&datagram, rng) {
                Ok(bytes) => produced.push((bytes, Duration::ZERO)),
                // Go's packet manager logs and drops an oversized datagram.
                Err(_) => return,
            }
        }
        UdpMaskStateItem::Noise(noise) => {
            let now = Instant::now();
            for emission in noise.before_payload(peer, now, rng) {
                produced.push((emission.packet, emission.delay_after));
            }
            if noise.record_payload(peer, now, rng).is_err() {
                return;
            }
            produced.push((datagram, Duration::ZERO));
        }
    }
    for (bytes, delay) in produced {
        let before = out.len();
        apply_masks(masks, index + 1, bytes, peer, rng, out);
        if out.len() > before
            && !delay.is_zero()
            && let Some(last) = out.last_mut()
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
}

impl MaskedUdpSocket {
    pub fn wrap(socket: UdpSocket, masks: &[UdpMask], connected: bool) -> io::Result<Self> {
        let connected_peer = if connected {
            Some(socket.peer_addr()?)
        } else {
            None
        };
        Ok(Self {
            socket,
            state: UdpMaskState::new(masks)?,
            connected_peer,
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
        let datagrams = self.state.encode(payload, peer, &mut OsRng)?;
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
        Ok(payload.len())
    }

    pub async fn recv(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let peer = self.connected_peer.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "masked socket is not connected",
            )
        })?;
        loop {
            let count = self.socket.recv(buffer).await?;
            if let Some(payload) = self.state.decode(&buffer[..count], peer) {
                let size = payload.len().min(buffer.len());
                buffer[..size].copy_from_slice(&payload[..size]);
                return Ok(size);
            }
        }
    }

    pub async fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        loop {
            let (count, peer) = self.socket.recv_from(buffer).await?;
            if let Some(payload) = self.state.decode(&buffer[..count], peer) {
                let size = payload.len().min(buffer.len());
                buffer[..size].copy_from_slice(&payload[..size]);
                return Ok((size, peer));
            }
        }
    }

    pub fn forget_peer(&mut self, peer: SocketAddr) {
        self.state.forget_peer(peer);
    }
}

/// A shareable mask state for listeners whose socket is owned by several
/// tasks: the state is only borrowed for the synchronous encode/decode step.
#[derive(Clone)]
pub struct SharedUdpMasks {
    state: std::sync::Arc<std::sync::Mutex<UdpMaskState>>,
}

impl SharedUdpMasks {
    pub fn new(masks: &[UdpMask]) -> io::Result<Self> {
        Ok(Self {
            state: std::sync::Arc::new(std::sync::Mutex::new(UdpMaskState::new(masks)?)),
        })
    }

    pub fn is_empty(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_empty()
    }

    pub fn decode(&self, packet: &[u8], peer: SocketAddr) -> Option<Vec<u8>> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .decode(packet, peer)
    }

    /// The datagrams one payload turns into, in order, with the delays each
    /// mask planned between them.
    pub fn encode(&self, payload: &[u8], peer: SocketAddr) -> io::Result<Vec<(Vec<u8>, Duration)>> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .encode(payload, peer, &mut OsRng)
    }

    pub fn forget_peer(&self, peer: SocketAddr) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .forget_peer(peer);
    }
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
        let datagrams = state.encode(b"payload", peer, &mut OsRng).unwrap();
        assert_eq!(datagrams.len(), 2);
        assert_eq!(datagrams[0].0, burst);
        assert_ne!(datagrams[1].0.as_slice(), b"payload".as_slice());
        assert_eq!(state.decode(&datagrams[1].0, peer).unwrap(), b"payload");
        // [noise, salamander]: the burst travels through salamander too.
        let mut state = UdpMaskState::new(&[noise(), UdpMask::Salamander(salamander())]).unwrap();
        let datagrams = state.encode(b"payload", peer, &mut OsRng).unwrap();
        assert_eq!(datagrams.len(), 2);
        assert_ne!(datagrams[0].0, burst);
        assert_eq!(state.decode(&datagrams[0].0, peer).unwrap(), burst);
        assert_eq!(state.decode(&datagrams[1].0, peer).unwrap(), b"payload");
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
