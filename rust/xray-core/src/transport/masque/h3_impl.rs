//! MASQUE over HTTP/3 (QUIC).
//!
//! Go's `transport/internet/masque/dialer.go` takes this branch whenever the
//! TLS ALPN list is not h2-only (`usesHTTP2`: `h2` present and `h3` absent),
//! forces `h3` as the only ALPN, dials QUIC with datagrams enabled, applies the
//! congestion policy, and then runs CONNECT-IP over
//! `http3.Transport{EnableDatagrams: true}` (`connectip.NewClientConn`).
//!
//! This port keeps the per-target CONNECT model its HTTP/2 branch uses: the
//! target travels in the configured path template and the tunnel carries that
//! target's payload. IP datagrams travel as HTTP/3 datagrams - RFC 9297 frames
//! whose payload starts with the quarter-stream-id varint, exactly what
//! quic-go's `http3.RequestStream.SendDatagram` frames internally. The
//! published `h3` crate has no datagram API, so the framing is done here over
//! the `quinn::Connection` this module dials/accepts itself; the vendored patch
//! only adds the `connect-ip` protocol value.

use std::{
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::{Buf, Bytes};
use http::{Method, Request, Response, StatusCode, Uri, Version};
use quinn::{Connection, Endpoint};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::timeout,
};

use super::{
    CAPSULE_PROTOCOL_HEADER, CAPSULE_PROTOCOL_VALUE, DEFAULT_USER_AGENT, Driver, HANDSHAKE_TIMEOUT,
    MAX_PACKET_SIZE, MasqueRequest, Network, RequestHandle, Settings, TlsSettings, WRITE_CHUNK,
    invalid, unsupported,
};
use crate::transport::Joined;
use crate::transport::finalmask::QuicParams;

/// `quicConfig.EnableDatagrams` needs a nonzero QUIC DATAGRAM buffer on both
/// sides; Go leaves sizing to quic-go (`quicParams` has no DATAGRAM knob), so
/// a fixed megabyte bound is used here (larger than any MASQUE packet this
/// transport accepts).
const DATAGRAM_BUFFER: usize = 1 << 20;
/// `quicConfig.InitialPacketSize` from dialer.go.
const INITIAL_PACKET_SIZE: u16 = 1350;
/// Go hardcodes `MaxIncomingStreams: -1` (unlimited) for MASQUE; quinn needs
/// a concrete ceiling and a value near `u32::MAX` stalls the h3 handshake,
/// so this port advertises a million concurrent bidirectional streams.
const STREAM_LIMIT: u64 = 1_048_576;
/// `quicConfig.MaxIdleTimeout` default from dialer.go when the parameter is 0.
const DEFAULT_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// `net.QuicgoH3KeepAlivePeriod` (common/net/net.go): the keepalive Go uses
/// when `quicParams.keepAlivePeriod` is 0.
const DEFAULT_KEEP_ALIVE: Duration = Duration::from_secs(10);
/// The ALPN value Go forces for the h3 branch (`http3.NextProtoH3`).
pub(super) const H3_ALPN: &[u8] = b"h3";

// The concrete h3 request-stream types this crate's `h3-quinn` bridge yields.
type ClientSend = h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type ClientRecv = h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;
type ServerSend = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type ServerRecv = h3::server::RequestStream<h3_quinn::RecvStream, Bytes>;

// ---------------------------------------------------------------------------
// RFC 9297 (HTTP/3 datagrams) variable-length integers
// ---------------------------------------------------------------------------

/// QUIC varint encoding (RFC 9000 section 16), used for the datagram's
/// quarter-stream-id prefix.
pub(super) fn write_varint(value: u64, out: &mut Vec<u8>) {
    match value {
        0..=63 => out.push(value as u8),
        64..=16_383 => out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes()),
        16_384..=1_073_741_823 => {
            out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
        }
        _ => out.extend_from_slice(&(value | 0xC000_0000_0000_0000).to_be_bytes()),
    }
}

/// Returns `(value, bytes_consumed)` for one QUIC varint prefix.
pub(super) fn read_varint(input: &[u8]) -> Option<(u64, usize)> {
    let first = *input.first()?;
    let length = 1 << (first >> 6);
    if input.len() < length {
        return None;
    }
    let mut value = u64::from(first & 0x3f);
    for byte in &input[1..length] {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, length))
}

// ---------------------------------------------------------------------------
// Shared QUIC configuration (Go's `quicConfig` built from `quicParams`)
// ---------------------------------------------------------------------------

/// The congestion controller Go installs for a MASQUE connection: `dialer.go`'s
/// `switch quicParams.Congestion` (after `tr.Dial`, before the h3 transport).
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CongestionChoice {
    /// `"reno"`: nothing installed; quinn's default controller is (new) Reno.
    Reno,
    /// `""`, `"bbr"` and Go's surprising `"brutal"` alias all install BBR.
    Bbr { profile: String },
    /// `"force-brutal"`: Brutal at the configured uplink rate.
    Brutal {
        up_bps: u64,
        disable_loss_compensation: bool,
    },
}

/// The resolved QUIC settings actually handed to quinn. Kept on the live
/// client/listener so tests can prove the parameters reach the connection.
#[derive(Clone, Debug)]
pub struct AppliedQuic {
    pub congestion: CongestionChoice,
    pub stream_receive_window: u64,
    pub connection_receive_window: u64,
    pub idle_timeout: Duration,
    pub keep_alive: Duration,
    pub initial_packet_size: u16,
    pub disable_path_mtu_discovery: bool,
    pub datagram_buffer: usize,
}

/// Go's congestion switch, verbatim: `"reno"` keeps the default; `""`, `"bbr"`
/// and `"brutal"` install BBR with `bbrProfile`; `"force-brutal"` installs
/// Brutal; anything else is `unknown congestion control: <name>`.
pub(super) fn resolve_congestion(quic: &QuicParams) -> io::Result<CongestionChoice> {
    match quic.congestion.as_str() {
        "" | "bbr" | "brutal" => Ok(CongestionChoice::Bbr {
            profile: quic.bbr_profile.clone(),
        }),
        "reno" => Ok(CongestionChoice::Reno),
        "force-brutal" => {
            if quic.brutal_up_bps == 0 {
                return Err(invalid("quicParams force-brutal requires up"));
            }
            Ok(CongestionChoice::Brutal {
                up_bps: quic.brutal_up_bps,
                disable_loss_compensation: quic.brutal_disable_loss_compensation,
            })
        }
        other => Err(unsupported(format!("unknown congestion control: {other}"))),
    }
}

/// Go `dialer.go`'s `quicConfig` built from one compiled `quicParams`: the two
/// receive windows, idle timeout (30 s when 0), keepalive (10 s when 0),
/// `InitialPacketSize 1350`, datagrams enabled, and `MaxIncomingStreams -1`
/// (Go hardcodes -1 for this transport and never reads the parameter).
pub(super) fn quic_transport(
    quic: &QuicParams,
) -> io::Result<(quinn::TransportConfig, AppliedQuic)> {
    let congestion = resolve_congestion(quic)?;
    let idle_timeout = if quic.max_idle_timeout.is_zero() {
        DEFAULT_MAX_IDLE_TIMEOUT
    } else {
        quic.max_idle_timeout
    };
    let keep_alive = quic.keep_alive_period.unwrap_or(DEFAULT_KEEP_ALIVE);
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(DATAGRAM_BUFFER));
    transport.datagram_send_buffer_size(DATAGRAM_BUFFER);
    transport.max_idle_timeout(Some(
        idle_timeout
            .try_into()
            .map_err(|error| invalid(format!("MASQUE QUIC idle timeout: {error}")))?,
    ));
    transport.keep_alive_interval(Some(keep_alive));
    transport.stream_receive_window(
        quinn::VarInt::from_u64(quic.stream_receive_window.min(u64::from(u32::MAX)))
            .map_err(|error| invalid(format!("MASQUE stream receive window: {error}")))?,
    );
    transport.receive_window(
        quinn::VarInt::from_u64(quic.connection_receive_window.min(u64::from(u32::MAX)))
            .map_err(|error| invalid(format!("MASQUE connection receive window: {error}")))?,
    );
    transport.initial_mtu(INITIAL_PACKET_SIZE);
    transport.max_concurrent_bidi_streams(
        quinn::VarInt::from_u64(STREAM_LIMIT)
            .map_err(|error| invalid(format!("MASQUE stream limit: {error}")))?,
    );
    if quic.disable_path_mtu_discovery {
        transport.mtu_discovery_config(None);
    }
    Ok((
        transport,
        AppliedQuic {
            congestion,
            stream_receive_window: quic.stream_receive_window,
            connection_receive_window: quic.connection_receive_window,
            idle_timeout,
            keep_alive,
            initial_packet_size: INITIAL_PACKET_SIZE,
            disable_path_mtu_discovery: quic.disable_path_mtu_discovery,
            datagram_buffer: DATAGRAM_BUFFER,
        },
    ))
}

/// Install on an established connection the controller Go would install right
/// after `tr.Dial` (`congestion.UseBBR` / `UseBrutal`). The controllers are the
/// same hysteria BBR/Brutal factory types the hysteria transport installs.
pub(super) fn install_congestion(
    connection: &Connection,
    choice: &CongestionChoice,
) -> io::Result<()> {
    use crate::transport::hysteria_congestion::quinn_bridge::{BbrFactory, BrutalFactory};
    match choice {
        CongestionChoice::Reno => Ok(()),
        CongestionChoice::Bbr { profile } => {
            connection
                .set_congestion_controller_factory(BbrFactory::new(profile).map_err(invalid)?);
            Ok(())
        }
        CongestionChoice::Brutal {
            up_bps,
            disable_loss_compensation,
        } => {
            connection.set_congestion_controller_factory(
                BrutalFactory::new(*up_bps, *disable_loss_compensation).map_err(invalid)?,
            );
            Ok(())
        }
    }
}

fn bind_for(address: SocketAddr) -> SocketAddr {
    if address.is_ipv4() {
        "0.0.0.0:0".parse().expect("fixed IPv4 bind address")
    } else {
        "[::]:0".parse().expect("fixed IPv6 bind address")
    }
}

// ---------------------------------------------------------------------------
// Request-stream <-> byte-stream bridges
// ---------------------------------------------------------------------------

/// Bridge one client request stream to the byte-stream interface the transport
/// uses. The stream's own `split()` gives independent send/recv halves, so the
/// two duplex pumps never share a mutable stream.
///
/// Each pump drops its duplex endpoint before returning: `tokio::join!` keeps a
/// completed future (and everything it captured) alive until both pumps finish,
/// so the reader would otherwise never see EOF and a peer FIN would stall
/// `copy_bidirectional` until the QUIC connection closed.
fn bridge_client_stream(
    stream: h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> super::BoxStream {
    let (mut send, mut recv) = stream.split();
    let (out_client, mut out_server) = tokio::io::duplex(64 * 1024);
    let (in_client, mut in_server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let to_peer = async move {
            let mut buffer = vec![0u8; WRITE_CHUNK];
            loop {
                let count = match out_server.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(count) => count,
                };
                if send
                    .send_data(Bytes::copy_from_slice(&buffer[..count]))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let _ = send.finish().await;
            drop(out_server);
        };
        let from_peer = async move {
            while let Ok(Some(chunk)) = recv.recv_data().await {
                if in_server.write_all(chunk.chunk()).await.is_err() {
                    break;
                }
            }
            drop(in_server);
        };
        tokio::join!(to_peer, from_peer);
    });
    Box::new(Joined {
        reader: in_client,
        writer: out_client,
    })
}

/// The server twin of [`bridge_client_stream`].
fn bridge_server_stream(
    stream: h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
) -> super::BoxStream {
    let (mut send, mut recv) = stream.split();
    let (out_client, mut out_server) = tokio::io::duplex(64 * 1024);
    let (in_client, mut in_server) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let to_peer = async move {
            let mut buffer = vec![0u8; WRITE_CHUNK];
            loop {
                let count = match out_server.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(count) => count,
                };
                if send
                    .send_data(Bytes::copy_from_slice(&buffer[..count]))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let _ = send.finish().await;
            drop(out_server);
        };
        let from_peer = async move {
            while let Ok(Some(chunk)) = recv.recv_data().await {
                if in_server.write_all(chunk.chunk()).await.is_err() {
                    break;
                }
            }
            drop(in_server);
        };
        tokio::join!(to_peer, from_peer);
    });
    Box::new(Joined {
        reader: in_client,
        writer: out_client,
    })
}

// ---------------------------------------------------------------------------
// Datagram tunnel over one request stream
// ---------------------------------------------------------------------------

/// A UDP tunnel over one HTTP/3 request: RFC 9297 datagrams on the QUIC
/// connection, filtered by quarter-stream-id.
pub(crate) struct H3Tunnel {
    connection: Connection,
    quarter_id: u64,
    close: Option<oneshot::Sender<()>>,
    finish: Option<JoinHandle<()>>,
}

impl H3Tunnel {
    fn new(
        connection: Connection,
        quarter_id: u64,
        close: oneshot::Sender<()>,
        finish: JoinHandle<()>,
    ) -> Self {
        Self {
            connection,
            quarter_id,
            close: Some(close),
            finish: Some(finish),
        }
    }

    pub(super) async fn send_datagram(&mut self, payload: &[u8]) -> io::Result<()> {
        if payload.is_empty() || payload.len() > MAX_PACKET_SIZE {
            return Err(invalid(format!(
                "packet too big for the tunnel: {} bytes",
                payload.len()
            )));
        }
        let mut frame = Vec::with_capacity(payload.len() + 8);
        write_varint(self.quarter_id, &mut frame);
        frame.extend_from_slice(payload);
        self.connection
            .send_datagram(Bytes::from(frame))
            .map_err(|error| invalid(format!("connect-ip: datagram send failed: {error}")))
    }

    pub(super) async fn recv_datagram(&mut self, buf: &mut Vec<u8>) -> io::Result<usize> {
        loop {
            let datagram =
                self.connection.read_datagram().await.map_err(|error| {
                    invalid(format!("connect-ip: datagram read failed: {error}"))
                })?;
            let Some((quarter_id, length)) = read_varint(&datagram) else {
                continue;
            };
            if quarter_id != self.quarter_id || datagram.len() == length {
                // Another stream's datagram (or an empty payload): drop it.
                continue;
            }
            let payload = &datagram[length..];
            buf.clear();
            buf.extend_from_slice(payload);
            return Ok(payload.len());
        }
    }

    pub(super) async fn close(&mut self) -> io::Result<()> {
        if let Some(close) = self.close.take() {
            let _ = close.send(());
        }
        if let Some(finish) = self.finish.take() {
            let _ = finish.await;
        }
        Ok(())
    }
}

/// Keeps one request stream's halves alive for the tunnel lifetime and finishes
/// the send half on close, mirroring Go's `Conn.Close`.
fn spawn_finisher<F>(close_rx: oneshot::Receiver<()>, finish: F) -> JoinHandle<()>
where
    F: std::future::Future<Output = ()> + Send + 'static,
{
    tokio::spawn(async move {
        let _ = close_rx.await;
        finish.await;
    })
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

/// One HTTP/3 MASQUE connection.
pub(super) struct H3Client {
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    connection: Connection,
    _endpoint: Endpoint,
    _driver: Arc<Driver>,
    /// The resolved `quicParams` this connection was dialed with.
    applied: AppliedQuic,
    /// Client-initiated bidirectional stream ids are allocated four apart and
    /// h3 opens only unidirectional control streams, so the n-th request's
    /// stream id is `4 * n` and its quarter-stream-id is the request ordinal.
    requests: AtomicU64,
}

impl H3Client {
    /// The resolved QUIC settings this connection is running with.
    pub fn applied_quic(&self) -> &AppliedQuic {
        &self.applied
    }
}

/// Dials the QUIC + HTTP/3 side of a MASQUE server. Returns the client and the
/// CONNECT authority (the same value the HTTP/2 dialer computes).
pub(super) async fn dial(
    address: SocketAddr,
    host: &str,
    settings: &Settings,
    tls: &TlsSettings,
    quic: &QuicParams,
) -> io::Result<(H3Client, String)> {
    let (transport, applied) = quic_transport(quic)?;
    let mut client_tls = tls
        .build_client_config()
        .map_err(|error| unsupported(error.to_string()))?
        .as_ref()
        .clone();
    // Go: `gotlsConfig.NextProtos = []string{http3.NextProtoH3}`.
    client_tls.alpn_protocols = vec![H3_ALPN.to_vec()];
    client_tls.enable_early_data = false;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(client_tls)
        .map_err(|error| invalid(format!("MASQUE QUIC client config: {error}")))?;
    let mut config = quinn::ClientConfig::new(Arc::new(crypto));
    config.transport_config(Arc::new(transport));
    let mut endpoint = Endpoint::client(bind_for(address))?;
    endpoint.set_default_client_config(config);
    let server_name = if tls.server_name.is_empty() {
        host.to_owned()
    } else {
        tls.server_name.clone()
    };
    let connection = timeout(
        HANDSHAKE_TIMEOUT,
        endpoint
            .connect(address, &server_name)
            .map_err(|error| invalid(format!("MASQUE QUIC dial: {error}")))?,
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MASQUE QUIC handshake timed out"))?
    .map_err(|error| invalid(format!("MASQUE QUIC handshake failed: {error}")))?;
    // Go installs the controller right after `tr.Dial`, before the h3 layer.
    install_congestion(&connection, &applied.congestion)?;
    let mut builder = h3::client::builder();
    builder
        .max_field_section_size(32 * 1024)
        .enable_extended_connect(true)
        .enable_datagram(true);
    let (mut driver, sender) = timeout(
        HANDSHAKE_TIMEOUT,
        builder.build(h3_quinn::Connection::new(connection.clone())),
    )
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "MASQUE HTTP/3 setup timed out"))?
    .map_err(|error| unsupported(format!("MASQUE HTTP/3 setup: {error}")))?;
    let driver = Arc::new(Driver(tokio::spawn(async move {
        let _ = driver.wait_idle().await;
    })));
    let authority = settings.authority(&server_name, address.port());
    Ok((
        H3Client {
            sender,
            connection,
            _endpoint: endpoint,
            _driver: driver,
            applied,
            requests: AtomicU64::new(0),
        },
        authority,
    ))
}

impl H3Client {
    /// Opens one extended-CONNECT (CONNECT-IP) request and validates the
    /// response, returning the stream and its quarter-stream-id.
    async fn open(
        &self,
        settings: &Settings,
        authority: &str,
        target: &super::Target,
    ) -> io::Result<(
        h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
        u64,
    )> {
        let path = settings
            .request_path(target)
            .map_err(|error| unsupported(error.to_string()))?;
        let uri = Uri::builder()
            .scheme("https")
            .authority(authority)
            .path_and_query(path)
            .build()
            .map_err(|error| invalid(error.to_string()))?;
        let mut request = Request::builder()
            .method(Method::CONNECT)
            .version(Version::HTTP_3)
            .uri(uri)
            .body(())
            .map_err(|error| invalid(error.to_string()))?;
        request
            .extensions_mut()
            .insert(h3::ext::Protocol::CONNECT_IP);
        let headers = request.headers_mut();
        headers.insert(
            http::HeaderName::from_static(CAPSULE_PROTOCOL_HEADER),
            http::HeaderValue::from_static(CAPSULE_PROTOCOL_VALUE),
        );
        let mut request_headers = settings.request_headers();
        if !settings.has_user_agent() {
            request_headers.insert("User-Agent".to_owned(), DEFAULT_USER_AGENT.to_owned());
        }
        for (name, value) in &request_headers {
            headers.insert(
                http::HeaderName::from_bytes(name.as_bytes())
                    .map_err(|error| invalid(error.to_string()))?,
                http::HeaderValue::from_str(value).map_err(|error| invalid(error.to_string()))?,
            );
        }
        let quarter_id = self.requests.fetch_add(1, Ordering::Relaxed);
        let mut sender = self.sender.clone();
        let mut stream = timeout(HANDSHAKE_TIMEOUT, sender.send_request(request))
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "MASQUE CONNECT request timed out")
            })?
            .map_err(|error| invalid(format!("connect-ip: failed to send request: {error}")))?;
        let response = timeout(HANDSHAKE_TIMEOUT, stream.recv_response())
            .await
            .map_err(|_| {
                io::Error::new(io::ErrorKind::TimedOut, "MASQUE CONNECT response timed out")
            })?
            .map_err(|error| invalid(format!("connect-ip: failed to read response: {error}")))?;
        let status = response.status();
        if !status.is_success() {
            // Go: "connect-ip: server responded with %d".
            return Err(invalid(format!(
                "connect-ip: server responded with {}",
                status.as_u16()
            )));
        }
        Ok((stream, quarter_id))
    }

    pub(super) async fn connect_stream(
        &self,
        settings: &Settings,
        authority: &str,
        target: &super::Target,
    ) -> io::Result<super::BoxStream> {
        let (stream, _) = self.open(settings, authority, target).await?;
        Ok(bridge_client_stream(stream))
    }

    pub(super) async fn connect_datagram(
        &self,
        settings: &Settings,
        authority: &str,
        target: &super::Target,
    ) -> io::Result<H3Tunnel> {
        let (stream, quarter_id) = self.open(settings, authority, target).await?;
        let (send, recv) = stream.split();
        let (close_tx, close_rx) = oneshot::channel::<()>();
        let finish = spawn_finisher(close_rx, async move {
            let mut send = send;
            let recv = recv;
            let _ = ClientSend::finish(&mut send).await;
            drop(recv);
        });
        Ok(H3Tunnel::new(
            self.connection.clone(),
            quarter_id,
            close_tx,
            finish,
        ))
    }
}

// ---------------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------------

/// The HTTP/3 MASQUE listener: a QUIC endpoint whose h3 connections accept
/// extended CONNECT requests. The h3 twin of [`super::Hub`].
pub struct H3Hub {
    address: SocketAddr,
    incoming: mpsc::Receiver<io::Result<MasqueRequest>>,
    connections: Arc<AtomicU64>,
    /// The resolved `quicParams` this listener was bound with.
    applied: AppliedQuic,
    _driver: Arc<Driver>,
}

impl H3Hub {
    pub(super) async fn bind(
        address: SocketAddr,
        settings: &Settings,
        tls: &TlsSettings,
        quic: &QuicParams,
    ) -> io::Result<Self> {
        let (transport, applied) = quic_transport(quic)?;
        settings
            .validate()
            .map_err(|error| unsupported(error.to_string()))?;
        let mut server_tls = tls
            .build_server_config()
            .map_err(|error| unsupported(error.to_string()))?
            .as_ref()
            .clone();
        // The h3 listener always offers h3, like the client forces it.
        server_tls.alpn_protocols = vec![H3_ALPN.to_vec()];
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server_tls)
            .map_err(|error| invalid(format!("MASQUE QUIC server config: {error}")))?;
        let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        server.transport_config(Arc::new(transport));
        let endpoint = Endpoint::server(server, address)?;
        let bound = endpoint.local_addr()?;
        let (sender, incoming) = mpsc::channel(super::ACCEPT_QUEUE);
        let connections = Arc::new(AtomicU64::new(0));
        let congestion = applied.congestion.clone();
        let driver = Arc::new(Driver(tokio::spawn(serve_h3(
            endpoint,
            settings.clone(),
            sender,
            connections.clone(),
            congestion,
        ))));
        Ok(Self {
            address: bound,
            incoming,
            connections,
            applied,
            _driver: driver,
        })
    }

    /// The resolved QUIC settings this listener is running with. There is no Go
    /// oracle for a MASQUE server, so the listener applies the same transport
    /// tuning the dialer would: the two receive windows, idle timeout, 10 s
    /// keepalive, `InitialPacketSize 1350`, datagrams and the path-MTU option.
    /// The congestion mapping is applied per accepted connection exactly like
    /// the client side (Reno leaves quinn's default; `""|bbr|brutal` installs
    /// BBR; `force-brutal` installs Brutal).
    pub fn applied_quic(&self) -> &AppliedQuic {
        &self.applied
    }

    /// The bound loopback address clients dial.
    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    /// How many QUIC connections this listener accepted: one MASQUE client
    /// session is one QUIC connection, the wire-level count a test asserts on.
    pub fn connections_accepted(&self) -> u64 {
        self.connections.load(Ordering::Relaxed)
    }

    /// A live handle to the accepted-connection counter, for callers that hand
    /// the hub to a serving task and still want the diagnostic.
    pub fn connection_counter(&self) -> Arc<AtomicU64> {
        self.connections.clone()
    }

    /// Accepts one MASQUE request across all connections.
    pub async fn accept(&mut self) -> io::Result<MasqueRequest> {
        self.incoming
            .recv()
            .await
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "MASQUE h3 hub closed"))?
    }
}

async fn serve_h3(
    endpoint: Endpoint,
    settings: Settings,
    sender: mpsc::Sender<io::Result<MasqueRequest>>,
    connections: Arc<AtomicU64>,
    congestion: CongestionChoice,
) {
    loop {
        let connecting = tokio::select! {
            _ = sender.closed() => return,
            connecting = endpoint.accept() => connecting,
        };
        let Some(connecting) = connecting else {
            return;
        };
        let quic_connection = match connecting.await {
            Ok(connection) => connection,
            Err(error) => {
                tracing::debug!(%error, "MASQUE QUIC accept failed");
                continue;
            }
        };
        if let Err(error) = install_congestion(&quic_connection, &congestion) {
            tracing::debug!(%error, "MASQUE QUIC congestion controller install failed");
        }
        connections.fetch_add(1, Ordering::Relaxed);
        let settings = settings.clone();
        let sender = sender.clone();
        tokio::spawn(async move {
            serve_h3_connection(quic_connection, settings, sender).await;
        });
    }
}

async fn serve_h3_connection(
    quic_connection: Connection,
    settings: Settings,
    sender: mpsc::Sender<io::Result<MasqueRequest>>,
) {
    let mut builder = h3::server::builder();
    builder
        .max_field_section_size(32 * 1024)
        .enable_extended_connect(true)
        .enable_datagram(true);
    let mut connection = match builder
        .build(h3_quinn::Connection::new(quic_connection.clone()))
        .await
    {
        Ok(connection) => connection,
        Err(error) => {
            tracing::debug!(%error, "MASQUE HTTP/3 server setup failed");
            return;
        }
    };
    loop {
        let accepted = tokio::select! {
            _ = sender.closed() => break,
            accepted = connection.accept() => accepted,
        };
        let resolver = match accepted {
            Ok(Some(resolver)) => resolver,
            Ok(None) => break,
            Err(error) => {
                tracing::debug!(%error, "MASQUE HTTP/3 request accept failed");
                break;
            }
        };
        let (request, mut stream) = match resolver.resolve_request().await {
            Ok(pair) => pair,
            Err(error) => {
                tracing::debug!(%error, "MASQUE HTTP/3 request resolve failed");
                break;
            }
        };
        let (parts, _) = request.into_parts();
        let path = parts
            .uri
            .path_and_query()
            .map(|path| path.path().to_owned())
            .unwrap_or_else(|| "/".to_owned());
        let protocol = parts
            .extensions
            .get::<h3::ext::Protocol>()
            .map(|protocol| protocol.as_str().to_owned());
        let target = match super::validate_request(
            &parts.method,
            protocol.as_deref(),
            &parts.headers,
            &path,
            &settings,
        ) {
            Ok(target) => target,
            Err(status) => {
                let response = Response::builder()
                    .status(status)
                    .version(Version::HTTP_3)
                    .body(())
                    .expect("fixed MASQUE error response");
                let _ = stream.send_response(response).await;
                continue;
            }
        };
        let response = Response::builder()
            .status(StatusCode::OK)
            .version(Version::HTTP_3)
            .header(CAPSULE_PROTOCOL_HEADER, CAPSULE_PROTOCOL_VALUE)
            .body(())
            .expect("fixed MASQUE OK response");
        if stream.send_response(response).await.is_err() {
            continue;
        }
        // `index()` is the stream id shifted right by two: RFC 9297's
        // quarter-stream-id, computed identically on the client side.
        let quarter_id = stream.send_id().index();
        let handle = match target.network {
            Network::Tcp => RequestHandle::Stream(bridge_server_stream(stream)),
            Network::Udp => {
                let (send, recv) = stream.split();
                let (close_tx, close_rx) = oneshot::channel::<()>();
                let finish = spawn_finisher(close_rx, async move {
                    let mut send = send;
                    let recv = recv;
                    let _ = ServerSend::finish(&mut send).await;
                    drop(recv);
                });
                RequestHandle::Datagram(super::DatagramTunnel::from_h3(H3Tunnel::new(
                    quic_connection.clone(),
                    quarter_id,
                    close_tx,
                    finish,
                )))
            }
        };
        if sender
            .send(Ok(MasqueRequest { target, handle }))
            .await
            .is_err()
        {
            break;
        }
    }
}
