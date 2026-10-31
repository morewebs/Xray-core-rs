//! Native proxy packet sessions; shared leases retain route/source/target affinity.
use std::{
    io,
    net::SocketAddr,
    sync::{Arc, OnceLock, Weak},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result, ensure};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UdpSocket,
    sync::{mpsc, watch},
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;

use super::{Dispatcher, accounting::CountedStream, mux_runtime::XudpLease};
use crate::{
    address::{Address, Destination},
    config::Outbound,
    features::stats::TrafficCounters,
    mux::{Network, Target},
    protocol,
    transport::{BoxStream, OutboundTransport},
};

const QUEUE: usize = 64;

/// Read the runtime's compiled transports through a weak link, as mux pools do.
pub(super) struct NativeUdpPool {
    route: usize,
    dispatcher: OnceLock<Weak<Dispatcher>>,
    spec: OnceLock<Arc<super::outbound_registry::OutboundDialSpec>>,
    cancel: CancellationToken,
}

impl std::fmt::Debug for NativeUdpPool {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeUdpPool")
            .field("route", &self.route)
            .finish_non_exhaustive()
    }
}

impl NativeUdpPool {
    pub(super) fn new(route: usize, cancel: CancellationToken) -> Arc<Self> {
        Arc::new(Self {
            route,
            dispatcher: OnceLock::new(),
            spec: OnceLock::new(),
            cancel,
        })
    }

    pub(super) fn attach(
        &self,
        dispatcher: &Arc<Dispatcher>,
        spec: Arc<super::outbound_registry::OutboundDialSpec>,
    ) {
        let _ = self.spec.set(spec);
        let _ = self.dispatcher.set(Arc::downgrade(dispatcher));
    }

    pub(super) async fn open_context(
        &self,
        target: &Destination,
        source: &super::udp::DispatchContext,
        inbound_protocol: &str,
    ) -> Result<Arc<XudpLease>> {
        let dispatcher = self
            .dispatcher
            .get()
            .and_then(Weak::upgrade)
            .context("native UDP runtime stopped")?;
        let operation = async {
            let entry = self
                .spec
                .get()
                .context("native UDP identity missing")?
                .clone();
            let outbound = entry
                .protocol
                .as_ref()
                .context("native UDP selected a portal")?;
            let transport = &entry.transport;
            let counters = dispatcher
                .stats
                .as_ref()
                .map(|stats| {
                    stats.outbound_counters(&entry.tag, dispatcher.policy.for_system().stats)
                })
                .unwrap_or_default();
            let level = match outbound {
                Outbound::Trojan { account, .. } => account.level,
                Outbound::Shadowsocks { account, .. } => account.level,
                Outbound::Vless { account, .. } => account.level,
                Outbound::Vmess { account, .. } => account.level(),
                _ => 0,
            };
            let idle = dispatcher.policy.for_level(level).timeouts.connection_idle;
            ensure!(!idle.is_zero(), "native UDP inactivity timeout");
            let session = match outbound {
                Outbound::Hysteria { .. } => {
                    let outbound = entry
                        .hysteria
                        .as_ref()
                        .context("native Hysteria manager missing")?
                        .clone();
                    outbound.prepare_udp().await?;
                    DatagramSession::Hysteria { outbound, counters }
                }
                Outbound::Shadowsocks { server, account } => {
                    let socket = connect_udp(server, transport).await?;
                    DatagramSession::Socket {
                        codec: PacketCodec::Legacy(account.clone()),
                        socket,
                        control: None,
                        counters,
                    }
                }
                Outbound::Shadowsocks2022 { server, account } => {
                    let socket = connect_udp(server, transport).await?;
                    let client = protocol::shadowsocks2022::udp::Client::new(
                        account,
                        socket.peer_addr()?,
                        &mut rand::rngs::OsRng,
                    )?;
                    DatagramSession::Socket {
                        codec: PacketCodec::Modern(Box::new(client)),
                        socket,
                        control: None,
                        counters,
                    }
                }
                Outbound::Socks { server, account } => {
                    let mut stream = proxy_stream(server, transport, counters.clone()).await?;
                    // Go's request includes the real target, not an unspecified placeholder.
                    let mut relay = protocol::outbound::socks5_udp_associate(
                        &mut stream,
                        target,
                        account.as_ref(),
                    )
                    .await?;
                    if matches!(relay.address, Address::Ip(ip) if ip.is_unspecified()) {
                        relay.address = server.address.clone();
                    }
                    ensure!(relay.port != 0, "SOCKS UDP relay returned port zero");
                    DatagramSession::Socket {
                        codec: PacketCodec::Socks,
                        socket: connect_udp(&relay, transport).await?,
                        control: Some(stream),
                        counters,
                    }
                }
                Outbound::Trojan { server, account } => {
                    let mut stream = proxy_stream(server, transport, counters).await?;
                    protocol::trojan::write_udp_request(&mut stream, account, target).await?;
                    DatagramSession::Trojan(stream)
                }
                Outbound::Vless {
                    server,
                    account,
                    encryption,
                } => {
                    let stream = proxy_stream(server, transport, counters).await?;
                    let mut stream: BoxStream = match encryption {
                        Some(client) => {
                            Box::new(protocol::vless_encryption::connect(stream, client).await?)
                        }
                        None => stream,
                    };
                    let vision = protocol::vless_vision::is_vision_flow(&account.flow);
                    let implicit = vision
                        || (dispatcher.xudp_identity.cone && !matches!(target.port, 53 | 443));
                    if implicit {
                        ensure!(
                            target.port != 443 || account.flow == protocol::vless::XRV_UDP443_FLOW,
                            "VLESS Vision rejects UDP/443"
                        );
                        protocol::vless::write_mux_request(&mut stream, account).await?;
                        let mut stream: BoxStream =
                            Box::new(protocol::vless::VlessStream::new(stream));
                        if vision {
                            stream = Box::new(protocol::vless_vision::VisionStream::client(
                                stream, account.id,
                            ));
                        }
                        DatagramSession::Implicit {
                            stream,
                            encoder: crate::mux::xudp::PacketEncoder::new(
                                Target::from_destination(Network::Udp, target),
                                dispatcher
                                    .xudp_identity
                                    .global_id(source.source, inbound_protocol),
                            )?,
                        }
                    } else {
                        protocol::vless::write_udp_request(&mut stream, account, target).await?;
                        let stream = Box::new(protocol::vless::VlessStream::new(stream));
                        DatagramSession::Fixed(protocol::packet_stream::PacketStream::vless(stream))
                    }
                }
                Outbound::Vmess {
                    server,
                    account,
                    security,
                } => {
                    let stream = proxy_stream(server, transport, counters).await?;
                    if dispatcher.xudp_identity.cone && !matches!(target.port, 53 | 443) {
                        let stream =
                            protocol::vmess::stream::connect_mux(stream, account, *security)
                                .await?;
                        DatagramSession::Implicit {
                            stream,
                            encoder: crate::mux::xudp::PacketEncoder::new(
                                Target::from_destination(Network::Udp, target),
                                dispatcher
                                    .xudp_identity
                                    .global_id(source.source, inbound_protocol),
                            )?,
                        }
                    } else {
                        let stream = protocol::vmess::stream::connect_datagram(
                            stream, account, target, *security,
                        )
                        .await?;
                        DatagramSession::Fixed(protocol::packet_stream::PacketStream::Vmess(
                            Box::new(stream),
                        ))
                    }
                }
                _ => anyhow::bail!("selected outbound has no native UDP adapter"),
            };
            let (packets, inbox) = mpsc::channel(QUEUE);
            let (replies, receiver) = mpsc::channel(QUEUE);
            let stop = self.cancel.child_token();
            let worker_stop = stop.clone();
            let destination = target.clone();
            tokio::spawn(async move {
                let _admitted_spec = entry;
                let result = session
                    .run(destination, inbox, replies, idle, &worker_stop)
                    .await;
                worker_stop.cancel();
                if let Err(error) = result {
                    tracing::debug!(%error, "native UDP session ended");
                }
            });
            Ok(XudpLease::native(
                self.route, target, packets, receiver, stop,
            ))
        };
        tokio::select! {
            biased;
            _ = self.cancel.cancelled() => Err(anyhow::anyhow!("native UDP runtime stopped")),
            result = timeout(super::DIAL_TIMEOUT, operation) => result.context("native UDP handshake timed out")?,
        }
    }
}

async fn proxy_stream(
    server: &Destination,
    transport: &OutboundTransport,
    counters: TrafficCounters,
) -> Result<BoxStream> {
    let (mut stream, _) = transport.connect(server).await?;
    if let Some(codec) = &transport.tcp_header {
        stream = crate::transport::headers::dial_side(codec.clone(), stream).await?;
    }
    Ok(CountedStream::wrap(stream, counters, false))
}

/// Dial the proxy server's UDP endpoint with the outbound transport's
/// `finalmask.udp` chain installed (Go's `internet.Dial` → udp dialer →
/// `FinalMask.DialUDP`).
async fn connect_udp(
    server: &Destination,
    transport: &OutboundTransport,
) -> Result<crate::transport::finalmask::chain::MaskedUdpSocket> {
    let endpoint = match &server.address {
        Address::Ip(ip) => SocketAddr::new(*ip, server.port),
        Address::Domain(host) => tokio::net::lookup_host((host.as_str(), server.port))
            .await?
            .next()
            .context("UDP proxy hostname returned no addresses")?,
    };
    let bind = if endpoint.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).await?;
    socket.connect(endpoint).await?;
    if let Some(options) = &transport.sockopt {
        options.apply_outbound(
            crate::transport::sockopt::SocketNet::udp_for(endpoint.is_ipv6()),
            &socket2::SockRef::from(&socket),
        )?;
    }
    let masks = transport
        .finalmask
        .as_deref()
        .filter(|chain| chain.has_udp())
        .map_or(&[][..], |chain| chain.udp_masks());
    crate::transport::finalmask::chain::MaskedUdpSocket::wrap_client(socket, masks, true)
        .map_err(anyhow::Error::from)
}

enum PacketCodec {
    Legacy(protocol::shadowsocks_session::Account),
    Modern(Box<protocol::shadowsocks2022::udp::Client>),
    Socks,
}

fn unix_time() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|value| value.as_secs())
        .map_err(io::Error::other)
}

impl PacketCodec {
    fn encode(&mut self, target: &Destination, payload: &[u8]) -> Result<Vec<u8>> {
        Ok(match self {
            Self::Legacy(codec) => codec.encode_udp(target, payload)?,
            Self::Modern(codec) => {
                codec
                    .encode_request(target, payload, unix_time()?, &mut rand::rngs::OsRng)?
                    .wire
            }
            Self::Socks => protocol::udp::encode_socks5_packet(target, payload)?,
        })
    }
    fn decode(&mut self, endpoint: SocketAddr, wire: &[u8]) -> Result<protocol::udp::Datagram> {
        Ok(match self {
            Self::Legacy(codec) => codec.decode_udp(wire)?,
            Self::Modern(codec) => codec.accept_from(endpoint, wire, unix_time()?)?,
            Self::Socks => protocol::udp::decode_socks5_packet(wire)?,
        })
    }
}

enum DatagramSession {
    Implicit {
        stream: BoxStream,
        encoder: crate::mux::xudp::PacketEncoder,
    },
    Hysteria {
        outbound: Arc<protocol::hysteria_runtime::HysteriaOutbound>,
        counters: TrafficCounters,
    },
    Socket {
        codec: PacketCodec,
        socket: crate::transport::finalmask::chain::MaskedUdpSocket,
        control: Option<BoxStream>,
        counters: TrafficCounters,
    },
    Trojan(BoxStream),
    Fixed(protocol::packet_stream::PacketStream),
}

impl DatagramSession {
    async fn run(
        self,
        target: Destination,
        mut inbox: mpsc::Receiver<super::mux_runtime::NativePacket>,
        replies: mpsc::Sender<(Target, Vec<u8>)>,
        idle: Duration,
        stop: &CancellationToken,
    ) -> Result<()> {
        let (activity, mut changes) = watch::channel(Instant::now());
        let expiry = async {
            loop {
                let deadline = *changes.borrow_and_update() + idle;
                tokio::select! {
                    _ = tokio::time::sleep_until(deadline) => return,
                    result = changes.changed() => if result.is_err() { return; },
                }
            }
        };
        let relay = async {
            match self {
                Self::Implicit {
                    stream,
                    mut encoder,
                } => {
                    let (mut reader, mut writer) = tokio::io::split(stream);
                    let read = async {
                        while let Some(frame) =
                            crate::mux::read_frame(&mut reader, crate::mux::MetadataMode::Ordinary)
                                .await?
                        {
                            match crate::mux::xudp::decode_reply(frame)? {
                                crate::mux::xudp::Reply::Ignore => continue,
                                crate::mux::xudp::Reply::End => break,
                                crate::mux::xudp::Reply::Packet(packet) => {
                                    activity.send_replace(Instant::now());
                                    let endpoint = packet.target.unwrap_or_else(|| {
                                        Target::from_destination(Network::Udp, &target)
                                    });
                                    if replies.send((endpoint, packet.payload)).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                        Ok::<_, anyhow::Error>(())
                    };
                    let write = async {
                        while let Some((packet_target, payload)) = inbox.recv().await {
                            let wire = match encoder.encode(&payload, Some(packet_target)) {
                                Ok(wire) => wire,
                                Err(_) => continue,
                            };
                            writer.write_all(&wire).await?;
                            writer.flush().await?;
                            activity.send_replace(Instant::now());
                        }
                        Ok::<_, anyhow::Error>(())
                    };
                    tokio::select! { result = read => result, result = write => result }
                }
                Self::Hysteria { outbound, counters } => {
                    let (packets_tx, packets_rx) = mpsc::channel(QUEUE);
                    let (responses_tx, mut responses_rx) = mpsc::channel(QUEUE);
                    let process =
                        outbound.process_udp_counted(&target, packets_rx, responses_tx, counters);
                    let send = async {
                        while let Some((_, packet)) = inbox.recv().await {
                            if packets_tx.send(packet).await.is_err() {
                                break;
                            }
                            activity.send_replace(Instant::now());
                        }
                        Ok::<_, anyhow::Error>(())
                    };
                    let receive = async {
                        while let Some(packet) = responses_rx.recv().await {
                            activity.send_replace(Instant::now());
                            if replies
                                .send((Target::from_destination(Network::Udp, &target), packet))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ok::<_, anyhow::Error>(())
                    };
                    tokio::select! {
                        result = process => result,
                        result = send => result,
                        result = receive => result,
                    }
                }
                Self::Socket {
                    mut codec,
                    mut socket,
                    mut control,
                    counters,
                } => {
                    let endpoint = socket.peer_addr()?;
                    let mut buffer = vec![0; 65_535];
                    loop {
                        tokio::select! {
                            packet = inbox.recv() => {
                                let Some((packet_target, packet)) = packet else { return Ok(()) };
                                let Ok(wire) = codec.encode(&packet_target.destination(), &packet) else { continue };
                                let count = socket.send(&wire).await?;
                                counters.add_uplink(count);
                                activity.send_replace(Instant::now());
                            }
                            received = socket.recv(&mut buffer) => {
                                let count = received?;
                                counters.add_downlink(count);
                                // Invalid ciphertext and replay packets never refresh activity.
                                let Ok(reply) = codec.decode(endpoint, &buffer[..count]) else { continue };
                                activity.send_replace(Instant::now());
                                if replies.send((Target::from_destination(Network::Udp, &reply.destination), reply.payload)).await.is_err() { return Ok(()) }
                            }
                            result = async {
                                match &mut control {
                                    Some(stream) => stream.read_u8().await,
                                    None => std::future::pending().await,
                                }
                            } => {
                                // The TCP association owns SOCKS relay lifetime. Any data or EOF
                                // after its handshake is terminal, without disturbing other peers.
                                let _ = result;
                                return Ok(());
                            }
                        }
                    }
                }
                Self::Trojan(stream) => {
                    let (mut reader, mut writer) = tokio::io::split(stream);
                    let read = async {
                        while let Some(reply) =
                            protocol::udp::read_trojan_frame(&mut reader).await?
                        {
                            activity.send_replace(Instant::now());
                            if replies
                                .send((
                                    Target::from_destination(Network::Udp, &reply.destination),
                                    reply.payload,
                                ))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Ok::<_, anyhow::Error>(())
                    };
                    let write = async {
                        while let Some((packet_target, payload)) = inbox.recv().await {
                            protocol::udp::write_trojan_frame(
                                &mut writer,
                                &packet_target.destination(),
                                &payload,
                            )
                            .await?;
                            activity.send_replace(Instant::now());
                        }
                        Ok::<_, anyhow::Error>(())
                    };
                    // These owning futures survive competing traffic. A partial frame is only
                    // cancelled when the entire connection ends, never reused afterwards.
                    tokio::select! { result = read => result, result = write => result }
                }
                Self::Fixed(mut packets) => loop {
                    tokio::select! {
                        packet = inbox.recv() => {
                            let Some((_, packet)) = packet else { return Ok(()) };
                            packets.send(&packet).await?;
                            activity.send_replace(Instant::now());
                        }
                        packet = packets.recv() => {
                            let Some(packet) = packet? else { return Ok(()) };
                            activity.send_replace(Instant::now());
                            if replies.send((Target::from_destination(Network::Udp, &target), packet)).await.is_err() { return Ok(()) }
                        }
                    }
                },
            }
        };
        tokio::select! {
            biased;
            _ = stop.cancelled() => Ok(()),
            _ = expiry => Ok(()),
            result = relay => result,
        }
    }
}
