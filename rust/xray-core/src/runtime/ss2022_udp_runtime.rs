//! CONTRACT (fixed by the integrator): the Shadowsocks-2022 UDP listener,
//! one per `network: "tcp,udp"` 2022 inbound, bound on the same address:port
//! as the TCP listener.
//!
//! The service adapter selects the pinned single-key codec or the AES EIH
//! multi-user codec, preserving their distinct wire formats. Multi-user
//! credentials come from the same live validator as TCP and HandlerService;
//! successful API updates retain admitted session keys and replay windows.
//!
//! Inbound datagrams are authenticated per packet, dispatched through
//! `dispatcher.udp` (the `udp::UdpDispatcher`, exactly like the SOCKS packet
//! session in `runtime/udp.rs`), retained on its first selected link per
//! admitted user/session identity so distinct sessions never share replies,
//! and responses return through `Server::encode_reply` to the session's
//! latest authenticated peer. An invalid packet ends nothing: Go's per-source
//! read loop returns on the error and the next packet restarts it, so the
//! net behavior is drop-and-continue. A periodic sweep expires idle sessions
//! and peers; every buffer and in-flight set is bounded by `udp::Limits`.
//!
//! Dispatch retains the inbound tag, admitted user and actual source protocol.

use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use anyhow::{Context, Result};
use rand::rngs::OsRng;
use tokio::{
    net::UdpSocket,
    sync::mpsc,
    task::JoinSet,
    time::{MissedTickBehavior, interval, timeout},
};
use tokio_util::sync::CancellationToken;

use super::{Dispatcher, udp};
use crate::{
    address::Destination,
    protocol::shadowsocks2022::{self, Account, udp::SessionToken},
};

pub(super) struct Ss2022UdpListener {
    socket: Arc<UdpSocket>,
    /// The inbound transport's `finalmask.udp` chain (Go wraps the inbound
    /// worker's UDP hub with FinalMask.ListenPacket).
    masks: crate::transport::finalmask::chain::SharedUdpMasks,
    server: Service,
    user: Arc<str>,
}
enum Service {
    Single(Box<shadowsocks2022::udp::Server>),
    Multi(Box<shadowsocks2022::udp::MultiServer>),
    Relay(Box<shadowsocks2022::udp::RelayServer>),
}
impl Service {
    fn expire(&mut self, now: Instant) {
        match self {
            Self::Single(server) => server.expire(now),
            Self::Multi(server) => server.expire(now),
            Self::Relay(server) => server.expire(now),
        }
    }
    fn accept_from(
        &mut self,
        peer: SocketAddr,
        wire: &[u8],
        unix: u64,
        now: Instant,
        rng: &mut OsRng,
    ) -> io::Result<shadowsocks2022::udp::AcceptedDatagram> {
        match self {
            Self::Single(server) => server.accept_from(peer, wire, unix, now, rng),
            Self::Multi(server) => server.accept_from(peer, wire, unix, now, rng),
            Self::Relay(server) => server.accept_from(peer, wire, unix, now, rng),
        }
    }
    fn encode_reply(
        &mut self,
        token: &SessionToken,
        origin: &Destination,
        payload: &[u8],
        unix: u64,
        now: Instant,
        rng: &mut OsRng,
    ) -> io::Result<shadowsocks2022::udp::RoutedDatagram> {
        match self {
            Self::Single(server) => server.encode_reply(token, origin, payload, unix, now, rng),
            Self::Multi(server) => server.encode_reply(token, origin, payload, unix, now, rng),
            Self::Relay(server) => server.encode_reply(token, origin, payload, unix, now, rng),
        }
    }
}

impl Ss2022UdpListener {
    pub(super) fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    /// Bind the UDP socket and build the single-user 2022 UDP service. Fails
    /// explicitly so a `tcp,udp` inbound never starts without its UDP half.
    pub(super) fn bind(
        address: SocketAddr,
        account: &Account,
        masks: &[crate::transport::finalmask::chain::UdpMask],
    ) -> Result<Self> {
        Self::bind_service(
            address,
            Service::Single(Box::new(shadowsocks2022::udp::Server::new(account)?)),
            Arc::from(account.email()),
            masks,
        )
    }
    pub(super) fn bind_inbound(
        address: SocketAddr,
        inbound: &crate::config::Inbound,
        masks: &[crate::transport::finalmask::chain::UdpMask],
    ) -> Result<Self> {
        match inbound {
            crate::config::Inbound::Shadowsocks2022 { account, .. } => {
                Self::bind(address, account, masks)
            }
            crate::config::Inbound::Shadowsocks2022Multi { validator, .. } => Self::bind_service(
                address,
                Service::Multi(Box::new(shadowsocks2022::udp::MultiServer::new(
                    validator.clone(),
                )?)),
                Arc::from(""),
                masks,
            ),
            crate::config::Inbound::Shadowsocks2022Relay { relay, .. } => Self::bind_service(
                address,
                Service::Relay(Box::new(shadowsocks2022::udp::RelayServer::new(
                    relay.clone(),
                ))),
                Arc::from(""),
                masks,
            ),
            _ => anyhow::bail!("invalid Shadowsocks2022 UDP inbound"),
        }
    }
    fn bind_service(
        address: SocketAddr,
        server: Service,
        user: Arc<str>,
        masks: &[crate::transport::finalmask::chain::UdpMask],
    ) -> Result<Self> {
        let socket = std::net::UdpSocket::bind(address)
            .with_context(|| format!("bind Shadowsocks 2022 UDP listener on {address}"))?;
        socket
            .set_nonblocking(true)
            .context("set Shadowsocks 2022 UDP listener non-blocking")?;
        Ok(Self {
            socket: Arc::new(UdpSocket::from_std(socket)?),
            masks: crate::transport::finalmask::chain::SharedUdpMasks::new_server(masks)?,
            server,
            user,
        })
    }

    pub(super) async fn run(
        self,
        dispatcher: Arc<Dispatcher>,
        inbound_tag: Arc<str>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let Ss2022UdpListener {
            socket,
            masks,
            mut server,
            user,
        } = self;
        let udp_dispatcher = dispatcher
            .udp
            .as_ref()
            .context("Shadowsocks 2022 UDP dispatcher unavailable")?
            .clone();
        let limits = udp::Limits::default();
        limits.validate()?;

        let (reply_tx, mut reply_rx) = mpsc::channel::<Response>(limits.response_queue);
        let stop = cancel.child_token();
        let mut peers: HashMap<SessionKey, PacketPeer> = HashMap::new();
        let mut pending = JoinSet::new();
        let mut sends = JoinSet::new();
        let mut counters = Counters::default();
        let mut packet = vec![0; 65_536];
        let mut maintenance = interval(Duration::from_secs(1));
        maintenance.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let result: Result<()> = loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => break Ok(()),
                _ = maintenance.tick() => {
                    server.expire(Instant::now());
                    peers.retain(|_, peer| peer.last_seen.elapsed() < Duration::from_secs(300));
                }
                received = socket.recv_from(&mut packet) => {
                    let (size, source) = received.context("Shadowsocks 2022 UDP listener receive failed")?;
                    // The inbound transport's FinalMask chain decodes first, as
                    // Go's FinalMask.ListenPacket wrapper does.
                    let Some(decoded) = masks.decode(&packet[..size], source) else {
                        counters.rejected_packets += 1;
                        continue;
                    };
                    let unix = unix_now()?;
                    let accepted = match server.accept_from(source, &decoded, unix, Instant::now(), &mut OsRng) {
                        Ok(accepted) => accepted,
                        Err(error) => {
                            counters.rejected_packets += 1;
                            tracing::debug!(%source, %error, "dropping invalid Shadowsocks 2022 UDP packet");
                            continue;
                        }
                    };
                    counters.accepted_packets += 1;
                    if !udp::valid_destination(&accepted.datagram.destination) { counters.malformed_datagrams += 1; continue; }
                    let user: Arc<str> = if matches!(server, Service::Multi(_) | Service::Relay(_)) { Arc::from(accepted.user) } else { user.clone() };
                    let key = (user.clone(), accepted.session.session_id());
                    if peers.get(&key).is_some_and(|peer| !peer.token.same_session(&accepted.session)) {
                        peers.remove(&key);
                    }
                    if !peers.contains_key(&key) {
                        if peers.len() >= limits.max_peers { counters.capacity_drops += 1; continue; }
                        let replies = reply_tx.clone();
                        let token = accepted.session.clone();
                        let reply_key = key.clone();
                        let handler: super::udp_affinity::ReplyHandler = Arc::new(move |reply| {
                            let replies = replies.clone();
                            let token = token.clone();
                            let key = reply_key.clone();
                            Box::pin(async move { let _ = replies.send(Response { key, token, reply }).await; })
                        });
                        let association = super::udp_affinity::Association::new(
                            udp_dispatcher.clone(), false, &stop, handler,
                            Duration::from_secs(300), limits.operation_timeout,
                        ).with_bidirectional_activity();
                        peers.insert(key.clone(), PacketPeer { association: Arc::new(association),
                            token: accepted.session, last_seen: Instant::now() });
                    }
                    let entry = peers.get_mut(&key).expect("admitted session inserted");
                    entry.last_seen = Instant::now();
                    if pending.len() >= limits.max_pending { counters.capacity_drops += 1; continue; }
                    let context = udp::DispatchContext { session: Some(udp::SessionMetadata::proxy(match &server {Service::Single(_)=>"shadowsocks-2022",Service::Multi(_)=>"shadowsocks-2022-multi",Service::Relay(_)=>"shadowsocks-2022-relay"},accepted.level,Some(socket.local_addr()?))),  destination: accepted.datagram.destination,
                        source, inbound_tag: inbound_tag.clone(), user, network: "udp" };
                    let target = crate::mux::Target::from_destination(crate::mux::Network::Udp, &context.destination);
                    let payload = accepted.datagram.payload;
                    let protocol = match &server { Service::Single(_)=>"shadowsocks-2022", Service::Multi(_)=>"shadowsocks-2022-multi", Service::Relay(_)=>"shadowsocks-2022-relay" };
                    let size = payload.len();
                    let forward = entry.association.enqueue(context, target, payload, protocol);
                    pending.spawn(async move { (forward.await, size) });
                }
                completed = pending.join_next(), if !pending.is_empty() => {
                    match completed {
                        Some(Ok((Ok(true), size))) => apply_send_report(&mut counters, Ok(Ok(SendReport::Uplink(size)))),
                        Some(Ok((Ok(false), _))) => counters.policy_drops += 1,
                        _ => counters.dispatch_errors += 1,
                    }
                }
                response = reply_rx.recv() => {
                    let Some(response) = response else { continue; };
                    if !response.reply.is_current() { continue; }
                    let Some(peer) = peers.get_mut(&response.key).filter(|peer| peer.token.same_session(&response.token)) else { continue; };
                    peer.last_seen = Instant::now();
                    let reply = match server.encode_reply(&response.token, &response.reply.target.destination(),
                        &response.reply.payload, unix_now()?, Instant::now(), &mut OsRng) {
                        Ok(reply) => reply,
                        Err(error) => {
                            counters.expired_sessions += 1;
                            tracing::debug!(%error, "dropping Shadowsocks 2022 UDP reply for an expired session");
                            continue;
                        }
                    };
                    if sends.len() >= limits.max_pending { counters.capacity_drops += 1; continue; }
                    let socket = socket.clone();
                    let masks = masks.clone();
                    let stop = stop.clone();
                    let duration = limits.operation_timeout;
                    sends.spawn(async move {
                        tokio::select! { biased;
                            _ = stop.cancelled() => Ok(SendReport::Cancelled),
                            result = timeout(duration, crate::transport::finalmask::chain::send_masked(
                                &socket, &masks, &reply.wire, reply.peer,
                            )) => {
                                let sent = result.map_err(|_| timed_out("Shadowsocks 2022 UDP reply send timed out"))??;
                                if sent != reply.wire.len() { return Err(io::Error::new(io::ErrorKind::WriteZero, "partial Shadowsocks 2022 UDP reply")); }
                                Ok(SendReport::Downlink(sent))
                            }
                        }
                    });
                }
                completed = sends.join_next(), if !sends.is_empty() => {
                    if let Some(completed) = completed { apply_send_report(&mut counters, completed); }
                }
            }
        };
        stop.cancel();
        peers.clear();
        pending.abort_all();
        sends.abort_all();
        while pending.join_next().await.is_some() {}
        while let Some(completed) = sends.join_next().await {
            apply_send_report(&mut counters, completed);
        }
        tracing::debug!(counters = ?counters, "Shadowsocks 2022 UDP listener closed");
        result
    }
}

fn unix_now() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("system clock is before 1970")?
        .as_secs())
}

#[derive(Debug, Default)]
struct Counters {
    accepted_packets: u64,
    rejected_packets: u64,
    malformed_datagrams: u64,
    policy_drops: u64,
    dispatch_errors: u64,
    capacity_drops: u64,
    send_errors: u64,
    expired_sessions: u64,
    uplink_bytes: u64,
    downlink_bytes: u64,
}

type SessionKey = (Arc<str>, u64);
struct PacketPeer {
    association: Arc<super::udp_affinity::Association>,
    token: SessionToken,
    last_seen: Instant,
}
impl Drop for PacketPeer {
    fn drop(&mut self) {
        self.association.close();
    }
}
struct Response {
    key: SessionKey,
    token: SessionToken,
    reply: super::udp_affinity::Reply,
}

enum SendReport {
    Uplink(usize),
    Downlink(usize),
    Cancelled,
}

fn apply_send_report(
    counters: &mut Counters,
    completed: Result<io::Result<SendReport>, tokio::task::JoinError>,
) {
    match completed {
        Ok(Ok(SendReport::Uplink(count))) => {
            counters.uplink_bytes = counters.uplink_bytes.saturating_add(count as u64);
        }
        Ok(Ok(SendReport::Downlink(count))) => {
            counters.downlink_bytes = counters.downlink_bytes.saturating_add(count as u64);
        }
        Ok(Ok(SendReport::Cancelled)) => (),
        Err(error) if error.is_cancelled() => (),
        _ => counters.send_errors = counters.send_errors.saturating_add(1),
    }
}

fn timed_out(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::ss2022_udp;
    use crate::{Config, Server};
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::json;
    use tokio::{net::TcpListener, task::JoinHandle, time::timeout};

    const WAIT: Duration = Duration::from_secs(5);
    const QUIET: Duration = Duration::from_millis(150);

    /// A loopback UDP socket that echoes every datagram back to its source.
    struct Echo {
        address: SocketAddr,
        task: JoinHandle<()>,
    }
    impl Drop for Echo {
        fn drop(&mut self) {
            self.task.abort();
        }
    }
    async fn udp_echo() -> Echo {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; 65_536];
            loop {
                let (size, source) = socket.recv_from(&mut buffer).await.unwrap();
                socket.send_to(&buffer[..size], source).await.unwrap();
            }
        });
        Echo { address, task }
    }

    fn unix_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// True for the errors Windows reports when the same port cannot be bound:
    /// WSAEADDRINUSE (the other transport or another test holds it) and
    /// WSAEACCES (the port falls inside a reserved/excluded range).
    fn retryable_port_error(error: &io::Error) -> bool {
        matches!(
            error.kind(),
            io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
        )
    }

    /// `Server::start` wraps listener bind failures with context, so walk the
    /// source chain instead of matching the formatted message.
    fn bind_conflict(error: &anyhow::Error) -> bool {
        error.chain().any(|cause| {
            cause
                .downcast_ref::<io::Error>()
                .is_some_and(retryable_port_error)
        })
    }

    /// Reserve both transports while choosing a candidate. UDP is the scarce
    /// resource on Windows (a TCP-chosen ephemeral port is frequently unusable
    /// for UDP), so bind UDP first and then require the same-numbered TCP port.
    /// Both probes stay held until immediately before the server binds, and the
    /// whole probe+start cycle is retried because a parallel test binary can
    /// still win the port in that gap. 256 attempts make exhaustion negligible.
    async fn start_on_free_port(settings: serde_json::Value, echo: SocketAddr) -> Server {
        let mut last_error = None;
        for _ in 0..256 {
            let udp_probe = match UdpSocket::bind("127.0.0.1:0").await {
                Ok(socket) => socket,
                Err(error) if retryable_port_error(&error) => {
                    last_error = Some(error.to_string());
                    continue;
                }
                Err(error) => panic!("reserve SS2022 UDP fixture port: {error}"),
            };
            let port = udp_probe.local_addr().unwrap().port();
            let tcp_probe = match TcpListener::bind(("127.0.0.1", port)).await {
                Ok(listener) => listener,
                Err(error) if retryable_port_error(&error) => {
                    last_error = Some(error.to_string());
                    continue;
                }
                Err(error) => panic!("reserve SS2022 TCP fixture port: {error}"),
            };
            let config = Config::from_json(
                &json!({
                    "inbounds": [{
                        "listen": "127.0.0.1", "port": port, "tag": "ss-in",
                        "protocol": "shadowsocks", "settings": settings
                    }],
                    "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {
                        "finalRules": [{"action":"allow", "network":"udp", "ip":["127.0.0.1/32"], "port":echo.port()}]
                    }}]
                })
                .to_string(),
            )
            .unwrap();
            drop((tcp_probe, udp_probe));
            match Server::start(config).await {
                Ok(server) => return server,
                Err(error) if bind_conflict(&error) => last_error = Some(format!("{error:?}")),
                Err(error) => panic!("SS2022 inbound fixture startup: {error:?}"),
            }
        }
        panic!("no SS2022 TCP+UDP port candidate after 256 attempts: {last_error:?}");
    }

    #[tokio::test]
    async fn ss2022_udp_inbound_relays_datagrams_and_drops_invalid_packets() {
        timeout(Duration::from_secs(10), async {
            let echo = udp_echo().await;
            let psk: Vec<u8> = (0..16u8).collect();
            let password = STANDARD.encode(&psk);
            let server = start_on_free_port(
                json!({
                    "method": "2022-blake3-aes-128-gcm",
                    "password": password,
                    "network": "tcp,udp",
                }),
                echo.address,
            )
            .await;
            let listener = SocketAddr::from(([127, 0, 0, 1], server.local_addresses()[0].port()));

            // A single-key ss2022_udp::UdpClient speaks exactly the pinned
            // single-key 2022 UDP wire this inbound serves.
            let mut session = ss2022_udp::UdpClient::with_session_id(
                ss2022_udp::Method::Aes128Gcm,
                &password,
                0x0123_4567_89ab_cdef,
            )
            .unwrap();
            let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut buffer = vec![0u8; 65_536];

            async fn roundtrip(
                session: &mut ss2022_udp::UdpClient,
                client: &tokio::net::UdpSocket,
                buffer: &mut [u8],
                destination: &Destination,
                listener: std::net::SocketAddr,
                payload: &'static [u8],
            ) {
                let wire = session
                    .encode(destination, payload, unix_now(), &mut OsRng)
                    .unwrap();
                client.send_to(&wire, listener).await.unwrap();
                let (size, _) = timeout(WAIT, client.recv_from(buffer))
                    .await
                    .unwrap()
                    .unwrap();
                let datagram = session.decode_reply(&buffer[..size], unix_now()).unwrap();
                assert_eq!(datagram.destination, *destination);
                assert_eq!(datagram.payload, payload);
            }
            roundtrip(
                &mut session,
                &client,
                &mut buffer,
                &Destination::from(echo.address),
                listener,
                b"ss2022-udp-ping",
            )
            .await;

            // An unauthenticated datagram is dropped and the listener keeps
            // serving the same session afterwards.
            let attacker = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            attacker
                .send_to(b"not a shadowsocks 2022 packet", listener)
                .await
                .unwrap();
            let mut junk = [0u8; 64];
            assert!(
                timeout(QUIET, attacker.recv_from(&mut junk)).await.is_err(),
                "unexpected reply to an unauthenticated packet"
            );
            roundtrip(
                &mut session,
                &client,
                &mut buffer,
                &Destination::from(echo.address),
                listener,
                b"still-alive",
            )
            .await;

            server.shutdown().await.unwrap();
        })
        .await
        .unwrap();
    }
}
