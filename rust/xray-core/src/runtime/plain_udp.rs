//! The legacy Shadowsocks AEAD UDP relay and the dokodemo UDP forwarder.
//!
//! The legacy Shadowsocks inbound with `network: "tcp,udp"` answers on a UDP
//! socket beside its TCP listener: each datagram is opened with the
//! account-scoped [`LegacyUdp`] codec (salt-framed AEAD with a bounded replay
//! cache), dispatched through the UDP routing dispatcher and answered with
//! sealed replies addressed to the remote source (Go's
//! `shadowsocks.NewPacketWriter`).
//!
//! The dokodemo UDP forwarder relays every datagram from a client peer to the
//! one configured destination, tracking peers so replies return to their
//! originating socket address (`proxy/dokodemo` without redirection: the
//! destination is static).

use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use tokio::{net::UdpSocket, sync::mpsc};
use tokio_util::sync::CancellationToken;

use super::Dispatcher;
use crate::{address::Destination, protocol::shadowsocks_session};

/// One authenticated source session owns one routed link. The inbound keeps
/// its five-minute lifetime while the link's source dispatcher timer expires after 60s.
struct Peer {
    association: super::udp_affinity::Association,
    stop: CancellationToken,
    last_seen: Instant,
}

struct PeerReply {
    client: SocketAddr,
    reply: super::udp_affinity::Reply,
}

impl Peer {
    fn new(
        dispatcher: &Dispatcher,
        client: SocketAddr,
        replies: mpsc::Sender<PeerReply>,
        parent: &CancellationToken,
    ) -> Result<Self> {
        let stop = parent.child_token();
        let reply: super::udp_affinity::ReplyHandler = Arc::new(move |reply| {
            let replies = replies.clone();
            Box::pin(async move {
                let _ = replies.send(PeerReply { client, reply }).await;
            })
        });
        let limits = super::udp::Limits::default();
        let association = super::udp_affinity::Association::new(
            dispatcher
                .udp
                .as_ref()
                .context("UDP dispatcher unavailable")?
                .clone(),
            dispatcher.xudp_identity.cone,
            &stop,
            reply,
            limits.peer_idle_timeout,
            limits.operation_timeout,
        );
        Ok(Self {
            association,
            stop,
            last_seen: Instant::now(),
        })
    }

    async fn send(
        &mut self,
        context: super::udp::DispatchContext,
        payload: &[u8],
        protocol: &'static str,
    ) {
        self.last_seen = Instant::now();
        let target =
            crate::mux::Target::from_destination(crate::mux::Network::Udp, &context.destination);
        if let Err(error) = self
            .association
            .send(context, &target, payload, protocol)
            .await
        {
            tracing::debug!(%error, "plain UDP association packet dropped");
        }
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

/// One legacy Shadowsocks UDP listener bound beside its TCP listener.
pub(super) struct LegacyShadowsocksUdp {
    socket: Arc<UdpSocket>,
    users: Arc<shadowsocks_session::UserValidator>,
}

impl LegacyShadowsocksUdp {
    pub(super) fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
    /// Bind the UDP socket and build the account codec (the derived AEAD key
    /// with its bounded salt replay cache).
    pub(super) fn bind(
        address: SocketAddr,
        users: Arc<shadowsocks_session::UserValidator>,
    ) -> Result<Self> {
        let socket = std::net::UdpSocket::bind(address)
            .with_context(|| format!("bind legacy Shadowsocks UDP listener on {address}"))?;
        socket
            .set_nonblocking(true)
            .context("set legacy Shadowsocks UDP listener non-blocking")?;
        Ok(Self {
            socket: Arc::new(UdpSocket::from_std(socket)?),
            users,
        })
    }

    pub(super) async fn run(
        self,
        dispatcher: Arc<Dispatcher>,
        inbound_tag: Arc<str>,
        cancel: CancellationToken,
    ) -> Result<()> {
        let Self { socket, users } = self;
        let mut buffer = vec![0u8; 65_535];
        let mut peers: HashMap<SocketAddr, Peer> = HashMap::new();
        // Go pins inbound.User on the first valid datagram of a source session.
        // Subsequent packets and replies retain it across API removal.
        let mut authenticated: HashMap<SocketAddr, shadowsocks_session::Account> = HashMap::new();
        let (replies_tx, mut replies_rx) = mpsc::channel::<PeerReply>(64);
        let mut expiry = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => {
                    peers.clear();
                    return Ok(());
                }
                _ = expiry.tick() => {
                    peers.retain(|_, peer| !peer.stop.is_cancelled() && peer.last_seen.elapsed() < Duration::from_secs(300));
                    authenticated.retain(|source, _| peers.contains_key(source));
                }
                reply = replies_rx.recv() => {
                    // Seal the remote reply and return it to its client.
                    let Some(reply) = reply else { continue };
                    if !reply.reply.is_current() { continue; }
                    let Some(peer)=peers.get_mut(&reply.client) else { continue };
                    peer.last_seen=Instant::now();
                    let Some(account)=authenticated.get(&reply.client) else { continue };
                    match account.encode_udp(
                        &reply.reply.target.destination(),
                        &reply.reply.payload,
                    ) {
                        Ok(sealed) => {
                            let _ = socket.send_to(&sealed, reply.client).await;
                        }
                        Err(error) => {
                            tracing::debug!(%error, "legacy Shadowsocks UDP reply dropped");
                        }
                    }
                }
                received = socket.recv_from(&mut buffer) => {
                    let (size, source) = received.context("legacy Shadowsocks UDP receive failed")?;
                    let wire = buffer[..size].to_vec();
                    let selected=if let Some(account)=authenticated.get(&source) {
                        account.decode_udp(&wire).ok().map(|datagram|(account.clone(),datagram))
                    } else {
                        users.accounts().into_iter().find_map(|account|account.decode_udp(&wire).ok().map(|datagram|(account,datagram)))
                    };
                    let (account,datagram) = match selected {
                        Some(selected) => selected,
                        None => {
                            // Unauthenticated or malformed packets are dropped
                            // without touching any session state.
                            tracing::debug!(%source, "legacy Shadowsocks UDP packet dropped");
                            continue;
                        }
                    };
                    if !authenticated.contains_key(&source) && authenticated.len()>=super::udp::Limits::default().max_peers { continue; }
                    let user:Arc<str>=Arc::from(account.email.as_str());
                    let metadata=super::udp::SessionMetadata::proxy("shadowsocks",account.level,Some(socket.local_addr()?));
                    authenticated.entry(source).or_insert(account);
                    if datagram.payload.is_empty() {
                        // The explicit association close.
                        peers.remove(&source);
                        authenticated.remove(&source);
                        continue;
                    }
                    if let std::collections::hash_map::Entry::Vacant(entry) =
                        peers.entry(source)
                    {
                        entry.insert(Peer::new(&dispatcher, source, replies_tx.clone(), &cancel)?);
                    }
                    let peer = peers.get_mut(&source).expect("source association inserted");
                    peer.send(
                        super::udp::DispatchContext { session: Some(metadata),
                            destination: datagram.destination,
                            source,
                            inbound_tag: Arc::clone(&inbound_tag),
                            user,
                            network: "udp",
                        },
                        &datagram.payload,
                        "shadowsocks",
                    ).await;
                }
            }
        }
    }
}

/// Serve one dokodemo UDP inbound: every client datagram relays to the one
/// configured destination, replies flow back to the sending peer.
pub(super) async fn serve_dokodemo_udp(
    address: SocketAddr,
    destination: Destination,
    level: u32,
    dispatcher: Arc<Dispatcher>,
    inbound_tag: Arc<str>,
    cancel: CancellationToken,
) -> Result<()> {
    let socket = Arc::new(
        UdpSocket::bind(address)
            .await
            .with_context(|| format!("bind dokodemo UDP listener on {address}"))?,
    );
    let user: Arc<str> = Arc::from("");
    let mut buffer = vec![0u8; 65_535];
    let mut peers: HashMap<SocketAddr, Peer> = HashMap::new();
    let (replies_tx, mut replies_rx) = mpsc::channel::<PeerReply>(64);
    let mut expiry = tokio::time::interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                peers.clear();
                return Ok(());
            }
            _ = expiry.tick() => {
                peers.retain(|_, peer| !peer.stop.is_cancelled() && peer.last_seen.elapsed() < Duration::from_secs(300));
            }
            reply = replies_rx.recv() => {
                // A reply from an admitted endpoint returns to its peer.
                let Some(reply) = reply else { continue };
                if !reply.reply.is_current() { continue; }
                let Some(peer)=peers.get_mut(&reply.client) else { continue };
                peer.last_seen=Instant::now();
                let _ = socket.send_to(&reply.reply.payload, reply.client).await;
            }
            received = socket.recv_from(&mut buffer) => {
                let (size, source) = received.context("dokodemo UDP receive failed")?;
                let payload = buffer[..size].to_vec();
                if !peers.contains_key(&source) && peers.len() >= super::udp::Limits::default().max_peers { continue; }
                if let std::collections::hash_map::Entry::Vacant(entry) = peers.entry(source) {
                    entry.insert(Peer::new(&dispatcher, source, replies_tx.clone(), &cancel)?);
                }
                let peer = peers.get_mut(&source).expect("source association inserted");
                peer.send(
                    super::udp::DispatchContext { session: Some(super::udp::SessionMetadata::proxy("dokodemo-door",level,Some(socket.local_addr()?))),
                        destination: destination.clone(),
                        source,
                        inbound_tag: Arc::clone(&inbound_tag),
                        user: Arc::clone(&user),
                        network: "udp",
                    },
                    &payload,
                    "dokodemo-door",
                ).await;
            }
        }
    }
}
