//! Mux.Cool outbound multiplexing and the inbound carrier server.
//!
//! Client side (Go `app/proxyman/outbound` Handler + `common/mux` client):
//! every outbound with `"mux": {"enabled": true}` owns two carrier pools —
//! one for TCP streams and one for XUDP packet sessions — each lazily
//! dialing carrier connections to `v1.mux.cool:9527` through the outbound's
//! own establish path (the carrier IS a proxy connection, exactly like Go's
//! `DialingWorkerFactory` dialing through `proxy.Process`). Pick follows
//! Go's `IncrementalWorkerPicker`: reuse a non-full worker or spawn a new
//! one, up to sixteen attempts per stream.
//!
//! Server side (Go `app/proxyman/inbound` wrapping every dispatcher with
//! `mux.NewServer`): a proxy request whose destination address is
//! `v1.mux.cool` turns the connection body into a Mux.Cool carrier; every
//! accepted session dispatches through the runtime's normal path (TCP
//! sessions as ordinary requests, XUDP sessions as packet relays through the
//! UDP dispatcher, with the component's association registry retaining
//! global-id leases across session generations).

use std::{
    io,
    net::SocketAddr,
    sync::{Arc, OnceLock, Weak},
    time::Duration,
};

use anyhow::Context;
use tokio::{sync::mpsc, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;

use super::Dispatcher;
use crate::{
    address::{Address, Destination},
    config::{Inbound, PoolLimits, Udp443Policy},
    mux::{
        self, Connection, Network, OpenOptions, Options, Packet, Session, SessionSender, Target,
    },
    protocol::Request,
    transport::BoxStream,
};

/// One carrier worker: a Mux.Cool client connection over a proxy connection.
struct Worker {
    connection: Connection,
}

/// Go's per-worker `ClientStrategy` limits plus the worker list. The pool
/// dials through the dispatcher (a `Weak` link set once it exists), so pools
/// stay constructible before the runtime is assembled.
pub struct MuxPool {
    limits: PoolLimits,
    kind: Network,
    dispatcher: std::sync::OnceLock<Weak<Dispatcher>>,
    spec: std::sync::OnceLock<Arc<super::outbound_registry::OutboundDialSpec>>,
    workers: tokio::sync::Mutex<Vec<Arc<Worker>>>,
    #[cfg(test)]
    test_idle: std::sync::OnceLock<Duration>,
}

impl std::fmt::Debug for MuxPool {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MuxPool")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl MuxPool {
    pub(super) fn new(limits: PoolLimits, kind: Network) -> Arc<Self> {
        Arc::new(Self {
            limits,
            kind,
            dispatcher: std::sync::OnceLock::new(),
            spec: std::sync::OnceLock::new(),
            workers: tokio::sync::Mutex::new(Vec::new()),
            #[cfg(test)]
            test_idle: Default::default(),
        })
    }

    /// Link the pool to its dispatcher for carrier dials (a weak link so the
    /// pool never keeps the runtime alive).
    pub(super) fn attach(
        &self,
        dispatcher: &Arc<Dispatcher>,
        spec: Arc<super::outbound_registry::OutboundDialSpec>,
    ) {
        let _ = self.spec.set(spec);
        let _ = self.dispatcher.set(Arc::downgrade(dispatcher));
    }

    /// Pick or spawn a worker, then open one session on it, mirroring Go's
    /// `ClientManager.Dispatch` (sixteen attempts across workers; a worker
    /// whose open fails is dropped and replaced).
    async fn open(&self, target: Target, initial_data: Option<Vec<u8>>) -> anyhow::Result<Session> {
        self.open_options(
            target,
            OpenOptions {
                initial_data,
                ..Default::default()
            },
        )
        .await
    }

    async fn open_options(&self, target: Target, options: OpenOptions) -> anyhow::Result<Session> {
        let mut last = None;
        for _ in 0..16 {
            let candidate = {
                let mut workers = self.workers.lock().await;
                workers.retain(|worker| !worker.connection.is_closed());
                workers
                    .iter()
                    .find(|worker| !worker.connection.is_full())
                    .cloned()
            };
            let worker = match candidate {
                Some(worker) => worker,
                None => match self.spawn().await {
                    Ok(worker) => worker,
                    Err(error) => {
                        last = Some(error);
                        continue;
                    }
                },
            };
            match worker
                .connection
                .open(target.clone(), options.clone())
                .await
            {
                Ok(session) => {
                    return Ok(session);
                }
                Err(error) => {
                    // The worker is unusable (likely a dead carrier); drop it
                    // and pick again, exactly like Go's pick loop.
                    let mut workers = self.workers.lock().await;
                    workers.retain(|live| !Arc::ptr_eq(live, &worker));
                    last = Some(anyhow::Error::new(error));
                }
            }
        }
        Err(anyhow::anyhow!(
            "unable to find an available mux client: {}",
            last.map(|error| error.to_string()).unwrap_or_default()
        ))
    }

    /// Dial one carrier connection through the outbound's establish path.
    async fn spawn(&self) -> anyhow::Result<Arc<Worker>> {
        let dispatcher = self
            .dispatcher
            .get()
            .and_then(Weak::upgrade)
            .context("mux pool is not attached to a runtime")?;
        // The carrier targets the mux address, exactly like Go's factory
        // dialing `muxCoolAddress:muxCoolPort` through the proxy handler.
        let destination = Destination {
            address: Address::Domain(mux::MUX_DOMAIN.to_owned()),
            port: mux::MUX_PORT,
        };
        let entry = self
            .spec
            .get()
            .context("mux outbound identity missing")?
            .clone();
        let outbound = entry
            .protocol
            .as_ref()
            .context("mux carrier selected a portal")?;
        let transport = &entry.transport;
        let counters = dispatcher
            .stats
            .as_ref()
            .map(|stats| stats.outbound_counters(&entry.tag, dispatcher.policy.for_system().stats))
            .unwrap_or_default();
        let (stream, _) = super::establish(
            &dispatcher,
            outbound,
            transport,
            &destination,
            None,
            counters,
            &entry,
        )
        .await?;
        let connection = Connection::client(
            super::outbound_registry::retain_stream(stream, entry),
            Options {
                #[cfg(test)]
                idle_interval: self.test_idle.get().copied(),
                max_concurrency: self.limits.max_concurrency,
                max_connections: self.limits.max_connections,
                // Go's TCP manager carries both stream and packet sessions
                // on the same carriers; the XUDP manager is packet-only.
                allowed_network: if self.kind == Network::Udp {
                    Some(Network::Udp)
                } else {
                    None
                },
                ..Options::default()
            },
        )?;
        let worker = Arc::new(Worker { connection });
        let mut workers = self.workers.lock().await;
        workers.push(worker.clone());
        Ok(worker)
    }
}

/// The UDP routing view of one outbound's mux plan: the pool that serves
/// UDP (XUDP pool when configured, else the plain TCP pool, like Go's
/// ClientManager choice) and its UDP/443 policy.
pub struct MuxUdpRoute {
    pub(super) pool: std::sync::Arc<MuxPool>,
    pub(super) udp443: Udp443Policy,
}

impl MuxUdpRoute {
    pub(crate) fn pool(&self) -> &std::sync::Arc<MuxPool> {
        &self.pool
    }

    pub(crate) fn udp443(&self) -> Udp443Policy {
        self.udp443
    }
}

/// The compiled mux state of one outbound: its two carrier pools.
#[derive(Clone)]
pub(super) struct MuxOutbound {
    pub(super) tcp: Option<Arc<MuxPool>>,
    pub(super) xudp: Option<Arc<MuxPool>>,
    pub(super) udp443: Udp443Policy,
}

impl Dispatcher {
    /// Open one TCP stream through the outbound's mux carrier pool (the
    /// runtime-facing half of Go's `ClientManager.Dispatch`).
    pub(super) async fn mux_open_stream(
        &self,
        entry: &super::outbound_registry::CompiledOutbound,
        target: &Destination,
    ) -> anyhow::Result<BoxStream> {
        let pool = entry
            .mux
            .as_ref()
            .and_then(|mux| mux.tcp.as_ref())
            .context("mux dispatch selected a non-mux outbound")?;
        let session = pool
            .open(Target::from_destination(Network::Tcp, target), None)
            .await?;
        Ok(session.into_stream()?)
    }
}

/// One open XUDP session handed to a UDP association: packets flow through
/// the sender with per-packet targets; replies arrive on the receiver as
/// (reply source endpoint, payload). Dropping the lease closes the session.
pub(super) type NativePacket = (Target, Vec<u8>);

pub struct XudpLease {
    pub(super) route: usize,
    target: Target,
    original: OnceLock<Target>,
    sender: PacketSender,
    replies: tokio::sync::Mutex<mpsc::Receiver<(Target, Vec<u8>)>>,
}

enum PacketSender {
    Mux(SessionSender),
    DeferredMux(Arc<DeferredMux>),
    Native {
        packets: mpsc::Sender<NativePacket>,
        stop: CancellationToken,
    },
}

struct DeferredMux {
    pool: Arc<MuxPool>,
    session: tokio::sync::Mutex<Option<SessionSender>>,
    global_id: mux::GlobalId,
    replies: mpsc::Sender<(Target, Vec<u8>)>,
}

impl DeferredMux {
    async fn send(
        &self,
        initial: &Target,
        packet_target: Target,
        payload: &[u8],
    ) -> io::Result<()> {
        let mut stored = self.session.lock().await;
        if let Some(sender) = stored.as_ref() {
            return sender.send(payload, Some(packet_target)).await;
        }
        // Nonzero IDs require the first payload on New. Opening lazily also
        // ensures a cancelled route never leaves an empty retained link.
        let session = timeout(
            super::DIAL_TIMEOUT,
            self.pool.open_options(
                initial.clone(),
                OpenOptions {
                    global_id: Some(self.global_id),
                    initial_data: Some(payload.to_vec()),
                    ..Default::default()
                },
            ),
        )
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "XUDP carrier opening timed out"))?
        .map_err(io::Error::other)?;
        let (sender, mut receiver) = session.split();
        let replies = self.replies.clone();
        let fallback = initial.clone();
        tokio::spawn(async move {
            loop {
                let packet = tokio::select! {
                    biased;
                    _ = replies.closed() => break,
                    packet = receiver.recv() => match packet { Ok(Some(packet)) => packet, _ => break },
                };
                let target = packet.target.unwrap_or_else(|| fallback.clone());
                if replies.send((target, packet.payload)).await.is_err() {
                    break;
                }
            }
        });
        *stored = Some(sender);
        Ok(())
    }
}

impl Drop for XudpLease {
    fn drop(&mut self) {
        if let PacketSender::Native { stop, .. } = &self.sender {
            stop.cancel();
        }
    }
}

impl std::fmt::Debug for XudpLease {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("XudpLease")
            .field("route", &self.route)
            .finish_non_exhaustive()
    }
}

impl XudpLease {
    /// Cancel an owning inbound's native transport immediately on association
    /// teardown, even while the routing cache still retains this lease.
    pub(super) fn cancel_native(&self) {
        if let PacketSender::Native { stop, .. } = &self.sender {
            stop.cancel();
        }
    }
    pub(super) fn native(
        route: usize,
        target: &Destination,
        packets: mpsc::Sender<NativePacket>,
        replies: mpsc::Receiver<(Target, Vec<u8>)>,
        stop: CancellationToken,
    ) -> Arc<Self> {
        Arc::new(Self {
            route,
            target: Target::from_destination(Network::Udp, target),
            original: OnceLock::new(),
            sender: PacketSender::Native { packets, stop },
            replies: tokio::sync::Mutex::new(replies),
        })
    }
    pub(super) async fn close(&self) -> io::Result<()> {
        match &self.sender {
            PacketSender::Mux(sender) => sender.close(false).await,
            PacketSender::DeferredMux(deferred) => match deferred.session.lock().await.as_ref() {
                Some(sender) => sender.close(false).await,
                None => Ok(()),
            },
            PacketSender::Native { stop, .. } => {
                stop.cancel();
                Ok(())
            }
        }
    }
    pub(super) async fn send(&self, target: Target, payload: &[u8]) -> io::Result<()> {
        // Preserve an admitted sniffed/FakeDNS rewrite for the client's
        // original target, while retaining genuinely changed packet targets.
        let original = self.original.get_or_init(|| target.clone());
        let target = if target == *original {
            self.target.clone()
        } else {
            target
        };
        match &self.sender {
            PacketSender::Mux(sender) => sender.send(payload, Some(target)).await,
            PacketSender::DeferredMux(deferred) => {
                deferred.send(&self.target, target, payload).await
            }
            PacketSender::Native { packets, stop } => tokio::select! {
                biased;
                _ = stop.cancelled() => Err(io::Error::new(io::ErrorKind::BrokenPipe, "native UDP session closed")),
                result = packets.send((target, payload.to_vec())) => result.map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "native UDP session closed")),
            },
        }
    }

    /// The session's terminal state: closed by either side or failed.
    pub(super) fn is_closed(&self) -> bool {
        match &self.sender {
            PacketSender::Mux(sender) => sender.is_closed(),
            PacketSender::DeferredMux(deferred) => deferred
                .session
                .try_lock()
                .is_ok_and(|stored| stored.as_ref().is_some_and(SessionSender::is_closed)),
            PacketSender::Native { packets, stop } => packets.is_closed() || stop.is_cancelled(),
        }
    }

    pub(super) async fn recv(&self) -> Option<(Target, Vec<u8>)> {
        self.replies.lock().await.recv().await
    }
}

impl MuxPool {
    /// Open one XUDP packet session toward `target`. The first packet rides
    /// the session-open metadata (Go's first-payload framing); later packets
    /// carry per-packet targets.
    pub(super) async fn open_xudp_context(
        self: &Arc<Self>,
        route: usize,
        target: &Destination,
        context: &super::udp::DispatchContext,
        inbound_protocol: &str,
    ) -> anyhow::Result<Arc<XudpLease>> {
        let dispatcher = self
            .dispatcher
            .get()
            .and_then(Weak::upgrade)
            .context("mux runtime stopped")?;
        let global_id = dispatcher
            .xudp_identity
            .global_id(context.source, inbound_protocol);
        if global_id != [0; 8] {
            let (replies, receiver) = mpsc::channel(64);
            return Ok(Arc::new(XudpLease {
                route,
                target: Target::from_destination(Network::Udp, target),
                original: OnceLock::new(),
                sender: PacketSender::DeferredMux(Arc::new(DeferredMux {
                    pool: self.clone(),
                    session: Default::default(),
                    global_id,
                    replies,
                })),
                replies: tokio::sync::Mutex::new(receiver),
            }));
        }
        let session = self
            .open(Target::from_destination(Network::Udp, target), None)
            .await?;
        let (sender, mut receiver) = session.split();
        let (reply_tx, reply_rx) = mpsc::channel(64);
        let fallback = Target::from_destination(Network::Udp, target);
        tokio::spawn(async move {
            loop {
                let Packet { target, payload } = tokio::select! {
                    biased;
                    _ = reply_tx.closed() => break,
                    packet = receiver.recv() => match packet { Ok(Some(packet)) => packet, _ => break },
                };
                if reply_tx
                    .send((target.unwrap_or_else(|| fallback.clone()), payload))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        });
        Ok(Arc::new(XudpLease {
            route,
            target: Target::from_destination(Network::Udp, target),
            original: OnceLock::new(),
            sender: PacketSender::Mux(sender),
            replies: tokio::sync::Mutex::new(reply_rx),
        }))
    }
}

// ---------------------------------------------------------------------------
// Inbound carrier server (Go app/proxyman/inbound + common/mux server)
// ---------------------------------------------------------------------------

/// Serve one accepted proxy connection whose request targeted `v1.mux.cool`.
/// The proxy reply header must already be on the wire; every accepted session
/// dispatches through the runtime's normal path under the original inbound.
#[allow(clippy::too_many_arguments)]
pub(super) async fn serve_carrier(
    dispatcher: &Arc<Dispatcher>,
    inbound: Arc<Inbound>,
    tag: Arc<str>,
    user: String,
    level: u32,
    udp_only: bool,
    source: SocketAddr,
    bound: SocketAddr,
    stream: BoxStream,
    cancel: &CancellationToken,
    sniff: Option<Arc<super::sniffing::SniffingRequest>>,
) -> anyhow::Result<()> {
    let (connection, mut incoming) = Connection::server(
        stream,
        Options {
            // The server consumes XUDP global ids through the association
            // registry below (Go's XUDPManager leases).
            global_ids: mux::GlobalIdPolicy::Dispatch,
            allowed_network: udp_only.then_some(Network::Udp),
            ..Options::default()
        },
    )?;
    let registry = dispatcher.xudp_registry.clone();
    let carrier_stop = cancel.child_token();
    let mut sessions = JoinSet::new();
    let result = loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break Ok(()),
            completed = sessions.join_next(), if !sessions.is_empty() => {
                if let Some(Err(error)) = completed {
                    tracing::debug!(inbound = %tag, %source, error = %format!("{error:#}"), "mux session task ended");
                }
            }
            session = incoming.recv() => {
                let Some(session) = session else { break Ok(()) };
                let dispatcher = dispatcher.clone();
                let inbound = inbound.clone();
                let tag = tag.clone();
                let user = user.clone();
                let registry = registry.clone();
                let session_cancel = carrier_stop.child_token();
                let session_sniff = sniff.clone();
                sessions.spawn(async move {
                    // The explicit box erases the session's future type: mux
                    // sessions dispatch back through `dispatch_request`, whose
                    // own carrier interception awaits this carrier again.
                    let session: std::pin::Pin<
                        Box<dyn std::future::Future<Output = anyhow::Result<()>> + Send>,
                    > = Box::pin(serve_session(
                        source,
                        bound,
                        dispatcher,
                        inbound,
                        tag,
                        user,
                        level,
                        registry,
                        session,
                        &session_cancel,
                        session_sniff,
                    ));
                    if let Err(error) = session.await {
                        tracing::debug!(error = %format!("{error:#}"), "mux session closed");
                    }
                });
            }
        }
    };
    carrier_stop.cancel();
    connection.close();
    while sessions.join_next().await.is_some() {}
    result
}

#[allow(clippy::too_many_arguments)]
async fn serve_session(
    source: SocketAddr,
    bound: SocketAddr,
    dispatcher: Arc<Dispatcher>,
    inbound: Arc<Inbound>,
    tag: Arc<str>,
    user: String,
    level: u32,
    registry: Arc<super::xudp_registry::XudpRegistry>,
    session: Session,
    cancel: &CancellationToken,
    sniff: Option<Arc<super::sniffing::SniffingRequest>>,
) -> anyhow::Result<()> {
    if session.target.network == Network::Tcp {
        // An ordinary request riding the carrier; dispatch exactly like a
        // fresh inbound connection (Go's mux server dispatches each session
        // through the dispatcher with the original inbound context).
        let request = Request {
            destination: session.target.destination(),
            user,
            level,
            initial_payload: Vec::new(),
            attributes: Default::default(),
            reply: crate::protocol::Reply::None,
        };
        // A session targeting the Mux.Cool address again would nest carriers;
        // Go tolerates nesting, this runtime fails the inner request instead
        // of recursing.
        if matches!(&request.destination.address, Address::Domain(domain) if domain == mux::MUX_DOMAIN)
        {
            anyhow::bail!("nested Mux.Cool carriers are not supported");
        }
        let stream = session.into_stream()?;
        return super::dispatch_common(
            stream,
            // The inner request inherits the carrier's client address as its
            // source, like Go's session context carrying the inbound. The
            // session's reply needs no bound address (the carrier already
            // answered the enclosing proxy handshake).
            source,
            bound,
            &inbound,
            &tag,
            &dispatcher,
            cancel,
            request,
            None,
            sniff,
        )
        .await;
    }
    let inbound_protocol = match inbound.as_ref() {
        Inbound::Vless { .. } => "vless",
        Inbound::Vmess { .. } => "vmess",
        Inbound::Trojan { .. } => "trojan",
        Inbound::Shadowsocks { .. } => "shadowsocks",
        Inbound::Shadowsocks2022 { .. } => "shadowsocks-2022",
        Inbound::Shadowsocks2022Multi { .. } => "shadowsocks-2022-multi",
        Inbound::Shadowsocks2022Relay { .. } => "shadowsocks-2022-relay",
        _ => "",
    };
    serve_xudp_session(
        dispatcher,
        tag,
        user,
        level,
        inbound_protocol,
        source,
        bound,
        registry,
        session,
        cancel,
    )
    .await
}

/// Attach this carrier's session to a runtime-wide first-selected UDP link.
#[allow(clippy::too_many_arguments)]
async fn serve_xudp_session(
    dispatcher: Arc<Dispatcher>,
    tag: Arc<str>,
    user: String,
    level: u32,
    inbound_protocol: &'static str,
    source: SocketAddr,
    bound: SocketAddr,
    registry: Arc<super::xudp_registry::XudpRegistry>,
    mut session: Session,
    cancel: &CancellationToken,
) -> anyhow::Result<()> {
    let attached = registry.attach(
        session.global_id,
        super::udp::DispatchContext {
            session: Some(super::udp::SessionMetadata::proxy(
                inbound_protocol,
                level,
                (bound.port() != 0).then_some(bound),
            )),
            destination: session.target.destination(),
            source,
            inbound_tag: tag.clone(),
            user: user.into(),
            network: "udp",
        },
        level,
        inbound_protocol,
        &dispatcher,
        session.sender(),
    )?;
    loop {
        let packet = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            _ = attached.stop.cancelled() => break,
            _ = attached.association.closed() => break,
            packet = session.recv() => match packet { Ok(Some(packet)) => packet, _ => break },
        };
        if packet.payload.is_empty() {
            continue;
        }
        let target = packet.target.unwrap_or_else(|| session.target.clone());
        let forwarded = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            result = attached.association.forward(&dispatcher, target, &packet.payload, &attached.stop) => result,
        };
        if let Err(error) = forwarded {
            tracing::debug!(inbound = %tag, %error, "mux XUDP link closed");
            break;
        }
    }
    let _ = timeout(Duration::from_secs(5), session.close(false)).await;
    Ok(())
}

/// A packet branch otherwise prevents its surrounding select from observing
/// cancellation while routing DNS or final admission is awaiting a reply.
#[cfg(test)]
async fn dispatch_xudp_with_budget(
    dispatcher: &dyn super::udp::UdpDispatcher,
    context: super::udp::DispatchContext,
    payload: &[u8],
    cancel: &CancellationToken,
    budget: Duration,
) -> io::Result<super::udp::DispatchAction> {
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "mux XUDP session cancelled")),
        result = timeout(budget, dispatcher.dispatch_datagram(context, payload)) => result
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "mux XUDP dispatch timed out"))?,
    }
}

#[cfg(test)]
mod routing_budget_tests {
    use super::*;

    #[tokio::test]
    async fn native_queue_preserves_packet_targets_and_only_rewrites_original_target() {
        let admitted = Destination::new("sniffed.parity.test", 40001).unwrap();
        let original = Destination::new("198.18.0.1", 40001).unwrap();
        let changed = Destination::new("changed.parity.test", 40002).unwrap();
        let (sender, mut receiver) = mpsc::channel(2);
        let (_replies, inbox) = mpsc::channel(2);
        let lease = XudpLease::native(0, &admitted, sender, inbox, CancellationToken::new());
        lease
            .send(
                Target::from_destination(Network::Udp, &original),
                b"rewritten",
            )
            .await
            .unwrap();
        lease
            .send(Target::from_destination(Network::Udp, &changed), b"changed")
            .await
            .unwrap();
        assert_eq!(
            receiver.recv().await.unwrap(),
            (
                Target::from_destination(Network::Udp, &admitted),
                b"rewritten".to_vec()
            )
        );
        assert_eq!(
            receiver.recv().await.unwrap(),
            (
                Target::from_destination(Network::Udp, &changed),
                b"changed".to_vec()
            )
        );
    }

    #[tokio::test]
    async fn xudp_pending_dns_is_cancelled_and_bounded() {
        let pending = |_: super::super::udp::DispatchContext| async {
            std::future::pending::<io::Result<super::super::udp::DispatchAction>>().await
        };
        let context = || super::super::udp::DispatchContext {
            session: None,
            destination: Destination::new("routing.test", 53).unwrap(),
            source: "127.0.0.1:1234".parse().unwrap(),
            inbound_tag: "mux".into(),
            user: "".into(),
            network: "udp",
        };
        let stop = CancellationToken::new();
        stop.cancel();
        let error =
            dispatch_xudp_with_budget(&pending, context(), &[], &stop, Duration::from_secs(5))
                .await
                .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        let error = dispatch_xudp_with_budget(
            &pending,
            context(),
            &[],
            &CancellationToken::new(),
            Duration::from_millis(20),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}

#[cfg(test)]
mod retirement_tests {
    use super::super::retirement_tests::{collected, dispatcher, raw, retire};
    use super::*;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    struct Peer {
        address: SocketAddr,
        carriers: Arc<std::sync::Mutex<Vec<Connection>>>,
        task: tokio::task::JoinHandle<()>,
    }
    impl Drop for Peer {
        fn drop(&mut self) {
            self.task.abort();
            for carrier in self.carriers.lock().unwrap().iter() {
                carrier.close();
            }
        }
    }
    async fn peer(label: &'static [u8]) -> Peer {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let carriers = Arc::new(std::sync::Mutex::new(Vec::<Connection>::new()));
        let record = carriers.clone();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let record = record.clone();
                tokio::spawn(async move {
                    let account = crate::protocol::vless::Account {
                        id: *crate::user::parse_id("retired-mux").unwrap().as_bytes(),
                        email: String::new(),
                        flow: String::new(),
                        level: 0,
                    };
                    let accepted = crate::protocol::vless::read_request(&mut stream, &[account])
                        .await
                        .unwrap();
                    assert_eq!(accepted.request.destination.to_string(), "v1.mux.cool:9527");
                    crate::protocol::vless::write_response(&mut stream)
                        .await
                        .unwrap();
                    let (connection, mut sessions) = Connection::server(
                        Box::new(stream),
                        Options {
                            global_ids: mux::GlobalIdPolicy::Dispatch,
                            ..Default::default()
                        },
                    )
                    .unwrap();
                    record.lock().unwrap().push(connection);
                    while let Some(mut session) = sessions.recv().await {
                        tokio::spawn(async move {
                            if session.target.network == Network::Tcp {
                                let mut stream = session.into_stream().unwrap();
                                let mut buffer = [0; 512];
                                while let Ok(n) = stream.read(&mut buffer).await {
                                    if n == 0 {
                                        break;
                                    }
                                    let reply = [label, &buffer[..n]].concat();
                                    if stream.write_all(&reply).await.is_err() {
                                        break;
                                    }
                                }
                            } else {
                                while let Ok(Some(packet)) = session.recv().await {
                                    let reply = [label, &packet.payload].concat();
                                    if session.send(&reply, packet.target).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        });
                    }
                });
            }
        });
        Peer {
            address,
            carriers,
            task,
        }
    }
    fn outbound(peer: &Peer) -> crate::config::OutboundConfig {
        raw(
            serde_json::json!({"tag":"mutable","protocol":"vless","settings":{"address":"127.0.0.1","port":peer.address.port(),"id":"retired-mux","encryption":"none"}, "mux":{"enabled":true,"concurrency":8}}),
        )
    }
    async fn stream_exchange(stream: &mut BoxStream, expected: &[u8]) {
        stream.write_all(b"echo").await.unwrap();
        let mut reply = vec![0; expected.len()];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, expected);
    }

    #[tokio::test]
    async fn admitted_mux_redials_old_spec_after_remove_and_replacement() {
        timeout(Duration::from_secs(5), async {
            let old = peer(b"old/").await;
            let new = peer(b"new/").await;
            let dispatcher = dispatcher(crate::Config {
                outbounds: vec![outbound(&old)],
                ..Default::default()
            });
            let entry = dispatcher.outbound_snapshot(0).unwrap();
            let weak = Arc::downgrade(&entry.spec);
            let pool = entry.mux.as_ref().unwrap().tcp.as_ref().unwrap().clone();
            pool.test_idle.set(Duration::from_millis(30)).unwrap();
            let target = Destination::new("198.51.100.1", 80).unwrap();
            let mut first = dispatcher.mux_open_stream(&entry, &target).await.unwrap();
            stream_exchange(&mut first, b"old/echo").await;
            retire(&dispatcher, "mutable");
            dispatcher.add_outbound(&outbound(&new)).unwrap();
            old.carriers.lock().unwrap()[0].close();
            timeout(Duration::from_secs(1), async {
                while !pool.workers.lock().await[0].connection.is_closed() {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
            let mut redial = pool
                .open(Target::from_destination(Network::Tcp, &target), None)
                .await
                .unwrap()
                .into_stream()
                .unwrap();
            stream_exchange(&mut redial, b"old/echo").await;
            assert_eq!(old.carriers.lock().unwrap().len(), 2);
            let new_index =
                crate::router::OutboundRegistry::lookup(dispatcher.outbounds.as_ref(), "mutable")
                    .unwrap();
            let replacement = dispatcher.outbound_snapshot(new_index).unwrap();
            let mut fresh = dispatcher
                .mux_open_stream(&replacement, &target)
                .await
                .unwrap();
            stream_exchange(&mut fresh, b"new/echo").await;
            let final_old = old.carriers.lock().unwrap()[1].clone();
            drop(entry);
            drop(pool);
            assert!(weak.upgrade().is_some());
            drop(first);
            drop(redial);
            collected(weak).await;
            let _ = timeout(Duration::from_secs(1), final_old.closed())
                .await
                .expect("last old carrier must eventually close after its sessions end");
            stream_exchange(&mut fresh, b"new/echo").await;
            dispatcher.cancel.cancel();
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn deferred_xudp_admitted_before_removal_opens_old_handler_and_collects() {
        timeout(Duration::from_secs(5), async {
            let old = peer(b"old/").await;
            let new = peer(b"new/").await;
            let dispatcher = dispatcher(crate::Config {
                outbounds: vec![outbound(&old)],
                ..Default::default()
            });
            let entry = dispatcher.outbound_snapshot(0).unwrap();
            let weak = Arc::downgrade(&entry.spec);
            let pool = entry.mux.as_ref().unwrap().tcp.as_ref().unwrap().clone();
            pool.test_idle.set(Duration::from_millis(30)).unwrap();
            let target = Destination::new("198.51.100.7", 5353).unwrap();
            let context = super::super::udp::DispatchContext {
                session: None,
                destination: target.clone(),
                source: "127.0.0.1:9876".parse().unwrap(),
                inbound_tag: "socks".into(),
                user: "user".into(),
                network: "udp",
            };
            assert_ne!(
                dispatcher.xudp_identity.global_id(context.source, "socks"),
                [0; 8]
            );
            let lease = pool
                .open_xudp_context(0, &target, &context, "socks")
                .await
                .unwrap();
            assert!(
                old.carriers.lock().unwrap().is_empty(),
                "DeferredMux must not dial before its first payload"
            );
            retire(&dispatcher, "mutable");
            dispatcher.add_outbound(&outbound(&new)).unwrap();
            drop(entry);
            drop(pool);
            lease
                .send(Target::from_destination(Network::Udp, &target), b"lazy")
                .await
                .unwrap();
            assert_eq!(lease.recv().await.unwrap().1, b"old/lazy");
            assert!(new.carriers.lock().unwrap().is_empty());
            let carrier = old.carriers.lock().unwrap()[0].clone();
            drop(lease);
            collected(weak).await;
            let _ = timeout(Duration::from_secs(1), carrier.closed())
                .await
                .expect("unused carrier closes after lease drop");
            dispatcher.cancel.cancel();
        })
        .await
        .unwrap();
    }
}
