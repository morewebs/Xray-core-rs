//! Source UDP dispatcher ownership: one routed link until it closes.
//!
//! `transport/internet/udp/dispatcher.go` chooses a link only when none is
//! alive. Its one-minute expiry advances on downlink reads, never on writes.
//! The inbound cone setting determines the destination used to reopen a link;
//! packets on a live link retain their own destination metadata.
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::Duration,
};

use tokio::{
    net::UdpSocket,
    sync::{Mutex, mpsc, oneshot, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

use super::{
    mux_runtime::XudpLease,
    udp::{DispatchAction, DispatchContext, UdpDispatcher},
};
use crate::{
    features::stats::TrafficCounters,
    mux::{Network, Target},
};

pub(super) fn cone_from_environment() -> bool {
    std::env::var("xray.cone.disabled")
        .ok()
        .or_else(|| std::env::var("XRAY_CONE_DISABLED").ok())
        .as_deref()
        != Some("true")
}

pub(super) type ForwardFuture = Pin<Box<dyn Future<Output = io::Result<bool>> + Send>>;

pub(super) type ReplyFuture = Pin<Box<dyn Future<Output = ()> + Send>>;
pub(super) type ReplyHandler = Arc<dyn Fn(Reply) -> ReplyFuture + Send + Sync>;

/// Queued replies carry an epoch so consumers can reject a retired link even
/// when replacement happened after the reply was placed in their queue.
pub(super) struct Reply {
    pub target: Target,
    pub payload: Vec<u8>,
    epoch: u64,
    current: Arc<AtomicU64>,
}

impl Reply {
    pub(super) fn is_current(&self) -> bool {
        self.current.load(Ordering::Acquire) == self.epoch
    }
}

struct QueuedPacket {
    context: DispatchContext,
    target: Target,
    payload: Vec<u8>,
    protocol: &'static str,
    deadline: Instant,
    completed: oneshot::Sender<io::Result<bool>>,
}

struct State {
    first: Option<DispatchContext>,
    link: Option<Arc<Link>>,
}

/// This owner is scoped to an authenticated inbound association, rather than
/// an individual destination. Dropping it closes its native lease immediately.
pub(super) struct Association {
    inner: Arc<Inner>,
}

struct Inner {
    dispatcher: Arc<dyn UdpDispatcher>,
    cone: bool,
    state: Mutex<State>,
    epoch: Arc<AtomicU64>,
    stop: CancellationToken,
    reply: ReplyHandler,
    idle: Duration,
    operation: Duration,
    uplink_activity: bool,
    packets: OnceLock<mpsc::Sender<QueuedPacket>>,
}

enum Relay {
    Direct {
        socket: UdpSocket,
        counters: TrafficCounters,
        fallback: Target,
    },
    Lease(Arc<XudpLease>),
}

struct Link {
    relay: Relay,
    stop: CancellationToken,
    closed: AtomicBool,
    activity: watch::Sender<Instant>,
    uplink_activity: bool,
}

impl Link {
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.stop.cancel();
        if let Relay::Lease(lease) = &self.relay {
            lease.cancel_native();
        }
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
            || self.stop.is_cancelled()
            || matches!(&self.relay, Relay::Lease(lease) if lease.is_closed())
    }

    async fn send(&self, target: &Target, payload: &[u8]) -> io::Result<()> {
        if self.uplink_activity {
            self.activity.send_replace(Instant::now());
        }
        match &self.relay {
            Relay::Direct {
                socket, counters, ..
            } => {
                let sent = socket.send(payload).await?;
                if sent != payload.len() {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, "short UDP send"));
                }
                counters.add_uplink(sent);
                Ok(())
            }
            Relay::Lease(lease) => lease.send(target.clone(), payload).await,
        }
    }

    async fn recv(&self, buffer: &mut [u8]) -> io::Result<Option<(Target, Vec<u8>)>> {
        match &self.relay {
            Relay::Direct {
                socket,
                counters,
                fallback,
            } => {
                let received = socket.recv(buffer).await?;
                counters.add_downlink(received);
                Ok(Some((fallback.clone(), buffer[..received].to_vec())))
            }
            Relay::Lease(lease) => Ok(lease.recv().await),
        }
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.close();
    }
}

impl Association {
    pub(super) fn new(
        dispatcher: Arc<dyn UdpDispatcher>,
        cone: bool,
        parent: &CancellationToken,
        reply: ReplyHandler,
        idle: Duration,
        operation: Duration,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                dispatcher,
                cone,
                state: Mutex::new(State {
                    first: None,
                    link: None,
                }),
                epoch: Arc::new(AtomicU64::new(0)),
                stop: parent.child_token(),
                reply,
                idle,
                operation,
                uplink_activity: false,
                packets: OnceLock::new(),
            }),
        }
    }

    pub(super) fn enqueue(
        self: &Arc<Self>,
        context: DispatchContext,
        target: Target,
        payload: Vec<u8>,
        protocol: &'static str,
    ) -> ForwardFuture {
        self.inner.enqueue(context, target, payload, protocol)
    }
    pub(super) fn close(&self) {
        self.inner.close();
    }
    pub(super) async fn send(
        &self,
        context: DispatchContext,
        target: &Target,
        payload: &[u8],
        protocol: &'static str,
    ) -> io::Result<bool> {
        self.inner.send(context, target, payload, protocol).await
    }
    /// singbridge's 300s wrapper updates its timer for writes as well as reads.
    pub(super) fn with_bidirectional_activity(mut self) -> Self {
        Arc::get_mut(&mut self.inner)
            .expect("configure association before enqueue")
            .uplink_activity = true;
        self
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        self.inner.close();
    }
}

impl Inner {
    /// Called synchronously by the parser before it spawns a completion job.
    /// One bounded FIFO reader preserves packet order across slow route setup.
    pub(super) fn enqueue(
        self: &Arc<Self>,
        context: DispatchContext,
        target: Target,
        payload: Vec<u8>,
        protocol: &'static str,
    ) -> ForwardFuture {
        let packets = self.packets.get_or_init(|| {
            let (sender, mut receiver) = mpsc::channel::<QueuedPacket>(64);
            let owner = Arc::downgrade(self);
            let stop = self.stop.clone();
            tokio::spawn(async move {
                loop {
                    let queued = tokio::select! { biased;
                        _ = stop.cancelled() => break,
                        queued = receiver.recv() => queued,
                    };
                    let Some(queued) = queued else {
                        break;
                    };
                    let Some(owner) = owner.upgrade() else {
                        break;
                    };
                    let result = tokio::time::timeout_at(
                        queued.deadline,
                        owner.send(
                            queued.context,
                            &queued.target,
                            &queued.payload,
                            queued.protocol,
                        ),
                    )
                    .await
                    .unwrap_or_else(|_| {
                        Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "UDP queued packet expired",
                        ))
                    });
                    let _ = queued.completed.send(result);
                }
            });
            sender
        });
        let (completed, result) = oneshot::channel();
        let queued = QueuedPacket {
            context,
            target,
            payload,
            protocol,
            deadline: Instant::now() + self.operation,
            completed,
        };
        if packets.try_send(queued).is_err() {
            return Box::pin(async {
                Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "UDP association queue full or closed",
                ))
            });
        }
        Box::pin(async move {
            result.await.unwrap_or_else(|_| {
                Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "UDP association closed",
                ))
            })
        })
    }

    pub(super) fn close(&self) {
        self.stop.cancel();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        if let Ok(state) = self.state.try_lock()
            && let Some(link) = &state.link
        {
            link.close();
        }
    }

    /// A policy drop does not create a live link. Future packets retry routing,
    /// using the source inbound's first destination when cone mode is enabled.
    pub(super) async fn send(
        &self,
        context: DispatchContext,
        target: &Target,
        payload: &[u8],
        inbound_protocol: &'static str,
    ) -> io::Result<bool> {
        let operation = async {
            let mut state = self.state.lock().await;
            if state.first.is_none() {
                state.first = Some(context.clone());
            }
            if state.link.as_ref().is_some_and(|link| link.is_closed()) {
                if let Some(link) = state.link.take() {
                    link.close();
                }
                // Invalidate old queued replies before a possibly slow DNS lookup.
                self.epoch.fetch_add(1, Ordering::AcqRel);
            }
            if state.link.is_none() {
                let selected = if self.cone {
                    state.first.as_ref().expect("first UDP context set").clone()
                } else {
                    context
                };
                let fallback = Target::from_destination(Network::Udp, &selected.destination);
                let action = self
                    .dispatcher
                    .dispatch_link(selected, payload, inbound_protocol)
                    .await?;
                let relay = match action {
                    DispatchAction::Drop => return Ok(false),
                    DispatchAction::Xudp { lease } => Relay::Lease(lease),
                    DispatchAction::Direct(endpoint) => {
                        direct(endpoint, TrafficCounters::default(), fallback).await?
                    }
                    DispatchAction::TrackedDirect {
                        target, counters, ..
                    } => direct(target, counters, fallback).await?,
                };
                let link = Arc::new(Link {
                    relay,
                    stop: self.stop.child_token(),
                    closed: AtomicBool::new(false),
                    activity: watch::channel(Instant::now()).0,
                    uplink_activity: self.uplink_activity,
                });
                let epoch = self.epoch.fetch_add(1, Ordering::AcqRel) + 1;
                self.pump(link.clone(), epoch);
                state.link = Some(link);
            }
            let link = state.link.as_ref().expect("UDP link created");
            match link.send(target, payload).await {
                Ok(()) => Ok(true),
                Err(error) => {
                    link.close();
                    self.epoch.fetch_add(1, Ordering::AcqRel);
                    Err(error)
                }
            }
        };
        tokio::select! {
            biased;
            _ = self.stop.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "UDP association cancelled")),
            result = tokio::time::timeout(self.operation, operation) => result.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "UDP dispatch or send timeout"))?,
        }
    }

    fn pump(&self, link: Arc<Link>, epoch: u64) {
        let current = self.epoch.clone();
        let reply = self.reply.clone();
        let idle = self.idle;
        tokio::spawn(async move {
            let mut buffer = vec![0; 65_535];
            let mut changes = link.activity.subscribe();
            let expiry = async {
                loop {
                    let deadline = *changes.borrow_and_update() + idle;
                    tokio::select! {
                        _ = tokio::time::sleep_until(deadline) => break,
                        changed = changes.changed() => if changed.is_err() { break; },
                    }
                }
            };
            let receive = async {
                loop {
                    let Ok(Some((target, payload))) = link.recv(&mut buffer).await else {
                        break;
                    };
                    link.activity.send_replace(Instant::now());
                    if current.load(Ordering::Acquire) != epoch {
                        break;
                    }
                    reply(Reply {
                        target,
                        payload,
                        epoch,
                        current: current.clone(),
                    })
                    .await;
                }
            };
            tokio::select! {
                biased;
                _ = link.stop.cancelled() => (),
                _ = expiry => (),
                _ = receive => (),
            }
            link.close();
            // A detached old reader must never invalidate its replacement.
            let _ = current.compare_exchange(
                epoch,
                epoch.wrapping_add(1),
                Ordering::AcqRel,
                Ordering::Acquire,
            );
        });
    }
}

impl Drop for Inner {
    fn drop(&mut self) {
        self.stop.cancel();
        self.epoch.fetch_add(1, Ordering::AcqRel);
        if let Some(link) = self.state.get_mut().link.take() {
            link.close();
        }
    }
}

async fn direct(
    mut endpoint: std::net::SocketAddr,
    counters: TrafficCounters,
    fallback: Target,
) -> io::Result<Relay> {
    endpoint.set_ip(super::udp::canonical_ip(endpoint.ip()));
    if !super::udp::valid_endpoint(endpoint) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid admitted UDP endpoint",
        ));
    }
    let socket = UdpSocket::bind(if endpoint.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .await?;
    socket.connect(endpoint).await?;
    Ok(Relay::Direct {
        socket,
        counters,
        fallback,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::{Address, Destination};
    use std::{net::SocketAddr, sync::Mutex as SyncMutex};
    use tokio::sync::mpsc;

    fn context(port: u16) -> DispatchContext {
        DispatchContext {
            session: None,
            destination: Destination {
                address: Address::Domain("original.parity.test".into()),
                port,
            },
            source: SocketAddr::from(([127, 0, 0, 1], 33001)),
            inbound_tag: "inbound".into(),
            user: "user".into(),
            network: "udp",
        }
    }

    fn replies() -> (ReplyHandler, mpsc::Receiver<Reply>) {
        let (sender, receiver) = mpsc::channel(8);
        let handler: ReplyHandler = Arc::new(move |reply| {
            let sender = sender.clone();
            Box::pin(async move {
                let _ = sender.send(reply).await;
            })
        });
        (handler, receiver)
    }

    #[tokio::test]
    async fn selected_direct_link_and_original_reply_address_survive_target_changes() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = echo.local_addr().unwrap();
        let visited = Arc::new(SyncMutex::new(Vec::new()));
        let recorded = visited.clone();
        let dispatcher: Arc<dyn UdpDispatcher> = Arc::new(move |context: DispatchContext| {
            recorded.lock().unwrap().push(context.destination);
            async move { Ok(DispatchAction::Direct(endpoint)) }
        });
        let (handler, mut received) = replies();
        let association = Association::new(
            dispatcher,
            false,
            &CancellationToken::new(),
            handler,
            Duration::from_secs(60),
            Duration::from_secs(5),
        );
        let first = context(40001);
        let target = Target::from_destination(Network::Udp, &first.destination);
        let mut packet = [0; 64];
        for (request, payload) in [
            (first.clone(), b"one".as_slice()),
            (context(40002), b"two".as_slice()),
        ] {
            let changing = Target::from_destination(Network::Udp, &request.destination);
            assert!(
                association
                    .send(request, &changing, payload, "socks")
                    .await
                    .unwrap()
            );
            let (count, origin) = echo.recv_from(&mut packet).await.unwrap();
            assert_eq!(&packet[..count], payload);
            echo.send_to(&packet[..count], origin).await.unwrap();
            let reply = received.recv().await.unwrap();
            assert!(reply.is_current());
            assert_eq!(reply.target, target);
            assert_eq!(reply.payload, payload);
        }
        assert_eq!(*visited.lock().unwrap(), [first.destination]);
    }

    #[tokio::test]
    async fn queued_ingress_order_survives_reverse_polling_of_completion_futures() {
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = sink.local_addr().unwrap();
        let selected = Arc::new(SyncMutex::new(Vec::new()));
        let visited = selected.clone();
        let dispatcher: Arc<dyn UdpDispatcher> = Arc::new(move |context: DispatchContext| {
            visited.lock().unwrap().push(context.destination);
            async move { Ok(DispatchAction::Direct(endpoint)) }
        });
        let (handler, _) = replies();
        let association = Arc::new(Association::new(
            dispatcher,
            false,
            &CancellationToken::new(),
            handler,
            Duration::from_secs(60),
            Duration::from_secs(5),
        ));
        let first = context(40001);
        let second = context(40002);
        let queued_first = association.enqueue(
            first.clone(),
            Target::from_destination(Network::Udp, &first.destination),
            b"first".to_vec(),
            "socks",
        );
        let queued_second = association.enqueue(
            second.clone(),
            Target::from_destination(Network::Udp, &second.destination),
            b"second".to_vec(),
            "socks",
        );
        assert!(queued_second.await.unwrap());
        assert!(queued_first.await.unwrap());
        let mut buffer = [0; 64];
        let (count, origin) = sink.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..count], b"first");
        let (count, next_origin) = sink.recv_from(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..count], b"second");
        assert_eq!(origin, next_origin);
        assert_eq!(*selected.lock().unwrap(), [first.destination]);
    }

    #[tokio::test]
    async fn dropping_last_external_owner_cancels_queued_slow_dns() {
        struct PendingGuard(Arc<AtomicBool>);
        impl Drop for PendingGuard {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        let cancelled = Arc::new(AtomicBool::new(false));
        let observed = cancelled.clone();
        let started = Arc::new(tokio::sync::Notify::new());
        let dispatched = started.clone();
        let dispatcher: Arc<dyn UdpDispatcher> = Arc::new(move |_context: DispatchContext| {
            let started = dispatched.clone();
            let cancelled = cancelled.clone();
            async move {
                let _guard = PendingGuard(cancelled);
                started.notify_one();
                std::future::pending::<()>().await;
                Ok(DispatchAction::Drop)
            }
        });
        let (handler, _) = replies();
        let association = Arc::new(Association::new(
            dispatcher,
            false,
            &CancellationToken::new(),
            handler,
            Duration::from_secs(60),
            Duration::from_secs(5),
        ));
        let weak = Arc::downgrade(&association);
        let request = context(40001);
        let target = Target::from_destination(Network::Udp, &request.destination);
        let queued = association.enqueue(request, target, b"queued".to_vec(), "socks");
        tokio::time::timeout(Duration::from_secs(1), started.notified())
            .await
            .unwrap();
        drop(association);
        assert!(
            weak.upgrade().is_none(),
            "FIFO worker retained external owner"
        );
        let result = tokio::time::timeout(Duration::from_millis(100), queued)
            .await
            .unwrap();
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert!(
            observed.load(Ordering::Acquire),
            "queued DNS future survived owner drop"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn uplink_does_not_extend_downlink_expiry_and_cone_controls_reopening() {
        for cone in [true, false] {
            let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let endpoint = sink.local_addr().unwrap();
            let visited = Arc::new(SyncMutex::new(Vec::new()));
            let recorded = visited.clone();
            let dispatcher: Arc<dyn UdpDispatcher> = Arc::new(move |context: DispatchContext| {
                recorded.lock().unwrap().push(context.destination);
                async move { Ok(DispatchAction::Direct(endpoint)) }
            });
            let (handler, _) = replies();
            let association = Association::new(
                dispatcher,
                cone,
                &CancellationToken::new(),
                handler,
                Duration::from_secs(60),
                Duration::from_secs(5),
            );
            let first = context(40001);
            let last = context(40003);
            let target = Target::from_destination(Network::Udp, &first.destination);
            association
                .send(first.clone(), &target, b"first", "socks")
                .await
                .unwrap();
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_secs(30)).await;
            association
                .send(context(40002), &target, b"busy uplink", "socks")
                .await
                .unwrap();
            tokio::time::advance(Duration::from_secs(31)).await;
            tokio::task::yield_now().await;
            association
                .send(last.clone(), &target, b"reopened", "socks")
                .await
                .unwrap();
            assert_eq!(
                *visited.lock().unwrap(),
                [
                    first.destination.clone(),
                    if cone {
                        first.destination
                    } else {
                        last.destination
                    }
                ]
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn singbridge_uplink_extends_its_separate_idle_deadline() {
        let sink = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = sink.local_addr().unwrap();
        let calls = Arc::new(AtomicU64::new(0));
        let recorded = calls.clone();
        let dispatcher: Arc<dyn UdpDispatcher> = Arc::new(move |_context: DispatchContext| {
            recorded.fetch_add(1, Ordering::AcqRel);
            async move { Ok(DispatchAction::Direct(endpoint)) }
        });
        let (handler, _) = replies();
        let association = Association::new(
            dispatcher,
            false,
            &CancellationToken::new(),
            handler,
            Duration::from_secs(60),
            Duration::from_secs(5),
        )
        .with_bidirectional_activity();
        let context = context(40001);
        let target = Target::from_destination(Network::Udp, &context.destination);
        association
            .send(context.clone(), &target, b"first", "shadowsocks-2022")
            .await
            .unwrap();
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(30)).await;
        association
            .send(context.clone(), &target, b"uplink", "shadowsocks-2022")
            .await
            .unwrap();
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::task::yield_now().await;
        association
            .send(context, &target, b"still same link", "shadowsocks-2022")
            .await
            .unwrap();
        assert_eq!(calls.load(Ordering::Acquire), 1);
    }

    #[tokio::test]
    async fn dropped_policy_is_retried_and_closed_owner_invalidates_queued_replies() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let endpoint = echo.local_addr().unwrap();
        let calls = Arc::new(AtomicU64::new(0));
        let count = calls.clone();
        let dispatcher: Arc<dyn UdpDispatcher> = Arc::new(move |_context: DispatchContext| {
            let dropped = count.fetch_add(1, Ordering::AcqRel) == 0;
            async move {
                Ok(if dropped {
                    DispatchAction::Drop
                } else {
                    DispatchAction::Direct(endpoint)
                })
            }
        });
        let (handler, mut replies) = replies();
        let association = Association::new(
            dispatcher,
            true,
            &CancellationToken::new(),
            handler,
            Duration::from_secs(60),
            Duration::from_secs(5),
        );
        let context = context(40001);
        let target = Target::from_destination(Network::Udp, &context.destination);
        assert!(
            !association
                .send(context.clone(), &target, b"drop", "socks")
                .await
                .unwrap()
        );
        assert!(
            association
                .send(context, &target, b"pass", "socks")
                .await
                .unwrap()
        );
        let mut packet = [0; 64];
        let (count, origin) = echo.recv_from(&mut packet).await.unwrap();
        echo.send_to(&packet[..count], origin).await.unwrap();
        let reply = replies.recv().await.unwrap();
        assert!(reply.is_current());
        drop(association);
        assert!(!reply.is_current());
        assert_eq!(calls.load(Ordering::Acquire), 2);
    }

    #[tokio::test]
    async fn native_lease_is_cancelled_when_its_owner_drops() {
        let stop = CancellationToken::new();
        let observed = stop.clone();
        let (packets, mut packet_reader) = mpsc::channel(1);
        let (_reply_writer, replies) = mpsc::channel(1);
        let first = context(40001);
        let target = Target::from_destination(Network::Udp, &first.destination);
        let lease = XudpLease::native(0, &first.destination, packets, replies, stop);
        let dispatcher: Arc<dyn UdpDispatcher> = Arc::new(move |_context: DispatchContext| {
            let lease = lease.clone();
            async move { Ok(DispatchAction::Xudp { lease }) }
        });
        let (handler, _) = self::replies();
        let association = Association::new(
            dispatcher,
            false,
            &CancellationToken::new(),
            handler,
            Duration::from_secs(60),
            Duration::from_secs(5),
        );
        association
            .send(first, &target, b"packet", "socks")
            .await
            .unwrap();
        assert_eq!(
            packet_reader.recv().await.unwrap(),
            (target, b"packet".to_vec())
        );
        assert!(!observed.is_cancelled());
        drop(association);
        assert!(observed.is_cancelled());
    }
}
