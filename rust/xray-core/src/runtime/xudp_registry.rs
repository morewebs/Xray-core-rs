//! Runtime-wide XUDP links and replaceable carrier attachments.
use std::{
    io,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use tokio::{
    net::UdpSocket,
    sync::watch,
    time::{Instant, timeout},
};
use tokio_util::sync::CancellationToken;

use super::{
    Dispatcher,
    mux_runtime::XudpLease,
    udp::{DispatchAction, DispatchContext},
};
use crate::{
    features::stats::{TrafficCounters, UserSessionStats},
    mux::{
        Network, SessionSender, Target,
        xudp::{ASSOCIATION_RETENTION, AssociationRegistry, GlobalId},
    },
};

#[derive(Default)]
pub(super) struct XudpRegistry {
    entries: Mutex<AssociationRegistry<Association>>,
}

struct Attachment {
    generation: u64,
    sender: SessionSender,
    stop: CancellationToken,
}

pub(super) struct Association {
    context: DispatchContext,
    link: tokio::sync::Mutex<Option<Arc<Link>>>,
    attachment: Mutex<Option<Attachment>>,
    stop: CancellationToken,
    activity: watch::Sender<Instant>,
    idle: Duration,
    inbound_protocol: &'static str,
    user: UserSessionStats,
}

enum Link {
    Direct {
        socket: UdpSocket,
        target: Target,
        counters: TrafficCounters,
    },
    Proxy(Arc<XudpLease>),
    Drop,
}

impl Drop for Link {
    fn drop(&mut self) {
        if let Self::Proxy(lease) = self {
            lease.cancel_native();
        }
    }
}

impl Drop for Association {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

pub(super) struct Attached {
    pub association: Arc<Association>,
    pub stop: CancellationToken,
    registry: Weak<XudpRegistry>,
    id: Option<GlobalId>,
    generation: u64,
}

impl Drop for Attached {
    fn drop(&mut self) {
        self.stop.cancel();
        {
            let mut attachment = self
                .association
                .attachment
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if attachment
                .as_ref()
                .is_some_and(|value| value.generation == self.generation)
            {
                *attachment = None;
            }
        }
        let (Some(id), Some(registry)) = (self.id, self.registry.upgrade()) else {
            return;
        };
        let detached = registry
            .entries
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .detach(id, self.generation, std::time::Instant::now());
        if detached {
            let weak = Arc::downgrade(&registry);
            // The timer holds no resource or registry alive. Generation checks
            // in expire leave a replacement's active lease untouched.
            tokio::spawn(async move {
                tokio::time::sleep(ASSOCIATION_RETENTION + Duration::from_millis(1)).await;
                if let Some(registry) = weak.upgrade() {
                    registry
                        .entries
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .expire(std::time::Instant::now());
                }
            });
        }
    }
}

impl XudpRegistry {
    pub(super) fn attach(
        self: &Arc<Self>,
        id: Option<GlobalId>,
        context: DispatchContext,
        level: u32,
        inbound_protocol: &'static str,
        dispatcher: &Dispatcher,
        sender: SessionSender,
    ) -> io::Result<Attached> {
        let create = || {
            let policy = dispatcher.policy.for_level(level);
            let (activity, _) = watch::channel(Instant::now());
            Ok(Association {
                context: context.clone(),
                link: Default::default(),
                attachment: Default::default(),
                stop: dispatcher.cancel.child_token(),
                activity,
                idle: policy.timeouts.connection_idle,
                inbound_protocol,
                user: dispatcher
                    .stats
                    .as_ref()
                    .map(|stats| {
                        stats.user_session(
                            &context.user,
                            &super::source_ip_string(context.source),
                            policy.stats,
                        )
                    })
                    .unwrap_or_default(),
            })
        };
        let id = id.filter(|id| *id != [0; 8]);
        let (association, generation) = if let Some(id) = id {
            let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
            entries.expire(std::time::Instant::now());
            let mut lease = entries.acquire(id, std::time::Instant::now(), create)?;
            if lease.resource.stop.is_cancelled() {
                entries.remove(&id, lease.generation);
                lease = entries.acquire(id, std::time::Instant::now(), create)?;
            }
            (lease.resource, lease.generation)
        } else {
            (Arc::new(create()?), 0)
        };
        let stop = dispatcher.cancel.child_token();
        {
            let mut attachment = association
                .attachment
                .lock()
                .unwrap_or_else(|p| p.into_inner());
            if let Some(previous) = attachment.take() {
                previous.stop.cancel();
            }
            *attachment = Some(Attachment {
                generation,
                sender,
                stop: stop.clone(),
            });
        }
        Ok(Attached {
            association,
            stop,
            registry: Arc::downgrade(self),
            id,
            generation,
        })
    }
}

impl Association {
    pub(super) async fn closed(&self) {
        self.stop.cancelled().await;
    }
    pub(super) async fn forward(
        self: &Arc<Self>,
        dispatcher: &Dispatcher,
        target: Target,
        payload: &[u8],
        cancel: &CancellationToken,
    ) -> Result<()> {
        ensure!(!self.idle.is_zero(), "XUDP inactivity timeout");
        let operation = async {
            let mut stored = self.link.lock().await;
            let link = match stored.as_ref() {
                Some(link) => link.clone(),
                None => {
                    let udp = dispatcher
                        .udp
                        .as_ref()
                        .context("XUDP dispatcher unavailable")?;
                    // The first link keeps its routing context across Keep
                    // frames and reconnects, just as common/mux/server.go.
                    let link = match udp
                        .dispatch_link(self.context.clone(), payload, self.inbound_protocol)
                        .await?
                    {
                        DispatchAction::Drop => Link::Drop,
                        DispatchAction::Xudp { lease } => Link::Proxy(lease),
                        action => {
                            let (endpoint, counters) = match action {
                                DispatchAction::Direct(endpoint) => (endpoint, Default::default()),
                                DispatchAction::TrackedDirect {
                                    target, counters, ..
                                } => (target, counters),
                                _ => unreachable!(),
                            };
                            let socket = UdpSocket::bind(if endpoint.is_ipv4() {
                                "0.0.0.0:0"
                            } else {
                                "[::]:0"
                            })
                            .await?;
                            socket.connect(endpoint).await?;
                            Link::Direct {
                                socket,
                                target: Target::from_destination(Network::Udp, &endpoint.into()),
                                counters,
                            }
                        }
                    };
                    let link = Arc::new(link);
                    *stored = Some(link.clone());
                    Self::pump(
                        Arc::downgrade(self),
                        link.clone(),
                        self.stop.clone(),
                        self.activity.subscribe(),
                        self.idle,
                    );
                    link
                }
            };
            drop(stored);
            match link.as_ref() {
                Link::Direct {
                    socket, counters, ..
                } => {
                    let count = socket.send(payload).await?;
                    ensure!(count == payload.len(), "short XUDP send");
                    counters.add_uplink(count);
                }
                Link::Proxy(lease) => lease.send(target, payload).await?,
                Link::Drop => (),
            }
            self.user.traffic.add_uplink(payload.len());
            self.activity.send_replace(Instant::now());
            Ok(())
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(io::Error::new(io::ErrorKind::Interrupted, "XUDP attachment replaced").into()),
            _ = self.stop.cancelled() => Err(io::Error::new(io::ErrorKind::BrokenPipe, "XUDP link expired").into()),
            result = timeout(self.idle.min(super::udp::Limits::default().operation_timeout), operation) => result.context("XUDP forwarding timed out")?,
        }
    }

    fn pump(
        association: Weak<Self>,
        link: Arc<Link>,
        stop: CancellationToken,
        mut activity: watch::Receiver<Instant>,
        idle: Duration,
    ) {
        tokio::spawn(async move {
            let mut buffer = vec![0; 65_535];
            loop {
                let deadline = *activity.borrow_and_update() + idle;
                let received = async {
                    match link.as_ref() {
                        Link::Direct {
                            socket,
                            target,
                            counters,
                        } => {
                            let count = socket.recv(&mut buffer).await?;
                            counters.add_downlink(count);
                            Ok(Some((target.clone(), buffer[..count].to_vec())))
                        }
                        Link::Proxy(lease) => Ok(lease.recv().await),
                        Link::Drop => {
                            std::future::pending::<io::Result<Option<(Target, Vec<u8>)>>>().await
                        }
                    }
                };
                let reply = tokio::select! {
                    biased;
                    _ = stop.cancelled() => break,
                    _ = tokio::time::sleep_until(deadline) => break,
                    changed = activity.changed() => { if changed.is_err() { break; } continue; },
                    result = received => match result { Ok(Some(reply)) => reply, _ => break },
                };
                let Some(association) = association.upgrade() else {
                    break;
                };
                association.activity.send_replace(Instant::now());
                association.user.traffic.add_downlink(reply.1.len());
                let attachment = association
                    .attachment
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .as_ref()
                    .map(|value| (value.sender.clone(), value.stop.clone()));
                // Detached links continue receiving and discard their replies;
                // reconnects attach a fresh writer without replacing the NAT.
                if let Some((sender, replaced)) = attachment {
                    // Source freedom's final-mask wrapper uses its sequential
                    // reader, which emits no per-packet endpoint metadata.
                    let endpoint = if matches!(link.as_ref(), Link::Direct { .. }) {
                        None
                    } else {
                        Some(reply.0)
                    };
                    tokio::select! {
                        biased;
                        _ = stop.cancelled() => break,
                        _ = replaced.cancelled() => (),
                        _ = timeout(idle.min(Duration::from_secs(5)), sender.send(&reply.1, endpoint)) => (),
                    }
                }
            }
            stop.cancel();
        });
    }
}
