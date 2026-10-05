//! One authenticated ordinary VLESS/VMess UDP session, with a fixed target.
use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context, Result, ensure};
use tokio::{net::UdpSocket, sync::watch, time::Instant};
use tokio_util::sync::CancellationToken;

use super::{
    Dispatcher,
    mux_runtime::XudpLease,
    udp::{DispatchAction, DispatchContext},
};
use crate::{
    features::stats::TrafficCounters,
    mux::{Network, Target},
    protocol::{Request, packet_stream::PacketStream},
};

pub(super) enum Relay {
    Socket(UdpSocket, TrafficCounters),
    Lease(Arc<XudpLease>),
    Drop,
}

impl Drop for Relay {
    fn drop(&mut self) {
        if let Self::Lease(lease) = self {
            lease.cancel_native();
        }
    }
}

impl Relay {
    pub(super) async fn from_action(action: DispatchAction) -> Result<Self> {
        let (endpoint, counters) = match action {
            DispatchAction::Drop => return Ok(Self::Drop),
            DispatchAction::Xudp { lease } => return Ok(Self::Lease(lease)),
            DispatchAction::Direct(endpoint) => (endpoint, Default::default()),
            DispatchAction::TrackedDirect {
                target, counters, ..
            } => (target, counters),
        };
        let socket = UdpSocket::bind(if endpoint.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })
        .await?;
        socket.connect(endpoint).await?;
        Ok(Self::Socket(socket, counters))
    }

    pub(super) async fn send(&self, target: &Target, packet: &[u8]) -> Result<()> {
        match self {
            Self::Socket(socket, counters) => {
                let count = socket.send(packet).await?;
                ensure!(count == packet.len(), "short ordinary proxy UDP send");
                counters.add_uplink(count);
            }
            Self::Lease(lease) => lease.send(target.clone(), packet).await?,
            Self::Drop => (),
        }
        Ok(())
    }

    pub(super) async fn recv(&self, buffer: &mut [u8]) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Socket(socket, counters) => {
                let count = socket.recv(buffer).await?;
                counters.add_downlink(count);
                Ok(Some(buffer[..count].to_vec()))
            }
            Self::Lease(lease) => Ok(lease.recv().await.map(|(_, packet)| packet)),
            Self::Drop => std::future::pending().await,
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve(
    mut packets: PacketStream,
    request: Request,
    source: SocketAddr,
    bound: SocketAddr,
    dispatcher: &Dispatcher,
    tag: &str,
    cancel: &CancellationToken,
    inbound_protocol: &'static str,
) -> Result<()> {
    let policy = dispatcher.policy.for_level(request.level);
    let idle = policy.timeouts.connection_idle;
    ensure!(!idle.is_zero(), "proxy session inactivity timeout");
    let user = dispatcher
        .stats
        .as_ref()
        .map(|stats| {
            stats.user_session(
                &request.user,
                &super::source_ip_string(source),
                policy.stats,
            )
        })
        .unwrap_or_default();
    let udp = dispatcher
        .udp
        .as_ref()
        .context("ordinary proxy UDP dispatcher unavailable")?;
    let target = Target::from_destination(Network::Udp, &request.destination);
    let context = DispatchContext {
        session: Some(super::udp::SessionMetadata::proxy(
            inbound_protocol,
            request.level,
            (bound.port() != 0).then_some(bound),
        )),
        destination: request.destination,
        source,
        inbound_tag: tag.into(),
        user: request.user.into(),
        network: "udp",
    };
    let (activity, mut changes) = watch::channel(Instant::now());
    let expiry = async {
        loop {
            let deadline = *changes.borrow_and_update() + idle;
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => return,
                changed = changes.changed() => if changed.is_err() { return },
            }
        }
    };
    let exchange = async {
        let first = loop {
            let Some(packet) = packets.recv().await? else {
                return Ok(());
            };
            if !packet.is_empty() {
                break packet;
            }
        };
        activity.send_replace(Instant::now());
        let relay =
            Relay::from_action(udp.dispatch_link(context, &first, inbound_protocol).await?).await?;
        relay.send(&target, &first).await?;
        user.traffic.add_uplink(first.len());
        let mut buffer = vec![0; 65_535];
        loop {
            tokio::select! {
                packet = packets.recv() => {
                    let Some(packet) = packet? else { return Ok(()) };
                    if packet.is_empty() { continue; }
                    relay.send(&target, &packet).await?;
                    user.traffic.add_uplink(packet.len());
                    activity.send_replace(Instant::now());
                }
                packet = relay.recv(&mut buffer) => {
                    let Some(packet) = packet? else { return Ok(()) };
                    packets.send(&packet).await?;
                    user.traffic.add_downlink(packet.len());
                    activity.send_replace(Instant::now());
                }
            }
        }
    };
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Ok(()),
        _ = expiry => Ok(()),
        result = exchange => result,
    }
}
