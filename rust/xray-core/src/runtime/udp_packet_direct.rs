//! Freedom's raw-protobuf SenderSettings=None system PacketConn branch.
//!
//! A present SenderConfig initializes FinalMask and uses the separate wrapper
//! which pins the dial endpoint. Only the absent-Sender branch preserves UDP
//! metadata, using the first selected handler and one unconnected socket.
use std::{
    collections::HashMap,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

use rand::Rng;
use tokio::{net::UdpSocket, sync::mpsc};
use tokio_util::sync::CancellationToken;

use super::{
    mux_runtime::{NativePacket, XudpLease},
    udp_routing::UdpResolver,
};
use crate::{
    address::{Address, Destination},
    features::stats::TrafficCounters,
    mux::{Network, Target},
    protocol::freedom::{DomainStrategy, FinalRules},
};

pub(super) struct Settings {
    pub initial: Destination,
    pub dial: Destination,
    pub endpoint: SocketAddr,
    pub redirect: Option<Destination>,
    pub final_rules: FinalRules,
    pub strategy: DomainStrategy,
    pub resolver: Arc<dyn UdpResolver>,
    pub origin: Arc<str>,
    pub counters: TrafficCounters,
}

/// AsIs uses system DNS; UseIP failure may fall back to it; ForceIP cannot.
pub(super) async fn resolve(
    host: &str,
    strategy: DomainStrategy,
    resolver: &dyn UdpResolver,
) -> io::Result<Vec<IpAddr>> {
    if strategy.has_strategy() {
        let mut answers = resolver
            .resolve_options(host.into(), strategy.preferred_families())
            .await;
        if !answers.as_ref().is_ok_and(|ips| !ips.is_empty())
            && let Some(options) = strategy.fallback_families()
        {
            answers = resolver.resolve_options(host.into(), options).await;
        }
        match answers {
            Ok(ips) if !ips.is_empty() => return Ok(ips),
            Err(error) if strategy.is_force() => return Err(error),
            Ok(_) if strategy.is_force() => {
                return Err(io::Error::other(
                    "forced UDP DNS lookup returned no addresses",
                ));
            }
            _ => {}
        }
    }
    Ok(tokio::net::lookup_host((host, 0))
        .await?
        .map(|address| address.ip())
        .collect())
}

pub(super) async fn open(route: usize, settings: Settings) -> io::Result<Arc<XudpLease>> {
    // Go chooses wildcard family from the first dial target and retains that
    // socket for subsequent metadata destinations. No second socket or route.
    let local = if settings.endpoint.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(local).await?;
    let stop = CancellationToken::new();
    let (packets, receiver) = mpsc::channel::<NativePacket>(64);
    let (replies, incoming) = mpsc::channel(64);
    let lease = XudpLease::native(route, &settings.initial, packets, incoming, stop.clone());
    tokio::spawn(async move {
        tokio::select! {
            biased;
            _ = stop.cancelled() => {},
            _ = write_packets(&socket, receiver, &settings) => {},
            _ = read_packets(&socket, replies, &settings) => {},
        }
        stop.cancel();
    });
    Ok(lease)
}

async fn write_packets(
    socket: &UdpSocket,
    mut packets: mpsc::Receiver<NativePacket>,
    settings: &Settings,
) -> io::Result<()> {
    let mut cache = HashMap::new();
    if let Address::Domain(host) = &settings.dial.address {
        cache.insert(host.clone(), settings.endpoint.ip());
    }
    while let Some((target, payload)) = packets.recv().await {
        let destination = settings
            .redirect
            .as_ref()
            .cloned()
            .unwrap_or_else(|| target.destination());
        if target.network != Network::Udp || !super::udp::valid_destination(&destination) {
            continue;
        }
        let ip = match &destination.address {
            Address::Ip(ip) => *ip,
            Address::Domain(host) => match cache.get(host) {
                Some(ip) => *ip,
                None => {
                    // PacketWriter drops a failed lookup while keeping the link.
                    let Ok(ips) =
                        resolve(host, settings.strategy, settings.resolver.as_ref()).await
                    else {
                        continue;
                    };
                    if ips.is_empty() || ips.len() > 4096 {
                        continue;
                    }
                    let ip = ips[rand::thread_rng().gen_range(0..ips.len())];
                    cache.insert(host.clone(), ip);
                    ip
                }
            },
        };
        let ip = super::udp::canonical_ip(ip);
        let endpoint = SocketAddr::new(ip, destination.port);
        if !super::udp::valid_endpoint(endpoint)
            || settings
                .final_rules
                .block_delay(&settings.origin, "udp", ip, destination.port)
                .is_some()
        {
            continue;
        }
        let sent = socket.send_to(&payload, endpoint).await?;
        if sent != payload.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short UDP send"));
        }
        settings.counters.add_uplink(sent);
    }
    Ok(())
}

async fn read_packets(
    socket: &UdpSocket,
    replies: mpsc::Sender<(Target, Vec<u8>)>,
    settings: &Settings,
) -> io::Result<()> {
    let mut buffer = [0; 8192];
    loop {
        let (received, peer) = socket.recv_from(&mut buffer).await?;
        let ip = super::udp::canonical_ip(peer.ip());
        if settings
            .final_rules
            .block_delay(&settings.origin, "udp", ip, peer.port())
            .is_some()
        {
            continue;
        }
        let target = if settings.redirect.is_some() {
            Target::from_destination(Network::Udp, &settings.initial)
        } else {
            // PacketReader restores the original dial domain for its resolved IP.
            let address = if ip == settings.endpoint.ip() {
                settings.dial.address.clone()
            } else {
                Address::Ip(ip)
            };
            Target::from_destination(
                Network::Udp,
                &Destination {
                    address,
                    port: peer.port(),
                },
            )
        };
        settings.counters.add_downlink(received);
        if replies
            .send((target, buffer[..received].to_vec()))
            .await
            .is_err()
        {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::udp_routing::ResolveFuture;
    use super::*;
    use std::{
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
        time::Duration,
    };
    use tokio::time::timeout;

    async fn echo() -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0").await.unwrap()
    }
    fn target(endpoint: SocketAddr) -> Target {
        Target::from_destination(
            Network::Udp,
            &Destination {
                address: Address::Ip(endpoint.ip()),
                port: endpoint.port(),
            },
        )
    }
    fn settings(endpoint: SocketAddr) -> Settings {
        let initial = Destination {
            address: Address::Domain("first.test".into()),
            port: endpoint.port(),
        };
        Settings {
            dial: initial.clone(),
            initial,
            endpoint,
            redirect: None,
            final_rules: FinalRules::default(),
            strategy: DomainStrategy::AsIs,
            resolver: Arc::new(|_: String| async {
                panic!("initial domain must use the dial cache")
            }),
            origin: "socks".into(),
            counters: TrafficCounters::default(),
        }
    }
    async fn exchange(
        lease: &XudpLease,
        echo: &UdpSocket,
        target: Target,
        payload: &[u8],
    ) -> (SocketAddr, Target) {
        lease.send(target, payload).await.unwrap();
        let mut buffer = [0; 1024];
        let (n, peer) = timeout(Duration::from_secs(1), echo.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..n], payload);
        echo.send_to(&buffer[..n], peer).await.unwrap();
        let (target, reply) = timeout(Duration::from_secs(1), lease.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reply, payload);
        (peer, target)
    }

    #[tokio::test]
    async fn metadata_changes_target_on_same_socket_and_restores_first_domain() {
        let first = echo().await;
        let second = echo().await;
        let options = settings(first.local_addr().unwrap());
        let initial = Target::from_destination(Network::Udp, &options.initial);
        let lease = open(7, options).await.unwrap();
        let (peer, reply) = exchange(&lease, &first, initial.clone(), b"first").await;
        assert_eq!(reply, initial);
        let requested = target(second.local_addr().unwrap());
        let (changed_peer, reply) = exchange(&lease, &second, requested, b"changed").await;
        assert_eq!(peer, changed_peer);
        assert_eq!(reply.port, second.local_addr().unwrap().port());
        // Both loopback targets share the initial resolved IP, so Go restores
        // its dial domain for each reply address, retaining the actual port.
        assert_eq!(reply.host, crate::mux::Host::Domain("first.test".into()));
    }

    #[tokio::test]
    async fn changed_packet_final_rule_drops_without_retiring_selected_link() {
        let first = echo().await;
        let blocked = echo().await;
        let mut options = settings(first.local_addr().unwrap());
        options.final_rules = FinalRules::compile(&[crate::protocol::freedom::RuleConfig {
            action: "block".into(),
            port: Some(crate::router::PortSpec::Number(
                blocked.local_addr().unwrap().port(),
            )),
            ..Default::default()
        }])
        .unwrap();
        let initial = Target::from_destination(Network::Udp, &options.initial);
        let lease = open(0, options).await.unwrap();
        exchange(&lease, &first, initial.clone(), b"before").await;
        lease
            .send(target(blocked.local_addr().unwrap()), b"blocked")
            .await
            .unwrap();
        let mut buffer = [0; 64];
        assert!(
            timeout(Duration::from_millis(30), blocked.recv_from(&mut buffer))
                .await
                .is_err()
        );
        exchange(&lease, &first, initial, b"after").await;
        assert!(!lease.is_closed());
    }

    #[tokio::test]
    async fn lease_drop_cancels_queued_dns_lookup_and_socket() {
        struct Resolver {
            started: Arc<tokio::sync::Notify>,
            dropped: Arc<AtomicUsize>,
        }
        struct Guard(Arc<AtomicUsize>);
        impl Drop for Guard {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }
        impl UdpResolver for Resolver {
            fn resolve(&self, _: String) -> ResolveFuture {
                let started = self.started.clone();
                let dropped = self.dropped.clone();
                Box::pin(async move {
                    let _guard = Guard(dropped);
                    started.notify_one();
                    std::future::pending().await
                })
            }
        }
        let echo = echo().await;
        let started = Arc::new(tokio::sync::Notify::new());
        let dropped = Arc::new(AtomicUsize::new(0));
        let mut options = settings(echo.local_addr().unwrap());
        options.strategy = DomainStrategy::ForceIp;
        options.resolver = Arc::new(Resolver {
            started: started.clone(),
            dropped: dropped.clone(),
        });
        let lease = open(0, options).await.unwrap();
        // First packet initializes the native lease's admitted-target mapping.
        exchange(&lease, &echo, target(echo.local_addr().unwrap()), b"start").await;
        lease
            .send(
                Target::from_destination(Network::Udp, &Destination::new("slow.test", 53).unwrap()),
                b"pending",
            )
            .await
            .unwrap();
        timeout(Duration::from_secs(1), started.notified())
            .await
            .unwrap();
        drop(lease);
        timeout(Duration::from_millis(100), async {
            while dropped.load(Ordering::SeqCst) == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn configured_strategy_uses_requested_family_and_explicit_fallback() {
        struct Resolver(Arc<Mutex<Vec<crate::dns::QueryOptions>>>);
        impl UdpResolver for Resolver {
            fn resolve(&self, _: String) -> ResolveFuture {
                panic!("strategy must retain family")
            }
            fn resolve_options(
                &self,
                _: String,
                options: crate::dns::QueryOptions,
            ) -> ResolveFuture {
                self.0.lock().unwrap().push(options);
                Box::pin(async move {
                    Ok(if options.ipv6 {
                        vec!["::1".parse().unwrap()]
                    } else {
                        Vec::new()
                    })
                })
            }
        }
        let calls = Arc::new(Mutex::new(Vec::new()));
        let resolver = Resolver(calls.clone());
        assert_eq!(
            resolve("any.test", DomainStrategy::ForceIp46, &resolver)
                .await
                .unwrap(),
            vec!["::1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            *calls.lock().unwrap(),
            vec![
                crate::dns::QueryOptions::IPV4,
                crate::dns::QueryOptions::IPV6
            ]
        );
        calls.lock().unwrap().clear();
        assert!(
            !resolve("localhost", DomainStrategy::AsIs, &resolver)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(calls.lock().unwrap().is_empty());
    }
}
