//! The hysteria runtime wiring: the QUIC listener task one hysteria inbound
//! spawns (proxy/hysteria's server over transport/internet/hysteria's hub),
//! the dispatch seam that routes every authenticated stream and UDP session
//! through the runtime dispatcher, and the outbound pool that keeps one
//! shared authenticated QUIC session per hysteria outbound (Go's
//! clientManager cache).

use std::{net::SocketAddr, sync::Arc};

use anyhow::{Context as _, Result, ensure};
use tokio::{sync::watch, time::Instant};
use tokio_util::sync::CancellationToken;

use super::{
    Dispatcher, accounting::CountedStream, fixed_udp_runtime::Relay, sniffing::SniffingRequest, udp,
};
use crate::{
    address::Destination,
    config::{Inbound, Outbound},
    mux::{Network, Target},
    protocol::{
        self,
        hysteria_runtime::{
            HysteriaDispatch, HysteriaDispatchFuture, HysteriaOutbound, TcpDispatch, UdpDispatch,
        },
    },
    transport::{
        BoxStream,
        hysteria_endpoint::{HysteriaClientDialer, HysteriaEndpointListener},
    },
};

/// The runtime's dispatch seam over one hysteria inbound: TCP streams run the
/// same post-handshake dispatch as every other inbound (routing, sniffing,
/// stats, relay). Each UDP session retains its first selected link, as Go
/// DispatchLink does, and owns its relay/accounting/cancellation lifetime.
struct RuntimeSeam {
    dispatcher: Arc<Dispatcher>,
    inbound: Arc<Inbound>,
    tag: Arc<str>,
    /// The QUIC endpoint's own address (the bound-side half of the relay).
    bound: SocketAddr,
    cancel: CancellationToken,
    sniff: Option<Arc<SniffingRequest>>,
}

impl HysteriaDispatch for RuntimeSeam {
    fn dispatch_stream(&self, connection: TcpDispatch) -> HysteriaDispatchFuture {
        let TcpDispatch {
            destination,
            source,
            user,
            stream,
        } = connection;
        let dispatcher = Arc::clone(&self.dispatcher);
        let inbound = Arc::clone(&self.inbound);
        let tag = Arc::clone(&self.tag);
        let bound = self.bound;
        let cancel = self.cancel.clone();
        let sniff = self.sniff.clone();
        Box::pin(async move {
            let request = protocol::Request {
                level: user.as_ref().map_or(0, |user| user.level),
                destination,
                user: user.map(|user| user.email).unwrap_or_default(),
                initial_payload: Vec::new(),
                attributes: Default::default(),
                reply: protocol::Reply::None,
            };
            let stream = match &dispatcher.stats {
                Some(stats) => CountedStream::wrap(
                    stream,
                    stats.inbound_counters(&tag, dispatcher.policy.for_system().stats),
                    true,
                ),
                None => stream,
            };
            super::dispatch_request(
                stream,
                source,
                bound,
                &inbound,
                &tag,
                &dispatcher,
                &cancel,
                request,
                None,
                sniff.as_ref().cloned(),
                false,
            )
            .await
        })
    }

    fn dispatch_udp(&self, session: UdpDispatch) -> HysteriaDispatchFuture {
        let UdpDispatch {
            destination,
            source,
            user,
            mut packets,
            responses,
        } = session;
        let dispatcher = Arc::clone(&self.dispatcher);
        let tag = Arc::clone(&self.tag);
        let stop = self.cancel.child_token();
        let bound = self.bound;
        Box::pin(async move {
            let level = user.as_ref().map_or(0, |user| user.level);
            let email = user.map(|user| user.email).unwrap_or_default();
            let policy = dispatcher.policy.for_level(level);
            let idle = policy.timeouts.connection_idle;
            ensure!(!idle.is_zero(), "hysteria UDP inactivity timeout");
            let user_stats = dispatcher
                .stats
                .as_ref()
                .map(|stats| {
                    stats.user_session(&email, &super::source_ip_string(source), policy.stats)
                })
                .unwrap_or_default();
            let udp = dispatcher
                .udp
                .as_ref()
                .context("hysteria UDP dispatcher unavailable")?;
            let target = Target::from_destination(Network::Udp, &destination);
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
                let Some((_, first)) = packets.recv().await else {
                    return Ok(());
                };
                let context = udp::DispatchContext {
                    session: Some(udp::SessionMetadata::proxy("hysteria", level, Some(bound))),
                    destination,
                    source,
                    inbound_tag: tag,
                    user: email.into(),
                    network: "udp",
                };
                let relay =
                    Relay::from_action(udp.dispatch_link(context, &first, "hysteria").await?)
                        .await?;
                relay.send(&target, &first).await?;
                user_stats.traffic.add_uplink(first.len());
                activity.send_replace(Instant::now());
                let mut buffer = vec![0; 65_535];
                loop {
                    tokio::select! {
                        packet = packets.recv() => {
                            let Some((_, packet)) = packet else { return Ok(()) };
                            relay.send(&target, &packet).await?;
                            user_stats.traffic.add_uplink(packet.len());
                            activity.send_replace(Instant::now());
                        }
                        packet = relay.recv(&mut buffer) => {
                            let Some(packet) = packet? else { return Ok(()) };
                            let size = packet.len();
                            if responses.send(packet).await.is_err() { return Ok(()) }
                            user_stats.traffic.add_downlink(size);
                            activity.send_replace(Instant::now());
                        }
                    }
                }
            };
            tokio::select! {
                biased;
                _ = stop.cancelled() => Ok(()),
                _ = expiry => Ok(()),
                result = exchange => result,
            }
        })
    }
}

/// Bind one hysteria inbound's QUIC listener from the compiled config pieces
/// (Go's hub.Listen): the TLS server config from tlsSettings, the users and
/// hysteriaSettings pieces, and the quicParams congestion/tuning. Every
/// piece was already validated at config parse; this only assembles.
pub(super) fn bind_inbound(
    raw: &crate::config::InboundConfig,
    users: &[crate::protocol::hysteria_runtime::HysteriaUser],
    validator: Arc<crate::protocol::hysteria_runtime::HysteriaUserValidator>,
    port: u16,
) -> Result<HysteriaEndpointListener> {
    let transport_settings =
        crate::transport::hysteria_endpoint::HysteriaTransportSettings::from_value(
            raw.stream_settings
                .hysteria_settings
                .as_ref()
                .context("the hysteria inbound requires hysteriaSettings")?,
        )
        .context("hysteriaSettings")?;
    transport_settings.validate().context("hysteriaSettings")?;
    let tls: crate::transport::tls::TlsSettings = serde_json::from_value(
        raw.stream_settings
            .tls_settings
            .clone()
            .unwrap_or_else(|| serde_json::json!({})),
    )
    .context("tlsSettings")?;
    let server_tls = tls
        .build_server_config()
        .context("hysteria inbound tlsSettings")?;
    let quic = raw.stream_settings.quic_params()?;
    let options = crate::transport::hysteria_endpoint::HysteriaServerOptions {
        users: users.to_vec(),
        validator: Some(validator),
        auth: transport_settings.auth.clone(),
        masquerade: transport_settings.masquerade.compile()?,
        udp_idle_timeout: transport_settings.udp_idle_timeout(),
        receive_bytes_per_second: quic.brutal_down_bps,
        congestion: crate::config::congestion_or_reject(&quic)?,
        quic,
    };
    let address = SocketAddr::new(raw.listen.ip()?, port);
    HysteriaEndpointListener::bind(address, (*server_tls).clone(), options)
        .with_context(|| format!("bind the hysteria QUIC listener on {address}"))
}

/// Serve one bound hysteria inbound: accept QUIC connections until the
/// runtime stops, running every connection's streams and UDP sessions through
/// the seam.
pub(super) async fn serve(
    listener: HysteriaEndpointListener,
    inbound: Inbound,
    tag: Arc<str>,
    sniff: Option<Arc<SniffingRequest>>,
    dispatcher: Arc<Dispatcher>,
    cancel: CancellationToken,
) -> Result<()> {
    let bound = listener.local_addr();
    let seam = Arc::new(RuntimeSeam {
        dispatcher,
        inbound: Arc::new(inbound),
        tag,
        bound,
        cancel: cancel.clone(),
        sniff,
    });
    let inbound_server = Arc::new(crate::protocol::hysteria_runtime::HysteriaInbound::new(
        seam,
    ));
    crate::protocol::hysteria_runtime::serve_until(inbound_server, listener, &cancel).await
}

// ---------------------------------------------------------------------------
// The outbound pool
// ---------------------------------------------------------------------------

/// One shared authenticated QUIC session per hysteria outbound (Go's
/// clientManager cache keyed by the outbound's dialer).
pub(super) struct HysteriaPool {
    entries: std::sync::Mutex<Vec<HysteriaEntry>>,
}

struct HysteriaEntry {
    dialer: std::sync::Weak<HysteriaClientDialer>,
    manager: std::sync::Weak<HysteriaOutbound>,
}

impl HysteriaPool {
    pub(super) fn new() -> Self {
        Self {
            entries: Default::default(),
        }
    }

    /// Only published/default-restored specs are seeded. Rejected additions
    /// never leave an owning manager or permanent weak-entry history behind.
    pub(super) fn seed(&self, spec: &super::outbound_registry::OutboundDialSpec) {
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        entries
            .retain(|entry| entry.dialer.strong_count() != 0 && entry.manager.strong_count() != 0);
        let (Some(Outbound::Hysteria { dialer }), Some(manager)) = (&spec.protocol, &spec.hysteria)
        else {
            return;
        };
        if entries.iter().any(|entry| {
            entry
                .dialer
                .upgrade()
                .is_some_and(|existing| Arc::ptr_eq(&existing, dialer))
        }) {
            return;
        }
        entries.push(HysteriaEntry {
            dialer: Arc::downgrade(dialer),
            manager: Arc::downgrade(manager),
        });
    }

    pub(super) async fn connect(
        &self,
        dialer: &Arc<HysteriaClientDialer>,
        target: &Destination,
    ) -> Result<(BoxStream, SocketAddr)> {
        let outbound = self.outbound(dialer)?;
        let stream = outbound.open_stream(target).await?;
        // Manager Drop closes its QUIC connection. An admitted TCP stream owns
        // it independently of registration/spec lifetime, as UDP sessions do.
        Ok((
            super::outbound_registry::retain_stream(Box::new(stream), outbound),
            SocketAddr::from(([0, 0, 0, 0], 0)),
        ))
    }

    pub(super) fn outbound(
        &self,
        dialer: &Arc<HysteriaClientDialer>,
    ) -> Result<Arc<HysteriaOutbound>> {
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        entries
            .retain(|entry| entry.dialer.strong_count() != 0 && entry.manager.strong_count() != 0);
        entries
            .iter()
            .find_map(|entry| {
                let identity = entry.dialer.upgrade()?;
                if !Arc::ptr_eq(&identity, dialer) {
                    return None;
                }
                entry.manager.upgrade()
            })
            .context("the hysteria outbound pool was not seeded for this dialer")
    }
}

#[cfg(test)]
mod retirement_tests {
    use super::super::{
        outbound_registry::OutboundDialSpec,
        retirement_tests::{collected, dispatcher, raw, retire},
    };
    use super::*;
    use crate::protocol::hysteria_runtime::{HysteriaInbound, HysteriaUser, client_dialer};
    use crate::transport::hysteria::NativeCongestion;
    use crate::transport::hysteria_endpoint::{HysteriaServerOptions, Masquerade};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::timeout;
    use tokio_rustls::rustls;

    struct Echo;
    impl HysteriaDispatch for Echo {
        fn dispatch_stream(&self, connection: TcpDispatch) -> HysteriaDispatchFuture {
            Box::pin(async move {
                let mut stream = connection.stream;
                let mut buffer = [0; 512];
                loop {
                    let n = stream.read(&mut buffer).await?;
                    if n == 0 {
                        break;
                    }
                    stream.write_all(&buffer[..n]).await?;
                }
                Ok(())
            })
        }
        fn dispatch_udp(&self, session: UdpDispatch) -> HysteriaDispatchFuture {
            Box::pin(async move {
                let mut packets = session.packets;
                while let Some((_, payload)) = packets.recv().await {
                    session.responses.send(payload).await?;
                }
                Ok(())
            })
        }
    }
    async fn endpoint() -> (
        Arc<HysteriaClientDialer>,
        CancellationToken,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let server = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![cert.der().clone()],
                rustls::pki_types::PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
            )
            .unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(cert.der().clone()).unwrap();
        let client = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let options = HysteriaServerOptions {
            users: vec![HysteriaUser {
                auth: "retirement".into(),
                level: 0,
                email: "owner".into(),
            }],
            validator: None,
            auth: String::new(),
            masquerade: Masquerade::NotFound,
            udp_idle_timeout: Duration::from_secs(60),
            receive_bytes_per_second: 100_000,
            congestion: NativeCongestion::QuinnNewReno,
            quic: Default::default(),
        };
        let listener =
            HysteriaEndpointListener::bind("127.0.0.1:0".parse().unwrap(), server, options)
                .unwrap();
        let address = listener.local_addr();
        let stop = CancellationToken::new();
        let task_stop = stop.clone();
        let task = tokio::spawn(async move {
            crate::protocol::hysteria_runtime::serve_until(
                Arc::new(HysteriaInbound::new(Arc::new(Echo))),
                listener,
                &task_stop,
            )
            .await
        });
        let dialer = Arc::new(client_dialer(
            &Destination::from(address),
            "localhost",
            client,
            "retirement",
            0,
            NativeCongestion::QuinnNewReno,
        ));
        (dialer, stop, task)
    }

    #[tokio::test]
    async fn weak_hysteria_cache_preserves_tcp_and_udp_generations_until_admitted_owners_end() {
        timeout(Duration::from_secs(10), async {
            let (dialer, stop, server) = endpoint().await;
            let pool = HysteriaPool::new();
            let old = OutboundDialSpec::new(
                "mutable".into(),
                Some(Outbound::Hysteria {
                    dialer: dialer.clone(),
                }),
                Default::default(),
                true,
            );
            let old_spec = Arc::downgrade(&old);
            let old_manager = Arc::downgrade(old.hysteria.as_ref().unwrap());
            pool.seed(&old);
            let new_dialer = Arc::new(dialer.as_ref().clone());
            let new = OutboundDialSpec::new(
                "mutable".into(),
                Some(Outbound::Hysteria {
                    dialer: new_dialer.clone(),
                }),
                Default::default(),
                false,
            );
            let new_manager = Arc::downgrade(new.hysteria.as_ref().unwrap());
            pool.seed(&new);
            assert!(!Arc::ptr_eq(
                &pool.outbound(&dialer).unwrap(),
                &pool.outbound(&new_dialer).unwrap()
            ));
            let target = Destination::new("198.51.100.9", 80).unwrap();
            let mut admitted = pool.connect(&dialer, &target).await.unwrap().0;
            let mut fresh = pool.connect(&new_dialer, &target).await.unwrap().0;
            drop(old);
            assert!(old_spec.upgrade().is_none());
            assert!(
                old_manager.upgrade().is_some(),
                "TCP wrapper must retain manager after its spec retires"
            );
            for stream in [&mut admitted, &mut fresh] {
                stream.write_all(b"live").await.unwrap();
                let mut reply = [0; 4];
                stream.read_exact(&mut reply).await.unwrap();
                assert_eq!(&reply, b"live");
            }
            let (old_packets, old_receiver) = tokio::sync::mpsc::channel(4);
            let (old_responses, mut old_replies) = tokio::sync::mpsc::channel(4);
            let (new_packets, new_receiver) = tokio::sync::mpsc::channel(4);
            let (new_responses, mut new_replies) = tokio::sync::mpsc::channel(4);
            let old_owner = pool.outbound(&dialer).unwrap();
            let new_owner = pool.outbound(&new_dialer).unwrap();
            let old_target = target.clone();
            let new_target = target.clone();
            let old_task = tokio::spawn(async move {
                old_owner
                    .process_udp(&old_target, old_receiver, old_responses)
                    .await
            });
            let new_task = tokio::spawn(async move {
                new_owner
                    .process_udp(&new_target, new_receiver, new_responses)
                    .await
            });
            old_packets.send(b"old-id-one".to_vec()).await.unwrap();
            assert_eq!(old_replies.recv().await.unwrap(), b"old-id-one");
            new_packets.send(b"new-id-one".to_vec()).await.unwrap();
            assert_eq!(new_replies.recv().await.unwrap(), b"new-id-one");
            // Ending ID=1 on the old manager cannot touch the newer manager's
            // independent connection/session table, even with the same tag.
            old_task.abort();
            let _ = old_task.await;
            drop(old_packets);
            drop(admitted);
            drop(dialer);
            collected(old_manager).await;
            fresh.write_all(b"new").await.unwrap();
            let mut reply = [0; 3];
            fresh.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"new");
            new_packets.send(b"after-old-drop".to_vec()).await.unwrap();
            assert_eq!(new_replies.recv().await.unwrap(), b"after-old-drop");
            drop(new);
            drop(new_dialer);
            assert!(new_manager.upgrade().is_some());
            drop(fresh);
            new_task.abort();
            let _ = new_task.await;
            drop(new_packets);
            collected(new_manager).await;
            let empty = OutboundDialSpec::new(String::new(), None, Default::default(), false);
            pool.seed(&empty);
            assert!(pool.entries.lock().unwrap().is_empty());
            stop.cancel();
            server.await.unwrap().unwrap();
        })
        .await
        .unwrap();
    }

    #[test]
    fn rejected_hysteria_additions_publish_nothing_but_default_restoration_stays_owned() {
        let freedom = |tag: &str| raw(serde_json::json!({"tag":tag,"protocol":"freedom"}));
        let hysteria = raw(
            serde_json::json!({"tag":"duplicate","protocol":"hysteria","settings":{"version":2,"address":"127.0.0.1","port":443},"streamSettings":{"network":"hysteria","security":"tls","tlsSettings":{},"hysteriaSettings":{"version":2,"auth":"test"},"finalmask":{"quicParams":{"congestion":"reno"}}}}),
        );
        crate::Config {
            outbounds: vec![hysteria.clone()],
            ..Default::default()
        }
        .compile()
        .expect("valid Hysteria configuration must reach duplicate registration");
        let dispatcher = dispatcher(crate::Config {
            outbounds: vec![freedom("default"), freedom("duplicate")],
            ..Default::default()
        });
        let duplicate = "app/proxyman/outbound: existing tag found: duplicate";
        for _ in 0..100 {
            assert_eq!(dispatcher.add_outbound(&hysteria).unwrap_err(), duplicate);
            assert!(dispatcher.hysteria.entries.lock().unwrap().is_empty());
        }
        retire(&dispatcher, "default");
        assert_eq!(dispatcher.add_outbound(&hysteria).unwrap_err(), duplicate);
        let restored =
            crate::router::OutboundRegistry::default_outbound(dispatcher.outbounds.as_ref())
                .unwrap();
        let spec = dispatcher.outbound_snapshot(restored).unwrap().spec.clone();
        let weak = Arc::downgrade(&spec);
        let manager = Arc::downgrade(spec.hysteria.as_ref().unwrap());
        drop(spec);
        assert_eq!(
            crate::router::OutboundRegistry::lookup(dispatcher.outbounds.as_ref(), "duplicate"),
            Some(1)
        );
        assert_eq!(dispatcher.hysteria.entries.lock().unwrap().len(), 1);
        retire(&dispatcher, "duplicate");
        assert!(weak.upgrade().is_none());
        assert!(manager.upgrade().is_none());
        dispatcher.hysteria.seed(&OutboundDialSpec::new(
            String::new(),
            None,
            Default::default(),
            false,
        ));
        assert!(dispatcher.hysteria.entries.lock().unwrap().is_empty());
        dispatcher.cancel.cancel();
    }
}
