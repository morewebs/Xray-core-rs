//! Real carrier/session ownership regressions for removed runtime registrations.
use super::{
    Dispatcher, mux_runtime, native_udp,
    outbound_registry::{CompiledOutbound, OutboundDialSpec, OutboundSet},
    udp::{DispatchAction, DispatchContext, UdpDispatcher},
    udp_routing,
};
use crate::{
    address::Destination,
    config::{Config, Outbound, OutboundConfig},
    mux::{Network, Target},
    router::{OutboundRegistry, RouterHandle},
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    time::timeout,
};
use tokio_util::sync::CancellationToken;

pub(super) fn raw(value: serde_json::Value) -> OutboundConfig {
    serde_json::from_value(value).unwrap()
}

pub(super) fn dispatcher(config: Config) -> Arc<Dispatcher> {
    let compiled = config.compile().unwrap();
    let registry = Arc::new(OutboundSet::default());
    let router = Arc::new(RouterHandle::new(Arc::new(compiled.router)));
    router.set_outbound_registry(registry.clone());
    let cancel = CancellationToken::new();
    let mut native = Vec::new();
    let mut entries = Vec::new();
    let mut routes = Vec::new();
    for (index, protocol) in compiled.outbounds.iter().enumerate() {
        let mux = compiled.mux[index]
            .as_ref()
            .map(|plan| mux_runtime::MuxOutbound {
                tcp: plan
                    .tcp
                    .map(|limits| mux_runtime::MuxPool::new(limits, Network::Tcp)),
                xudp: plan
                    .xudp
                    .map(|limits| mux_runtime::MuxPool::new(limits, Network::Udp)),
                udp443: plan.udp443,
            });
        let spec = OutboundDialSpec::new(
            config.outbounds[index].tag.clone(),
            Some(protocol.clone()),
            compiled.outbound_transports[index].clone(),
            config.outbounds[index].wire_sender_settings_absent,
        );
        registry
            .insert(CompiledOutbound {
                spec: spec.clone(),
                mux: mux.clone(),
            })
            .unwrap();
        let pool = native_udp::NativeUdpPool::new(index, cancel.clone());
        let mux_udp = mux.as_ref().and_then(|mux| {
            mux.xudp
                .as_ref()
                .or(mux.tcp.as_ref())
                .map(|pool| (pool, mux.udp443))
        });
        let mut route = udp_routing::RouteOutbound::from_config(
            protocol,
            &config.outbounds[index].stream_settings,
            spec.tag.clone(),
            mux_udp,
        )
        .with_sender_absence(spec.wire_sender_settings_absent);
        if matches!(
            protocol,
            Outbound::Hysteria { .. }
                | Outbound::Vless { .. }
                | Outbound::Vmess { .. }
                | Outbound::Socks { .. }
                | Outbound::Trojan { .. }
                | Outbound::Shadowsocks { .. }
                | Outbound::Shadowsocks2022 { .. }
        ) {
            route = route.with_native(pool.clone());
        }
        routes.push(route);
        native.push(pool);
        entries.push((spec, mux));
    }
    let resolver = compiled.dns.as_ref().map_or_else(
        || Arc::new(udp_routing::SystemResolver) as Arc<dyn udp_routing::UdpResolver>,
        |app| super::dns_runtime::resolver(app.clone()),
    );
    let udp_routes =
        udp_routing::RoutingDispatcher::new(router.clone(), routes, "socks", resolver).unwrap();
    let sniffing = Arc::new(super::sniffing::UdpSniffingDispatcher::new(
        Arc::new(udp_routes.clone()),
        compiled.fake_dns.clone(),
    ));
    let hysteria = super::hysteria_seam::HysteriaPool::new();
    for (spec, _) in &entries {
        hysteria.seed(spec);
    }
    let mut identity = super::xudp_identity::XudpIdentity::from_environment().unwrap();
    identity.cone = true;
    let dispatcher = Arc::new(Dispatcher {
        xudp_registry: Default::default(),
        xudp_identity: identity,
        users: Default::default(),
        outbounds: registry,
        udp_routes,
        cancel,
        router,
        udp: Some(sniffing.clone()),
        policy: Default::default(),
        stats: None,
        logger: crate::logging::Logger::from_optional_config(None).unwrap(),
        api: None,
        dns: compiled.dns,
        geodata: compiled.geodata_registry,
        reverse: Default::default(),
        wireguard: super::wireguard_runtime::WireguardPool::new(),
        fake_dns: compiled.fake_dns,
        udp_sniffing: sniffing,
        loopback: Default::default(),
        hysteria,
    });
    for ((spec, mux), pool) in entries.into_iter().zip(native) {
        if let Some(mux) = mux {
            for mux_pool in [&mux.tcp, &mux.xudp].into_iter().flatten() {
                mux_pool.attach(&dispatcher, spec.clone());
            }
        }
        pool.attach(&dispatcher, spec);
    }
    dispatcher
}

pub(super) fn retire(dispatcher: &Dispatcher, tag: &str) {
    for index in dispatcher.outbounds.remove(tag) {
        dispatcher.udp_routes.retire(index);
    }
}

pub(super) async fn collected<T>(weak: std::sync::Weak<T>) {
    timeout(Duration::from_secs(2), async {
        while weak.upgrade().is_some() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("admitted owner must eventually collect");
}

async fn echo() -> (
    SocketAddr,
    tokio::task::JoinHandle<()>,
    Arc<std::sync::atomic::AtomicUsize>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let count = accepted.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buffer = [0; 512];
                while let Ok(n) = stream.read(&mut buffer).await {
                    if n == 0 || stream.write_all(&buffer[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (address, task, accepted)
}

#[tokio::test]
async fn removed_tcp_spec_and_replacement_keep_distinct_immutable_destinations() {
    timeout(Duration::from_secs(5), async {
        let (first, first_task, first_count) = echo().await; let (second, second_task, second_count) = echo().await;
        let direct = |endpoint: SocketAddr| raw(serde_json::json!({"tag":"mutable","protocol":"freedom","settings":{"redirect":endpoint.to_string()}}));
        let dispatcher = dispatcher(Config { outbounds: vec![direct(first)], ..Default::default() });
        let entry = dispatcher.outbound_snapshot(0).unwrap(); let weak = Arc::downgrade(&entry.spec);
        let mut admitted = super::establish(&dispatcher, entry.protocol.as_ref().unwrap(), &entry.transport, &Destination::from(first), None, Default::default(), &entry.spec).await.unwrap().0;
        retire(&dispatcher, "mutable"); assert!(dispatcher.outbound_snapshot(0).is_none());
        dispatcher.add_outbound(&direct(second)).unwrap();
        let index = dispatcher.outbounds.lookup("mutable").unwrap(); assert_ne!(index, 0);
        let replacement = dispatcher.outbound_snapshot(index).unwrap();
        let mut fresh = super::establish(&dispatcher, replacement.protocol.as_ref().unwrap(), &replacement.transport, &Destination::from(first), None, Default::default(), &replacement.spec).await.unwrap().0;
        for stream in [&mut admitted, &mut fresh] { stream.write_all(b"alive").await.unwrap(); let mut reply = [0; 5]; stream.read_exact(&mut reply).await.unwrap(); assert_eq!(&reply, b"alive"); }
        assert_eq!(first_count.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(second_count.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert!(weak.upgrade().is_some()); drop(entry); collected(weak).await;
        // Plain TCP streams own their already dialed sockets independently.
        admitted.write_all(b"after").await.unwrap(); let mut reply = [0; 5]; admitted.read_exact(&mut reply).await.unwrap(); assert_eq!(&reply, b"after");
        dispatcher.cancel.cancel(); first_task.abort(); second_task.abort();
    }).await.unwrap();
}

async fn socks_udp_peer(
    label: &'static [u8],
) -> (
    SocketAddr,
    SocketAddr,
    tokio::task::JoinHandle<()>,
    tokio::task::JoinHandle<()>,
) {
    let relay = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp = relay.local_addr().unwrap();
    let packets = tokio::spawn(async move {
        let mut buffer = [0; 8192];
        while let Ok((n, peer)) = relay.recv_from(&mut buffer).await {
            assert_eq!(&buffer[..4], &[0, 0, 0, 1]);
            assert!(n >= 10);
            let packet = [&buffer[..10], label, &buffer[10..n]].concat();
            if relay.send_to(&packet, peer).await.is_err() {
                break;
            }
        }
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tcp = listener.local_addr().unwrap();
    let control = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut method = [0; 3];
                stream.read_exact(&mut method).await.unwrap();
                assert_eq!(method, [5, 1, 0]);
                stream.write_all(&[5, 0]).await.unwrap();
                let mut request = [0; 3];
                stream.read_exact(&mut request).await.unwrap();
                assert_eq!(request, [5, 3, 0]);
                let _target = Destination::read_socks(&mut stream).await.unwrap();
                stream.write_all(&[5, 0, 0]).await.unwrap();
                Destination::from(udp)
                    .write_socks(&mut stream)
                    .await
                    .unwrap();
                let mut unused = [0; 1];
                let _ = stream.read(&mut unused).await;
            });
        }
    });
    (tcp, udp, control, packets)
}

#[tokio::test]
async fn removed_native_udp_actor_retains_old_spec_until_last_lease_closes() {
    timeout(Duration::from_secs(5), async {
        let (old, _, old_control, old_packets) = socks_udp_peer(b"old/").await;
        let (new, _, new_control, new_packets) = socks_udp_peer(b"new/").await;
        let proxy = |server: SocketAddr| raw(serde_json::json!({"tag":"mutable","protocol":"socks","settings":{"address":"127.0.0.1","port":server.port()}}));
        let dispatcher = dispatcher(Config { outbounds: vec![proxy(old)], ..Default::default() });
        let spec = dispatcher.outbound_snapshot(0).unwrap().spec.clone(); let weak = Arc::downgrade(&spec); drop(spec);
        let context = || DispatchContext { session: None,  destination: Destination::new("198.51.100.8", 5353).unwrap(), source:"127.0.0.1:1234".parse().unwrap(), inbound_tag:"owned".into(), user:"user".into(), network:"udp" };
        let DispatchAction::Xudp { lease: admitted } = dispatcher.udp_routes.dispatch_link(context(), b"first", "socks").await.unwrap() else { panic!("native proxy lease required") };
        retire(&dispatcher, "mutable"); assert!(dispatcher.outbound_snapshot(0).is_none());
        dispatcher.add_outbound(&proxy(new)).unwrap();
        let DispatchAction::Xudp { lease: fresh } = dispatcher.udp_routes.dispatch_link(context(), b"replacement", "socks").await.unwrap() else { panic!("replacement lease required") };
        assert_ne!(admitted.route, fresh.route);
        for (lease, expected) in [(&admitted, b"old/payload"), (&fresh, b"new/payload")] { lease.send(Target::from_destination(Network::Udp, &context().destination), b"payload").await.unwrap(); let (_, reply) = lease.recv().await.unwrap(); assert_eq!(&reply, expected); }
        assert!(weak.upgrade().is_some()); drop(admitted); collected(weak).await;
        fresh.send(Target::from_destination(Network::Udp, &context().destination), b"after-old-drop").await.unwrap(); assert_eq!(fresh.recv().await.unwrap().1, b"new/after-old-drop");
        drop(fresh); dispatcher.cancel.cancel(); for task in [old_control,old_packets,new_control,new_packets] { task.abort(); }
    }).await.unwrap();
}

#[test]
fn duplicate_after_default_removal_restores_only_default_and_retires_both_slots() {
    let set = OutboundSet::default();
    let entry = |tag: &str| CompiledOutbound {
        spec: OutboundDialSpec::new(tag.into(), None, Default::default(), true),
        mux: None,
    };
    set.insert(entry("default")).unwrap();
    let old = set.insert(entry("duplicate")).unwrap();
    assert_eq!(set.remove("default"), vec![0]);
    let restored = std::sync::atomic::AtomicUsize::new(usize::MAX);
    assert!(
        set.insert_with(entry("duplicate"), |index| {
            restored.store(index, std::sync::atomic::Ordering::SeqCst);
        })
        .is_err()
    );
    let default = restored.load(std::sync::atomic::Ordering::SeqCst);
    assert_eq!(set.default_outbound(), Some(default));
    assert_eq!(set.lookup("duplicate"), Some(old));
    assert!(set.snapshot(default).unwrap().wire_sender_settings_absent);
    let retired = set.remove("duplicate");
    assert_eq!(retired, vec![old, default]);
    assert!(set.snapshot(old).is_none() && set.snapshot(default).is_none());
    assert_eq!(set.default_outbound(), None);
}

#[tokio::test]
async fn retired_masque_spec_keeps_active_http2_driver_then_collects() {
    timeout(Duration::from_secs(5), async {
        use crate::transport::{masque, tls};
        let rcgen::CertifiedKey { cert, signing_key } = rcgen::generate_simple_self_signed(vec!["masque.test".into()]).unwrap();
        let certificate: Vec<_> = cert.pem().lines().map(str::to_owned).collect();
        let server_tls = tls::TlsSettings {
            alpn: vec!["h2".into()],
            certificates: vec![tls::TlsCertificate {
                certificate: certificate.clone(), key: signing_key.serialize_pem().lines().map(str::to_owned).collect(), ..Default::default()
            }], ..Default::default()
        };
        let mut hub = masque::Hub::bind("127.0.0.1:0", &masque::Settings::default(), &server_tls).await.unwrap();
        let address = hub.local_addr();
        let serve = tokio::spawn(async move {
            let request = hub.accept().await.unwrap();
            assert_eq!(request.target, masque::Target::tcp("127.0.0.1", 12345));
            let masque::RequestHandle::Stream(stream) = request.handle else { panic!("TCP stream expected") };
            let (mut read, mut write) = tokio::io::split(stream);
            tokio::io::copy(&mut read, &mut write).await.unwrap();
        });
        let dispatcher = dispatcher(Config {
            outbounds: vec![raw(serde_json::json!({
                "tag":"retired", "protocol":"masque", "settings":{"address":"127.0.0.1","port":address.port()},
                "streamSettings":{"network":"masque","security":"tls","tlsSettings":{
                    "serverName":"masque.test", "disableSystemRoot":true,"alpn":["h2"],"certificates":[{"usage":"verify","certificate":certificate}]
                }}
            }))], ..Default::default()
        });
        let entry = dispatcher.outbound_snapshot(0).unwrap();
        let spec = Arc::downgrade(&entry.spec);
        let (mut stream, _) = dispatcher.masque_stream(&entry.spec, &Destination::from(SocketAddr::from(([127,0,0,1],12345)))).await.unwrap();
        let client = {
            let cache = entry.masque.lock().await;
            Arc::downgrade(cache.as_ref().unwrap())
        };
        retire(&dispatcher, "retired");
        drop(entry);
        collected(spec).await;
        assert!(client.upgrade().is_some());
        stream.write_all(b"after removal").await.unwrap();
        let mut reply = [0; 13];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"after removal");
        stream.shutdown().await.unwrap();
        serve.await.unwrap();
        drop(stream);
        collected(client).await;
        dispatcher.cancel.cancel();
    }).await.expect("MASQUE retirement regression deadline");
}
