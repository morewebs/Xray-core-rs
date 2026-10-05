use quinn::congestion::{
    Controller, ControllerFactory, ControllerMetrics, PacingDecision, PacketInfo,
};
use quinn_proto::RttEstimator;
use std::{
    any::Any,
    collections::HashSet,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use xray_core::transport::hysteria_congestion::quinn_bridge::{BbrFactory, BrutalFactory};
type SentRecords = Arc<Mutex<Vec<(u8, u64, u64, u64)>>>;
struct Recording {
    inner: Box<dyn Controller>,
    sent: SentRecords,
    batches: Arc<Mutex<Vec<(usize, usize)>>>,
}
impl Controller for Recording {
    fn detailed_events(&self) -> bool {
        true
    }
    fn custom_can_send(&mut self, n: Instant, f: u64, b: u64, r: &RttEstimator) -> Option<bool> {
        self.inner.custom_can_send(n, f, b, r)
    }
    fn custom_pacing(&mut self, n: Instant, f: u64, r: &RttEstimator) -> Option<PacingDecision> {
        self.inner.custom_pacing(n, f, r)
    }
    fn on_packet_sent(&mut self, p: PacketInfo, f: u64, retransmittable: bool) {
        self.sent
            .lock()
            .unwrap()
            .push((p.space, p.number, p.bytes, f));
        self.inner.on_packet_sent(p, f, retransmittable);
    }
    fn on_packet_event(
        &mut self,
        n: Instant,
        f: u64,
        a: &[PacketInfo],
        l: &[PacketInfo],
        r: &RttEstimator,
    ) {
        self.batches.lock().unwrap().push((a.len(), l.len()));
        self.inner.on_packet_event(n, f, a, l, r);
    }
    fn on_congestion_event(&mut self, n: Instant, s: Instant, p: bool, l: u64) {
        self.inner.on_congestion_event(n, s, p, l);
    }
    fn on_mtu_update(&mut self, m: u16) {
        self.inner.on_mtu_update(m);
    }
    fn window(&self) -> u64 {
        self.inner.window()
    }
    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }
    fn metrics(&self) -> ControllerMetrics {
        self.inner.metrics()
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            inner: self.inner.clone_box(),
            sent: self.sent.clone(),
            batches: self.batches.clone(),
        })
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
#[derive(Debug)]
struct Factory {
    profile: Option<&'static str>,
    sent: SentRecords,
    batches: Arc<Mutex<Vec<(usize, usize)>>>,
}
impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, n: Instant, m: u16) -> Box<dyn Controller> {
        Box::new(Recording {
            inner: if let Some(profile) = self.profile {
                BbrFactory::new(profile).unwrap().build(n, m)
            } else {
                BrutalFactory::new(128_000, false).unwrap().build(n, m)
            },
            sent: self.sent.clone(),
            batches: self.batches.clone(),
        })
    }
}
async fn real_quic(profile: Option<&'static str>, inject_loss: bool) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = cert.cert.der().clone();
    let key = quinn::rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut server_config =
        quinn::ServerConfig::with_single_cert(vec![der.clone()], key.into()).unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport.initial_mtu(1280).mtu_discovery_config(None);
    server_config.transport_config(Arc::new(transport));
    let server = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let mut roots = quinn::rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let mut client_config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport.initial_mtu(1280).mtu_discovery_config(None);
    client_config.transport_config(Arc::new(transport));
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    client.set_default_client_config(client_config);
    let upstream = server.local_addr().unwrap();
    let proxy = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_address = if inject_loss {
        proxy.local_addr().unwrap()
    } else {
        upstream
    };
    let proxy_task = tokio::spawn(async move {
        let mut peer = None;
        let mut counter = 0usize;
        let mut buffer = vec![0; 65536];
        loop {
            let (length, sender) = proxy.recv_from(&mut buffer).await.unwrap();
            if sender == upstream {
                if let Some(peer) = peer {
                    proxy.send_to(&buffer[..length], peer).await.unwrap();
                }
            } else {
                peer = Some(sender);
                counter += 1;
                if counter > 20 && counter.is_multiple_of(25) {
                    continue;
                }
                proxy.send_to(&buffer[..length], upstream).await.unwrap();
            }
        }
    });
    let server_task = tokio::spawn(async move {
        let connection = server.accept().await.unwrap().await.unwrap();
        let (mut send, mut recv) = connection.accept_bi().await.unwrap();
        let bytes = recv.read_to_end(300000).await.unwrap();
        send.write_all(&bytes).await.unwrap();
        send.finish().unwrap();
        connection.closed().await;
        server.wait_idle().await;
    });
    let connection = client
        .connect(server_address, "localhost")
        .unwrap()
        .await
        .unwrap();
    let factory = Arc::new(Factory {
        profile,
        sent: Arc::new(Mutex::new(Vec::new())),
        batches: Arc::new(Mutex::new(Vec::new())),
    });
    connection.set_congestion_controller_factory(factory.clone());
    let started = Instant::now();
    let payload = vec![0xa5; 256_000];
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&payload).await.unwrap();
    send.finish().unwrap();
    let response = tokio::time::timeout(Duration::from_secs(10), recv.read_to_end(300000))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, payload);
    assert!(
        profile.is_some() || started.elapsed() > Duration::from_millis(1000),
        "independent Brutal rate must constrain real transmission"
    );
    {
        let sent = factory.sent.lock().unwrap();
        assert!(sent.len() > 100);
        let unique: HashSet<_> = sent.iter().map(|p| (p.0, p.1)).collect();
        assert_eq!(
            unique.len(),
            sent.len(),
            "one detailed send per QUIC packet, including GSO"
        );
        assert!(sent.iter().all(|p| p.2 <= 1280));
        assert!(sent.iter().any(|p| p.3 >= p.2));
    }

    assert!(
        factory
            .batches
            .lock()
            .unwrap()
            .iter()
            .map(|b| b.0)
            .sum::<usize>()
            > 100
    );
    if inject_loss {
        assert!(
            factory
                .batches
                .lock()
                .unwrap()
                .iter()
                .map(|b| b.1)
                .sum::<usize>()
                > 0,
            "injected QUIC loss must reach detailed controller events"
        );
    }
    connection.close(0u32.into(), b"done");
    client.wait_idle().await;
    server_task.await.unwrap();
    proxy_task.abort();
}

#[tokio::test]
async fn negotiated_controller_paces_real_quic_and_accounts_per_packet() {
    real_quic(None, false).await;
}
#[tokio::test]
async fn conservative_bbr_recovers_injected_quic_packet_loss() {
    real_quic(Some("conservative"), true).await;
}
#[tokio::test]
async fn standard_bbr_recovers_injected_quic_packet_loss() {
    real_quic(Some("standard"), true).await;
}
#[tokio::test]
async fn aggressive_bbr_recovers_injected_quic_packet_loss() {
    real_quic(Some("aggressive"), true).await;
}

#[test]
fn bbr_tracks_source_datagram_high_water_mark_and_preserves_engine_rejection() {
    let mut controller = BbrFactory::new("standard")
        .unwrap()
        .build(Instant::now(), 1280);
    controller.on_mtu_update(1400);
    assert_eq!(controller.window(), 32 * 1400);
    // Pinned connection.go sends only growing MTU estimates to its sender;
    // Quinn's black-hole callback must not become an impossible Go event.
    controller.on_mtu_update(1200);
    assert_eq!(controller.window(), 32 * 1400);
    controller.on_mtu_update(1500);
    assert_eq!(controller.window(), 32 * 1500);
    let mut engine = xray_core::transport::hysteria_congestion::bbr::Bbr::new(
        xray_core::transport::hysteria_congestion::bbr::Profile::Standard,
        1280,
        0,
    );
    assert!(engine.set_mtu(1200).is_err());
}
