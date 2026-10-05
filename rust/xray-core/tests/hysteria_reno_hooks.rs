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
use xray_core::transport::hysteria_congestion::reno_bridge::RenoFactory;
type SentRecords = Arc<Mutex<Vec<(u8, u64, u64, u64)>>>;
struct Recording {
    inner: Box<dyn Controller>,
    callbacks: Arc<Mutex<[usize; 3]>>,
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
    fn on_ack_frame_begin(&mut self, now: Instant, flight: u64) {
        self.callbacks.lock().unwrap()[0] += 1;
        self.inner.on_ack_frame_begin(now, flight);
    }
    fn on_rtt_sample(&mut self, now: Instant, sent: Instant, delta: Duration, delay: Duration) {
        self.callbacks.lock().unwrap()[2] += 1;
        self.inner.on_rtt_sample(now, sent, delta, delay);
    }
    fn on_ecn_packet(&mut self, now: Instant, number: u64) -> bool {
        self.inner.on_ecn_packet(now, number)
    }
    fn on_ack_frame_end(&mut self, now: Instant) {
        self.callbacks.lock().unwrap()[1] += 1;
        self.inner.on_ack_frame_end(now);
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
            callbacks: self.callbacks.clone(),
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
    callbacks: Arc<Mutex<[usize; 3]>>,
    sent: SentRecords,
    batches: Arc<Mutex<Vec<(usize, usize)>>>,
}
impl ControllerFactory for Factory {
    fn build(self: Arc<Self>, n: Instant, m: u16) -> Box<dyn Controller> {
        Box::new(Recording {
            inner: RenoFactory::new().build(n, m),
            callbacks: self.callbacks.clone(),
            sent: self.sent.clone(),
            batches: self.batches.clone(),
        })
    }
}
async fn real_quic(inject_loss: bool) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = cert.cert.der().clone();
    let key = quinn::rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let mut server_config =
        quinn::ServerConfig::with_single_cert(vec![der.clone()], key.into()).unwrap();
    let mut transport = quinn::TransportConfig::default();
    transport.initial_mtu(1280).mtu_discovery_config(None);
    transport.congestion_controller_factory(RenoFactory::new());
    server_config.transport_config(Arc::new(transport));
    let server = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let mut roots = quinn::rustls::RootCertStore::empty();
    roots.add(der).unwrap();
    let mut client_config = quinn::ClientConfig::with_root_certificates(Arc::new(roots)).unwrap();
    let factory = Arc::new(Factory {
        callbacks: Arc::new(Mutex::new([0; 3])),
        sent: Arc::new(Mutex::new(Vec::new())),
        batches: Arc::new(Mutex::new(Vec::new())),
    });
    let mut transport = quinn::TransportConfig::default();
    transport.initial_mtu(1280).mtu_discovery_config(None);
    transport.congestion_controller_factory(factory.clone());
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
    let payload = vec![0xa5; 256_000];
    let (mut send, mut recv) = connection.open_bi().await.unwrap();
    send.write_all(&payload).await.unwrap();
    send.finish().unwrap();
    let response = tokio::time::timeout(Duration::from_secs(10), recv.read_to_end(300000))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response, payload);
    {
        let sent = factory.sent.lock().unwrap();
        assert!(sent.len() > 100);
        for space in [0, 1, 2] {
            assert!(
                sent.iter().any(|p| p.0 == space),
                "pre-auth Initial/Handshake and application packet accounting"
            );
        }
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
    let [begins, ends, rtt_samples] = *factory.callbacks.lock().unwrap();
    assert!(
        begins > 0 && rtt_samples > 0,
        "eligible raw RTT callbacks accompany real packet ACK frames"
    );
    assert_eq!(
        begins, ends,
        "every ACK frame completes source-order state application"
    );
    connection.close(0u32.into(), b"done");
    client.wait_idle().await;
    server_task.await.unwrap();
    proxy_task.abort();
}

#[tokio::test]
async fn source_reno_accounts_pre_auth_packets_recovers_loss_and_cancels_cleanly() {
    tokio::time::timeout(Duration::from_secs(15), real_quic(true))
        .await
        .unwrap();
}

#[test]
fn source_reno_factory_isolates_connections_and_orders_ecn_at_ack_frame_end() {
    let now = Instant::now();
    let factory = RenoFactory::new();
    let mut one = factory.clone().build(now, 1280);
    let two = factory.build(now, 1280);
    assert_eq!(one.initial_window(), 40960);
    assert_eq!(one.window(), 40960);
    assert_eq!(two.window(), 40960);
    one.on_packet_sent(
        PacketInfo {
            space: 2,
            number: 32,
            sent: now,
            bytes: 1280,
        },
        1280,
        true,
    );
    one.on_ack_frame_begin(now, 40960);
    assert!(one.on_ecn_packet(now, 31));
    assert_eq!(
        one.window(),
        40960,
        "defer state to preserve source ECN/loss/ACK order"
    );
    one.on_ack_frame_end(now);
    assert_eq!(
        one.window(),
        28672,
        "untouched-source oracle .7 Reno cutback"
    );
    assert_eq!(two.window(), 40960, "another peer retains its own state");
    one.on_mtu_update(1400);
    one.on_mtu_update(1200);
    assert_eq!(
        one.window(),
        28672,
        "MTU highwater never rescales a nonminimum window"
    );
}
