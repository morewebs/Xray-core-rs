//! End-to-end hysteria runtime tests: a real QUIC endpoint on 127.0.0.1:0
//! serving the dispatch seam (a mock seam echoing every stream and datagram),
//! the outbound relaying a local downstream through the endpoint, and the
//! authentication rejection path (Go proxy/hysteria + transport/internet/
//! hysteria behavior over the tested codecs).

use std::{net::SocketAddr, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    sync::mpsc,
    time::timeout,
};
use tokio_rustls::rustls;

use xray_core::{
    address::Destination,
    protocol::hysteria_runtime::{
        HysteriaDispatch, HysteriaDispatchFuture, HysteriaInbound, HysteriaOutbound, HysteriaUser,
        TcpDispatch, UdpDispatch, client_dialer,
    },
    transport::{
        finalmask::FinalMaskSettings,
        hysteria::{BbrProfile, CongestionMode, NativeCongestion, NegotiatedCongestion},
        hysteria_congestion::quinn_bridge::BbrController,
        hysteria_endpoint::{HysteriaEndpointListener, HysteriaServerOptions, Masquerade},
    },
};

/// Bounded waits (the whole test also runs inside an envelope).
const WAIT: Duration = Duration::from_secs(5);
const ENVELOPE: Duration = Duration::from_secs(10);

/// A self-signed loopback certificate pair, exactly like the codec tests:
/// TLS 1.3 with the ring provider; the endpoint forces the h3 ALPN itself.
fn loopback_tls() -> (rustls::ServerConfig, rustls::ClientConfig) {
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
    (server, client)
}

/// The mock seam: every dispatched TCP stream and UDP datagram is echoed
/// back, so the tests observe the whole inbound path.
struct EchoSeam;

impl HysteriaDispatch for EchoSeam {
    fn dispatch_stream(&self, connection: TcpDispatch) -> HysteriaDispatchFuture {
        Box::pin(async move {
            let mut stream = connection.stream;
            let mut buffer = vec![0u8; 4096];
            loop {
                let size = stream.read(&mut buffer).await?;
                if size == 0 {
                    break;
                }
                stream.write_all(&buffer[..size]).await?;
            }
            Ok(())
        })
    }

    fn dispatch_udp(&self, session: UdpDispatch) -> HysteriaDispatchFuture {
        Box::pin(async move {
            let mut packets = session.packets;
            let responses = session.responses;
            while let Some((_destination, payload)) = packets.recv().await {
                responses.send(payload).await?;
            }
            Ok(())
        })
    }
}

/// One inbound-bound user (Go's validator), matching the client secret.
fn user() -> HysteriaUser {
    HysteriaUser {
        auth: "secret".into(),
        level: 0,
        email: "echo@example.net".into(),
    }
}

fn server_options() -> HysteriaServerOptions {
    HysteriaServerOptions {
        users: vec![user()],
        validator: None,
        auth: String::new(),
        masquerade: Masquerade::NotFound,
        udp_idle_timeout: Duration::from_secs(60),
        receive_bytes_per_second: 100_000,
        congestion: NativeCongestion::QuinnNewReno,
        quic: Default::default(),
    }
}

/// Bind the endpoint and serve every accepted connection through the echo
/// seam. Returns the bound loopback address and the client TLS config that
/// trusts the endpoint's certificate (one pair per test, no shared state).
async fn spawn_echo_server() -> (SocketAddr, rustls::ClientConfig) {
    let (server_tls, client_tls) = loopback_tls();
    let mut listener = HysteriaEndpointListener::bind(
        "127.0.0.1:0".parse().unwrap(),
        server_tls,
        server_options(),
    )
    .expect("bind the hysteria endpoint");
    let address = listener.local_addr();
    let inbound = Arc::new(HysteriaInbound::new(Arc::new(EchoSeam)));
    tokio::spawn(async move {
        while let Some(connection) = listener.accept().await {
            let inbound = inbound.clone();
            tokio::spawn(async move {
                let _ = inbound.serve_connection(connection).await;
            });
        }
    });
    (address, client_tls)
}

fn dialer(
    address: SocketAddr,
    client_tls: rustls::ClientConfig,
    auth: &str,
) -> xray_core::transport::hysteria_endpoint::HysteriaClientDialer {
    client_dialer(
        &Destination::new("127.0.0.1", address.port()).unwrap(),
        "localhost",
        client_tls,
        auth,
        0,
        NativeCongestion::QuinnNewReno,
    )
}

#[tokio::test]
async fn inbound_tcp_streams_echo_through_the_dispatch_seam() {
    timeout(ENVELOPE, async {
        let (address, client_tls) = spawn_echo_server().await;
        let connection = dialer(address, client_tls, "secret")
            .connect()
            .await
            .expect("authenticate");
        // The negotiated capabilities come from the server's options.
        assert!(connection.peer_capabilities().udp_enabled);
        assert_eq!(
            connection.peer_capabilities().receive_bytes_per_second,
            100_000
        );
        let mut stream = connection
            .open_tcp("echo.example.net:443")
            .await
            .expect("open a proxy stream");
        stream.write_all(b"hello seam").await.unwrap();
        let mut echoed = [0u8; 10];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"hello seam");
        connection.close();
    })
    .await
    .expect("the inbound echo test timed out");
}

#[tokio::test]
async fn outbound_relays_a_local_downstream_to_the_endpoint() {
    timeout(ENVELOPE, async {
        let (address, client_tls) = spawn_echo_server().await;
        let outbound = HysteriaOutbound::new(dialer(address, client_tls, "secret"));
        // The duplex plays the local connection the runtime would relay.
        let (mut local, mut remote) = duplex(64 * 1024);
        let target = Destination::new("echo.example.net", 443).unwrap();
        let relay = tokio::spawn(async move { outbound.process_tcp(&target, &mut remote).await });
        local.write_all(b"ping relay").await.unwrap();
        let mut echoed = [0u8; 10];
        local.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"ping relay");
        // Closing the downstream ends the relay exactly like Go's task.Run.
        drop(local);
        timeout(WAIT, relay)
            .await
            .expect("the relay task timed out")
            .expect("the relay task panicked")
            .expect("the relay ended cleanly");
    })
    .await
    .expect("the outbound relay test timed out");
}

#[tokio::test]
async fn wrong_password_is_refused_with_the_masquerade() {
    timeout(ENVELOPE, async {
        let (address, client_tls) = spawn_echo_server().await;
        let result = dialer(address, client_tls, "wrong").connect().await;
        let message = match result {
            Err(error) => error.to_string(),
            Ok(_) => panic!("authentication with the wrong password must fail"),
        };
        assert!(
            message.contains("HTTP status 404"),
            "the masquerade answer must surface, got: {message}"
        );
    })
    .await
    .expect("the rejection test timed out");
}

#[tokio::test]
async fn outbound_udp_sessions_echo_back_through_the_seam() {
    timeout(ENVELOPE, async {
        let (address, client_tls) = spawn_echo_server().await;
        let outbound = Arc::new(HysteriaOutbound::new(dialer(address, client_tls, "secret")));
        let (outbound_tx, outbound_rx) = mpsc::channel::<Vec<u8>>(8);
        let (inbound_tx, mut inbound_rx) = mpsc::channel::<Vec<u8>>(8);
        let target = Destination::new("dns.example.net", 53).unwrap();
        let relay = {
            let outbound = outbound.clone();
            tokio::spawn(
                async move { outbound.process_udp(&target, outbound_rx, inbound_tx).await },
            )
        };
        outbound_tx.send(b"query".to_vec()).await.unwrap();
        let reply = timeout(WAIT, inbound_rx.recv())
            .await
            .expect("the UDP echo timed out")
            .expect("the UDP session stayed alive");
        assert_eq!(reply, b"query");
        // Dropping the outbound side ends the session like Go's Process.
        drop(outbound_tx);
        timeout(WAIT, relay)
            .await
            .expect("the UDP relay task timed out")
            .expect("the UDP relay task panicked")
            .expect("the UDP relay ended cleanly");
    })
    .await
    .expect("the outbound UDP test timed out");
}

#[tokio::test]
async fn outbound_udp_reassembles_fragmented_replies_between_small_packets() {
    timeout(ENVELOPE, async {
        let (address, client_tls) = spawn_echo_server().await;
        let outbound = Arc::new(HysteriaOutbound::new(dialer(address, client_tls, "secret")));
        let (send, packets) = mpsc::channel(8);
        let (responses, mut receive) = mpsc::channel(8);
        let relay = tokio::spawn(async move {
            outbound
                .process_udp(
                    &Destination::new("dns.example.net", 53).unwrap(),
                    packets,
                    responses,
                )
                .await
        });
        for payload in [
            b"before".to_vec(),
            (0..1800).map(|index| (index % 251) as u8).collect(),
            b"after".to_vec(),
        ] {
            send.send(payload.clone()).await.unwrap();
            assert_eq!(
                timeout(WAIT, receive.recv()).await.unwrap().unwrap(),
                payload
            );
        }
        drop(send);
        timeout(WAIT, relay).await.unwrap().unwrap().unwrap();
        assert!(timeout(WAIT, receive.recv()).await.unwrap().is_none());
    })
    .await
    .expect("fragmented UDP session did not finish");
}

#[tokio::test]
async fn aborting_one_udp_session_releases_both_pumps_and_keeps_its_peer_alive() {
    timeout(ENVELOPE, async {
        let (address, client_tls) = spawn_echo_server().await;
        let outbound = Arc::new(HysteriaOutbound::new(dialer(address, client_tls, "secret")));
        let mut sessions = Vec::new();
        for _ in 0..2 {
            let (send, packets) = mpsc::channel(8);
            let (responses, receive) = mpsc::channel(8);
            let outbound = outbound.clone();
            let task = tokio::spawn(async move {
                outbound
                    .process_udp(
                        &Destination::new("dns.example.net", 53).unwrap(),
                        packets,
                        responses,
                    )
                    .await
            });
            sessions.push((send, receive, task));
        }
        for (send, receive, _) in &mut sessions {
            send.send(b"admitted".to_vec()).await.unwrap();
            assert_eq!(
                timeout(WAIT, receive.recv()).await.unwrap().unwrap(),
                b"admitted"
            );
        }
        let (send, mut receive, task) = sessions.remove(0);
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        timeout(WAIT, send.closed()).await.unwrap();
        assert!(timeout(WAIT, receive.recv()).await.unwrap().is_none());

        let (send, mut receive, task) = sessions.pop().unwrap();
        send.send(b"still alive".to_vec()).await.unwrap();
        assert_eq!(
            timeout(WAIT, receive.recv()).await.unwrap().unwrap(),
            b"still alive"
        );
        drop(send);
        timeout(WAIT, task).await.unwrap().unwrap().unwrap();
        assert!(timeout(WAIT, receive.recv()).await.unwrap().is_none());
    })
    .await
    .expect("UDP cancellation did not release the session");
}

#[tokio::test]
async fn transport_auth_without_users_disables_udp() {
    timeout(ENVELOPE, async {
        // Go: a transport `auth` secret without proxy users authenticates,
        // but `ResponseHeaderUDPEnabled` is false (validator == nil).
        let (server_tls, client_tls) = loopback_tls();
        let options = HysteriaServerOptions {
            users: Vec::new(),
            auth: "transport-secret".into(),
            ..server_options()
        };
        let mut listener =
            HysteriaEndpointListener::bind("127.0.0.1:0".parse().unwrap(), server_tls, options)
                .expect("bind the auth-only endpoint");
        let address = listener.local_addr();
        let inbound = Arc::new(HysteriaInbound::new(Arc::new(EchoSeam)));
        tokio::spawn(async move {
            while let Some(connection) = listener.accept().await {
                let inbound = inbound.clone();
                tokio::spawn(async move {
                    let _ = inbound.serve_connection(connection).await;
                });
            }
        });
        let connection = dialer(address, client_tls, "transport-secret")
            .connect()
            .await
            .expect("the transport secret authenticates");
        assert!(!connection.peer_capabilities().udp_enabled);
        // TCP still works through the seam.
        let mut stream = connection
            .open_tcp("echo.example.net:443")
            .await
            .expect("open a proxy stream");
        stream.write_all(b"auth only").await.unwrap();
        let mut echoed = [0u8; 9];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"auth only");
        connection.close();
    })
    .await
    .expect("the auth-only test timed out");
}

// ---------------------------------------------------------------------------
// Full-runtime wiring: the config surface, the inbound seam, the outbound
// pool (Config/Server from JSON, exactly like the other runtime suites).
// ---------------------------------------------------------------------------

use serde_json::json;
use xray_core::{Config, Server, transport::tls as config_tls};

/// A loopback TCP echo server whose accept loop aborts on drop (the masque
/// suite's shape; the runtime tests relay through it).
struct TcpEcho {
    address: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TcpEcho {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TcpEcho {
    async fn start() -> Self {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    let mut buffer = [0u8; 4096];
                    loop {
                        match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(size) => {
                                if stream.write_all(&buffer[..size]).await.is_err() {
                                    return;
                                }
                            }
                        }
                    }
                });
            }
        });
        TcpEcho { address, task }
    }
}

/// The PEM certificate pair the JSON configs carry (masque suite's shape:
/// the server holds the key, the client trusts only the pinned certificate).
fn json_tls_pair() -> (serde_json::Value, serde_json::Value) {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["hysteria.test".into()]).unwrap();
    let certificate: Vec<_> = cert.pem().lines().map(str::to_owned).collect();
    let server = json!({
        "certificates": [{
            "certificate": certificate.clone(),
            "key": signing_key.serialize_pem().lines().map(str::to_owned).collect::<Vec<_>>(),
        }]
    });
    let client = json!({
        "disableSystemRoot": true,
        "certificates": [{"certificate": certificate, "usage": "verify"}]
    });
    (server, client)
}

/// The hysteria stream settings both sides use (Go's spellings; the relay
/// tests pin reno explicitly, the config test below covers the whole contract).
fn hysteria_stream(server_tls: serde_json::Value, quic: serde_json::Value) -> serde_json::Value {
    json!({
        "network": "hysteria",
        "security": "tls",
        "tlsSettings": server_tls,
        "hysteriaSettings": {"version": 2, "auth": "", "udpIdleTimeout": 60},
        "finalmask": {"tcp": [], "udp": [], "quicParams": quic}
    })
}

fn reno() -> serde_json::Value {
    json!({"congestion": "reno"})
}

/// A live loopback QUIC connection without HTTP/3: the runtime's congestion
/// selection is applied to a real connection exactly as authentication does.
async fn bare_quic_connection() -> (
    quinn::Endpoint,
    quinn::Connection,
    tokio::task::JoinHandle<()>,
) {
    let (server_tls, client_tls) = loopback_tls();
    let server = quinn::Endpoint::server(
        quinn::ServerConfig::with_crypto(Arc::new(
            quinn::crypto::rustls::QuicServerConfig::try_from(server_tls).unwrap(),
        )),
        "127.0.0.1:0".parse().unwrap(),
    )
    .unwrap();
    let address = server.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let connection = server.accept().await.unwrap().await.unwrap();
        connection.closed().await;
        server.wait_idle().await;
    });
    let mut client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let mut config = quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(client_tls).unwrap(),
    ));
    config.transport_config(Arc::new(quinn::TransportConfig::default()));
    client.set_default_client_config(config);
    let connection = client.connect(address, "localhost").unwrap().await.unwrap();
    (client, connection, peer)
}

/// Go's congestion contract (`infra/conf/transport_internet.go`): the accepted
/// spellings are "", "reno", "bbr", "brutal" and "force-brutal" (which requires
/// up), and `dialer.go`/`hub.go` resolve the default - and "brutal" without a
/// negotiated bandwidth - to the pinned BBR controller. The Go default is thus
/// supported: it must compile *and* reach the native BBR engine rather than a
/// silent Reno/cubic substitution. Only unported shapes stay named rejections.
#[tokio::test]
async fn config_congestion_contract_matches_source() {
    timeout(ENVELOPE, async {
        let (server_tls, client_tls) = json_tls_pair();
        let base = json!({
            "inbounds": [{
                "listen": "127.0.0.1", "port": 0, "tag": "hy-in", "protocol": "hysteria",
                "settings": {"version": 2, "users": [{"auth": "secret", "level": 0, "email": "u@example"}]},
                "streamSettings": hysteria_stream(server_tls, json!({}))
            }],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}]
        });
        let with_quic = |quic: serde_json::Value| {
            let mut config = base.clone();
            config["inbounds"][0]["streamSettings"]["finalmask"]["quicParams"] = quic;
            config
        };
        let error = |config: &serde_json::Value| {
            Config::from_json(&config.to_string())
                .and_then(|config| config.validate())
                .err()
                .map(|error| format!("{error:#}"))
        };

        // Go's default congestion is supported, whether finalmask/quicParams is
        // absent (Go's nil pointer) or an explicit empty object.
        let mut nil_finalmask = base.clone();
        nil_finalmask["inbounds"][0]["streamSettings"]["finalmask"] = json!(null);
        assert_eq!(
            error(&nil_finalmask),
            None,
            "an absent finalmask is Go's nil quicParams (BBR defaults)"
        );
        assert_eq!(
            error(&with_quic(json!({}))),
            None,
            "the Go default congestion is supported"
        );
        for congestion in ["reno", "bbr", "brutal"] {
            assert_eq!(
                error(&with_quic(json!({"congestion": congestion}))),
                None,
                "Go accepts {congestion:?}"
            );
        }
        assert_eq!(
            error(&with_quic(json!({"congestion": "force-brutal", "brutalUp": "1mbps"}))),
            None,
            "force-brutal with up is accepted"
        );

        // Genuinely unsupported shapes remain named rejections, never silent
        // downgrades.
        let named = |quic: serde_json::Value, needle: &str| {
            let message = error(&with_quic(quic)).expect("the shape must be rejected");
            assert!(message.contains(needle), "expected {needle:?} in {message:?}");
        };
        named(
            json!({"congestion": "turbo"}),
            "unknown congestion control: turbo, valid values: reno, bbr, brutal, force-brutal",
        );
        named(
            json!({"congestion": "force-brutal"}),
            "force-brutal requires up",
        );
        named(
            json!({"congestion": "brutal", "brutalUp": "8 kbps"}),
            "BrutalUp must be at least 65536 bytes per second",
        );
        named(
            json!({"congestion": "bbr", "bbrProfile": "turbo"}),
            "unknown bbr profile",
        );
        let mut masks = with_quic(json!({"congestion": "reno"}));
        masks["inbounds"][0]["streamSettings"]["finalmask"]["tcp"] = json!([{"type": "noise"}]);
        assert!(
            error(&masks).is_some_and(|message| message.contains("finalmask tcp mask type")),
            "an unwired mask chain must fail by name"
        );
        // A non-hysteria network or missing hysteriaSettings fails like Go's
        // "not hysteria transport".
        let mut wrong_network = with_quic(json!({}));
        wrong_network["inbounds"][0]["streamSettings"]["network"] = json!("tcp");
        assert!(error(&wrong_network).is_some());
        let mut missing_settings = with_quic(json!({}));
        missing_settings["inbounds"][0]["streamSettings"]["hysteriaSettings"] = json!(null);
        assert!(error(&missing_settings).is_some());

        // The config surface and the runtime read the same compiled quicParams:
        // an absent finalmask is Go's nil-quicParams default.
        let defaults = FinalMaskSettings::from_value(&json!({}))
            .unwrap()
            .compile()
            .unwrap();
        let default_congestion =
            NativeCongestion::from_quic_params(&defaults).expect("the default is supported");
        assert_eq!(
            default_congestion,
            NativeCongestion::Policy {
                mode: CongestionMode::Auto,
                profile: BbrProfile::Standard,
                transmit_bytes_per_second: 0,
                disable_loss_compensation: false,
            }
        );
        // dialer.go/hub.go: Auto/Brutal without a negotiated bandwidth is BBR,
        // and a peer rate alone does not move the default off BBR.
        for peer_rx in [0, 400_000] {
            assert_eq!(
                default_congestion.resolve(peer_rx).unwrap(),
                NativeCongestion::Source(NegotiatedCongestion::Bbr(BbrProfile::Standard)),
                "the default congestion must resolve to BBR, not Reno/cubic"
            );
        }
        let resolve = |quic: serde_json::Value, peer_rx: u64| {
            let compiled = FinalMaskSettings::from_value(&quic)
                .unwrap()
                .compile()
                .unwrap();
            NativeCongestion::from_quic_params(&compiled)
                .unwrap()
                .resolve(peer_rx)
                .unwrap()
        };
        // Every accepted spelling reaches its own controller.
        assert_eq!(
            resolve(json!({"quicParams": {"congestion": "reno"}}), 0),
            NativeCongestion::Source(NegotiatedCongestion::Reno)
        );
        assert_eq!(
            resolve(
                json!({"quicParams": {"congestion": "bbr", "bbrProfile": "aggressive"}}),
                0
            ),
            NativeCongestion::Source(NegotiatedCongestion::Bbr(BbrProfile::Aggressive))
        );
        // Brutal requires both rates: source behavior falls back to BBR when
        // either is missing, and uses min(local up, peer rx) otherwise.
        let brutal = json!({"quicParams": {"congestion": "brutal", "brutalUp": "1mbps"}});
        assert_eq!(
            resolve(brutal.clone(), 0),
            NativeCongestion::Source(NegotiatedCongestion::Bbr(BbrProfile::Standard))
        );
        assert_eq!(
            resolve(brutal, 50_000),
            NativeCongestion::Source(NegotiatedCongestion::Brutal {
                transmit_bytes_per_second: 50_000,
                disable_loss_compensation: false,
            })
        );
        // force-brutal ignores the peer rate.
        assert_eq!(
            resolve(
                json!({"quicParams": {"congestion": "force-brutal", "brutalUp": "1mbps"}}),
                1
            ),
            NativeCongestion::Source(NegotiatedCongestion::Brutal {
                transmit_bytes_per_second: 125_000,
                disable_loss_compensation: false,
            })
        );

        // The runtime applies exactly this call once authentication succeeds
        // (hysteria_endpoint's serve_connection and AuthenticatedConnection):
        // on a live connection the default must install the native BBR engine.
        let (client, connection, peer) = bare_quic_connection().await;
        // The check is not vacuous: before authentication the connection runs
        // quinn's own controller, and only the replacement below installs BBR.
        assert!(
            !connection
                .congestion_state()
                .into_any()
                .is::<BbrController>(),
            "pre-authentication must not already run the negotiated controller"
        );
        default_congestion
            .apply_authenticated(&connection, 0)
            .expect("the default congestion applies");
        assert!(
            connection
                .congestion_state()
                .into_any()
                .is::<BbrController>(),
            "the default congestion must install the native BBR controller"
        );
        connection.close(0u32.into(), b"done");
        client.wait_idle().await;
        timeout(WAIT, peer).await.expect("the bare QUIC peer ends").unwrap();

        // The built runtime accepts that same config and authenticates under
        // the default policy: a controller replacement failure on either side
        // ends the 233 exchange.
        let server = Server::start(Config::from_json(&base.to_string()).unwrap())
            .await
            .unwrap();
        let address = server.local_addresses()[0];
        let settings: config_tls::TlsSettings = serde_json::from_value(client_tls).unwrap();
        let client_config = settings.build_client_config().unwrap();
        let dialer = client_dialer(
            &Destination::new("127.0.0.1", address.port()).unwrap(),
            "hysteria.test",
            (*client_config).clone(),
            "secret",
            0,
            default_congestion,
        );
        let connection = dialer
            .connect()
            .await
            .expect("the default congestion authenticates");
        assert!(connection.peer_capabilities().udp_enabled);
        assert_eq!(connection.peer_capabilities().receive_bytes_per_second, 0);
        connection.close();
        server.shutdown().await.unwrap();
    })
    .await
    .expect("the hysteria congestion contract test timed out");
}

#[tokio::test]
async fn hysteria_inbound_relays_through_the_runtime() {
    timeout(ENVELOPE, async {
        let echo = TcpEcho::start().await;
        let (server_tls, client_tls) = json_tls_pair();
        let config = Config::from_json(
            &json!({
                "inbounds": [{
                    "listen": "127.0.0.1", "port": 0, "tag": "hy-in", "protocol": "hysteria",
                    "settings": {"version": 2, "users": [{"auth": "secret", "level": 0, "email": "runtime@example"}]},
                    "streamSettings": hysteria_stream(server_tls, reno())
                }],
                "outbounds": [{
                    "tag": "direct", "protocol": "freedom",
                    "settings": {"finalRules": [
                        {"action": "allow", "network": "tcp,udp", "ip": ["127.0.0.1/32"], "port": echo.address.port()}
                    ]}
                }]
            })
            .to_string(),
        )
        .unwrap();
        let server = Server::start(config).await.unwrap();
        let address = server.local_addresses()[0];
        // A direct client dialer against the runtime's endpoint: the TLS
        // client config mirrors the JSON pair.
        let settings: config_tls::TlsSettings =
            serde_json::from_value(client_tls).unwrap();
        let client_config = settings.build_client_config().unwrap();
        let dialer = client_dialer(
            &Destination::new("127.0.0.1", address.port()).unwrap(),
            "hysteria.test",
            (*client_config).clone(),
            "secret",
            0,
            NativeCongestion::QuinnNewReno,
        );
        let connection = dialer.connect().await.expect("authenticate");
        let mut stream = connection
            .open_tcp(&format!("127.0.0.1:{}", echo.address.port()))
            .await
            .expect("open a proxy stream");
        stream.write_all(b"runtime seam").await.unwrap();
        let mut echoed = [0u8; 12];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"runtime seam");
        connection.close();
        server.shutdown().await.unwrap();
    })
    .await
    .expect("the runtime inbound test timed out");
}

#[tokio::test]
async fn hysteria_outbound_relays_through_two_runtimes() {
    timeout(ENVELOPE, async {
        let echo = TcpEcho::start().await;
        let (server_tls, client_tls) = json_tls_pair();
        // The upstream server: hysteria inbound + freedom to the echo.
        let upstream = Config::from_json(
            &json!({
                "inbounds": [{
                    "listen": "127.0.0.1", "port": 0, "tag": "hy-in", "protocol": "hysteria",
                    "settings": {"version": 2, "users": [{"auth": "secret", "level": 0, "email": "upstream@example"}]},
                    "streamSettings": hysteria_stream(server_tls, reno())
                }],
                "outbounds": [{
                    "tag": "direct", "protocol": "freedom",
                    "settings": {"finalRules": [
                        {"action": "allow", "network": "tcp,udp", "ip": ["127.0.0.1/32"], "port": echo.address.port()}
                    ]}
                }]
            })
            .to_string(),
        )
        .unwrap();
        let upstream = Server::start(upstream).await.unwrap();
        let upstream_address = upstream.local_addresses()[0];
        // The client proxy: SOCKS inbound + the hysteria outbound (Go's
        // proxy/hysteria client over the same JSON pair).
        let client = Config::from_json(
            &json!({
                "inbounds": [{
                    "listen": "127.0.0.1", "port": 0, "tag": "socks-in", "protocol": "socks",
                    "settings": {"auth": "noauth"}
                }],
                "outbounds": [{
                    "tag": "proxy", "protocol": "hysteria",
                    "settings": {"version": 2, "address": "127.0.0.1", "port": upstream_address.port()},
                    "streamSettings": {
                        "network": "hysteria", "security": "tls",
                        "tlsSettings": {"serverName": "hysteria.test", "disableSystemRoot": true,
                            "certificates": client_tls["certificates"].clone()},
                        "hysteriaSettings": {"version": 2, "auth": "secret", "udpIdleTimeout": 60},
                        "finalmask": {"tcp": [], "udp": [], "quicParams": reno()}
                    }
                }]
            })
            .to_string(),
        )
        .unwrap();
        let client = Server::start(client).await.unwrap();
        // SOCKS CONNECT through both hops to the echo target.
        let mut proxy = tokio::net::TcpStream::connect(client.local_addresses()[0])
            .await
            .unwrap();
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        proxy.write_all(&[5, 1, 0]).await.unwrap();
        let mut methods = [0; 2];
        proxy.read_exact(&mut methods).await.unwrap();
        assert_eq!(methods, [5, 0]);
        proxy.write_all(&[5, 1, 0]).await.unwrap();
        xray_core::address::Destination::from(echo.address)
            .write_socks(&mut proxy)
            .await
            .unwrap();
        let mut reply = [0; 3];
        proxy.read_exact(&mut reply).await.unwrap();
        assert_eq!(reply, [5, 0, 0]);
        xray_core::address::Destination::read_socks(&mut proxy)
            .await
            .unwrap();
        proxy.write_all(b"two hops").await.unwrap();
        let mut echoed = [0u8; 8];
        proxy.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"two hops");
        client.shutdown().await.unwrap();
        upstream.shutdown().await.unwrap();
    })
    .await
    .expect("the two-runtime outbound test timed out");
}
#[tokio::test]
async fn shared_user_validator_changes_new_quic_auth_without_dropping_existing_sessions() {
    timeout(ENVELOPE, async {
        use xray_core::{
            proto::xray::{
                common::{protocol::User, serial::TypedMessage},
                proxy::hysteria::account::Account,
            },
            protocol::hysteria_runtime::HysteriaUserValidator,
        };
        let (server_tls, client_tls) = loopback_tls();
        let validator = Arc::new(HysteriaUserValidator::default());
        let options = HysteriaServerOptions {
            users: Vec::new(),
            validator: Some(validator.clone()),
            auth: "fallback".into(),
            ..server_options()
        };
        let mut listener =
            HysteriaEndpointListener::bind("127.0.0.1:0".parse().unwrap(), server_tls, options)
                .unwrap();
        let address = listener.local_addr();
        let inbound = Arc::new(HysteriaInbound::new(Arc::new(EchoSeam)));
        let server = tokio::spawn(async move {
            while let Some(connection) = listener.accept().await {
                let inbound = inbound.clone();
                tokio::spawn(async move {
                    let _ = inbound.serve_connection(connection).await;
                });
            }
        });
        let fallback = dialer(address, client_tls.clone(), "fallback")
            .connect()
            .await
            .unwrap();
        assert!(fallback.peer_capabilities().udp_enabled);
        fallback.close();
        validator
            .add(User {
                email: "Live".into(),
                level: 3,
                account: Some(TypedMessage::pack(&Account {
                    auth: "added".into(),
                })),
            })
            .unwrap();
        assert!(
            dialer(address, client_tls.clone(), "fallback")
                .connect()
                .await
                .is_err(),
            "populated validator must disable transport-secret fallback"
        );
        let accepted = dialer(address, client_tls.clone(), "added")
            .connect()
            .await
            .unwrap();
        validator.remove("live");
        assert_eq!(validator.count(), 1, "Go email lookup is case sensitive");
        validator.remove("Live");
        assert_eq!(validator.count(), 0);
        assert!(
            dialer(address, client_tls.clone(), "added")
                .connect()
                .await
                .is_err()
        );
        // Existing QUIC authentication remains valid after user removal, like Go.
        let mut stream = accepted.open_tcp("echo.example:443").await.unwrap();
        stream.write_all(b"still-live").await.unwrap();
        let mut reply = [0; 10];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"still-live");
        accepted.close();
        let fallback = dialer(address, client_tls, "fallback")
            .connect()
            .await
            .unwrap();
        assert!(fallback.peer_capabilities().udp_enabled);
        fallback.close();
        server.abort();
    })
    .await
    .expect("live validator QUIC lifecycle bounded");
}

#[tokio::test]
async fn empty_hysteria_inbound_authenticates_first_user_added_through_handler_api() {
    timeout(ENVELOPE, async {
        use xray_core::proto::xray::{
            app::proxyman::command::{
                AddUserOperation, AlterInboundRequest, GetInboundUserRequest,
                RemoveUserOperation, handler_service_client::HandlerServiceClient,
            },
            common::{protocol::User, serial::TypedMessage},
            proxy::hysteria::account::Account,
        };
        let echo = TcpEcho::start().await;
        let (server_tls, client_tls) = json_tls_pair();
        let config = Config::from_json(&json!({
            "inbounds":[{"listen":"127.0.0.1","port":0,"tag":"hy-in","protocol":"hysteria",
                "settings":{"version":2,"users":[]},"streamSettings":hysteria_stream(server_tls,reno())}],
            "outbounds":[{"protocol":"freedom","settings":{"finalRules":[
                {"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo.address.port()}]}}],
            "api":{"tag":"management","listen":"127.0.0.1:0","services":["HandlerService"]}
        }).to_string()).unwrap();
        let server = Server::start(config).await.expect("Go permits a non-nil empty validator");
        let address = server.local_addresses()[0];
        let tls: config_tls::TlsSettings = serde_json::from_value(client_tls).unwrap();
        let make_dialer = || client_dialer(
            &Destination::new("127.0.0.1", address.port()).unwrap(),
            "hysteria.test", (*tls.build_client_config().unwrap()).clone(),
            "first-user", 0, NativeCongestion::QuinnNewReno,
        );
        let mut client = HandlerServiceClient::connect(format!("http://{}",server.api_address().unwrap())).await.unwrap();
        let query = || GetInboundUserRequest {tag:"hy-in".into(),email:String::new()};
        assert_eq!(client.get_inbound_users_count(query()).await.unwrap().into_inner().count,0);
        assert!(make_dialer().connect().await.is_err(), "empty validator denies unknown credentials");
        client.alter_inbound(AlterInboundRequest {tag:"hy-in".into(),operation:Some(TypedMessage::pack(
            &AddUserOperation {user:Some(User {email:"First".into(),level:3,account:Some(TypedMessage::pack(
                &Account {auth:"first-user".into()}))})}
        ))}).await.unwrap();
        assert_eq!(client.get_inbound_users_count(query()).await.unwrap().into_inner().count,1);
        let accepted = make_dialer().connect().await.expect("live API add admits first QUIC authentication");
        assert!(accepted.peer_capabilities().udp_enabled);
        client.alter_inbound(AlterInboundRequest {tag:"hy-in".into(),operation:Some(TypedMessage::pack(
            &RemoveUserOperation {email:"First".into()}
        ))}).await.unwrap();
        assert_eq!(client.get_inbound_users_count(query()).await.unwrap().into_inner().count,0);
        assert!(make_dialer().connect().await.is_err());
        let mut stream = accepted.open_tcp(&echo.address.to_string()).await.unwrap();
        stream.write_all(b"accepted-before-removal").await.unwrap();
        let mut reply = [0;23];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply,b"accepted-before-removal");
        accepted.close();
        server.shutdown().await.unwrap();
    }).await.expect("API first-user lifecycle remains bounded");
}

#[tokio::test]
async fn runtime_udp_retains_first_target_and_authenticated_user_accounting() {
    timeout(ENVELOPE, async {
        use tokio::{net::UdpSocket, task::JoinSet};
        use xray_core::{
            api::wire::{GetStatsRequest, stats_service_client::StatsServiceClient},
            protocol::hysteria::UdpMessage,
        };
        let mut echoes = JoinSet::new();
        let mut targets = Vec::new();
        for marker in *b"AB" {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            targets.push(socket.local_addr().unwrap());
            echoes.spawn(async move {
                let mut buffer = [0; 2048];
                loop {
                    let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
                    let mut reply = vec![marker];
                    reply.extend_from_slice(&buffer[..size]);
                    socket.send_to(&reply, peer).await.unwrap();
                }
            });
        }
        let (server_tls, client_tls) = json_tls_pair();
        let config = Config::from_json(&json!({
            "inbounds":[{"listen":"127.0.0.1","port":0,"tag":"hy-user","protocol":"hysteria",
                "settings":{"version":2,"users":[{"auth":"secret","email":"udp@example","level":3}]},
                "streamSettings":hysteria_stream(server_tls,reno())}],
            "outbounds":[{"tag":"deny","protocol":"blackhole"},
                {"tag":"user-route","protocol":"freedom","settings":{"finalRules":[
                    {"action":"allow","network":"udp","ip":["127.0.0.1/32"],"port":format!("{},{}",targets[0].port(),targets[1].port())}]}}],
            "routing":{"rules":[{"type":"field","user":["udp@example"],"outboundTag":"user-route"}]},
            "policy":{"levels":{"3":{"statsUserUplink":true,"statsUserDownlink":true}}},
            "stats":{},"api":{"tag":"management","listen":"127.0.0.1:0","services":["StatsService"]}
        }).to_string()).unwrap();
        let server = Server::start(config).await.unwrap();
        let tls: config_tls::TlsSettings = serde_json::from_value(client_tls).unwrap();
        let connection = client_dialer(
            &Destination::from(server.local_addresses()[0]), "hysteria.test",
            (*tls.build_client_config().unwrap()).clone(), "secret", 0,
            NativeCongestion::QuinnNewReno,
        ).connect().await.unwrap();
        // A later destination on the same session must still use the first
        // DispatchLink and its source socket, as Go's Hysteria dispatcher does.
        for (packet_id, target) in targets.iter().enumerate() {
            connection.send_udp(UdpMessage {
                session_id: 19, packet_id: packet_id as u16,
                fragment_id: 0, fragment_count: 1,
                address: target.to_string(), payload: b"user-packet".to_vec(),
            }).unwrap();
            let reply = timeout(WAIT, connection.receive_udp_fragment()).await.unwrap().unwrap();
            assert_eq!(reply.session_id, 19);
            assert_eq!(reply.payload, b"Auser-packet");
        }
        let mut stats = StatsServiceClient::connect(format!("http://{}",server.api_address().unwrap())).await.unwrap();
        for (direction, expected) in [("uplink", 22), ("downlink", 24)] {
            let counter = stats.get_stats(GetStatsRequest {
                name: format!("user>>>udp@example>>>traffic>>>{direction}"), reset: false,
            }).await.unwrap().into_inner().stat.unwrap();
            assert_eq!(counter.value, expected);
        }
        server.shutdown().await.unwrap();
        assert!(timeout(WAIT, connection.receive_udp_fragment()).await.unwrap().is_err());
        echoes.abort_all();
        while echoes.join_next().await.is_some() {}
    }).await.expect("authenticated Hysteria UDP routing/accounting/shutdown bounded");
}

#[tokio::test]
async fn closing_old_udp_session_after_redial_keeps_reused_session_id_alive() {
    timeout(ENVELOPE, async {
        use tokio_util::sync::CancellationToken;
        let (server_tls, client_tls) = loopback_tls();
        let mut listener = HysteriaEndpointListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            server_tls,
            server_options(),
        )
        .unwrap();
        let address = listener.local_addr();
        let server_stop = CancellationToken::new();
        let stop = server_stop.clone();
        let (accepted, mut connections) = mpsc::channel(8);
        let server = tokio::spawn(async move {
            let mut tasks = tokio::task::JoinSet::new();
            loop {
                let connection = tokio::select! {
                    _ = stop.cancelled() => break,
                    connection = listener.accept() => connection.unwrap(),
                };
                let close = CancellationToken::new();
                accepted.send(close.clone()).await.unwrap();
                tasks.spawn(async move {
                    let inbound = HysteriaInbound::new(Arc::new(EchoSeam));
                    tokio::select! {
                        _ = close.cancelled() => (),
                        result = inbound.serve_connection(connection) => { result.unwrap(); },
                    }
                });
            }
        });
        let outbound = Arc::new(HysteriaOutbound::new(dialer(address, client_tls, "secret")));
        let (old_send, old_packets) = mpsc::channel(8);
        let (old_responses, mut old_receive) = mpsc::channel(1);
        let old_outbound = outbound.clone();
        let old = tokio::spawn(async move {
            old_outbound
                .process_udp(
                    &Destination::new("old.example", 53).unwrap(),
                    old_packets,
                    old_responses,
                )
                .await
        });
        old_send.send(b"first".to_vec()).await.unwrap();
        assert_eq!(
            timeout(WAIT, old_receive.recv()).await.unwrap().unwrap(),
            b"first"
        );
        // Fill the response channel, then block its pump. The old process
        // remains alive across reconnect, so its eventual Drop races a new ID1.
        old_send.send(b"queued".to_vec()).await.unwrap();
        old_send.send(b"blocked".to_vec()).await.unwrap();
        timeout(WAIT, async {
            while old_receive.len() != 1 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        timeout(WAIT, connections.recv())
            .await
            .unwrap()
            .unwrap()
            .cancel();
        // TCP's cached-session retry also forces an observed reconnect before
        // the next UDP allocation resets its session-ID namespace.
        let mut stream = outbound
            .open_stream(&Destination::new("probe.example", 443).unwrap())
            .await
            .unwrap();
        stream.write_all(b"redial").await.unwrap();
        let mut reply = [0; 6];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"redial");
        let (send, packets) = mpsc::channel(8);
        let (responses, mut receive) = mpsc::channel(8);
        let new_outbound = outbound.clone();
        let new = tokio::spawn(async move {
            new_outbound
                .process_udp(
                    &Destination::new("new.example", 53).unwrap(),
                    packets,
                    responses,
                )
                .await
        });
        send.send(b"before teardown".to_vec()).await.unwrap();
        assert_eq!(
            timeout(WAIT, receive.recv()).await.unwrap().unwrap(),
            b"before teardown"
        );
        assert!(
            !old.is_finished(),
            "old response pump must still be blocked during ID reuse"
        );
        old.abort();
        let _ = old.await;
        drop(old_send);
        drop(old_receive);
        send.send(b"after teardown".to_vec()).await.unwrap();
        assert_eq!(
            timeout(WAIT, receive.recv()).await.unwrap().unwrap(),
            b"after teardown"
        );
        drop(send);
        timeout(WAIT, new).await.unwrap().unwrap().unwrap();
        server_stop.cancel();
        timeout(WAIT, server).await.unwrap().unwrap();
    })
    .await
    .expect("UDP redial and old-generation teardown bounded");
}

#[tokio::test]
async fn dropping_one_inbound_connection_closes_its_pumps_and_keeps_listener_alive() {
    timeout(ENVELOPE, async {
        let (server_tls, client_tls) = loopback_tls();
        let mut listener = HysteriaEndpointListener::bind(
            "127.0.0.1:0".parse().unwrap(),
            server_tls,
            server_options(),
        )
        .unwrap();
        let address = listener.local_addr();
        let first = dialer(address, client_tls.clone(), "secret")
            .connect()
            .await
            .unwrap();
        let accepted = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
        drop(accepted);
        assert!(
            timeout(WAIT, first.receive_udp_fragment())
                .await
                .unwrap()
                .is_err()
        );
        let second = dialer(address, client_tls, "secret")
            .connect()
            .await
            .unwrap();
        assert!(second.peer_capabilities().udp_enabled);
        let accepted = timeout(WAIT, listener.accept()).await.unwrap().unwrap();
        drop(accepted);
        assert!(
            timeout(WAIT, second.receive_udp_fragment())
                .await
                .unwrap()
                .is_err()
        );
    })
    .await
    .expect("inbound connection cancellation must release QUIC child tasks");
}
