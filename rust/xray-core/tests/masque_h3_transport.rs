//! MASQUE over HTTP/3 end to end: the native `H3Hub` listener and the native
//! `MasqueClient` over loopback, with a UDP tap counting the QUIC traffic and
//! the hub's accept counter proving one QUIC connection carried both requests.
//!
//! The module is the only place that selects the h3 branch: `MasqueClient::dial`
//! takes the QUIC path whenever the ALPN list is not h2-only (`usesHTTP2`), and
//! `Hub::bind_h3` always offers `h3`. A TCP target relays bytes over the
//! request stream; a UDP target relays RFC 9297 datagrams on the connection.

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
    task::JoinHandle,
};
use xray_core::transport::{masque, tls};

/// Bounded wait, the same discipline as the other masque fixtures.
async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::time::timeout(Duration::from_secs(10), future)
        .await
        .expect("MASQUE h3 test timed out")
}

/// Self-signed TLS pair with `h3` ALPN: the server holds the key, the client
/// trusts only the pinned certificate. `h3` here is what makes both sides take
/// the QUIC branch (`usesHTTP2` is false).
fn tls_pair() -> (tls::TlsSettings, tls::TlsSettings) {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["masque.test".into()]).unwrap();
    let certificate: Vec<_> = cert.pem().lines().map(str::to_owned).collect();
    let server = tls::TlsSettings {
        alpn: vec!["h3".into()],
        certificates: vec![tls::TlsCertificate {
            certificate: certificate.clone(),
            key: signing_key
                .serialize_pem()
                .lines()
                .map(str::to_owned)
                .collect(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let client = tls::TlsSettings {
        disable_system_root: true,
        alpn: vec!["h3".into()],
        certificates: vec![tls::TlsCertificate {
            certificate,
            usage: "verify".into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    (server, client)
}

/// A loopback TCP echo server whose accept loop aborts on drop.
struct Echo {
    address: SocketAddr,
    task: JoinHandle<()>,
}

impl Drop for Echo {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_echo() -> Echo {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0_u8; 4096];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => {
                            if stream.write_all(&buffer[..read]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    Echo { address, task }
}

/// A UDP tap between the client and the hub: relays datagrams both ways and
/// counts them, so the test observes real QUIC traffic rather than "it
/// started".
struct Tap {
    address: SocketAddr,
    up: Arc<AtomicU64>,
    down: Arc<AtomicU64>,
    task: JoinHandle<()>,
}

impl Drop for Tap {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn spawn_tap(upstream: SocketAddr) -> Tap {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let address = socket.local_addr().unwrap();
    let up = Arc::new(AtomicU64::new(0));
    let down = Arc::new(AtomicU64::new(0));
    let task = {
        let up = up.clone();
        let down = down.clone();
        tokio::spawn(async move {
            let mut client: Option<SocketAddr> = None;
            let mut buffer = vec![0_u8; 65_536];
            loop {
                let Ok((length, from)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                if from == upstream {
                    let Some(client) = client else { continue };
                    down.fetch_add(1, Ordering::Relaxed);
                    let _ = socket.send_to(&buffer[..length], client).await;
                } else {
                    client = Some(from);
                    up.fetch_add(1, Ordering::Relaxed);
                    let _ = socket.send_to(&buffer[..length], upstream).await;
                }
            }
        })
    };
    Tap {
        address,
        up,
        down,
        task,
    }
}

/// Serves the hub: a TCP request is bridged to the echo server, a UDP request
/// echoes each datagram back through its tunnel. Returns how many requests it
/// accepted (the wire-level stream count).
/// served, the accepted-request count, and the TCP bridges that have completed
/// (a client FIN must resolve the hub-side bridge promptly, not at idle time).
fn serve_hub(
    mut hub: masque::H3Hub,
    echo: SocketAddr,
) -> (JoinHandle<()>, Arc<AtomicU64>, Arc<AtomicU64>) {
    let requests = Arc::new(AtomicU64::new(0));
    let accepted = requests.clone();
    let tcp_bridges_done = Arc::new(AtomicU64::new(0));
    let tcp_done = tcp_bridges_done.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok(request) = bounded(hub.accept()).await else {
                return;
            };
            accepted.fetch_add(1, Ordering::Relaxed);
            match request.handle {
                masque::RequestHandle::Stream(mut tunnel) => {
                    let echo = tokio::net::TcpStream::connect(echo).await;
                    let Ok(mut echo) = echo else { continue };
                    let tcp_done = tcp_done.clone();
                    tokio::spawn(async move {
                        let _ = tokio::io::copy_bidirectional(&mut tunnel, &mut echo).await;
                        tcp_done.fetch_add(1, Ordering::Relaxed);
                    });
                }
                masque::RequestHandle::Datagram(mut tunnel) => {
                    tokio::spawn(async move {
                        let mut buffer = Vec::new();
                        while let Ok(length) = tunnel.recv_datagram(&mut buffer).await {
                            if length == 0 {
                                return;
                            }
                            let payload = buffer[..length].to_vec();
                            if tunnel.send_datagram(&payload).await.is_err() {
                                return;
                            }
                        }
                    });
                }
            }
        }
    });
    (task, requests, tcp_bridges_done)
}

/// A masque outbound config in the shape a user writes; `alpn` is omitted
/// entirely when `None`, exactly like a config that never names it.
fn masque_config(alpn: Option<serde_json::Value>) -> serde_json::Value {
    let mut tls = json!({"serverName": "masque.test", "disableSystemRoot": false});
    if let Some(alpn) = alpn {
        tls["alpn"] = alpn;
    }
    json!({
        "outbounds": [{
            "tag": "masque-out", "protocol": "masque",
            "settings": {"address": "127.0.0.1", "port": 443},
            "streamSettings": {"network": "masque", "security": "tls", "tlsSettings": tls}
        }]
    })
}

#[tokio::test]
async fn h3_carries_tcp_relay_and_udp_datagrams_on_one_connection() {
    bounded(async {
        let (server_tls, client_tls) = tls_pair();
        // Config-shaped proof: the masque outbound a user writes with an h3
        // ALPN list validates (the config layer neither injects nor restricts
        // ALPN for masque any more), and the dialer's ALPN decides the branch.
        xray_core::Config::from_json(&masque_config(Some(json!(["h3"]))).to_string())
            .and_then(|config| config.validate())
            .expect("the h3 masque outbound config validates");
        assert!(
            !masque::uses_http2(&client_tls.alpn),
            "the dialer must take the QUIC/HTTP/3 branch"
        );
        let echo = spawn_echo().await;
        let hub = masque::Hub::bind_h3(
            "127.0.0.1:0",
            &masque::Settings::default(),
            &server_tls,
            &masque::QuicParams::default(),
        )
        .await
        .expect("bind the h3 hub");
        let hub_address = hub.local_addr();
        let connections = hub.connection_counter();
        let (_hub_task, requests, tcp_done) = serve_hub(hub, echo.address);
        let tap = spawn_tap(hub_address).await;

        let client = masque::MasqueClient::dial(
            tap.address,
            "masque.test",
            &masque::Settings::default(),
            &client_tls,
            &masque::QuicParams::default(),
        )
        .await
        .expect("dial MASQUE over HTTP/3");

        // TCP target: raw bytes over the request stream.
        let mut stream = client
            .connect_stream(&masque::Target::tcp("echo.example.test", 80))
            .await
            .expect("open the TCP target");
        stream.write_all(b"h3-tcp-payload").await.unwrap();
        let mut echoed = [0_u8; 14];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"h3-tcp-payload");
        stream.shutdown().await.unwrap();
        // Prompt teardown: Go's `connectip.Conn.Close` queues a FIN and the
        // peer's read loop ends on it, so the hub-side bridge must complete on
        // the client FIN - not when the QUIC connection closes or idles out.
        bounded(async {
            while tcp_done.load(Ordering::Relaxed) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert_eq!(
            tcp_done.load(Ordering::Relaxed),
            1,
            "the client FIN must resolve the hub-side bridge"
        );

        // UDP target: RFC 9297 datagrams on the same QUIC connection.
        let mut tunnel = client
            .connect_datagram(&masque::Target::udp("udp.example.test", 53))
            .await
            .expect("open the UDP target");
        tunnel.send_datagram(b"h3-datagram").await.unwrap();
        let mut buffer = Vec::new();
        let length = bounded(tunnel.recv_datagram(&mut buffer))
            .await
            .expect("receive the echoed datagram");
        assert_eq!(&buffer[..length], b"h3-datagram");
        tunnel.close().await.unwrap();

        // Wire-level counts: one QUIC connection, two CONNECT requests, and
        // real datagrams through the tap in both directions.
        assert_eq!(
            connections.load(Ordering::Relaxed),
            1,
            "one MASQUE session is one QUIC connection"
        );
        assert_eq!(requests.load(Ordering::Relaxed), 2, "two CONNECT requests");
        assert!(
            tap.up.load(Ordering::Relaxed) > 0,
            "client to hub datagrams"
        );
        assert!(
            tap.down.load(Ordering::Relaxed) > 0,
            "hub to client datagrams"
        );
    })
    .await;
}

/// The config-surface contract after the config-layer flip: masque neither
/// injects nor restricts ALPN, so every shape a user can write validates, and
/// the transport's `usesHTTP2` rule decides the branch exactly as Go's dialer
/// does. An absent ALPN list is Go's QUIC/h3 branch, not HTTP/2.
#[test]
fn masque_alpn_shapes_select_the_go_branch() {
    for alpn in [
        None,
        Some(json!(["h3"])),
        Some(json!(["h2"])),
        Some(json!(["h2", "h3"])),
    ] {
        let config = masque_config(alpn.clone());
        xray_core::Config::from_json(&config.to_string())
            .and_then(|config| config.validate())
            .unwrap_or_else(|error| {
                panic!("a masque config with {alpn:?} must validate: {error:#}")
            });
    }
    // `usesHTTP2` in dialer.go: HTTP/2 only when `h2` is offered and `h3` is
    // not; every other list - including an absent one - is the QUIC/h3 branch.
    assert!(
        !masque::uses_http2(&[]),
        "an absent ALPN list is Go's h3 branch"
    );
    assert!(!masque::uses_http2(&["h3".to_owned()]));
    assert!(masque::uses_http2(&["h2".to_owned()]));
    assert!(
        !masque::uses_http2(&["h2".to_owned(), "h3".to_owned()]),
        "an h3 entry keeps Go on QUIC even with h2 present"
    );
}

/// `streamSettings.quicParams` reach the live connection: the resolved values
/// are visible on both ends, the Go congestion mapping is installed as Brutal
/// for `force-brutal`, and a 4 s idle timeout closes the connection long before
/// Go's 30 s default.
#[tokio::test]
async fn h3_quic_params_reach_the_connection() {
    let quic = masque::QuicParams {
        congestion: "force-brutal".into(),
        brutal_up_bps: 6_000_000,
        stream_receive_window: 4 << 20,
        connection_receive_window: 12 << 20,
        max_idle_timeout: Duration::from_secs(4),
        keep_alive_period: None,
        disable_path_mtu_discovery: true,
        ..Default::default()
    };
    let (server_tls, client_tls) = tls_pair();
    let echo = spawn_echo().await;
    let hub = masque::Hub::bind_h3(
        "127.0.0.1:0",
        &masque::Settings::default(),
        &server_tls,
        &quic,
    )
    .await
    .expect("bind the h3 hub with custom QUIC parameters");
    let hub_applied = hub.applied_quic().clone();
    let hub_address = hub.local_addr();
    let (_hub_task, _requests, _tcp_done) = serve_hub(hub, echo.address);

    let client = masque::MasqueClient::dial(
        hub_address,
        "masque.test",
        &masque::Settings::default(),
        &client_tls,
        &quic,
    )
    .await
    .expect("dial MASQUE over HTTP/3 with custom QUIC parameters");
    let applied = client
        .applied_quic()
        .expect("the h3 branch reports its resolved QUIC settings");
    let brutal = masque::CongestionChoice::Brutal {
        up_bps: 6_000_000,
        disable_loss_compensation: false,
    };
    assert_eq!(applied.congestion, brutal, "force-brutal installs Brutal");
    assert_eq!(applied.stream_receive_window, 4 << 20);
    assert_eq!(applied.connection_receive_window, 12 << 20);
    assert_eq!(applied.idle_timeout, Duration::from_secs(4));
    assert_eq!(
        applied.keep_alive,
        Duration::from_secs(10),
        "Go's net.QuicgoH3KeepAlivePeriod when unset"
    );
    assert_eq!(applied.initial_packet_size, 1350);
    assert!(applied.disable_path_mtu_discovery);
    // The listener applies the same tuning (no Go oracle; documented choice).
    assert_eq!(hub_applied.idle_timeout, Duration::from_secs(4));
    assert_eq!(hub_applied.congestion, brutal);
    assert_eq!(hub_applied.stream_receive_window, 4 << 20);

    // The connection really works with these parameters.
    let mut stream = bounded(client.connect_stream(&masque::Target::tcp("echo.example.test", 80)))
        .await
        .expect("open the TCP target under custom QUIC parameters");
    stream.write_all(b"quic params").await.unwrap();
    let mut echoed = [0_u8; 11];
    bounded(stream.read_exact(&mut echoed))
        .await
        .expect("echo read");
    assert_eq!(&echoed, b"quic params");
    drop(stream);

    // A 4 s idle timeout closes the connection well before the 30 s default:
    // a fresh CONNECT must fail instead of hanging until the default expired.
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert!(
        bounded(client.connect_stream(&masque::Target::tcp("echo.example.test", 80)))
            .await
            .is_err(),
        "the configured 4 s idle timeout must have closed the connection"
    );
}
