//! Nonmux proxy outbounds preserve packet and association boundaries end to end.
use std::{io, net::SocketAddr, time::Duration};

use serde_json::{Value, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use xray_core::{
    Config, Server,
    address::{Address, Destination},
    protocol::udp,
};

async fn free_tcp_udp_port() -> io::Result<u16> {
    // Windows can reserve a UDP port while allowing TCP on that number.
    // Keep both reservations alive during selection, and retry only candidate
    // availability failures. Server startup itself must never be retried.
    let mut last_unavailable = None;
    for _ in 0..64 {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        let endpoint = tcp.local_addr()?;
        match UdpSocket::bind(endpoint).await {
            Ok(_udp) => return Ok(endpoint.port()),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
                ) =>
            {
                last_unavailable = Some(error);
            }
            Err(error) => return Err(error),
        }
    }
    Err(last_unavailable.expect("bounded port selection attempted candidates"))
}

async fn associate(server: &Server) -> (TcpStream, UdpSocket, SocketAddr) {
    let mut control = TcpStream::connect(server.local_addresses()[0])
        .await
        .unwrap();
    control.write_all(&[5, 1, 0]).await.unwrap();
    let mut method = [0; 2];
    control.read_exact(&mut method).await.unwrap();
    assert_eq!(method, [5, 0]);
    control
        .write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut status = [0; 3];
    control.read_exact(&mut status).await.unwrap();
    assert_eq!(status, [5, 0, 0]);
    let bound = Destination::read_socks(&mut control).await.unwrap();
    let Address::Ip(ip) = bound.address else {
        panic!("numeric relay required")
    };
    (
        control,
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        SocketAddr::new(ip, bound.port),
    )
}

async fn exchange(
    socket: &UdpSocket,
    relay: SocketAddr,
    target: SocketAddr,
    payload: &[u8],
    domain: bool,
) {
    let destination = if domain {
        Destination::new("udp-echo.parity.test", target.port()).unwrap()
    } else {
        target.into()
    };
    let wire = udp::encode_socks5_packet(&destination, payload).unwrap();
    socket.send_to(&wire, relay).await.unwrap();
    let mut reply = [0; 8192];
    let (count, source) = timeout(Duration::from_secs(2), socket.recv_from(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(source, relay);
    let datagram = udp::decode_socks5_packet(&reply[..count]).unwrap();
    assert_eq!(datagram.destination, target.into());
    assert_eq!(datagram.payload, payload);
}

async fn exercise(protocol: &str, inbound: Value, outbound: Value) {
    let mut echoes = Vec::new();
    let mut workers = Vec::new();
    for _ in 0..2 {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        echoes.push(socket.local_addr().unwrap());
        workers.push(tokio::spawn(async move {
            let mut packet = [0; 8192];
            for _ in 0..4 {
                let (count, peer) = socket.recv_from(&mut packet).await.unwrap();
                socket.send_to(&packet[..count], peer).await.unwrap();
            }
        }));
    }
    let port = free_tcp_udp_port().await.unwrap();
    let proxy = Server::start(Config::from_json(&json!({
        "dns":{"hosts":{"udp-echo.parity.test":"127.0.0.1"}},
        "inbounds":[{"listen":"127.0.0.1","port":port,"protocol":protocol,"settings":inbound}],
        "outbounds":[{"protocol":"freedom","settings":{"domainStrategy":"UseIPv4","finalRules":[{"action":"allow","network":"udp","ip":["127.0.0.1/32"]}]}}]
    }).to_string()).unwrap()).await.unwrap();
    let mut outbound = outbound;
    let servers = if outbound.get("vnext").is_some() {
        "vnext"
    } else {
        "servers"
    };
    outbound[servers][0]["address"] = json!("127.0.0.1");
    outbound[servers][0]["port"] = json!(port);
    let client = Server::start(Config::from_json(&json!({
        "stats":{},"policy":{"system":{"statsOutboundUplink":true,"statsOutboundDownlink":true}},
        "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks","settings":{"udp":true,"ip":"127.0.0.1"}}],
        "outbounds":[{"tag":"native","protocol":protocol,"settings":outbound,"mux":{"enabled":false}}]
    }).to_string()).unwrap()).await.unwrap();
    let stats = client.stats().unwrap();
    let mut associations = Vec::new();
    for _ in 0..2 {
        associations.push(associate(&client).await);
    }
    let mut plaintext = 0;
    for iteration in 0..2 {
        for (index, (_, socket, relay)) in associations.iter().enumerate() {
            for destination in 0..2 {
                let target = echoes[index];
                let payload = format!("{protocol}/{index}/{destination}/{iteration}");
                exchange(
                    socket,
                    *relay,
                    target,
                    payload.as_bytes(),
                    protocol == "socks",
                )
                .await;
                plaintext += payload.len();
            }
        }
    }
    for worker in workers {
        worker.await.unwrap();
    }
    for direction in ["uplink", "downlink"] {
        assert!(
            stats
                .stat(&format!("outbound>>>native>>>traffic>>>{direction}"), false)
                .unwrap()
                .value
                > plaintext as i64,
            "native outbound must account encoded protocol bytes"
        );
    }
    timeout(Duration::from_millis(500), client.shutdown())
        .await
        .expect("native UDP workers must cancel on server shutdown")
        .unwrap();
    timeout(Duration::from_millis(500), proxy.shutdown())
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn native_socks_and_trojan_udp_preserve_two_associations_and_targets() {
    timeout(Duration::from_secs(20), async {
        exercise("socks", json!({"auth":"password","accounts":[{"user":"udp","pass":"password"}],"udp":true,"ip":"127.0.0.1"}),
            json!({"servers":[{"users":[{"user":"udp","pass":"password"}]}]})).await;
        exercise("trojan", json!({"clients":[{"password":"udp-password"}]}),
            json!({"servers":[{"password":"udp-password"}]})).await;
    }).await.unwrap();
}

#[tokio::test]
async fn native_shadowsocks_udp_preserves_all_supported_cipher_packet_boundaries() {
    timeout(Duration::from_secs(30), async {
        let key16 = "AAECAwQFBgcICQoLDA0ODw==";
        let key32 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        for (method, password) in [
            ("aes-128-gcm", "udp-password"),
            ("aes-256-gcm", "udp-password"),
            ("chacha20-ietf-poly1305", "udp-password"),
            ("xchacha20-ietf-poly1305", "udp-password"),
            ("2022-blake3-aes-128-gcm", key16),
            ("2022-blake3-aes-256-gcm", key32),
            ("2022-blake3-chacha20-poly1305", key32),
        ] {
            exercise(
                "shadowsocks",
                json!({"method":method,"password":password,"network":"tcp,udp"}),
                json!({"servers":[{"method":method,"password":password}]}),
            )
            .await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn default_vless_and_vmess_udp_preserve_packets_and_user_sessions() {
    timeout(Duration::from_secs(20), async {
        let id = "00112233-4455-6677-8899-aabbccddeeff";
        exercise(
            "vless",
            json!({"clients":[{"id":id}],"decryption":"none"}),
            json!({"vnext":[{"users":[{"id":id,"encryption":"none"}]}]}),
        )
        .await;
        for security in ["aes-128-gcm", "chacha20-poly1305"] {
            exercise(
                "vmess",
                json!({"clients":[{"id":id}]}),
                json!({"vnext":[{"users":[{"id":id,"security":security}]}]}),
            )
            .await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn control_close_cancels_cached_native_udp_transport_immediately() {
    timeout(Duration::from_secs(6), async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = listener.local_addr().unwrap();
        let remote = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let accepted = xray_core::protocol::trojan::read_request(
                &mut stream,
                &[xray_core::protocol::trojan::Account::new("cancel-test", "")],
            ).await.unwrap();
            assert!(accepted.udp);
            let packet = udp::read_trojan_frame(&mut stream).await.unwrap().unwrap();
            udp::write_trojan_frame(&mut stream, &packet.destination, &packet.payload).await.unwrap();
            assert!(timeout(Duration::from_millis(500), udp::read_trojan_frame(&mut stream)).await
                .expect("cached native transport survived its inbound control connection")
                .unwrap().is_none());
        });
        let client = Server::start(Config::from_json(&json!({
            "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"socks","settings":{"udp":true,"ip":"127.0.0.1"}}],
            "outbounds":[{"protocol":"trojan","settings":{"servers":[{"address":"127.0.0.1","port":endpoint.port(),"password":"cancel-test"}]}}]
        }).to_string()).unwrap()).await.unwrap();
        let (mut control, sender, relay) = associate(&client).await;
        exchange(&sender, relay, "192.0.2.53:53".parse().unwrap(), b"cancel-after-reply", false).await;
        control.shutdown().await.unwrap();
        let mut remaining = Vec::new();
        control.read_to_end(&mut remaining).await.unwrap();
        assert!(remaining.is_empty());
        remote.await.unwrap();
        client.shutdown().await.unwrap();
    }).await.unwrap();
}
