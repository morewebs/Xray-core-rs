//! Nonmux proxy outbounds preserve packet and association boundaries end to end.

mod common;

use std::{net::SocketAddr, time::Duration};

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
    // The SOCKS relay answers with the destination it admitted, not with the
    // resolution result. Go's inbound replies with the packet's request header
    // unless the payload carries `payload.UDP` (proxy/socks/server.go
    // handleUDPPayload), and a freedom hop sets that field to the original dial
    // address: proxy/freedom/freedom.go NewPacketReader maps the resolved
    // response source back to `InitUnchangedAddr` (`if r.InitChangedAddr ==
    // sourceAddr { sourceAddr = r.InitUnchangedAddr }`). The native SOCKS
    // outbound then forwards the destination of the remote reply packet
    // (proxy/socks/protocol.go UDPReader: `buffer.UDP = &dest`). A domain target
    // therefore returns as that same domain instead of its resolved IP; only the
    // port follows the responding socket in Go (it equals the requested port
    // here). The runtime's direct relay retains the admitted destination the
    // same way (`runtime/udp.rs::relay_retains_first_checked_link_and_original_reply_target`).
    assert_eq!(datagram.destination, destination);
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
    let (proxy, port) = common::start_with_shared_port(|port| {
        Config::from_json(&json!({
            "dns":{"hosts":{"udp-echo.parity.test":"127.0.0.1"}},
            "inbounds":[{"listen":"127.0.0.1","port":port,"protocol":protocol,"settings":inbound.clone()}],
            "outbounds":[{"protocol":"freedom","settings":{"domainStrategy":"UseIPv4","finalRules":[{"action":"allow","network":"udp","ip":["127.0.0.1/32"]}]}}]
        }).to_string()).unwrap()
    }).await;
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
async fn json_freedom_link_pins_the_first_admitted_udp_endpoint_like_go() {
    timeout(Duration::from_secs(6), async {
        let pinned = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let pinned_target = pinned.local_addr().unwrap();
        let other_target = other.local_addr().unwrap();
        let (server, _port) = common::start_with_shared_port(|port| {
            Config::from_json(&json!({
                "inbounds":[{"listen":"127.0.0.1","port":port,"protocol":"socks","settings":{"udp":true,"ip":"127.0.0.1"}}],
                "outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","network":"udp","ip":["127.0.0.1/32"]}]}}]
            }).to_string()).unwrap()
        }).await;
        let (_control, socket, relay) = associate(&server).await;
        let mut buffer = [0; 8192];
        let packet = udp::encode_socks5_packet(&Destination::from(pinned_target), b"first").unwrap();
        socket.send_to(&packet, relay).await.unwrap();
        let (count, peer) = timeout(Duration::from_secs(2), pinned.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buffer[..count], b"first");
        pinned.send_to(&buffer[..count], peer).await.unwrap();
        let (count, source) = timeout(Duration::from_secs(2), socket.recv_from(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(source, relay);
        let reply = udp::decode_socks5_packet(&buffer[..count]).unwrap();
        assert_eq!(reply.destination, Destination::from(pinned_target));
        assert_eq!(reply.payload, b"first");
        // A changed destination does not get a fresh endpoint: `infra/conf/xray.go`
        // (OutboundDetourConfig.Build) always packs a SenderConfig for JSON
        // outbounds, so app/proxyman/outbound/handler.go builds a non-nil
        // MemoryStreamConfig whose FinalMask wrapper pins the dial endpoint
        // (transport/internet/udp/dialer.go + finalmask.DialUDP), and freedom's
        // NewPacketWriter then falls back to `buf.SequentialWriter`, which
        // ignores `b.UDP`. Only a raw-protobuf outbound with absent
        // SenderSettings reaches internet.DialSystem and its unconnected
        // PacketConnWrapper — the branch `wire_sender_settings_absent` selects.
        // The later datagram therefore rides the pinned endpoint.
        let packet = udp::encode_socks5_packet(&Destination::from(other_target), b"second").unwrap();
        socket.send_to(&packet, relay).await.unwrap();
        let (count, _) = timeout(Duration::from_secs(2), pinned.recv_from(&mut buffer))
            .await
            .expect("a changed UDP destination must ride the pinned first link")
            .unwrap();
        assert_eq!(&buffer[..count], b"second");
        assert!(
            timeout(Duration::from_millis(50), other.recv_from(&mut buffer))
                .await
                .is_err(),
            "the pinned link must not dial a changed destination"
        );
        server.shutdown().await.unwrap();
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
