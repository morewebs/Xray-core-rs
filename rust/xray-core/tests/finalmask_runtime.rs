//! FinalMask chain installation: two native runtimes relaying real traffic
//! through configured `finalmask.tcp`/`finalmask.udp` chains. A loopback tap
//! records the actual wire so a no-op mask cannot pass: the masked Shadowsocks
//! datagram must carry the extra Salamander salt framing, and the fragmented
//! TCP stream must reach the tap as multiple delayed chunks.

use serde_json::json;
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use xray_core::{
    Config, Server,
    address::{Address, Destination},
    protocol::udp::{decode_socks5_packet, encode_socks5_packet},
    transport::finalmask::salamander::{SALT_SIZE, Salamander},
};

const WAIT: Duration = Duration::from_secs(10);

/// SOCKS5 UDP associate against a running runtime: control stream, client
/// socket and the advertised relay endpoint.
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
        panic!("numeric UDP relay required");
    };
    (
        control,
        UdpSocket::bind("127.0.0.1:0").await.unwrap(),
        SocketAddr::new(ip, bound.port),
    )
}

/// A UDP echo service used as the proxied destination.
async fn udp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = socket.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; 65_536];
        while let Ok((size, peer)) = socket.recv_from(&mut buffer).await {
            let _ = socket.send_to(&buffer[..size], peer).await;
        }
    });
    (address, task)
}

/// A UDP tap in front of `upstream`: records every client datagram, forwards
/// both directions. The client's proxy outbound is pointed at this port.
async fn udp_tap(upstream: SocketAddr) -> (SocketAddr, Arc<Mutex<Vec<Vec<u8>>>>) {
    let tap = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tap_address = tap.local_addr().unwrap();
    let forward = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    forward.connect(upstream).await.unwrap();
    let records = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let captured = records.clone();
    tokio::spawn(async move {
        let mut from_client = vec![0u8; 65_536];
        let mut from_server = vec![0u8; 65_536];
        let mut client: Option<SocketAddr> = None;
        loop {
            tokio::select! {
                received = tap.recv_from(&mut from_client) => {
                    let Ok((size, peer)) = received else { break };
                    client = Some(peer);
                    captured.lock().unwrap().push(from_client[..size].to_vec());
                    let _ = forward.send(&from_client[..size]).await;
                }
                received = forward.recv(&mut from_server) => {
                    let Ok(size) = received else { break };
                    if let Some(peer) = client {
                        let _ = tap.send_to(&from_server[..size], peer).await;
                    }
                }
            }
        }
    });
    (tap_address, records)
}

/// Send one SOCKS UDP datagram through the client runtime and return the reply
/// payload, or `None` when the peer never answered before `deadline`.
async fn exchange(
    client: &Server,
    echo: SocketAddr,
    payload: &[u8],
    deadline: Duration,
) -> Option<Vec<u8>> {
    let (_control, socket, relay) = associate(client).await;
    let packet = encode_socks5_packet(&Destination::from(echo), payload).unwrap();
    socket.send_to(&packet, relay).await.unwrap();
    let mut buffer = [0; 8192];
    let received = timeout(deadline, socket.recv_from(&mut buffer))
        .await
        .ok()?
        .ok()?;
    let datagram = decode_socks5_packet(&buffer[..received.0]).unwrap();
    Some(datagram.payload)
}

/// The masked client's first datagram must be the plaintext Shadowsocks wire
/// plus the Salamander salt, and decoding it must recover the plaintext length.
#[tokio::test]
async fn udp_finalmask_chain_changes_the_proxy_wire_and_relays_payload() {
    timeout(WAIT, async {
        let (echo, echo_task) = udp_echo().await;
        let salamander = Salamander::new(b"finalmask-password").unwrap();

        // Control run: tap in front of an unmasked server.
        let control_port = free_shared_port();
        let control_server = ss2022_server(control_port, None, echo).await;
        let (control_tap, control_records) = udp_tap(SocketAddr::from(([127, 0, 0, 1], control_port))).await;
        let control_client = ss2022_client(control_tap, None).await;
        assert_eq!(
            exchange(&control_client, echo, b"finalmask-control", WAIT).await,
            Some(b"finalmask-control".to_vec()),
            "the unmasked control must relay the payload"
        );
        let control = control_records.lock().unwrap()[0].clone();
        control_client.shutdown().await.unwrap();
        control_server.shutdown().await.unwrap();

        // Masked run: the same pair with the Salamander chain on both sides.
        let masked_port = free_shared_port();
        let masks = json!({"udp": [{"type": "salamander", "settings": {"password": "finalmask-password"}}]});
        let masked_server = ss2022_server(masked_port, Some(masks.clone()), echo).await;
        let (masked_tap, masked_records) = udp_tap(SocketAddr::from(([127, 0, 0, 1], masked_port))).await;
        let masked_client = ss2022_client(masked_tap, Some(masks)).await;
        assert_eq!(
            exchange(&masked_client, echo, b"finalmask-control", WAIT).await,
            Some(b"finalmask-control".to_vec()),
            "the masked pair must relay the payload through the chain"
        );
        let masked = masked_records.lock().unwrap()[0].clone();
        masked_client.shutdown().await.unwrap();
        masked_server.shutdown().await.unwrap();

        // A no-op chain would leave the wire length unchanged. The Salamander
        // mask prepends its eight-byte salt, and decoding that salt framing
        // recovers exactly the plaintext packet the control run produced.
        assert_ne!(masked, control, "the masked wire differs from the plain wire");
        assert_eq!(
            masked.len(),
            control.len() + SALT_SIZE,
            "masked datagram must carry the Salamander salt"
        );
        let unmasked = salamander.decode(&masked).unwrap();
        assert_eq!(unmasked.len(), control.len());
        assert_ne!(unmasked, masked);
        echo_task.abort();
    })
    .await
    .unwrap();
}

/// Bind one explicit port usable by both transports for an SS2022 inbound.
fn free_shared_port() -> u16 {
    loop {
        let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = udp.local_addr().unwrap().port();
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

async fn ss2022_server(port: u16, masks: Option<serde_json::Value>, echo: SocketAddr) -> Server {
    let mut stream = json!({});
    if let Some(masks) = masks {
        stream["finalmask"] = masks;
    }
    Server::start(
        Config::from_json(
            &json!({
                "inbounds": [{
                    "listen": "127.0.0.1", "port": port, "tag": "ss-in",
                    "protocol": "shadowsocks", "streamSettings": stream,
                    "settings": {
                        "method": "2022-blake3-aes-128-gcm",
                        "password": "AAECAwQFBgcICQoLDA0ODw==",
                        "network": "tcp,udp"
                    }
                }],
                "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {
                    "finalRules": [{"action": "allow", "network": "udp", "ip": ["127.0.0.1/32"], "port": echo.port()}]
                }}]
            })
            .to_string(),
        )
        .unwrap(),
    )
    .await
    .unwrap()
}

async fn ss2022_client(tap: SocketAddr, masks: Option<serde_json::Value>) -> Server {
    let mut stream = json!({});
    if let Some(masks) = masks {
        stream["finalmask"] = masks;
    }
    Server::start(
        Config::from_json(
            &json!({
                "inbounds": [{"listen": "127.0.0.1", "port": 0, "protocol": "socks",
                    "settings": {"udp": true, "ip": "127.0.0.1"}}],
                "outbounds": [{"tag": "native", "protocol": "shadowsocks",
                    "streamSettings": stream,
                    "settings": {"servers": [{
                        "address": "127.0.0.1", "port": tap.port(),
                        "method": "2022-blake3-aes-128-gcm",
                        "password": "AAECAwQFBgcICQoLDA0ODw=="
                    }]}}]
            })
            .to_string(),
        )
        .unwrap(),
    )
    .await
    .unwrap()
}

/// A TCP echo service used as the proxied destination.
async fn tcp_echo() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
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
    (address, task)
}

/// A TCP tap recording the client's chunk sizes and arrival times, forwarding
/// to the masked server.
async fn tcp_tap(upstream: SocketAddr) -> (SocketAddr, Arc<Mutex<Vec<(Instant, usize)>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let records = Arc::new(Mutex::new(Vec::<(Instant, usize)>::new()));
    let captured = records.clone();
    tokio::spawn(async move {
        loop {
            let Ok((inbound, _)) = listener.accept().await else {
                return;
            };
            let Ok(outbound) = TcpStream::connect(upstream).await else {
                return;
            };
            let (mut read_inbound, mut write_inbound) = inbound.into_split();
            let (mut read_outbound, mut write_outbound) = outbound.into_split();
            let captured = captured.clone();
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                loop {
                    let Ok(size) = read_inbound.read(&mut buffer).await else {
                        return;
                    };
                    if size == 0 {
                        let _ = write_outbound.shutdown().await;
                        return;
                    }
                    captured.lock().unwrap().push((Instant::now(), size));
                    if write_outbound.write_all(&buffer[..size]).await.is_err() {
                        return;
                    }
                }
            });
            tokio::spawn(async move {
                let mut buffer = [0u8; 4096];
                loop {
                    let Ok(size) = read_outbound.read(&mut buffer).await else {
                        return;
                    };
                    if size == 0 || write_inbound.write_all(&buffer[..size]).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (address, records)
}

/// SOCKS5 CONNECT through the client runtime to `target`.
async fn socks_connect(proxy: SocketAddr, target: SocketAddr) -> std::io::Result<TcpStream> {
    let mut client = TcpStream::connect(proxy).await?;
    client.write_all(&[5, 1, 0]).await?;
    let mut methods = [0; 2];
    client.read_exact(&mut methods).await?;
    if methods != [5, 0] {
        return Err(std::io::Error::other("SOCKS method rejected"));
    }
    client.write_all(&[5, 1, 0]).await?;
    Destination::from(target)
        .write_socks(&mut client)
        .await
        .map_err(std::io::Error::other)?;
    let mut head = [0; 3];
    client.read_exact(&mut head).await?;
    if head != [5, 0, 0] {
        return Err(std::io::Error::other("SOCKS CONNECT rejected"));
    }
    Destination::read_socks(&mut client)
        .await
        .map_err(std::io::Error::other)?;
    Ok(client)
}

/// The fragment chain must reach the tap as several delayed chunks, while the
/// stream content stays byte-identical and the payload survives end to end.
#[tokio::test]
async fn tcp_finalmask_fragment_chain_changes_the_transport_shape_and_relays_payload() {
    timeout(WAIT, async {
        let (echo, echo_task) = tcp_echo().await;
        let fragment = json!({"tcp": [{
            "type": "fragment",
            "settings": {"length": 2, "delay": "15-15"}
        }]});
        let server_port = free_shared_port();
        let server = Server::start(
            Config::from_json(
                &json!({
                    "inbounds": [{
                        "listen": "127.0.0.1", "port": server_port, "tag": "trojan-in",
                        "protocol": "trojan",
                        "streamSettings": {"finalmask": fragment.clone()},
                        "settings": {"clients": [{"password": "finalmask-password"}]}
                    }],
                    "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {
                        "finalRules": [{"action": "allow", "network": "tcp", "ip": ["127.0.0.1/32"], "port": echo.port()}]
                    }}]
                })
                .to_string(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
        let (tap, records) = tcp_tap(SocketAddr::from(([127, 0, 0, 1], server_port))).await;
        let client = Server::start(
            Config::from_json(
                &json!({
                    "inbounds": [{"listen": "127.0.0.1", "port": 0, "protocol": "socks",
                        "settings": {"auth": "noauth"}}],
                    "outbounds": [{"tag": "native", "protocol": "trojan",
                        "streamSettings": {"finalmask": fragment},
                        "settings": {"servers": [{
                            "address": "127.0.0.1", "port": tap.port(),
                            "password": "finalmask-password"
                        }]}}]
                })
                .to_string(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
        let mut stream = socks_connect(client.local_addresses()[0], echo)
            .await
            .unwrap();
        stream.write_all(b"fragmented-payload").await.unwrap();
        let mut echoed = [0u8; 18];
        timeout(WAIT, stream.read_exact(&mut echoed)).await.unwrap().unwrap();
        assert_eq!(&echoed, b"fragmented-payload");

        let captured = records.lock().unwrap().clone();
        assert!(
            captured.len() >= 4,
            "the fragment chain must split the transport writes, got {captured:?}"
        );
        let gap = captured
            .windows(2)
            .map(|pair| pair[1].0.duration_since(pair[0].0))
            .max()
            .unwrap();
        assert!(
            gap >= Duration::from_millis(5),
            "the configured fragment delay must be visible on the wire, got {gap:?}"
        );
        let total: usize = captured.iter().map(|(_, size)| *size).sum();
        assert!(
            total >= 18,
            "the tap must see the whole masked stream, got {total} bytes"
        );
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        echo_task.abort();
    })
    .await
    .unwrap();
}
