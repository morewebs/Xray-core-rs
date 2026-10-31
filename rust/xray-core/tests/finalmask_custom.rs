//! Wire-level proof for Go's `header-custom` finalmask adapter.
//!
//! These tests install the mask **directly through the role-aware adapters**
//! (`FinalMaskChain::wrap_tcp_client`/`wrap_tcp_server`,
//! `MaskedUdpSocket::wrap_client`/`wrap_server`) because the config loaders
//! still refuse the mask until the runtime install points pass the socket's
//! direction. Each test taps the raw loopback bytes and asserts the custom
//! header sequence is really on the wire, not merely that the payload survives.

use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use xray_core::transport::finalmask::{
    chain::{FinalMaskChain, MaskedUdpSocket, TcpMask, UdpMask},
    custom::{Expr, Item, Op, Source},
};

const ENVELOPE: Duration = Duration::from_secs(10);

/// `X-HELLO:` written once and then reused from the saved segment, so the
/// `reuse` path and the `capture` naming are both exercised on the wire.
const GREETING: &[u8] = b"X-HELLO:";

fn packet(bytes: &[u8], save: Option<&str>) -> Item {
    let mut item = Item::new(Source::Packet(bytes.to_vec()));
    item.save = save.map(str::to_owned);
    item
}

fn reuse(name: &str) -> Item {
    Item::new(Source::Variable(name.to_owned()))
}

fn concat(parts: Vec<Expr>) -> Expr {
    Expr::Call(Op::Concat, parts)
}

fn transformed(expr: Expr, save: Option<&str>) -> Item {
    let mut item = Item::new(Source::Expression(expr));
    item.save = save.map(str::to_owned);
    item
}

/// The client writes `GREETING` + the reused copy; the server answers with
/// `ACK:` + the captured `GREETING`, which the client's matching sequence can
/// only verify because the capture really travelled and was reused.
fn tcp_config() -> xray_core::transport::finalmask::custom::TcpConfig {
    xray_core::transport::finalmask::custom::TcpConfig {
        clients: vec![vec![packet(GREETING, Some("greeting")), reuse("greeting")]],
        servers: vec![vec![transformed(
            concat(vec![
                Expr::Bytes(b"ACK:".to_vec()),
                Expr::Variable("greeting".to_owned()),
            ]),
            None,
        )]],
        errors: Vec::new(),
    }
}

/// A loopback tap: blindly relays client <-> server and records both
/// directions so the test can inspect the real wire bytes.
async fn spawn_tap(upstream: SocketAddr) -> (SocketAddr, Arc<Mutex<Vec<u8>>>, Arc<Mutex<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let to_server = Arc::new(Mutex::new(Vec::new()));
    let to_client = Arc::new(Mutex::new(Vec::new()));
    let recorded_up = to_server.clone();
    let recorded_down = to_client.clone();
    tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut server = TcpStream::connect(upstream).await.unwrap();
        let (mut client_read, mut client_write) = client.split();
        let (mut server_read, mut server_write) = server.split();
        let up = async {
            let mut buffer = vec![0u8; 8192];
            loop {
                let count = match client_read.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(count) => count,
                };
                recorded_up
                    .lock()
                    .unwrap()
                    .extend_from_slice(&buffer[..count]);
                if server_write.write_all(&buffer[..count]).await.is_err() {
                    break;
                }
            }
            let _ = server_write.shutdown().await;
        };
        let down = async {
            let mut buffer = vec![0u8; 8192];
            loop {
                let count = match server_read.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(count) => count,
                };
                recorded_down
                    .lock()
                    .unwrap()
                    .extend_from_slice(&buffer[..count]);
                if client_write.write_all(&buffer[..count]).await.is_err() {
                    break;
                }
            }
            let _ = client_write.shutdown().await;
        };
        tokio::join!(up, down);
    });
    (address, to_server, to_client)
}

#[tokio::test]
async fn tcp_header_custom_writes_and_matches_the_sequence_on_the_wire() {
    timeout(ENVELOPE, async {
        let chain = FinalMaskChain::new(vec![TcpMask::HeaderCustom(tcp_config())], Vec::new());

        // The server (accept side) installs the server role.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let server_address = listener.local_addr().unwrap();
        let server_chain = chain.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut stream = server_chain.wrap_tcp_server(Box::new(stream));
            let mut buffer = [0u8; 5];
            stream.read_exact(&mut buffer).await.unwrap();
            assert_eq!(&buffer, b"hello");
            stream.write_all(b"world").await.unwrap();
            stream.flush().await.unwrap();
        });

        let (tap_address, to_server, to_client) = spawn_tap(server_address).await;
        let stream = TcpStream::connect(tap_address).await.unwrap();
        let mut stream = chain.wrap_tcp_client(Box::new(stream));
        stream.write_all(b"hello").await.unwrap();
        let mut echoed = [0u8; 5];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"world");
        server.await.unwrap();

        // The wire really carried the client sequence twice (packet + reuse),
        // the server's `ACK:` + captured greeting, and only then the payloads.
        let mut expected_client_header = GREETING.to_vec();
        expected_client_header.extend_from_slice(GREETING);
        let client_bytes = to_server.lock().unwrap().clone();
        assert!(
            client_bytes.starts_with(&expected_client_header),
            "client bytes: {client_bytes:?}"
        );
        assert_eq!(
            &client_bytes[expected_client_header.len()..],
            b"hello",
            "only the application payload may follow the header"
        );

        let mut expected_server_header = b"ACK:".to_vec();
        expected_server_header.extend_from_slice(GREETING);
        let server_bytes = to_client.lock().unwrap().clone();
        assert!(
            server_bytes.starts_with(&expected_server_header),
            "server bytes: {server_bytes:?}"
        );
        assert_eq!(
            &server_bytes[expected_server_header.len()..],
            b"world",
            "the captured greeting must be reused in the reply header"
        );
    })
    .await
    .expect("the TCP header-custom wire test timed out");
}

#[tokio::test]
async fn udp_header_custom_prefixes_every_datagram_and_reuses_captures() {
    timeout(ENVELOPE, async {
        let masks = vec![UdpMask::HeaderCustom {
            client: vec![packet(b"UDP?", Some("probe"))],
            server: vec![transformed(
                concat(vec![
                    Expr::Bytes(b"UDP!".to_vec()),
                    Expr::Variable("probe".to_owned()),
                ]),
                None,
            )],
        }];

        // The peer is a raw socket so the test sees the real datagram bytes.
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_address = peer.local_addr().unwrap();
        let client_socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_address = client_socket.local_addr().unwrap();
        client_socket.connect(peer_address).await.unwrap();
        let mut client =
            MaskedUdpSocket::wrap_client(client_socket, &masks, true).expect("client state");

        client
            .send(b"payload")
            .await
            .expect("send the masked datagram");
        let mut wire = [0u8; 4096];
        let (count, _) = peer.recv_from(&mut wire).await.unwrap();
        assert_eq!(&wire[..4], b"UDP?", "the client header leads the datagram");
        assert_eq!(
            &wire[4..count],
            b"payload",
            "the datagram payload follows the 4-byte client header"
        );

        // The peer answers with the server header built from the captured
        // probe; the client only accepts it because the capture round-trips.
        let mut reply = b"UDP!UDP?".to_vec();
        reply.extend_from_slice(b"reply");
        peer.send_to(&reply, client_address).await.unwrap();
        let mut buffer = [0u8; 64];
        let received = client.recv(&mut buffer).await.unwrap();
        assert_eq!(&buffer[..received], b"reply");
    })
    .await
    .expect("the UDP header-custom wire test timed out");
}

#[tokio::test]
async fn header_custom_without_a_role_fails_closed() {
    timeout(ENVELOPE, async {
        let tcp_chain = FinalMaskChain::new(vec![TcpMask::HeaderCustom(tcp_config())], Vec::new());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let accepted = tokio::spawn(async move { listener.accept().await.unwrap() });
        let stream = TcpStream::connect(address).await.unwrap();
        accepted.await.unwrap();
        let mut roleless = tcp_chain.wrap_tcp(Box::new(stream));
        let mut buffer = [0u8; 1];
        let error = roleless.read(&mut buffer).await.unwrap_err();
        assert!(
            error.to_string().contains("direction-typed"),
            "the role-less install must fail closed: {error}"
        );

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let masks = vec![UdpMask::HeaderCustom {
            client: vec![packet(b"X", None)],
            server: Vec::new(),
        }];
        let error = match MaskedUdpSocket::wrap(socket, &masks, false) {
            Ok(_) => panic!("a role-less UDP install must not succeed"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("wrap_client"),
            "the role-less UDP install must name the role-aware entry points: {error}"
        );
    })
    .await
    .expect("the role rejection test timed out");
}
