//! A global XUDP ID retains its first link while authenticated carriers change.
use serde_json::json;
use std::{net::SocketAddr, time::Duration};
use tokio::{
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    time::timeout,
};
use xray_core::{
    Config, Server,
    mux::{Connection, Network, OpenOptions, Options, Session, Target},
    protocol::vless,
    user::parse_id,
};

async fn carrier(server: &Server) -> Connection {
    let mut stream = TcpStream::connect(server.local_addresses()[0])
        .await
        .unwrap();
    let account = vless::Account {
        id: *parse_id("xudp-retention").unwrap().as_bytes(),
        flow: String::new(),
        email: String::new(),
        level: 0,
    };
    vless::write_mux_request(&mut stream, &account)
        .await
        .unwrap();
    Connection::client(
        Box::new(vless::VlessStream::new(Box::new(stream))),
        Options::default(),
    )
    .unwrap()
}

async fn packet(session: &mut Session, payload: &[u8], target: SocketAddr) {
    let reply = timeout(Duration::from_secs(2), session.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(reply.payload, payload);
    assert!(
        reply.target.is_none(),
        "source freedom replies omit endpoint metadata"
    );
    let _ = target;
}

#[tokio::test]
async fn global_id_reuses_nat_after_detach_and_replaces_active_carrier() {
    timeout(Duration::from_secs(15), async {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let original = echo.local_addr().unwrap();
        let other = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let alternate = other.local_addr().unwrap();
        let (sources_tx, mut sources) = mpsc::channel(8);
        let echo_task = tokio::spawn(async move {
            let mut bytes = [0; 8192];
            for _ in 0..4 {
                let (count, source) = echo.recv_from(&mut bytes).await.unwrap();
                sources_tx.send(source).await.unwrap();
                echo.send_to(&bytes[..count], source).await.unwrap();
            }
        });
        let server = Server::start(Config::from_json(&json!({
            "inbounds": [{"listen":"127.0.0.1","port":0,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"xudp-retention","email":"retained-user","level":1}]}}],
            "outbounds": [{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","network":"udp","ip":["127.0.0.1/32"]}]}}],
            "policy":{"levels":{"1":{"connIdle":5}}}
        }).to_string()).unwrap()).await.unwrap();
        let first_carrier = carrier(&server).await;
        let mut first = first_carrier.open(Target::from_destination(Network::Udp, &original.into()), OpenOptions {
            global_id: Some([9;8]), initial_data: Some(b"first".to_vec()), ..Default::default()
        }).await.unwrap();
        packet(&mut first, b"first", original).await;
        let nat = sources.recv().await.unwrap();
        first_carrier.close();
        assert!(timeout(Duration::from_secs(2), first.recv()).await.unwrap().unwrap().is_none());

        let replacement_carrier = carrier(&server).await;
        let mut replacement = replacement_carrier.open(Target::from_destination(Network::Udp, &alternate.into()), OpenOptions {
            global_id: Some([9;8]), initial_data: Some(b"reattached".to_vec()), ..Default::default()
        }).await.unwrap();
        packet(&mut replacement, b"reattached", original).await;
        assert_eq!(sources.recv().await.unwrap(), nat, "reconnect must retain the NAT socket");

        let newest_carrier = carrier(&server).await;
        let mut newest = newest_carrier.open(Target::from_destination(Network::Udp, &alternate.into()), OpenOptions {
            global_id: Some([9;8]), initial_data: Some(b"active replacement".to_vec()), ..Default::default()
        }).await.unwrap();
        packet(&mut newest, b"active replacement", original).await;
        assert_eq!(sources.recv().await.unwrap(), nat);
        assert!(timeout(Duration::from_secs(2), replacement.recv()).await.unwrap().unwrap().is_none(), "replacement must end the previous attachment");
        newest.send(b"keep", Some(Target::from_destination(Network::Udp, &alternate.into()))).await.unwrap();
        packet(&mut newest, b"keep", original).await;
        assert_eq!(sources.recv().await.unwrap(), nat);
        let mut bytes = [0;32];
        assert!(timeout(Duration::from_millis(30), other.recv_from(&mut bytes)).await.is_err(), "changing metadata must not recreate the first-selected link");
        newest_carrier.close(); replacement_carrier.close();
        server.shutdown().await.unwrap();
        echo_task.await.unwrap();
    }).await.unwrap();
}
