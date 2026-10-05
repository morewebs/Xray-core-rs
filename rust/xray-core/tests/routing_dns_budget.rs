use std::time::Duration;

use serde_json::json;
use tokio::{
    io::AsyncReadExt,
    net::{TcpStream, UdpSocket},
    time::timeout,
};
use xray_core::{Config, Server, address::Destination, protocol::trojan};

async fn pending_dns_session() -> (Server, TcpStream, UdpSocket) {
    let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let config = Config::from_json(&json!({
        "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"trojan",
            "settings":{"clients":[{"password":"pending-routing-test","level":1}]}}],
        "outbounds":[{"tag":"blocked","protocol":"blackhole"},{"tag":"dns-direct","protocol":"freedom"}],
        // Internal DNS exchanges use level zero. Give them a longer budget
        // than this authenticated session, so its deadline must cancel routing
        // while DNS is still pending rather than race a DNS error and fallback.
        "policy":{"levels":{"0":{"connIdle":10},"1":{"connIdle":1}}},
        "dns":{"tag":"dns-query","servers":[{"address":"127.0.0.1","port":dns.local_addr().unwrap().port(),"timeoutMs":5000}]},
        "routing":{"domainStrategy":"IPOnDemand","rules":[{"inboundTag":["dns-query"],"outboundTag":"dns-direct"},{"ip":["192.0.2.0/24"],"outboundTag":"blocked"}]}
    }).to_string()).unwrap();
    let server = Server::start(config).await.unwrap();
    let mut client = TcpStream::connect(server.local_addresses()[0])
        .await
        .unwrap();
    trojan::write_request(
        &mut client,
        &trojan::Account::new("pending-routing-test", ""),
        &Destination::new("pending-routing.test", 443).unwrap(),
    )
    .await
    .unwrap();
    let mut query = [0; 512];
    timeout(Duration::from_secs(2), dns.recv_from(&mut query))
        .await
        .unwrap()
        .unwrap();
    (server, client, dns)
}

#[tokio::test]
async fn tcp_routing_dns_obeys_session_idle_deadline() {
    timeout(Duration::from_secs(6), async {
        let (server, mut client, _dns) = pending_dns_session().await;
        let mut byte = [0];
        let result = timeout(Duration::from_secs(2), client.read(&mut byte))
            .await
            .expect("session idle must expire before the five-second DNS timeout");
        assert!(matches!(result, Ok(0)) || result.is_err());
        server.shutdown().await.unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn server_shutdown_cancels_pending_routing_dns() {
    timeout(Duration::from_secs(6), async {
        let (server, _client, _dns) = pending_dns_session().await;
        timeout(Duration::from_millis(500), server.shutdown())
            .await
            .expect("pending routing DNS must not delay shutdown")
            .unwrap();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn plain_udp_shutdown_cancels_pending_routing_dns() {
    timeout(Duration::from_secs(6), async {
        let dns = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        // Native TCP and UDP listeners bind independently for port zero.
        // Reserve an explicit shared port, as the plain UDP runtime fixtures do.
        let reservation = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let inbound_port = reservation.local_addr().unwrap().port();
        drop(reservation);
        let config = Config::from_json(&json!({
            "inbounds":[{"listen":"127.0.0.1","port":inbound_port,"protocol":"dokodemo-door",
                "settings":{"address":"pending-routing.test","port":443,"network":"tcp,udp"}}],
            "outbounds":[{"tag":"blocked","protocol":"blackhole"},{"tag":"dns-direct","protocol":"freedom"}],
            "dns":{"tag":"dns-query","servers":[{"address":"127.0.0.1","port":dns.local_addr().unwrap().port(),"timeoutMs":5000}]},
            "routing":{"domainStrategy":"IPOnDemand","rules":[{"inboundTag":["dns-query"],"outboundTag":"dns-direct"},{"ip":["192.0.2.0/24"],"outboundTag":"blocked"}]}
        }).to_string()).unwrap();
        let server = Server::start(config).await.unwrap();
        let client = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        client.send_to(b"pending", server.local_addresses()[0]).await.unwrap();
        let mut query = [0; 512];
        timeout(Duration::from_secs(2), dns.recv_from(&mut query)).await.unwrap().unwrap();
        timeout(Duration::from_millis(500), server.shutdown()).await
            .expect("UDP packet routing must not delay shutdown").unwrap();
    }).await.unwrap();
}
