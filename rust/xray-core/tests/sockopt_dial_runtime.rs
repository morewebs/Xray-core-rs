//! `sockopt.domainStrategy` and `sockopt.happyEyeballs` behaviour: the dial
//! path resolves the proxy server name through the configured DNS app and races
//! the answers, instead of merely accepting the configuration.

mod common;

use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::timeout,
};
use xray_core::{Config, Server, address::Destination, dns::wire};

const WAIT: Duration = Duration::from_secs(30);

/// A loopback DNS fixture that answers every query with the same address set,
/// counting the queries so a test can prove the configured app was consulted.
struct DnsFixture {
    address: SocketAddr,
    queries: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for DnsFixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl DnsFixture {
    async fn start(addresses: Vec<IpAddr>) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let count = queries.clone();
        let task = tokio::spawn(async move {
            let mut buffer = [0; 4096];
            loop {
                let Ok((size, peer)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                count.fetch_add(1, Ordering::Relaxed);
                let Ok(message) = wire::decode(&buffer[..size]) else {
                    continue;
                };
                let Some(question) = message.questions.first() else {
                    continue;
                };
                let Ok(reply) = wire::encode_response(
                    message.header.id,
                    question,
                    &addresses,
                    60,
                    0,
                    None,
                    512,
                ) else {
                    continue;
                };
                let _ = socket.send_to(&reply, peer).await;
            }
        });
        Self {
            address,
            queries,
            task,
        }
    }
}

/// A TCP echo service used as the proxied destination.
async fn tcp_echo() -> (SocketAddr, JoinHandle<()>) {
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

/// The masked-agnostic trojan server: inbound on `port`, freedom to `echo`.
async fn trojan_server(port: u16, echo: SocketAddr) -> Server {
    Server::start(
        Config::from_json(
            &json!({
                "inbounds": [{
                    "listen": "127.0.0.1", "port": port, "tag": "trojan-in",
                    "protocol": "trojan",
                    "settings": {"clients": [{"password": "sockopt-password"}]}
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
    .unwrap()
}

/// A client runtime whose trojan outbound dials `server_name` (a domain, at
/// `server_port`) with the given `sockopt` block and the fixture as DNS app.
async fn trojan_client_at(
    server_name: &str,
    server_port: u16,
    sockopt: Option<serde_json::Value>,
    dns: SocketAddr,
) -> Server {
    let mut stream = json!({});
    if let Some(sockopt) = sockopt {
        stream["sockopt"] = sockopt;
    }
    let config = Config::from_json(
        &json!({
            // The DNS app's own queries must not route through the proxy
            // outbound whose server name they are resolving (that is the same
            // circular route the Go DNS clients avoid for DoH/DoT); send them
            // direct with an explicit rule, as the routing DNS fixtures do.
            "dns": {"tag": "dns-query", "servers": [{"address": "127.0.0.1", "port": dns.port()}]},
            "inbounds": [{"listen": "127.0.0.1", "port": 0, "protocol": "socks",
                "settings": {"auth": "noauth"}}],
            "outbounds": [
                {"tag": "native", "protocol": "trojan",
                    "streamSettings": stream,
                    "settings": {"servers": [{
                        "address": server_name, "port": server_port,
                        "password": "sockopt-password"
                    }]}},
                {"tag": "dns-direct", "protocol": "freedom"}
            ],
            "routing": {"rules": [
                {"inboundTag": ["dns-query"], "outboundTag": "dns-direct"}
            ]}
        })
        .to_string(),
    )
    .unwrap();
    Server::start(config).await.unwrap()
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

fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

#[tokio::test]
async fn domain_strategy_resolves_the_server_name_through_the_configured_dns() {
    timeout(WAIT, async {
        let (echo, echo_task) = tcp_echo().await;
        let server_port = free_port();
        let server = trojan_server(server_port, echo).await;
        let dns = DnsFixture::start(vec!["127.0.0.1".parse().unwrap()]).await;

        // The proxy server name is not resolvable by the system resolver, so a
        // successful relay can only come from the configured DNS app.
        let client = trojan_client_at(
            "proxy.sockopt.test",
            server_port,
            Some(json!({"domainStrategy": "UseIPv4"})),
            dns.address,
        )
        .await;
        let mut stream = socks_connect(client.local_addresses()[0], echo)
            .await
            .expect("domainStrategy must resolve the server name");
        stream.write_all(b"domain-strategy").await.unwrap();
        let mut echoed = [0u8; 15];
        timeout(WAIT, stream.read_exact(&mut echoed))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&echoed, b"domain-strategy");
        assert!(
            dns.queries.load(Ordering::Relaxed) > 0,
            "the configured DNS app must be queried for the server name"
        );

        // Control: without a strategy the same name is NOT resolved through the
        // app (and the system resolver cannot resolve the reserved .test name),
        // so the payload must never round-trip. The SOCKS reply itself is
        // optimistic (sent after parsing, before dispatch), so the proof is the
        // missing echo, not the CONNECT status.
        let before = dns.queries.load(Ordering::Relaxed);
        let control = trojan_client_at("proxy.sockopt.test", server_port, None, dns.address).await;
        assert!(
            !relay_probe(&control, echo, b"control", Duration::from_secs(3)).await,
            "AsIs must not resolve the server name through the configured DNS"
        );
        assert_eq!(
            dns.queries.load(Ordering::Relaxed),
            before,
            "AsIs must not query the configured DNS app"
        );
        control.shutdown().await.unwrap();
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        echo_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn happy_eyeballs_racing_skips_blackholed_endpoints() {
    timeout(WAIT, async {
        let (echo, echo_task) = tcp_echo().await;
        let server_port = free_port();
        let server = trojan_server(server_port, echo).await;
        // Two loopback addresses with no listener (refused) before the live one.
        let dns = DnsFixture::start(vec![
            "127.0.0.2".parse().unwrap(),
            "127.0.0.3".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
        ])
        .await;
        for attempt in 0..5 {
            let client = trojan_client_at(
                "race.sockopt.test",
                server_port,
                Some(json!({
                    "domainStrategy": "UseIPv4",
                    "happyEyeballs": {
                        "tryDelayMs": 100,
                        "maxConcurrentTry": 2,
                        "interleave": 1,
                        "prioritizeIPv6": false
                    }
                })),
                dns.address,
            )
            .await;
            let mut stream = socks_connect(client.local_addresses()[0], echo)
                .await
                .unwrap_or_else(|error| panic!("race attempt {attempt} failed: {error}"));
            stream.write_all(b"raced").await.unwrap();
            let mut echoed = [0u8; 5];
            timeout(WAIT, stream.read_exact(&mut echoed))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&echoed, b"raced");
            client.shutdown().await.unwrap();
        }
        assert!(
            dns.queries.load(Ordering::Relaxed) > 0,
            "the race must resolve through the configured DNS app"
        );
        server.shutdown().await.unwrap();
        echo_task.abort();
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn circular_dns_route_fails_closed_instead_of_recursing() {
    timeout(WAIT, async {
        let (echo, echo_task) = tcp_echo().await;
        let server_port = free_port();
        let server = trojan_server(server_port, echo).await;
        let dns = DnsFixture::start(vec!["127.0.0.1".parse().unwrap()]).await;
        // No routing rule: the DNS app's query for the trojan server name is
        // dispatched through that same trojan outbound, which needs the name
        // resolved first. Go guards this cycle with SkipDNSResolve; the native
        // dial path must fail closed instead of recursing until the stack dies.
        let client = Server::start(
            Config::from_json(
                &json!({
                    "dns": {"tag": "dns-query", "servers": [{"address": "127.0.0.1", "port": dns.address.port()}]},
                    "inbounds": [{"listen": "127.0.0.1", "port": 0, "protocol": "socks",
                        "settings": {"auth": "noauth"}}],
                    "outbounds": [{"tag": "native", "protocol": "trojan",
                        "streamSettings": {"sockopt": {"domainStrategy": "UseIPv4"}},
                        "settings": {"servers": [{
                            "address": "proxy.sockopt.test", "port": server_port,
                            "password": "sockopt-password"
                        }]}}]
                })
                .to_string(),
            )
            .unwrap(),
        )
        .await
        .unwrap();
        // The recursive lookup is cut with a named error, so the payload never
        // relays. The SOCKS reply is optimistic, so the echo is the proof.
        assert!(
            !relay_probe(&client, echo, b"circular", Duration::from_secs(10)).await,
            "the circular DNS route must fail closed, not relay"
        );
        client.shutdown().await.unwrap();
        server.shutdown().await.unwrap();
        echo_task.abort();
    })
    .await
    .unwrap();
}

/// True when the full payload round-trips through the client runtime to the
/// echo. A failed outbound dial still gets an optimistic SOCKS success reply,
/// so the echo is the only reliable evidence of a working route.
async fn relay_probe(
    client: &Server,
    echo: SocketAddr,
    payload: &[u8],
    deadline: Duration,
) -> bool {
    let Ok(mut stream) = socks_connect(client.local_addresses()[0], echo).await else {
        return false;
    };
    if stream.write_all(payload).await.is_err() {
        return false;
    }
    let mut echoed = vec![0u8; payload.len()];
    matches!(
        timeout(deadline, stream.read_exact(&mut echoed)).await,
        Ok(Ok(_))
    ) && echoed == payload
}
