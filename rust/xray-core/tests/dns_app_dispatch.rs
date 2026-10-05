use serde_json::json;
use std::{
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::{TcpListener, TcpStream, UdpSocket},
    task::JoinHandle,
    time::timeout,
};
use xray_core::{
    Config, Server,
    dns::{self, wire},
};

struct Fixture {
    address: SocketAddr,
    queries: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}
impl Fixture {
    async fn start(tcp: bool, ip: &str) -> Self {
        let ip: IpAddr = ip.parse().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let count = queries.clone();
        let (address, task) = if tcp {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                loop {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let Some(bytes) = dns::read_tcp_message(&mut stream).await.unwrap() else {
                        continue;
                    };
                    count.fetch_add(1, Ordering::Relaxed);
                    let message = wire::decode(&bytes).unwrap();
                    let reply = wire::encode_response(
                        message.header.id,
                        &message.questions[0],
                        &[ip],
                        60,
                        0,
                        None,
                        512,
                    )
                    .unwrap();
                    dns::write_tcp_message(&mut stream, &reply).await.unwrap();
                }
            });
            (address, task)
        } else {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = socket.local_addr().unwrap();
            let task = tokio::spawn(async move {
                let mut buffer = [0; 4096];
                loop {
                    let (size, peer) = socket.recv_from(&mut buffer).await.unwrap();
                    count.fetch_add(1, Ordering::Relaxed);
                    let message = wire::decode(&buffer[..size]).unwrap();
                    let reply = wire::encode_response(
                        message.header.id,
                        &message.questions[0],
                        &[ip],
                        60,
                        0,
                        None,
                        512,
                    )
                    .unwrap();
                    socket.send_to(&reply, peer).await.unwrap();
                }
            });
            (address, task)
        };
        Self {
            address,
            queries,
            task,
        }
    }
}

async fn exercise(tcp: bool, local: bool, domain: bool) {
    let first = Fixture::start(tcp, "192.0.2.1").await;
    let second = Fixture::start(tcp, "192.0.2.2").await;
    let server_address = if tcp {
        format!(
            "{}://{}:{}",
            if local { "tcp+local" } else { "tcp" },
            if domain {
                "resolver.invalid"
            } else {
                "127.0.0.1"
            },
            first.address.port()
        )
    } else {
        "127.0.0.1".into()
    };
    let config=Config::from_json(&json!({
        "dns":{"queryStrategy":"UseIPv4","servers":[{"address":server_address,"port":first.address.port(),"tag":"dns-private","timeoutMs":1000}]},
        "inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"dokodemo-door","settings":{"address":"1.1.1.1","port":53,"network":"tcp"}}],
        "outbounds":[{"tag":"dns","protocol":"dns","settings":{}},{"tag":"redirect","protocol":"freedom","settings":{"redirect":second.address.to_string()}}],
        "routing":{"domainStrategy":"IPOnDemand","rules":[{"inboundTag":["dns-private"],"network":if tcp {"tcp"} else {"udp"},"outboundTag":"redirect"}]}
    }).to_string()).unwrap();
    let server = Server::start(config).await.unwrap();
    let mut client = TcpStream::connect(server.local_addresses()[0])
        .await
        .unwrap();
    let question = dns::Question::new("target.parity.test", dns::RecordType::A).unwrap();
    let request = wire::encode_query(927, &question, None).unwrap();
    dns::write_tcp_message(&mut client, &request).await.unwrap();
    let reply = dns::read_tcp_message(&mut client).await.unwrap().unwrap();
    let message = wire::decode(&reply).unwrap();
    let answer = message
        .answers
        .iter()
        .find_map(|answer| match answer.data {
            wire::RecordData::A(ip) => Some(ip.to_string()),
            _ => None,
        })
        .unwrap();
    assert_eq!(answer, if local { "192.0.2.1" } else { "192.0.2.2" });
    assert_eq!(first.queries.load(Ordering::Relaxed), usize::from(local));
    assert_eq!(second.queries.load(Ordering::Relaxed), usize::from(!local));
    server.shutdown().await.unwrap();
}

#[tokio::test]
async fn classic_udp_dns_honors_outbound_routing_and_redirect() {
    timeout(Duration::from_secs(5), exercise(false, false, false))
        .await
        .unwrap();
}
#[tokio::test]
async fn classic_tcp_dns_honors_outbound_routing_and_redirect() {
    timeout(Duration::from_secs(5), exercise(true, false, false))
        .await
        .unwrap();
}
#[tokio::test]
async fn classic_tcp_domain_endpoint_keeps_identity_without_recursive_routing_lookup() {
    timeout(Duration::from_secs(5), exercise(true, false, true))
        .await
        .unwrap();
}
#[tokio::test]
async fn classic_tcp_local_dns_bypasses_outbound_routing() {
    timeout(Duration::from_secs(5), exercise(true, true, false))
        .await
        .unwrap();
}
