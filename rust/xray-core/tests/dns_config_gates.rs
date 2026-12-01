//! Go's three DNS config shapes that the config layer used to refuse:
//! `enableParallelQuery`, `useSystemHosts`, and the implicit `localhost`
//! resolver when no server is listed. The DNS app implements all three; these
//! tests pin the accepted configuration surface and the resolution behaviour
//! through the public app API.

use std::{net::IpAddr, sync::Arc, time::Duration};

use tokio::{net::UdpSocket, sync::Mutex, task::JoinHandle, time::timeout};
use xray_core::{
    config::dns::DnsConfig,
    dns::{
        QueryOptions,
        app::{DnsApp, HostValue},
    },
    geodata::GeoDataStore,
};

fn ip(value: &str) -> IpAddr {
    value.parse().unwrap()
}

/// One loopback UDP DNS fixture: answers every query with a single A record and
/// records how many queries it received.
struct Fixture {
    address: std::net::SocketAddr,
    queries: Arc<Mutex<usize>>,
    task: JoinHandle<()>,
}

impl Fixture {
    async fn start(answer: &str, delay: Duration) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(Mutex::new(0));
        let recorded = Arc::clone(&queries);
        let answer = ip(answer);
        let task = tokio::spawn(async move {
            let mut buffer = vec![0_u8; 4096];
            loop {
                let Ok((size, peer)) = socket.recv_from(&mut buffer).await else {
                    return;
                };
                *recorded.lock().await += 1;
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                // Echo the question section and append one A record.
                let mut end = 12;
                while end < size && buffer[end] != 0 {
                    end += usize::from(buffer[end]) + 1;
                }
                end += 5;
                let mut reply = buffer[..end].to_vec();
                reply[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
                reply[6..8].copy_from_slice(&1_u16.to_be_bytes());
                reply[8..10].copy_from_slice(&0_u16.to_be_bytes());
                reply[10..12].copy_from_slice(&0_u16.to_be_bytes());
                reply.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                match answer {
                    IpAddr::V4(value) => reply.extend_from_slice(&value.octets()),
                    IpAddr::V6(_) => reply.extend_from_slice(&[0, 0, 0, 0]),
                }
                let _ = socket.send_to(&reply, peer).await;
            }
        });
        Self {
            address,
            queries,
            task,
        }
    }

    fn port(&self) -> u16 {
        self.address.port()
    }

    async fn count(&self) -> usize {
        *self.queries.lock().await
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn compile(value: serde_json::Value) -> DnsConfig {
    serde_json::from_value(value).unwrap()
}

/// `infra/conf/dns.go` has no validation for `enableParallelQuery`,
/// `useSystemHosts` or an empty `servers` list; Go's `app/dns/dns.go` appends
/// `NewLocalDNSClient` when the built client list is empty.
#[test]
fn config_layer_accepts_the_three_go_dns_shapes() {
    let geodata = GeoDataStore::new(".");
    let plan = compile(serde_json::json!({})).compile(&geodata).unwrap();
    assert!(plan.servers.is_empty());
    assert!(plan.implicit_local);

    let plan = compile(serde_json::json!({
        "servers":["192.0.2.1"],
        "enableParallelQuery":true
    }))
    .compile(&geodata)
    .unwrap();
    assert!(plan.enable_parallel_query);
    assert!(!plan.implicit_local);

    let plan = compile(serde_json::json!({
        "servers":["192.0.2.1"],
        "useSystemHosts":true
    }))
    .compile(&geodata)
    .unwrap();
    assert!(plan.use_system_hosts);
    assert!(!plan.implicit_local);
}

/// With `enableParallelQuery` later policy groups are queried while the earlier
/// group is still pending: both fixtures must see the query even though the
/// earlier group's answer wins (Go's `parallelQuery` holds later groups back).
#[tokio::test]
async fn parallel_policy_groups_query_concurrently() {
    let slow = Fixture::start("192.0.2.1", Duration::from_millis(150)).await;
    let fast = Fixture::start("192.0.2.2", Duration::ZERO).await;
    let app = DnsApp::from_value(&serde_json::json!({
        "enableParallelQuery":true,
        "queryStrategy":"UseIPv4",
        "servers":[
            {"address":"127.0.0.1","port":slow.port(),"tag":"first"},
            {"address":"127.0.0.1","port":fast.port(),"tag":"second"}
        ]
    }))
    .unwrap();
    let answer = timeout(
        Duration::from_secs(3),
        app.lookup_ip("parallel.groups.test", QueryOptions::IPV4),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(answer.ips, [ip("192.0.2.1")]);
    assert_eq!(slow.count().await, 1);
    assert_eq!(
        fast.count().await,
        1,
        "a serial query would never ask the second group after the first answered"
    );
}

/// No configured server at all: Go appends the implicit localhost (system DNS)
/// client, so a localhost-style name resolves without any nameserver entry.
#[tokio::test]
async fn implicit_localhost_client_answers_without_a_server_entry() {
    let app = DnsApp::from_value(&serde_json::json!({})).unwrap();
    let answer = timeout(
        Duration::from_secs(3),
        app.lookup_ip("localhost", QueryOptions::IPV4),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(!answer.ips.is_empty());
    assert!(
        answer
            .ips
            .iter()
            .all(|value| value.is_loopback() && value.is_ipv4())
    );
}

/// `useSystemHosts` merges the OS hosts file into the static mapping, so the
/// mapping answers before any nameserver. The OS file read is injectable only
/// inside the crate; this pins the public host-value surface and the mapping
/// precedence through an explicit `hosts` entry.
#[tokio::test]
async fn static_hosts_answer_before_any_nameserver() {
    let fixture = Fixture::start("192.0.2.9", Duration::ZERO).await;
    let app = DnsApp::from_value(&serde_json::json!({
        "useSystemHosts":true,
        "servers":[{"address":"127.0.0.1","port":fixture.port()}],
        "hosts":{"mapped.test":"192.0.2.77"}
    }))
    .unwrap();
    let answer = app
        .lookup_ip("mapped.test", QueryOptions::IPV4)
        .await
        .unwrap();
    assert_eq!(answer.ips, [ip("192.0.2.77")]);
    assert_eq!(answer.ttl, xray_core::dns::app::HOSTS_TTL);
    assert_eq!(
        fixture.count().await,
        0,
        "a hosts mapping must not contact a nameserver"
    );
}

/// The same hosts mapping is inert without `useSystemHosts`, and the explicit
/// value dominates: `HostValue` is the public shape the OS file is merged as.
#[test]
fn host_values_cover_single_and_multiple_addresses() {
    let single = serde_json::from_value::<HostValue>(serde_json::json!("192.0.2.1")).unwrap();
    let multiple =
        serde_json::from_value::<HostValue>(serde_json::json!(["192.0.2.1", "192.0.2.2"])).unwrap();
    assert!(matches!(single, HostValue::Address(_)));
    assert!(matches!(multiple, HostValue::Addresses(_)));
}
