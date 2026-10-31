//! Real JSON/startup and AddInbound comparisons for UDP-only listeners.
use super::*;
use rand::rngs::OsRng;
use std::net::UdpSocket;
use xray_core::{
    address::Destination,
    protocol::{
        shadowsocks::CipherKind,
        shadowsocks_udp::{Cipher2022, Client2022, LegacyCipher, Method2022},
    },
};
use xray_proto::xray::app::proxyman::command as wire;

struct UdpEcho {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    task: Option<JoinHandle<()>>,
}
impl UdpEcho {
    fn new(deadline: Instant) -> Self {
        let socket = ports::acquire("UDP-only echo socket", || {
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        })
        .unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let task = thread::spawn(move || {
            let mut buffer = [0; 2048];
            while !stopping.load(Ordering::Relaxed) && Instant::now() < deadline {
                if let Ok((size, source)) = socket.recv_from(&mut buffer) {
                    for byte in &mut buffer[..size] {
                        *byte ^= 0xa5;
                    }
                    socket.send_to(&buffer[..size], source).unwrap();
                }
            }
        });
        Self {
            address,
            stop,
            task: Some(task),
        }
    }
}
impl Drop for UdpEcho {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(task) = self.task.take() {
            task.join().unwrap();
        }
    }
}

fn method(case: &str) -> Option<Method2022> {
    match case {
        "aes-128-gcm" => None,
        "2022-blake3-aes-128-gcm" => Some(Method2022::Aes128Gcm),
        "2022-blake3-chacha20-poly1305" => Some(Method2022::ChaCha20Poly1305),
        _ => unreachable!(),
    }
}
fn password(case: &str) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    method(case).map_or_else(
        || PASSWORD.into(),
        |kind| STANDARD.encode(vec![17; kind.key_len()]),
    )
}
fn exchange(server: SocketAddr, echo: SocketAddr, case: &str, deadline: Instant) {
    let socket = ports::acquire("UDP-only probe socket", || {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let password = password(case);
    let target = Destination::from(echo);
    let legacy = LegacyCipher::from_password(CipherKind::Aes128Gcm, password.as_bytes());
    let mut modern = method(case).map(|kind| {
        Client2022::new(
            Cipher2022::from_password(kind, &password).unwrap(),
            &mut OsRng,
        )
    });
    let payload = b"UDP-only source comparison";
    for attempt in 1..=100u8 {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let wire = if let Some(client) = &mut modern {
            client.encode(&target, payload, now, &mut OsRng).unwrap()
        } else {
            legacy
                .seal_with_salt(&target, payload, &[attempt; 16])
                .unwrap()
        };
        socket.send_to(&wire, server).unwrap();
        let mut buffer = [0; 2048];
        if let Ok((size, source)) = socket.recv_from(&mut buffer) {
            assert_eq!(source, server);
            let reply = if let Some(client) = &mut modern {
                client.decode(&buffer[..size], now).unwrap().datagram
            } else {
                legacy.open(&buffer[..size]).unwrap()
            };
            assert_eq!(reply.destination, target);
            assert_eq!(reply.payload.len(), payload.len());
            assert!(
                reply
                    .payload
                    .iter()
                    .zip(payload)
                    .all(|(got, sent)| *got == *sent ^ 0xa5)
            );
            assert!(
                TcpStream::connect_timeout(&server, Duration::from_millis(100)).is_err(),
                "UDP-only {case} unexpectedly accepts TCP"
            );
            return;
        }
        assert!(Instant::now() < deadline, "UDP-only exchange timed out");
    }
    panic!("UDP-only {case} never replied");
}

async fn backend(binary: &Path, label: &str, case: &str, dynamic: bool) {
    let deadline = Instant::now() + CASE_TIMEOUT;
    let echo = UdpEcho::new(deadline);
    let mut fixture = Fixture::new().unwrap();
    let server_port = super::shadowsocks_users::reserve_tcp_udp().unwrap();
    let api_port = ports::acquire("UDP-only API reservation", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    let server = server_port.0.local_addr().unwrap();
    let api = api_port.local_addr().unwrap();
    let inbound = json!({"tag":"udp-only","listen":"127.0.0.1","port":server.port(),"protocol":"shadowsocks","settings":{"method":case,"password":password(case),"network":if dynamic {json!("UDP")} else {json!(["UDP","udp"])}}});
    let mut config = json!({"log":{"loglevel":"debug"},"api":{"tag":"api","listen":api.to_string(),"services":["HandlerService"]},"outbounds":[{"tag":"direct","protocol":"freedom","settings":{"finalRules":[{"action":"allow","network":"udp","ip":["127.0.0.1/32"],"port":echo.address.port()}]}}]});
    if !dynamic {
        config["inbounds"] = json!([inbound.clone()]);
    }
    drop(server_port);
    drop(api_port);
    fixture.spawn(label, binary, &config).unwrap();
    fixture
        .wait_ready(api, deadline)
        .unwrap_or_else(|e| panic!("API startup failed {e}{}", fixture.diagnostics()));
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{api}"))
        .unwrap()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(2))
        .connect()
        .await
        .unwrap();
    let mut client = wire::handler_service_client::HandlerServiceClient::new(channel);
    if dynamic {
        let native = xray_core::Config::from_json(
            &json!({"inbounds":[inbound],"outbounds":[{"protocol":"freedom"}]}).to_string(),
        )
        .unwrap();
        let mut wire = xray_core::config::protobuf_encode::to_core_config(&native).unwrap();
        client
            .add_inbound(wire::AddInboundRequest {
                inbound: Some(wire.inbound.remove(0)),
            })
            .await
            .unwrap();
    }
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        exchange(server, echo.address, case, deadline)
    }));
    if result.is_err() {
        panic!(
            "UDP-only {label} {case} dynamic={dynamic} failed{}",
            fixture.diagnostics()
        );
    }
    if dynamic {
        client
            .remove_inbound(wire::RemoveInboundRequest {
                tag: "udp-only".into(),
            })
            .await
            .unwrap();
        let release = Instant::now() + Duration::from_secs(2);
        // AddrInUse is the runtime still owning the port. PermissionDenied
        // (10013) is Windows excluding the port from every new bind and proves
        // nothing about ownership, so only the former may be reported as
        // retention.
        let mut retained = false;
        loop {
            match UdpSocket::bind(server) {
                Ok(socket) => {
                    drop(socket);
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::AddrInUse => retained = true,
                Err(error) if ports::retryable(&error) => {}
                Err(error) => panic!("probing the released UDP-only port failed: {error}"),
            }
            if Instant::now() >= release {
                if retained {
                    panic!("RemoveInbound did not release UDP-only port");
                }
                panic!(
                    "RemoveInbound release could not be probed: {server} is excluded from new binds, so retention was not proven"
                );
            }
            thread::sleep(Duration::from_millis(10));
        }
    }
    fixture.check_alive().unwrap();
}
fn run(case: &str, dynamic: bool) {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED: XRAY_GO_BINARY is not set");
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        backend(Path::new(env!("CARGO_BIN_EXE_xray")), "rust", case, dynamic).await;
        backend(Path::new(&go), "go", case, dynamic).await;
    });
}

#[test]
fn udp_only_legacy_shadowsocks_startup_matches_go() {
    run("aes-128-gcm", false);
}
#[test]
fn udp_only_ss2022_aes_startup_matches_go() {
    run("2022-blake3-aes-128-gcm", false);
}
#[test]
fn udp_only_ss2022_chacha_startup_matches_go() {
    run("2022-blake3-chacha20-poly1305", false);
}
#[test]
fn handler_service_udp_only_legacy_shadowsocks_matches_go() {
    run("aes-128-gcm", true);
}
#[test]
fn handler_service_udp_only_ss2022_matches_go() {
    run("2022-blake3-aes-128-gcm", true);
}
