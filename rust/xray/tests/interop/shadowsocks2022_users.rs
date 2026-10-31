//! Full-process EIH traffic and source-specific live multi-user API behavior.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use prost::Message;
use std::net::{IpAddr, UdpSocket};
use std::sync::Mutex;
use wire::handler_service_client::HandlerServiceClient;
use xray_proto::xray::{self as p, app::proxyman::command as wire};

/// What the UDP echo fixture actually observed, shared with the failing case.
///
/// A disappeared datagram is only diagnosable if the far end can say whether the
/// request arrived and whether a reply was emitted, so the counters outlive the
/// echo thread and are read from the failure path.
#[derive(Clone, Default)]
struct EchoCounters {
    datagrams: Arc<AtomicU64>,
    replies: Arc<AtomicU64>,
    fault: Arc<Mutex<Option<String>>>,
}
impl EchoCounters {
    fn datagram(&self) {
        self.datagrams.fetch_add(1, Ordering::Relaxed);
    }
    fn reply(&self) {
        self.replies.fetch_add(1, Ordering::Relaxed);
    }
    fn record(&self, fault: String) {
        *self.fault.lock().expect("echo fault slot") = Some(fault);
    }
    fn report(&self, address: Option<SocketAddr>) -> String {
        let fault = self
            .fault
            .lock()
            .expect("echo fault slot")
            .clone()
            .unwrap_or_else(|| "none".to_owned());
        let address = address.map_or_else(|| "unbound".to_owned(), |address| address.to_string());
        format!(
            "udp echo {address}: datagrams={} replies={} fault={fault}",
            self.datagrams.load(Ordering::Relaxed),
            self.replies.load(Ordering::Relaxed)
        )
    }
}

/// Records which operation is in flight and when each finished step completed.
///
/// Without it a failure can only report the OS error, which for
/// `WSAETIMEDOUT` says nothing about the stage that timed out.
struct Progress {
    case: String,
    start: Instant,
    stage: String,
    notes: Vec<String>,
    steps: Vec<(&'static str, Duration)>,
}
impl Progress {
    fn new(case: String) -> Self {
        Self {
            case,
            start: Instant::now(),
            stage: "setup".to_owned(),
            notes: Vec::new(),
            steps: Vec::new(),
        }
    }
    fn enter(&mut self, stage: impl Into<String>) {
        self.stage = stage.into();
    }
    fn note(&mut self, note: impl Into<String>) {
        self.notes.push(note.into());
    }
    fn finish(&mut self, step: &'static str) {
        self.steps.push((step, self.start.elapsed()));
    }
    fn report(&self, deadline: Instant) -> String {
        let completed = self
            .steps
            .iter()
            .map(|(name, at)| format!("{name}@{at:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(
            "\n  stage: {}\n  addresses: {}\n  elapsed since case start: {:?}\n  remaining before case deadline: {:?}\n  completed steps: [{completed}]",
            self.stage,
            if self.notes.is_empty() {
                "unknown".to_owned()
            } else {
                self.notes.join(", ")
            },
            self.start.elapsed(),
            remaining(deadline).unwrap_or(Duration::ZERO)
        )
    }
}

struct UdpEcho {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    task: Option<JoinHandle<()>>,
}
impl UdpEcho {
    fn start(deadline: Instant, counters: EchoCounters) -> io::Result<Self> {
        let socket = ports::acquire("EIH UDP echo socket", || {
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        })?;
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;
        let address = socket.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let task = thread::spawn(move || {
            let mut bytes = [0; 4096];
            while !stopping.load(Ordering::Relaxed) && Instant::now() < deadline {
                match socket.recv_from(&mut bytes) {
                    Ok((size, peer)) => {
                        counters.datagram();
                        for byte in &mut bytes[..size] {
                            *byte ^= 0xa5;
                        }
                        if let Err(error) = socket.send_to(&bytes[..size], peer) {
                            counters
                                .record(format!("echoing {size} bytes to {peer} failed: {error}"));
                            panic!("UDP echo reply to {peer} failed: {error}");
                        }
                        counters.reply();
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    // A poisoned socket (WSAECONNRESET from an earlier ICMP port
                    // unreachable) would otherwise be invisible: record it and
                    // keep serving, which is what a real echo does.
                    Err(error) => {
                        counters.record(format!("receiving from a client failed: {error}"));
                        thread::sleep(Duration::from_millis(1));
                    }
                }
            }
        });
        Ok(Self {
            address,
            stop,
            task: Some(task),
        })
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
fn keys(method: &str) -> (String, String) {
    let size = if method.contains("128") { 16 } else { 32 };
    (
        STANDARD.encode(vec![11; size]),
        STANDARD.encode(vec![22; size]),
    )
}
fn udp_via_socks(
    client: SocketAddr,
    echo: SocketAddr,
    deadline: Instant,
    progress: &mut Progress,
    echo_counters: &EchoCounters,
) -> io::Result<()> {
    let socket = ports::acquire("SOCKS UDP association socket", || {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
    })?;
    let payload = b"EIH through real outbound UDP";
    progress.enter(format!(
        "SOCKS UDP association: connect control to client SOCKS {client} for echo {echo}"
    ));
    let mut control =
        TcpStream::connect_timeout(&client, remaining(deadline)?).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("connecting the SOCKS UDP control stream to {client} failed: {error}"),
            )
        })?;
    write_all(&mut control, &[5, 1, 0], deadline)?;
    let mut greeting = [0; 2];
    read_exact(&mut control, &mut greeting, deadline)?;
    if greeting != [5, 0] {
        return Err(io::Error::other("SOCKS authentication mismatch"));
    }
    progress.enter(format!("SOCKS UDP associate with {client}"));
    let mut request = vec![5, 3, 0, 1, 127, 0, 0, 1];
    request.extend_from_slice(&socket.local_addr()?.port().to_be_bytes());
    write_all(&mut control, &request, deadline)?;
    let mut response = [0; 10];
    read_exact(&mut control, &mut response, deadline)?;
    if response[..4] != [5, 0, 0, 1] {
        return Err(io::Error::other(format!(
            "SOCKS UDP association failed {response:?}"
        )));
    }
    let relay = SocketAddr::new(
        client.ip(),
        u16::from_be_bytes(response[8..10].try_into().unwrap()),
    );
    let IpAddr::V4(ip) = echo.ip() else {
        unreachable!()
    };
    let mut packet = vec![0, 0, 0, 1];
    packet.extend_from_slice(&ip.octets());
    packet.extend_from_slice(&echo.port().to_be_bytes());
    packet.extend_from_slice(payload);
    // UDP carries no delivery guarantee and one unacknowledged datagram is not
    // evidence about the path, so the association retransmits within the case
    // budget: the assertion is unchanged (a correct echo must come back), but a
    // single late or dropped datagram under load no longer fails the case.
    //
    // The first window is deliberately generous. A machine stalled by other test
    // suites can deliver the reply seconds late, and "late" and "dropped" have
    // different causes, so the first attempt records how long it actually took
    // instead of cutting it off at a fixture-sized timeout.
    let mut attempts = 0;
    let mut first_delay = None;
    let mut lost_snapshot = None;
    let mut reply = [0; 4096];
    let (size, from) = loop {
        attempts += 1;
        progress.enter(format!(
            "SOCKS UDP datagram {attempts}: send {} bytes from {} to relay {relay} for echo {echo}",
            payload.len(),
            socket.local_addr()?
        ));
        socket.send_to(&packet, relay).map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("sending the SOCKS UDP datagram to relay {relay} failed: {error}"),
            )
        })?;
        let sent_at = Instant::now();
        let budget = remaining(deadline)?;
        let window = if attempts == 1 {
            budget
                .saturating_sub(Duration::from_secs(2))
                .min(Duration::from_secs(5))
                .max(Duration::from_millis(200))
        } else {
            budget.min(Duration::from_secs(2))
        };
        socket.set_read_timeout(Some(window))?;
        match socket.recv_from(&mut reply) {
            Ok(received) => {
                if attempts == 1 {
                    first_delay = Some(sent_at.elapsed());
                }
                break received;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                // Freeze what the far end had seen when this datagram expired, so
                // a loss on the outbound path is distinguishable from a loss on
                // the return path.
                if lost_snapshot.is_none() {
                    lost_snapshot = Some(format!(
                        "datagram {attempts} unanswered after {window:?}, far end then reported {}",
                        echo_counters.report(Some(echo))
                    ));
                }
                if remaining(deadline)? <= window {
                    return Err(io::Error::new(
                        error.kind(),
                        format!(
                            "SOCKS UDP echo {echo} through relay {relay} returned no reply after {attempts} datagrams: {error}"
                        ),
                    ));
                }
            }
            Err(error) => return Err(error),
        }
    };
    progress.finish("udp echo round trip");
    let slow = first_delay.filter(|delay| *delay > Duration::from_millis(500));
    if attempts != 1 || slow.is_some() {
        // Two short lines: every field that separates "late" from "lost" has to
        // survive console reflow in whatever shell captured the run.
        let first = first_delay.map_or(
            "lost (no reply before the first window expired)".to_owned(),
            |delay| format!("{delay:?}"),
        );
        eprintln!("NOTE UDP event: {}", progress.case);
        eprintln!(
            "NOTE UDP detail: first_reply={first} attempts={attempts} {}",
            lost_snapshot.unwrap_or_else(|| "no timeout recorded".to_owned())
        );
    }
    assert_eq!(from, relay);
    assert_eq!(&reply[..10], &packet[..10]);
    assert_eq!(size, payload.len() + 10);
    assert!(
        reply[10..size]
            .iter()
            .zip(payload)
            .all(|(got, sent)| *got == *sent ^ 0xa5)
    );
    Ok(())
}
fn traffic(
    method: &'static str,
    relay: bool,
    native_relay: bool,
    raw_relay: bool,
    dynamic_relay: bool,
) {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED: XRAY_GO_BINARY is not set");
        return;
    };
    let go = PathBuf::from(go);
    let rust = Path::new(env!("CARGO_BIN_EXE_xray"));
    for (label, server_binary, client_binary) in [
        ("rust-server", rust, go.as_path()),
        ("go-server", go.as_path(), rust),
    ] {
        let deadline = Instant::now() + CASE_TIMEOUT;
        let mut fixture = Fixture::new().unwrap();
        // A failed case must name the role, the iteration and the stage: Windows
        // reports both a connect that never completed and a datagram that never
        // came back as `WSAETIMEDOUT` (os error 10060), so the OS error alone
        // cannot say which operation failed.
        let slot = format!(
            "relay={relay} native_relay={native_relay} raw_relay={raw_relay} dynamic_relay={dynamic_relay}"
        );
        let mut progress = Progress::new(format!("EIH {method} {label} ({slot})"));
        let udp_counters = EchoCounters::default();
        let mut udp_echo_address = None;
        let result = (|| -> io::Result<()> {
            progress.enter("build management runtime");
            let api_runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let mut relay_manager = None;
            progress.enter("bind TCP echo");
            let echo = Echo::start(deadline)?;
            progress.note(format!("tcp echo {}", echo.address));
            progress.enter("bind UDP echo");
            let udp_echo = UdpEcho::start(deadline, udp_counters.clone())?;
            udp_echo_address = Some(udp_echo.address);
            progress.note(format!("udp echo {}", udp_echo.address));
            progress.enter("reserve server and client TCP+UDP ports");
            let server_port = super::shadowsocks_users::reserve_tcp_udp()?;
            let client_port = super::shadowsocks_users::reserve_tcp_udp()?;
            let server = server_port.0.local_addr()?;
            let client = client_port.0.local_addr()?;
            progress.note(format!("server {server}"));
            progress.note(format!("client {client}"));
            progress.note(format!(
                "server role ({label}) binary {}",
                server_binary.display()
            ));
            progress.note(format!(
                "client role ({label}) binary {}",
                client_binary.display()
            ));
            let (root, key) = keys(method);
            let (mut server_config, mut client_config) =
                configs(Case::Shadowsocks(method), server, client);
            server_config["inbounds"][0]["settings"] = json!({"method":method,"password":root,"network":"tcp,udp","clients":[{"password":key,"email":"EIH","level":3}]});
            server_config["outbounds"][0]["settings"]["finalRules"] = json!([
                {"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo.address.port()},
                {"action":"allow","network":"udp","ip":["127.0.0.1/32"],"port":udp_echo.address.port()}]);
            client_config["inbounds"][0]["settings"]["udp"] = json!(true);
            client_config["outbounds"][0]["settings"]["servers"][0]["password"] =
                json!(format!("{root}:{key}"));
            let relay_port = if relay {
                Some(super::shadowsocks_users::reserve_tcp_udp()?)
            } else {
                None
            };
            let relay_address = relay_port
                .as_ref()
                .map(|port| port.0.local_addr())
                .transpose()?;
            if let Some(address) = relay_address {
                progress.note(format!("relay {address}"));
            }
            let relay_config = relay_address.map(|address| {
                let mut first = STANDARD.encode(vec![33;if method.contains("128"){16}else{32}]);
                if native_relay && method.contains("128") {
                    // Go StdEncoding permits unused nonzero final padding bits.
                    // A 16-byte key ending in 0x21 has canonical final Q==;
                    // R== is an equivalent source-accepted spelling.
                    first.replace_range(21..22,"R");
                    first.insert_str(8,"\r\n");
                }
                client_config["outbounds"][0]["settings"]["servers"][0]["password"] = json!(format!("{first}:{root}:{key}"));
                client_config["outbounds"][0]["settings"]["servers"][0]["port"] = json!(address.port());
                json!({"log":{"loglevel":"debug"},"inbounds":[{"listen":"127.0.0.1","port":address.port(),"protocol":"shadowsocks","settings":{"method":method,"password":first,"network":"tcp,udp","clients":[{"password":root,"address":"127.0.0.1","port":server.port(),"email":"relay"}]}}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","network":"tcp,udp","ip":["127.0.0.1/32"],"port":server.port()}]}}]})
            });
            drop(server_port);
            drop(client_port);
            drop(relay_port);
            progress.enter(format!("spawn server ({label}) at {server}"));
            fixture.spawn(label, server_binary, &server_config)?;
            if let Some(config) = relay_config {
                let binary = if native_relay { rust } else { go.as_path() };
                progress.enter(format!(
                    "spawn relay at {} from {}",
                    relay_address.expect("relay spawn address"),
                    binary.display()
                ));
                if raw_relay {
                    let native = xray_core::Config::from_json(&config.to_string()).unwrap();
                    let mut wire =
                        xray_core::config::protobuf_encode::to_core_config(&native).unwrap();
                    let mut relay = wire.inbound[0]
                        .proxy_settings
                        .as_ref()
                        .unwrap()
                        .unpack::<p::proxy::shadowsocks_2022::RelayServerConfig>()
                        .unwrap();
                    // JSON drops this level; direct protobuf carries its signed
                    // spelling through native compilation and uint32 metadata.
                    relay.destinations[0].level = -1;
                    let salt_size = if method.contains("128") { 16 } else { 32 };
                    relay.destinations[0].key = STANDARD.encode(vec![11; salt_size]);
                    wire.inbound[0].proxy_settings =
                        Some(p::common::serial::TypedMessage::pack(&relay));
                    if dynamic_relay {
                        let api_port = ports::acquire("relay API reservation", || {
                            TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                        })?;
                        let api = api_port.local_addr()?;
                        progress.note(format!("relay management API {api}"));
                        let mut startup = config.clone();
                        startup["inbounds"] = json!([]);
                        startup["api"] = json!({"tag":"api","listen":api.to_string(),"services":["HandlerService"]});
                        drop(api_port);
                        fixture.spawn("relay", binary, &startup)?;
                        progress.enter(format!("wait_ready relay management API {api}"));
                        fixture.wait_ready(api, deadline)?;
                        wire.inbound[0].tag = "relay".into();
                        let client = api_runtime.block_on(async {
                            progress.enter(format!(
                                "connect management gRPC channel to relay API {api}"
                            ));
                            let channel = grpc_channel(api).await?;
                            let mut client = HandlerServiceClient::new(channel);
                            progress.enter(format!(
                                "AddInbound relay {} through the management API {api}",
                                relay_address.expect("relay address")
                            ));
                            client
                                .add_inbound(wire::AddInboundRequest {
                                    inbound: Some(wire.inbound.remove(0)),
                                })
                                .await
                                .map_err(io::Error::other)?;
                            // The pinned immutable relay deliberately has no UserManager.
                            assert!(
                                client
                                    .get_inbound_users(wire::GetInboundUserRequest {
                                        tag: "relay".into(),
                                        email: String::new()
                                    })
                                    .await
                                    .is_err()
                            );
                            Ok::<_, io::Error>(client)
                        })?;
                        relay_manager = Some(client);
                    } else {
                        let path = fixture.root.join("relay.pb");
                        fs::write(&path, wire.encode_to_vec())?;
                        let log = fs::File::create(fixture.root.join("relay.log"))?;
                        let child = Command::new(binary)
                            .args(["run", "-format", "protobuf", "-c"])
                            .arg(path)
                            .stdin(Stdio::null())
                            .stdout(Stdio::from(log.try_clone()?))
                            .stderr(Stdio::from(log))
                            .spawn()?;
                        fixture.children.push(("relay".into(), child));
                    }
                } else {
                    fixture.spawn("relay", binary, &config)?;
                }
            }
            progress.enter(format!("spawn client ({label}) at {client}"));
            fixture.spawn("client", client_binary, &client_config)?;
            progress.enter(format!("wait_ready server ({label}) at {server}"));
            fixture.wait_ready(server, deadline)?;
            if let Some(address) = relay_address {
                progress.enter(format!("wait_ready relay at {address}"));
                fixture.wait_ready(address, deadline)?;
            }
            progress.enter(format!("wait_ready client ({label}) SOCKS at {client}"));
            fixture.wait_ready(client, deadline)?;
            progress.finish("all three processes accepting");
            progress.enter(format!(
                "TCP echo via client SOCKS {client} to echo {}",
                echo.address
            ));
            let mut stream = socks_connect(client, echo.address, deadline)?;
            let payload = (0..70017).map(|i| (i % 251) as u8).collect::<Vec<_>>();
            write_all(&mut stream, &payload, deadline)?;
            let mut reply = vec![0; payload.len()];
            read_exact(&mut stream, &mut reply, deadline)?;
            assert!(
                reply
                    .iter()
                    .zip(&payload)
                    .all(|(got, sent)| *got == *sent ^ 0xa5)
            );
            progress.finish("70017-byte TCP echo");
            udp_via_socks(
                client,
                udp_echo.address,
                deadline,
                &mut progress,
                &udp_counters,
            )?;
            progress.enter("check all child processes are alive");
            fixture.check_alive()?;
            if let Some(mut manager) = relay_manager {
                drop(stream);
                progress.enter("RemoveInbound relay through the management API");
                api_runtime
                    .block_on(async {
                        manager
                            .remove_inbound(wire::RemoveInboundRequest {
                                tag: "relay".into(),
                            })
                            .await
                    })
                    .map_err(io::Error::other)?;
                let address = relay_address.unwrap();
                progress.enter(format!("probe released relay port {address}"));
                let release = Instant::now() + Duration::from_secs(3);
                // The bind below can fail for two reasons that mean opposite
                // things. AddrInUse is the runtime still owning the port and is
                // the only evidence of retention. PermissionDenied (10013) is
                // Windows excluding the port from every new bind, so it proves
                // nothing about ownership and must not be reported as retention.
                let mut retained = false;
                loop {
                    match (TcpListener::bind(address), UdpSocket::bind(address)) {
                        (Ok(tcp), Ok(udp)) => {
                            drop(tcp);
                            drop(udp);
                            break;
                        }
                        (tcp, udp) => {
                            for error in [tcp.err(), udp.err()].into_iter().flatten() {
                                match error.kind() {
                                    io::ErrorKind::AddrInUse => retained = true,
                                    io::ErrorKind::PermissionDenied => {}
                                    _ => {
                                        return Err(io::Error::other(format!(
                                            "probing released relay port {address} failed: {error}"
                                        )));
                                    }
                                }
                            }
                        }
                    }
                    if Instant::now() >= release {
                        return Err(if retained {
                            io::Error::other("relay RemoveInbound retained a TCP/UDP listener")
                        } else {
                            io::Error::other(format!(
                                "relay RemoveInbound release could not be probed: {address} is excluded from new binds, so retention was not proven"
                            ))
                        });
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
            Ok(())
        })();
        if let Err(error) = result {
            panic!(
                "EIH {method} {label} traffic failed ({slot}) after {:?}: {error}{}{}{}",
                progress.start.elapsed(),
                progress.report(deadline),
                udp_counters.report(udp_echo_address),
                fixture.diagnostics()
            );
        }
    }
}
#[test]
fn aes128_eih_tcp_udp_both_directions() {
    traffic("2022-blake3-aes-128-gcm", false, false, false, false);
}
#[test]
fn aes256_eih_tcp_udp_both_directions() {
    traffic("2022-blake3-aes-256-gcm", false, false, false, false);
}
#[test]
fn aes_three_key_eih_chains_through_actual_go_relay() {
    traffic("2022-blake3-aes-128-gcm", true, false, false, false);
    traffic("2022-blake3-aes-256-gcm", true, false, false, false);
}

async fn add(
    client: &mut HandlerServiceClient<tonic::transport::Channel>,
    key: &str,
    email: &str,
) -> Result<(), tonic::Status> {
    client
        .alter_inbound(wire::AlterInboundRequest {
            tag: "entry".into(),
            operation: Some(p::common::serial::TypedMessage::pack(
                &wire::AddUserOperation {
                    user: Some(p::common::protocol::User {
                        email: email.into(),
                        level: 7,
                        account: Some(p::common::serial::TypedMessage::pack(
                            &p::proxy::shadowsocks_2022::Account { key: key.into() },
                        )),
                    }),
                },
            )),
        })
        .await
        .map(|_| ())
}
async fn remove(client: &mut HandlerServiceClient<tonic::transport::Channel>, email: &str) {
    client
        .alter_inbound(wire::AlterInboundRequest {
            tag: "entry".into(),
            operation: Some(p::common::serial::TypedMessage::pack(
                &wire::RemoveUserOperation {
                    email: email.into(),
                },
            )),
        })
        .await
        .unwrap();
}
async fn query(
    client: &mut HandlerServiceClient<tonic::transport::Channel>,
    email: &str,
) -> Vec<p::common::protocol::User> {
    client
        .get_inbound_users(wire::GetInboundUserRequest {
            tag: "entry".into(),
            email: email.into(),
        })
        .await
        .unwrap()
        .into_inner()
        .users
}
async fn direct_tcp(
    server: SocketAddr,
    echo: SocketAddr,
    root: &str,
    key: &str,
    fixture: &Fixture,
    label: &str,
) -> xray_core::transport::BoxStream {
    use xray_core::protocol::shadowsocks2022::{self, Account, CipherKind};
    let socket = tokio::net::TcpStream::connect(server).await.unwrap();
    let account = Account::new_client(
        CipherKind::Aes128Gcm,
        &format!("{root}:{key}"),
        String::new(),
    )
    .unwrap();
    let mut stream = shadowsocks2022::connect(Box::new(socket), &account, &echo.into())
        .await
        .unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream.write_all(b"ping").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0; 4];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut reply))
        .await
        .unwrap_or_else(|error| {
            panic!(
                "EIH {label} authentication reply timed out: {error}{}",
                fixture.diagnostics()
            )
        })
        .unwrap_or_else(|error| {
            panic!(
                "EIH {label} authentication reply failed: {error}{}",
                fixture.diagnostics()
            )
        });
    assert_eq!(reply, b"ping".map(|byte| byte ^ 0xa5));
    stream
}
async fn api_backend(
    binary: &Path,
    label: &str,
    raw_empty: bool,
) -> Vec<Vec<p::common::protocol::User>> {
    let deadline = Instant::now() + CASE_TIMEOUT;
    let mut fixture = Fixture::new().unwrap();
    let echo = Echo::start(deadline).unwrap();
    // The shared echo services one stream at a time. Keep a separate destination
    // for fresh authentication while the first stream proves removal continuity.
    let fresh_echo = Echo::start(deadline).unwrap();
    let port = super::shadowsocks_users::reserve_tcp_udp().unwrap();
    let server = port.0.local_addr().unwrap();
    let api_port = ports::acquire("EIH API reservation", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    let api = api_port.local_addr().unwrap();
    let (root, key) = keys("2022-blake3-aes-128-gcm");
    let settings = json!({"method":"2022-blake3-aes-128-gcm","password":root,"network":"tcp,udp","clients":[{"password":key,"email":"Seed"}]});
    let config = json!({"log":{"loglevel":"debug"},"api":{"tag":"api","listen":api.to_string(),"services":["HandlerService"]},"inbounds":[{"tag":"entry","listen":"127.0.0.1","port":server.port(),"protocol":"shadowsocks","settings":settings}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":format!("{},{}",echo.address.port(),fresh_echo.address.port())}]}}]});
    drop(port);
    drop(api_port);
    if raw_empty {
        let native = xray_core::Config::from_json(&config.to_string()).unwrap();
        let mut pb = xray_core::config::protobuf_encode::to_core_config(&native).unwrap();
        let mut proxy = pb.inbound[0]
            .proxy_settings
            .as_ref()
            .unwrap()
            .unpack::<p::proxy::shadowsocks_2022::MultiUserServerConfig>()
            .unwrap();
        proxy.users.clear();
        pb.inbound[0].proxy_settings = Some(p::common::serial::TypedMessage::pack(&proxy));
        let path = fixture.root.join("empty-multi.pb");
        fs::write(&path, pb.encode_to_vec()).unwrap();
        let log = fs::File::create(fixture.root.join(format!("{label}.log"))).unwrap();
        let child = Command::new(binary)
            .args(["run", "-format", "protobuf", "-c"])
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        fixture.children.push((label.into(), child));
    } else {
        fixture.spawn(label, binary, &config).unwrap();
    }
    fixture
        .wait_ready(api, deadline)
        .unwrap_or_else(|error| panic!("EIH API startup failed {error}{}", fixture.diagnostics()));
    let channel = grpc_channel(api)
        .await
        .unwrap_or_else(|error| panic!("EIH API channel failed {error}{}", fixture.diagnostics()));
    let mut client = HandlerServiceClient::new(channel);
    let mut snapshots = vec![query(&mut client, "").await];
    if raw_empty {
        assert!(snapshots[0].is_empty());
    } else {
        assert_eq!(snapshots[0][0].email, "Seed");
    }
    add(&mut client, &key, "Live").await.unwrap();
    let mut stream = direct_tcp(server, echo.address, &root, &key, &fixture, label).await;
    assert!(add(&mut client, &key, "Live").await.is_err());
    add(&mut client, &key, "LIVE").await.unwrap();
    add(&mut client, "malformed!", "Invalid").await.unwrap();
    snapshots.push(query(&mut client, "").await);
    // Invalid list entries do not replace the last successful credential map.
    drop(direct_tcp(server, fresh_echo.address, &root, &key, &fixture, label).await);
    remove(&mut client, "Invalid").await;
    add(&mut client, &key, "İ").await.unwrap();
    assert_eq!(
        query(&mut client, "i").await,
        vec![p::common::protocol::User::default()]
    );
    snapshots.push(query(&mut client, "İ").await);
    remove(&mut client, "İ").await;
    remove(&mut client, "lIvE").await;
    snapshots.push(query(&mut client, "").await);
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream.write_all(b"live").await.unwrap();
    stream.flush().await.unwrap();
    let mut reply = [0; 4];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut reply))
        .await
        .unwrap_or_else(|error| {
            panic!(
                "EIH {label} established stream timed out: {error}{}",
                fixture.diagnostics()
            )
        })
        .unwrap_or_else(|error| {
            panic!(
                "EIH {label} established stream failed: {error}{}",
                fixture.diagnostics()
            )
        });
    assert_eq!(reply, b"live".map(|byte| byte ^ 0xa5));
    fixture.check_alive().unwrap();
    snapshots
}
fn api(raw_empty: bool) {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED: XRAY_GO_BINARY is not set");
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let rust = api_backend(Path::new(env!("CARGO_BIN_EXE_xray")), "rust", raw_empty).await;
        let go = api_backend(Path::new(&go), "go", raw_empty).await;
        assert_eq!(rust, go);
    });
}
#[test]
fn aes_multi_user_live_api_matches_go() {
    api(false);
}
#[test]
fn raw_pb_empty_multi_user_api_matches_go() {
    api(true);
}

#[test]
fn aes_three_key_eih_chains_through_native_relay() {
    traffic("2022-blake3-aes-128-gcm", true, true, false, false);
    traffic("2022-blake3-aes-256-gcm", true, true, false, false);
}
#[test]
fn aes_raw_protobuf_relay_both_implementations() {
    for native in [false, true] {
        for dynamic in [false, true] {
            traffic("2022-blake3-aes-128-gcm", true, native, true, dynamic);
            traffic("2022-blake3-aes-256-gcm", true, native, true, dynamic);
        }
    }
}

/// Connects the management gRPC channel once [`Fixture::wait_ready`] has proved
/// the API listener accepts TCP.
///
/// The readiness probe proves the listener accepts, not that the next handshake
/// wins its race, so the connect is retried a bounded number of times. A
/// listener that never accepts still fails, with the last transport error in the
/// message. This retry covers channel establishment only: the `WSAETIMEDOUT`
/// (os error 10060) that motivated it was later traced to the fixture's SOCKS
/// UDP wait, not to a gRPC connect.
async fn grpc_channel(api: SocketAddr) -> io::Result<tonic::transport::Channel> {
    let mut last_error = None;
    for _ in 0..8 {
        let attempt = tonic::transport::Endpoint::from_shared(format!("http://{api}"))
            .map_err(io::Error::other)?
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(3))
            .connect()
            .await;
        match attempt {
            Ok(channel) => return Ok(channel),
            Err(error) => {
                last_error = Some(error);
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    Err(io::Error::other(format!(
        "management gRPC channel never connected to {api}: {}",
        last_error.map_or_else(|| "no attempt ran".to_owned(), |error| error.to_string())
    )))
}
