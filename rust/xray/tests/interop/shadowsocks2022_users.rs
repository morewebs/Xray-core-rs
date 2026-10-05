//! Full-process EIH traffic and source-specific live multi-user API behavior.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use prost::Message;
use std::net::{IpAddr, UdpSocket};
use wire::handler_service_client::HandlerServiceClient;
use xray_proto::xray::{self as p, app::proxyman::command as wire};

struct UdpEcho {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    task: Option<JoinHandle<()>>,
}
impl UdpEcho {
    fn start(deadline: Instant) -> io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_read_timeout(Some(Duration::from_millis(100)))?;
        let address = socket.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let task = thread::spawn(move || {
            let mut bytes = [0; 4096];
            while !stopping.load(Ordering::Relaxed) && Instant::now() < deadline {
                if let Ok((size, peer)) = socket.recv_from(&mut bytes) {
                    for byte in &mut bytes[..size] {
                        *byte ^= 0xa5;
                    }
                    socket.send_to(&bytes[..size], peer).unwrap();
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
fn udp_via_socks(client: SocketAddr, echo: SocketAddr, deadline: Instant) -> io::Result<()> {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    let mut control = TcpStream::connect_timeout(&client, remaining(deadline)?)?;
    write_all(&mut control, &[5, 1, 0], deadline)?;
    let mut greeting = [0; 2];
    read_exact(&mut control, &mut greeting, deadline)?;
    if greeting != [5, 0] {
        return Err(io::Error::other("SOCKS authentication mismatch"));
    }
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
    let payload = b"EIH through real outbound UDP";
    let mut packet = vec![0, 0, 0, 1];
    packet.extend_from_slice(&ip.octets());
    packet.extend_from_slice(&echo.port().to_be_bytes());
    packet.extend_from_slice(payload);
    socket.send_to(&packet, relay)?;
    let mut reply = [0; 4096];
    let (size, from) = socket.recv_from(&mut reply)?;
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
        let result = (|| -> io::Result<()> {
            let api_runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            let mut relay_manager = None;
            let echo = Echo::start(deadline)?;
            let udp_echo = UdpEcho::start(deadline)?;
            let server_port = super::shadowsocks_users::reserve_tcp_udp()?;
            let client_port = super::shadowsocks_users::reserve_tcp_udp()?;
            let server = server_port.0.local_addr()?;
            let client = client_port.0.local_addr()?;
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
            fixture.spawn(label, server_binary, &server_config)?;
            if let Some(config) = relay_config {
                let binary = if native_relay { rust } else { go.as_path() };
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
                        let api_port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
                        let api = api_port.local_addr()?;
                        let mut startup = config.clone();
                        startup["inbounds"] = json!([]);
                        startup["api"] = json!({"tag":"api","listen":api.to_string(),"services":["HandlerService"]});
                        drop(api_port);
                        fixture.spawn("relay", binary, &startup)?;
                        fixture.wait_ready(api, deadline)?;
                        wire.inbound[0].tag = "relay".into();
                        let client = api_runtime.block_on(async {
                            let channel =
                                tonic::transport::Endpoint::from_shared(format!("http://{api}"))
                                    .map_err(io::Error::other)?
                                    .connect_timeout(Duration::from_secs(3))
                                    .timeout(Duration::from_secs(3))
                                    .connect()
                                    .await
                                    .map_err(io::Error::other)?;
                            let mut client = HandlerServiceClient::new(channel);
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
            fixture.spawn("client", client_binary, &client_config)?;
            fixture.wait_ready(server, deadline)?;
            if let Some(address) = relay_address {
                fixture.wait_ready(address, deadline)?;
            }
            fixture.wait_ready(client, deadline)?;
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
            udp_via_socks(client, udp_echo.address, deadline)?;
            fixture.check_alive()?;
            if let Some(mut manager) = relay_manager {
                drop(stream);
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
                let release = Instant::now() + Duration::from_secs(3);
                loop {
                    match (TcpListener::bind(address), UdpSocket::bind(address)) {
                        (Ok(tcp), Ok(udp)) => {
                            drop(tcp);
                            drop(udp);
                            break;
                        }
                        _ if Instant::now() < release => thread::sleep(Duration::from_millis(10)),
                        _ => {
                            return Err(io::Error::other(
                                "relay RemoveInbound retained a TCP/UDP listener",
                            ));
                        }
                    }
                }
            }
            Ok(())
        })();
        if let Err(error) = result {
            panic!(
                "EIH {method} {label} traffic failed: {error}{}",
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
    let api_port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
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
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{api}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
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
