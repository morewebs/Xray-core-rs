//! Source comparison for ordered legacy users and live authentication.
use super::*;
use std::net::UdpSocket;
use tonic::transport::Channel;
use wire::handler_service_client::HandlerServiceClient;
use xray_proto::xray::{self as p, app::proxyman::command as wire};

/// Reserve both transports on one port: Windows may exclude a UDP port that its
/// TCP ephemeral allocator still offers. The exclusion ranges are long —
/// measured at 398 consecutive UDP ports on this host — and the allocator hands
/// out *consecutive* numbers, so retrying the whole pair on `:0` walks straight
/// through one excluded range and exhausts any bounded attempt budget. That is
/// the intermittent `WSAEACCES` (10013) this fixture used to report as traffic
/// failure. Sample the dynamic range with a stride coprime to its size instead:
/// consecutive attempts are then thousands of ports apart and cannot inherit
/// the previous attempt's excluded neighbourhood.
pub(super) fn reserve_tcp_udp() -> io::Result<(TcpListener, UdpSocket)> {
    const DYNAMIC_PORTS: u32 = 16_384; // 49152..=65535
    const STRIDE: u32 = 7_919; // coprime with DYNAMIC_PORTS
    const ATTEMPTS: u32 = 64;
    let seed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.subsec_nanos());
    let mut last_error = None;
    for attempt in 0..ATTEMPTS {
        let offset = seed.wrapping_add(attempt.wrapping_mul(STRIDE)) % DYNAMIC_PORTS;
        let address = SocketAddr::from((Ipv4Addr::LOCALHOST, 49_152 + offset as u16));
        let tcp = match TcpListener::bind(address) {
            Ok(socket) => socket,
            Err(error) if ports::retryable(&error) => {
                last_error = Some(error);
                continue;
            }
            Err(error) => return Err(error),
        };
        match UdpSocket::bind(address) {
            Ok(udp) => return Ok((tcp, udp)),
            Err(error) if ports::retryable(&error) => last_error = Some(error),
            Err(error) => return Err(error),
        }
    }
    let last_error = last_error.expect("every attempt leaves either a socket or a bind error");
    Err(io::Error::new(
        last_error.kind(),
        format!("no port accepted both TCP and UDP after {ATTEMPTS} attempts: {last_error}"),
    ))
}

struct UdpEcho {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    task: Option<JoinHandle<()>>,
}
impl UdpEcho {
    fn start(deadline: Instant) -> Self {
        let socket = ports::acquire("UDP echo socket", || {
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
            let mut buffer = [0; 1024];
            while !stopping.load(Ordering::Relaxed) && Instant::now() < deadline {
                if let Ok((size, from)) = socket.recv_from(&mut buffer) {
                    for byte in &mut buffer[..size] {
                        *byte ^= 0xa5;
                    }
                    socket.send_to(&buffer[..size], from).unwrap();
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
fn udp_exchange(socket: &UdpSocket, server: SocketAddr, echo: SocketAddr, salt: u8, success: bool) {
    use xray_core::{
        address::Destination,
        protocol::{shadowsocks::CipherKind, shadowsocks_udp::LegacyCipher},
    };
    let cipher = LegacyCipher::from_password(CipherKind::Aes128Gcm, PASSWORD.as_bytes());
    let target = Destination::from(echo);
    let payload = b"mutable UDP credential";
    let packet = cipher
        .seal_with_salt(&target, payload, &[salt; 16])
        .unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(if success { 3 } else { 1 })))
        .unwrap();
    socket.send_to(&packet, server).unwrap();
    let mut response = [0; 2048];
    let outcome = (|| -> io::Result<()> {
        let (size, from) = socket.recv_from(&mut response)?;
        assert_eq!(from, server);
        let reply = cipher.open(&response[..size])?;
        assert_eq!(reply.destination, target);
        if reply
            .payload
            .iter()
            .zip(payload)
            .any(|(received, sent)| *received != *sent ^ 0xa5)
            || reply.payload.len() != payload.len()
        {
            return Err(io::Error::other("wrong UDP echo payload"));
        }
        Ok(())
    })();
    assert_eq!(
        outcome.is_ok(),
        success,
        "UDP credential outcome {outcome:?}"
    );
}

#[derive(Debug, PartialEq)]
struct Snapshot {
    users: Vec<Vec<p::common::protocol::User>>,
    counts: Vec<i64>,
}

async fn query(
    client: &mut HandlerServiceClient<Channel>,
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
async fn record(client: &mut HandlerServiceClient<Channel>, snapshot: &mut Snapshot) {
    snapshot.users.push(query(client, "").await);
    snapshot.counts.push(
        client
            .get_inbound_users_count(wire::GetInboundUserRequest {
                tag: "entry".into(),
                email: String::new(),
            })
            .await
            .unwrap()
            .into_inner()
            .count,
    );
}
async fn add(client: &mut HandlerServiceClient<Channel>, cipher: i32, password: &str, email: &str) {
    client
        .alter_inbound(wire::AlterInboundRequest {
            tag: "entry".into(),
            operation: Some(p::common::serial::TypedMessage::pack(
                &wire::AddUserOperation {
                    user: Some(p::common::protocol::User {
                        email: email.into(),
                        level: 3,
                        account: Some(p::common::serial::TypedMessage::pack(
                            &p::proxy::shadowsocks::Account {
                                password: password.into(),
                                cipher_type: cipher,
                                iv_check: true,
                            },
                        )),
                    }),
                },
            )),
        })
        .await
        .unwrap();
}
async fn remove(client: &mut HandlerServiceClient<Channel>, email: &str) {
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
fn exchange(stream: &mut TcpStream) {
    let deadline = Instant::now() + Duration::from_secs(3);
    let payload = b"live legacy shadowsocks user";
    write_all(stream, payload, deadline).unwrap();
    let mut reply = vec![0; payload.len()];
    read_exact(stream, &mut reply, deadline).unwrap();
    assert!(
        payload
            .iter()
            .zip(reply)
            .all(|(sent, received)| sent ^ 0xa5 == received)
    );
}
fn authenticate(address: SocketAddr, echo: SocketAddr, success: bool) {
    let deadline = Instant::now() + Duration::from_secs(if success { 3 } else { 1 });
    let outcome = (|| -> io::Result<()> {
        let mut stream = socks_connect(address, echo, deadline)?;
        write_all(&mut stream, b"credential probe", deadline)?;
        let mut reply = [0; 16];
        read_exact(&mut stream, &mut reply, deadline)?;
        if reply
            .iter()
            .zip(b"credential probe")
            .any(|(a, b)| *a != *b ^ 0xa5)
        {
            return Err(io::Error::other("wrong echo payload"));
        }
        Ok(())
    })();
    assert_eq!(
        outcome.is_ok(),
        success,
        "live credential outcome {outcome:?}"
    );
}
async fn authenticate_empty_wire_password(server: SocketAddr, echo: SocketAddr) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use xray_core::{
        address::Destination,
        protocol::shadowsocks::{AeadReader, AeadWriter, CipherKind},
    };
    // Go's JSON builders reject empty passwords. Its API account constructor
    // accepts them, so send an independently assembled wire request directly.
    let stream = tokio::net::TcpStream::connect(server).await.unwrap();
    let (read, write) = stream.into_split();
    let kind = CipherKind::XChaCha20Poly1305;
    let mut writer = AeadWriter::new(write, kind, b"").unwrap();
    Destination::from(echo)
        .write_socks(&mut writer)
        .await
        .unwrap();
    let payload = b"API empty-password account";
    writer.write_all(payload).await.unwrap();
    writer.flush().await.unwrap();
    let mut reader = AeadReader::new(read, kind, b"").unwrap();
    let mut reply = vec![0; payload.len()];
    tokio::time::timeout(Duration::from_secs(3), reader.read_exact(&mut reply))
        .await
        .unwrap()
        .unwrap();
    assert!(
        reply
            .iter()
            .zip(payload)
            .all(|(received, sent)| *received == *sent ^ 0xa5)
    );
}
async fn backend(binary: &Path, label: &str) -> Snapshot {
    let deadline = Instant::now() + Duration::from_secs(35);
    let echo = Echo::start(deadline).unwrap();
    let udp_echo = UdpEcho::start(deadline);
    let mut fixture = Fixture::new().unwrap();
    let server_port = reserve_tcp_udp().unwrap();
    let api_port = ports::acquire("API reservation", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    let server = server_port.0.local_addr().unwrap();
    let api = api_port.local_addr().unwrap();
    let client_port = ports::acquire("client reservation", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    let first_client = client_port.local_addr().unwrap();
    let (mut config, _) = configs(Case::Shadowsocks("aes-128-gcm"), server, first_client);
    config["inbounds"][0]["tag"] = json!("entry");
    config["inbounds"][0]["settings"]["clients"] = json!([]);
    config["inbounds"][0]["settings"]["network"] = json!("tcp,udp");
    config["api"] = json!({"tag":"api","listen":api.to_string(),"services":["HandlerService"]});
    config["outbounds"][0]["settings"]["finalRules"] = json!([{
        "action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo.address.port()
    },{"action":"allow","network":"udp","ip":["127.0.0.1/32"],"port":udp_echo.address.port()}]);
    drop(server_port);
    drop(api_port);
    fixture.spawn(label, binary, &config).unwrap();
    fixture
        .wait_ready(server, deadline)
        .unwrap_or_else(|e| panic!("server failed {e}{}", fixture.diagnostics()));
    fixture
        .wait_ready(api, deadline)
        .unwrap_or_else(|e| panic!("API failed {e}{}", fixture.diagnostics()));
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{api}"))
        .unwrap()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(2))
        .connect()
        .await
        .unwrap();
    let mut client = HandlerServiceClient::new(channel);
    let mut snapshot = Snapshot {
        users: vec![],
        counts: vec![],
    };
    record(&mut client, &mut snapshot).await;
    assert_eq!(snapshot.counts, [0]);
    drop(client_port);
    let methods = [
        ("aes-128-gcm", 5),
        ("aes-256-gcm", 6),
        ("chacha20-ietf-poly1305", 7),
        ("xchacha20-ietf-poly1305", 8),
    ];
    let mut addresses = Vec::new();
    for (index, (method, cipher)) in methods.into_iter().enumerate() {
        let reserved = ports::acquire("client reservation", || {
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        })
        .unwrap();
        let address = reserved.local_addr().unwrap();
        let (_, client_config) = configs(Case::Shadowsocks(method), server, address);
        drop(reserved);
        fixture
            .spawn(
                &format!("client-{index}"),
                Path::new(env!("CARGO_BIN_EXE_xray")),
                &client_config,
            )
            .unwrap();
        fixture.wait_ready(address, deadline).unwrap();
        if index == 0 {
            authenticate(address, echo.address, false);
        }
        add(
            &mut client,
            cipher,
            PASSWORD,
            &format!("User{index}@Example.test"),
        )
        .await;
        authenticate(address, echo.address, true);
        addresses.push(address);
    }
    record(&mut client, &mut snapshot).await;
    assert_eq!(snapshot.counts, [0, 4]);
    assert_eq!(
        query(&mut client, "uSER0@eXAMPLE.TEST").await[0].email,
        "User0@Example.test"
    );
    assert_eq!(
        query(&mut client, "missing").await,
        [p::common::protocol::User::default()]
    );
    for email in ["Kernel", "ſmith", "Σ", "i-query", "ı", "İ-stored"] {
        add(&mut client, 6, "unicode-account-password", email).await;
    }
    for (lookup, expected) in [
        ("kernel", "Kernel"),
        ("SMITH", "ſmith"),
        ("ς", "Σ"),
        ("İ-query", "i-query"),
    ] {
        let users = query(&mut client, lookup).await;
        assert_eq!(users[0].email, expected);
        snapshot.users.push(users);
    }
    // Lowering the query precedes EqualFold, making dotted-I lookup asymmetric.
    for lookup in ["I", "i-stored"] {
        let users = query(&mut client, lookup).await;
        assert_eq!(users, [p::common::protocol::User::default()]);
        snapshot.users.push(users);
    }
    record(&mut client, &mut snapshot).await;
    for email in ["kernel", "SMITH", "ς", "İ-query", "ı"] {
        remove(&mut client, email).await;
        assert_eq!(
            query(&mut client, email).await,
            [p::common::protocol::User::default()]
        );
    }
    record(&mut client, &mut snapshot).await;
    // Duplicate email and anonymous/empty-password wire accounts are accepted.
    add(&mut client, 6, "different-key", "USER0@example.TEST").await;
    add(&mut client, 8, "", "").await;
    authenticate_empty_wire_password(server, echo.address).await;
    record(&mut client, &mut snapshot).await;
    let mut active = socks_connect(
        addresses[0],
        echo.address,
        Instant::now() + Duration::from_secs(3),
    )
    .unwrap();
    exchange(&mut active);
    let udp_session = ports::acquire("UDP session socket", || {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    udp_exchange(&udp_session, server, udp_echo.address, 1, true);
    remove(&mut client, "uSER0@eXAMPLE.test").await;
    // Go's accepted session retains its account after the live list changes.
    exchange(&mut active);
    drop(active);
    udp_exchange(&udp_session, server, udp_echo.address, 2, true);
    let fresh_udp = ports::acquire("fresh UDP session socket", || {
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    udp_exchange(&fresh_udp, server, udp_echo.address, 3, false);
    record(&mut client, &mut snapshot).await;
    authenticate(addresses[0], echo.address, false);
    authenticate(addresses[3], echo.address, true);
    assert_eq!(
        query(&mut client, "user0@example.test").await[0].email,
        "USER0@example.TEST"
    );
    add(&mut client, 5, PASSWORD, "Restored").await;
    authenticate(addresses[0], echo.address, true);
    udp_exchange(&fresh_udp, server, udp_echo.address, 4, true);
    record(&mut client, &mut snapshot).await;
    fixture.check_alive().unwrap();
    snapshot
}

#[test]
fn handler_service_legacy_shadowsocks_live_users_match_go() {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED: XRAY_GO_BINARY is not set");
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let rust = backend(Path::new(env!("CARGO_BIN_EXE_xray")), "rust-server").await;
        let go = backend(Path::new(&go), "go-server").await;
        assert_eq!(rust, go);
    });
}

#[test]
fn legacy_shadowsocks_raw_pb_empty_accounts_match_go() {
    use prost::Message;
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
        let outcome = (|| -> io::Result<()> {
            let echo = Echo::start(deadline)?;
            let server_port = ports::acquire("server reservation", || {
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            })?;
            let client_port = ports::acquire("client reservation", || {
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            })?;
            let server = server_port.local_addr()?;
            let client = client_port.local_addr()?;
            let (mut server_config, client_config) =
                configs(Case::Shadowsocks("xchacha20-ietf-poly1305"), server, client);
            server_config["outbounds"][0]["settings"]["finalRules"] = json!([{
                "action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo.address.port()
            }]);
            let empty_account =
                p::common::serial::TypedMessage::pack(&p::proxy::shadowsocks::Account {
                    password: String::new(),
                    cipher_type: 8,
                    iv_check: true,
                });
            drop(server_port);
            drop(client_port);
            for (process_label, binary, config, is_server) in [
                (label, server_binary, &server_config, true),
                ("raw-pb-client", client_binary, &client_config, false),
            ] {
                let native =
                    xray_core::Config::from_json(&config.to_string()).map_err(io::Error::other)?;
                let mut wire = xray_core::config::protobuf_encode::to_core_config(&native)
                    .map_err(io::Error::other)?;
                if is_server {
                    let mut settings = wire.inbound[0]
                        .proxy_settings
                        .as_ref()
                        .unwrap()
                        .unpack::<p::proxy::shadowsocks::ServerConfig>()
                        .map_err(io::Error::other)?;
                    settings.users[0].account = Some(empty_account.clone());
                    wire.inbound[0].proxy_settings =
                        Some(p::common::serial::TypedMessage::pack(&settings));
                } else {
                    let mut settings = wire.outbound[0]
                        .proxy_settings
                        .as_ref()
                        .unwrap()
                        .unpack::<p::proxy::shadowsocks::ClientConfig>()
                        .map_err(io::Error::other)?;
                    settings
                        .server
                        .as_mut()
                        .unwrap()
                        .user
                        .as_mut()
                        .unwrap()
                        .account = Some(empty_account.clone());
                    wire.outbound[0].proxy_settings =
                        Some(p::common::serial::TypedMessage::pack(&settings));
                }
                let path = fixture.root.join(format!("{process_label}.pb"));
                fs::write(&path, wire.encode_to_vec())?;
                let log = fs::File::create(fixture.root.join(format!("{process_label}.log")))?;
                let child = Command::new(binary)
                    .args(["run", "-format", "protobuf", "-c"])
                    .arg(path)
                    .stdin(Stdio::null())
                    .stdout(Stdio::from(log.try_clone()?))
                    .stderr(Stdio::from(log))
                    .spawn()?;
                fixture.children.push((process_label.to_owned(), child));
            }
            fixture.wait_ready(server, deadline)?;
            fixture.wait_ready(client, deadline)?;
            let mut stream = socks_connect(client, echo.address, deadline)?;
            let payload = b"raw protobuf empty password and ignored IVCheck";
            write_all(&mut stream, payload, deadline)?;
            let mut reply = vec![0; payload.len()];
            read_exact(&mut stream, &mut reply, deadline)?;
            if reply
                .iter()
                .zip(payload)
                .any(|(got, sent)| *got != *sent ^ 0xa5)
            {
                return Err(io::Error::other("raw PB SS echo corruption"));
            }
            fixture.check_alive()?;
            Ok(())
        })();
        if let Err(error) = outcome {
            panic!(
                "raw PB Shadowsocks {label} failed: {error}{}",
                fixture.diagnostics()
            );
        }
    }
}

#[test]
fn legacy_shadowsocks_failed_auth_drainer_matches_go() {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED: XRAY_GO_BINARY is not set");
        return;
    };
    let go = PathBuf::from(go);
    let rust = Path::new(env!("CARGO_BIN_EXE_xray"));
    // Independently executed Go HMAC/CRC64/math/rand fixtures give this
    // password's total drain budget 1576..=1636. The final roll is random.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let bad_address = runtime.block_on(async {
        use tokio::io::AsyncWriteExt;
        use xray_core::protocol::shadowsocks::{AeadWriter, CipherKind, password_to_key};
        let key = password_to_key(CipherKind::Aes128Gcm, b"password");
        let mut encoded =
            AeadWriter::with_salt(Vec::new(), CipherKind::Aes128Gcm, &key, &[29; 16]).unwrap();
        encoded.write_all(&[0x0f]).await.unwrap();
        encoded.flush().await.unwrap();
        let prefix = encoded.get_ref().clone();
        encoded.write_all(&vec![0; 1490]).await.unwrap();
        encoded.flush().await.unwrap();
        let middle = encoded.get_ref()[prefix.len()..].to_vec();
        encoded.write_all(&[0; 100]).await.unwrap();
        encoded.flush().await.unwrap();
        let tail = encoded.get_ref()[prefix.len() + middle.len()..].to_vec();
        (prefix, middle, tail)
    });
    assert_eq!(bad_address.0.len(), 51);
    assert_eq!(bad_address.1.len(), 1524);
    assert_eq!(bad_address.2.len(), 134);
    for (label, binary) in [("rust", rust), ("go", go.as_path())] {
        let deadline = Instant::now() + CASE_TIMEOUT;
        let mut fixture = Fixture::new().unwrap();
        let result = (|| -> io::Result<()> {
            let port = ports::acquire("server reservation", || {
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            })?;
            let server = port.local_addr()?;
            let (mut config, _) = configs(Case::Shadowsocks("aes-128-gcm"), server, server);
            config["inbounds"][0]["settings"]["password"] = json!("password");
            drop(port);
            fixture.spawn(label, binary, &config)?;
            fixture.wait_ready(server, deadline)?;
            for (prefix, middle, tail, staged) in [
                (vec![0; 50], vec![0; 1500], vec![0; 87], false),
                (
                    bad_address.0.clone(),
                    bad_address.1.clone(),
                    bad_address.2.clone(),
                    true,
                ),
            ] {
                let mut stream = TcpStream::connect_timeout(&server, remaining(deadline)?)?;
                write_all(&mut stream, &prefix, deadline)?;
                // Give Go's buffered AEAD reader the complete bad-address
                // record before later records arrive. Otherwise its read-ahead
                // can consume drain bytes before exposing the address error.
                if staged {
                    stream.set_read_timeout(Some(Duration::from_millis(200)))?;
                    let mut byte = [0];
                    match stream.read(&mut byte) {
                        Err(error)
                            if matches!(
                                error.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                            ) => {}
                        outcome => {
                            return Err(io::Error::other(format!(
                                "bad-address record closed before draining: {outcome:?}"
                            )));
                        }
                    }
                }
                // Bad credentials acknowledge 50 raw bytes: 1500 more are
                // below the minimum 1526 remaining. The address error instead
                // acknowledges salt16+address1: 1524 encrypted bytes are below
                // its minimum1559, and 1658 exceed its maximum1619.
                write_all(&mut stream, &middle, deadline)?;
                stream.set_read_timeout(Some(Duration::from_millis(200)))?;
                let mut byte = [0];
                match stream.read(&mut byte) {
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                        ) => {}
                    outcome => {
                        return Err(io::Error::other(format!(
                            "failed auth closed before source minimum drain: {outcome:?}"
                        )));
                    }
                }
                write_all(&mut stream, &tail, deadline)?;
                stream.set_read_timeout(Some(Duration::from_secs(1)))?;
                match stream.read(&mut byte) {
                    Ok(0) => {}
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::ConnectionReset
                                | io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::BrokenPipe
                        ) => {}
                    outcome => {
                        return Err(io::Error::other(format!(
                            "failed auth did not close by source maximum drain: {outcome:?}"
                        )));
                    }
                }
            }
            fixture.check_alive()?;
            Ok(())
        })();
        if let Err(error) = result {
            panic!(
                "legacy SS drainer {label} failed: {error}{}",
                fixture.diagnostics()
            );
        }
    }
}
