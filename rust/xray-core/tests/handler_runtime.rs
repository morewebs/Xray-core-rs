//! HandlerService runtime-mutation tests: AddInbound binds and serves a real
//! listener through the runtime's own accept loop, RemoveInbound closes it,
//! and the error contracts (duplicate tag, unknown tag) surface over gRPC.

mod common;

use std::{net::SocketAddr, time::Duration};

use prost::Message as _;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{sleep, timeout},
};
use tonic::{
    Request, Status,
    transport::{Channel, Endpoint},
};
use xray_core::{
    Config, Server,
    proto::xray::{
        app::proxyman::{
            ReceiverConfig,
            command::{
                AddInboundRequest, GetInboundUserRequest, ListInboundsRequest,
                RemoveInboundRequest, handler_service_client::HandlerServiceClient,
            },
        },
        common::{
            net::{IpOrDomain, PortList, PortRange, ip_or_domain},
            serial::TypedMessage,
        },
        core::InboundHandlerConfig,
        proxy::socks::{AuthType, ServerConfig as SocksServerConfig},
    },
};

use xray_core::proto::xray::{
    app::proxyman::command::{AddUserOperation, AlterInboundRequest, RemoveUserOperation},
    common::protocol::User,
    proxy::{trojan, vless},
};

const ENVELOPE: Duration = Duration::from_secs(10);

/// A TCP echo server the added inbound relays to, through freedom.
async fn echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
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
    address
}

/// Reserve a free loopback port by binding and dropping a listener.
fn free_port() -> u16 {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap().port()
}

/// A bind-conflict status is the TOCTOU of `free_port()` against another test
/// binary: the candidate was free when probed, then taken before the runtime
/// bound it. The runtime reports the OS error inside the gRPC message and
/// registers nothing on failure, so a retry with a fresh port is safe.
fn bind_conflict_status(status: &Status) -> bool {
    let message = status.message().to_ascii_lowercase();
    message.contains("10048")
        || message.contains("address already in use")
        || message.contains("address in use")
        || message.contains("already in use")
        || message.contains("normally permitted")
        || message.contains("os error 98")
}

/// Register the inbound on a freshly probed port, retrying only when the probe
/// lost the bind race. Bounded; a non-bind failure surfaces unchanged.
async fn add_inbound_with_fresh_port(client: &mut HandlerServiceClient<Channel>, tag: &str) -> u16 {
    let mut last = String::new();
    for attempt in 0..64 {
        let port = free_port();
        match client
            .add_inbound(Request::new(AddInboundRequest {
                inbound: Some(socks_inbound(tag, port)),
            }))
            .await
        {
            Ok(_) => return port,
            Err(status) if bind_conflict_status(&status) => {
                last = format!("attempt {attempt}: {status}");
            }
            Err(status) => panic!("AddInbound failed for a non-bind reason: {status}"),
        }
    }
    panic!("AddInbound could not bind a fresh port after 64 attempts (last: {last})");
}

/// One SOCKS InboundHandlerConfig: receiver on the loopback port, the socks
/// ServerConfig with password auth, exactly what `xray api adi` sends.
fn socks_inbound(tag: &str, port: u16) -> InboundHandlerConfig {
    let receiver = ReceiverConfig {
        port_list: Some(PortList {
            range: vec![PortRange {
                from: u32::from(port),
                to: u32::from(port),
            }],
        }),
        listen: Some(IpOrDomain {
            address: Some(ip_or_domain::Address::Ip([127, 0, 0, 1].to_vec())),
        }),
        ..Default::default()
    };
    let proxy = SocksServerConfig {
        auth_type: AuthType::Password as i32,
        accounts: [("user".to_owned(), "pass".to_owned())]
            .into_iter()
            .collect(),
        ..Default::default()
    };
    InboundHandlerConfig {
        tag: tag.to_owned(),
        receiver_settings: Some(TypedMessage {
            r#type: "xray.app.proxyman.ReceiverConfig".to_owned(),
            value: receiver.encode_to_vec(),
        }),
        proxy_settings: Some(TypedMessage {
            r#type: "xray.proxy.socks.ServerConfig".to_owned(),
            value: proxy.encode_to_vec(),
        }),
    }
}

/// A SOCKS5 password CONNECT through the given inbound.
async fn socks_connect(proxy: SocketAddr, destination: SocketAddr) -> std::io::Result<TcpStream> {
    let mut client = TcpStream::connect(proxy).await?;
    client.write_all(&[5, 1, 2]).await?;
    let mut methods = [0; 2];
    client.read_exact(&mut methods).await?;
    if methods != [5, 2] {
        return Err(std::io::Error::other("SOCKS server did not pick password"));
    }
    // The RFC 1929 sub-negotiation: version, then length-prefixed user/pass.
    client
        .write_all(&[1, 4, b'u', b's', b'e', b'r', 4, b'p', b'a', b's', b's'])
        .await?;
    let mut reply = [0; 2];
    client.read_exact(&mut reply).await?;
    if reply != [1, 0] {
        return Err(std::io::Error::other("SOCKS password rejected"));
    }
    // The whole request goes on the wire before the reply: head + destination.
    client.write_all(&[5, 1, 0]).await?;
    xray_core::address::Destination::from(destination)
        .write_socks(&mut client)
        .await
        .map_err(std::io::Error::other)?;
    let mut head = [0; 3];
    client.read_exact(&mut head).await?;
    if head != [5, 0, 0] {
        return Err(std::io::Error::other("SOCKS CONNECT rejected"));
    }
    xray_core::address::Destination::read_socks(&mut client)
        .await
        .map_err(std::io::Error::other)?;
    Ok(client)
}

/// The runtime with the HandlerService API bound on a loopback port; freedom's
/// finalRules allow the echo port exactly like the interop suites.
async fn runtime_with_api(echo_port: u16) -> (Server, HandlerServiceClient<Channel>) {
    let config = Config::from_json(
        &json!({
            "inbounds": [{
                "listen": "127.0.0.1", "port": 0, "tag": "socks-in", "protocol": "socks",
                "settings": {"auth": "noauth"}
            }],
            "outbounds": [{
                "tag": "direct", "protocol": "freedom",
                "settings": {"finalRules": [
                    {"action": "allow", "network": "tcp,udp", "ip": ["127.0.0.1/32"], "port": echo_port}
                ]}
            }],
            "api": {"tag": "management", "listen": "127.0.0.1:0", "services": ["HandlerService"]}
        })
        .to_string(),
    )
    .unwrap();
    let server = Server::start(config).await.unwrap();
    let address = server.api_address().expect("the API listener is bound");
    let channel = Endpoint::from_shared(format!("http://{address}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    (server, HandlerServiceClient::new(channel))
}

#[tokio::test]
async fn add_inbound_binds_and_serves_then_remove_closes() {
    timeout(ENVELOPE, async {
        let echo = echo_server().await;
        let (server, mut client) = runtime_with_api(echo.port()).await;
        // Another test binary can take the probed port before the runtime binds
        // it, so retry with a fresh candidate instead of failing the suite.
        let port = add_inbound_with_fresh_port(&mut client, "added").await;

        // The new listener serves a real SOCKS password relay to the echo.
        let proxy = SocketAddr::from(([127, 0, 0, 1], port));
        let mut stream = socks_connect(proxy, echo)
            .await
            .expect("relay via added inbound");
        stream.write_all(b"added inbound").await.unwrap();
        let mut echoed = [0u8; 13];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(&echoed, b"added inbound");

        // The runtime-added inbound lists, and its user queries answer.
        let listed = client
            .list_inbounds(Request::new(ListInboundsRequest {
                is_only_tags: false,
            }))
            .await
            .expect("list inbounds")
            .into_inner();
        assert!(
            listed.inbounds.iter().any(|inbound| inbound.tag == "added"),
            "the added inbound must list"
        );
        let added = listed
            .inbounds
            .iter()
            .find(|inbound| inbound.tag == "added")
            .unwrap();
        let settings: SocksServerConfig = added.proxy_settings.as_ref().unwrap().unpack().unwrap();
        assert_eq!(
            settings.accounts.get("user").map(String::as_str),
            Some("pass")
        );
        let original: SocksServerConfig = listed
            .inbounds
            .iter()
            .find(|inbound| inbound.tag == "socks-in")
            .unwrap()
            .proxy_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        assert_eq!(original.auth_type, AuthType::NoAuth as i32);
        // SOCKS accounts are not exposed through Go's UserManager interface.
        let error = client
            .get_inbound_users(Request::new(GetInboundUserRequest {
                tag: "added".to_owned(),
                email: "user".to_owned(),
            }))
            .await
            .expect_err("SOCKS does not implement UserManager");
        assert_eq!(error.message(), "proxy is not a UserManager");

        // Duplicate tags are rejected exactly like Go's manager.
        assert!(
            client
                .add_inbound(Request::new(AddInboundRequest {
                    inbound: Some(socks_inbound("added", port))
                }))
                .await
                .is_err(),
            "a duplicate tag must fail"
        );

        // RemoveInbound closes exactly that tag's listeners.
        client
            .remove_inbound(Request::new(RemoveInboundRequest {
                tag: "added".to_owned(),
            }))
            .await
            .expect("RemoveInbound succeeds");
        // The close is asynchronous: poll for the refusal, bounded.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            match TcpStream::connect(proxy).await {
                Err(_) => break,
                Ok(_) if tokio::time::Instant::now() > deadline => {
                    panic!("the removed listener still accepts")
                }
                Ok(_) => sleep(Duration::from_millis(50)).await,
            }
        }
        // An unknown tag fails (Go's ErrNoClue).
        assert!(
            client
                .remove_inbound(Request::new(RemoveInboundRequest {
                    tag: "no-such-inbound".to_owned()
                }))
                .await
                .is_err(),
            "removing an unknown tag must fail"
        );

        server.shutdown().await.unwrap();
    })
    .await
    .expect("the handler runtime test timed out");
}

#[tokio::test]
async fn add_inbound_rejects_unintegrated_configs_by_name() {
    timeout(ENVELOPE, async {
        let echo = echo_server().await;
        let (server, mut client) = runtime_with_api(echo.port()).await;
        let port = free_port();

        // A proxy settings type the decoder does not carry fails explicitly.
        let mut inbound = socks_inbound("mux-in", port);
        inbound.proxy_settings = Some(TypedMessage {
            r#type: "xray.proxy.mux.ServerConfig".to_owned(),
            value: Vec::new(),
        });
        let rejected = client
            .add_inbound(Request::new(AddInboundRequest {
                inbound: Some(inbound),
            }))
            .await;
        let message = rejected.err().map(|status| status.message().to_owned());
        assert!(
            message
                .as_deref()
                .is_some_and(|m| m.contains("not integrated")),
            "the unsupported inbound must fail by name, got {message:?}"
        );
        // Nothing was registered.
        let listed = client
            .list_inbounds(Request::new(ListInboundsRequest {
                is_only_tags: false,
            }))
            .await
            .expect("list inbounds")
            .into_inner();
        assert!(
            !listed
                .inbounds
                .iter()
                .any(|inbound| inbound.tag == "mux-in"),
            "the rejected inbound must not list"
        );

        server.shutdown().await.unwrap();
    })
    .await
    .expect("the rejection test timed out");
}

fn managed_user(protocol: &str, email: &str, credential: &str) -> User {
    User {
        email: email.into(),
        level: 7,
        account: Some(match protocol {
            "vless" => TypedMessage::pack(&vless::Account {
                id: credential.into(),
                ..Default::default()
            }),
            "trojan" => TypedMessage::pack(&trojan::Account {
                password: credential.into(),
            }),
            _ => unreachable!(),
        }),
    }
}

async fn managed_header(protocol: &str, credential: &str, destination: SocketAddr) -> Vec<u8> {
    let mut header = Vec::new();
    match protocol {
        "vless" => {
            let account = xray_core::protocol::vless::Account {
                id: *xray_core::user::parse_id(credential).unwrap().as_bytes(),
                email: String::new(),
                level: 0,
                flow: String::new(),
            };
            xray_core::protocol::vless::write_request(&mut header, &account, &destination.into())
                .await
                .unwrap();
        }
        "trojan" => xray_core::protocol::trojan::write_request(
            &mut header,
            &xray_core::protocol::trojan::Account::new(credential, ""),
            &destination.into(),
        )
        .await
        .unwrap(),
        _ => unreachable!(),
    }
    header
}

async fn live_users(protocol: &str) {
    timeout(ENVELOPE, async {
        let echo = echo_server().await;
        let initial = if protocol == "vless" { json!({"id":"old-user"}) } else { json!({"password":"old-user"}) };
        let mut named = initial.clone(); named["email"] = json!("Initial@example.test");
        let mut settings = json!({"clients":[named, initial]});
        if protocol == "vless" { settings["decryption"] = json!("none"); }
        let config = Config::from_json(&json!({
            "inbounds":[{"tag":"users","listen":"127.0.0.1","port":0,"protocol":protocol,"settings":settings}],
            "outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"port":echo.port(),"network":"tcp"}]}}],
            "api":{"tag":"management","listen":"127.0.0.1:0","services":["HandlerService"]}
        }).to_string()).unwrap();
        let server = Server::start(config).await.unwrap();
        let proxy = server.local_addresses()[0];
        let mut client = HandlerServiceClient::connect(format!("http://{}",server.api_address().unwrap())).await.unwrap();
        let query = |email: &str| GetInboundUserRequest { tag:"users".into(),email:email.into() };
        assert_eq!(client.get_inbound_users_count(query("")).await.unwrap().into_inner().count, 1);
        let users = client.get_inbound_users(query("")).await.unwrap().into_inner().users;
        assert_eq!(users.len(), 1); // Anonymous credentials aren't in Go's email index.
        assert_eq!(users[0].email, "Initial@example.test");
        assert_eq!(client.get_inbound_users(query("INITIAL@EXAMPLE.TEST")).await.unwrap().into_inner().users, users);
        assert_eq!(client.get_inbound_users(query("missing")).await.unwrap().into_inner().users, vec![User::default()]);

        let new_user = managed_user(protocol, "Added@example.test", "new-user");
        // Begin reading a credential before its admission. Lookup must happen
        // after the whole credential arrives, rather than at accept time.
        let header = managed_header(protocol, "new-user", echo).await;
        let mut live = TcpStream::connect(proxy).await.unwrap();
        live.write_all(&header[..1]).await.unwrap();
        client.alter_inbound(AlterInboundRequest { tag:"users".into(),operation:Some(TypedMessage::pack(&AddUserOperation {user:Some(new_user.clone())})) }).await.unwrap();
        live.write_all(&header[1..]).await.unwrap();
        live.write_all(b"before remove").await.unwrap();
        if protocol == "vless" { let mut reply=[0;2]; live.read_exact(&mut reply).await.unwrap(); assert_eq!(reply,[0,0]); }
        let mut echoed=[0;13]; live.read_exact(&mut echoed).await.unwrap(); assert_eq!(&echoed,b"before remove");
        assert_eq!(client.get_inbound_users_count(query("")).await.unwrap().into_inner().count,2);
        let duplicate = client.alter_inbound(AlterInboundRequest {tag:"users".into(),operation:Some(TypedMessage::pack(&AddUserOperation {user:Some(managed_user(protocol,"ADDED@EXAMPLE.TEST","another"))}))}).await.unwrap_err();
        assert_eq!(duplicate.message(), "User ADDED@EXAMPLE.TEST already exists.");

        let mut blocked=TcpStream::connect(proxy).await.unwrap(); blocked.write_all(&header[..1]).await.unwrap();
        client.alter_inbound(AlterInboundRequest {tag:"users".into(),operation:Some(TypedMessage::pack(&RemoveUserOperation {email:"added@EXAMPLE.TEST".into()}))}).await.unwrap();
        // Removal changes the validator a blocked header reader consults.
        blocked.write_all(&header[1..]).await.unwrap();
        let mut byte=[0]; let result=timeout(Duration::from_secs(2),blocked.read(&mut byte)).await.unwrap();
        assert!(matches!(result,Ok(0)) || result.is_err());
        // Already authenticated sessions keep their owning account and relay.
        live.write_all(b"after remove").await.unwrap(); let mut echoed=[0;12]; live.read_exact(&mut echoed).await.unwrap(); assert_eq!(&echoed,b"after remove");
        assert_eq!(client.get_inbound_users_count(query("")).await.unwrap().into_inner().count,1);
        server.shutdown().await.unwrap();
    }).await.expect("live users must finish within their operation budget");
}

#[tokio::test]
async fn vless_api_edits_change_live_authentication_and_keep_existing_sessions() {
    live_users("vless").await;
}

#[tokio::test]
async fn trojan_api_edits_change_live_authentication_and_keep_existing_sessions() {
    live_users("trojan").await;
}

#[tokio::test]
async fn vmess_api_populates_empty_validator_and_removes_live_credentials() {
    timeout(ENVELOPE, async {
        let echo = echo_server().await;
        let config = Config::from_json(&json!({
            "inbounds":[{"tag":"users","listen":"127.0.0.1","port":0,"protocol":"vmess","settings":{"clients":[]}}],
            "outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"port":echo.port(),"network":"tcp"}]}}],
            "api":{"tag":"management","listen":"127.0.0.1:0","services":["HandlerService"]}
        }).to_string()).unwrap();
        let server = Server::start(config).await.unwrap();
        let proxy = server.local_addresses()[0];
        let mut client = HandlerServiceClient::connect(format!("http://{}", server.api_address().unwrap())).await.unwrap();
        let query = || GetInboundUserRequest { tag: "users".into(), email: String::new() };
        assert_eq!(client.get_inbound_users_count(query()).await.unwrap().into_inner().count, 0);
        let user = User {
            email: "Added@example.test".into(), level: 7,
            account: Some(TypedMessage::pack(&xray_core::proto::xray::proxy::vmess::Account {
                id: "new-user".into(), ..Default::default()
            })),
        };
        client.alter_inbound(AlterInboundRequest { tag: "users".into(), operation: Some(TypedMessage::pack(&AddUserOperation { user: Some(user) })) }).await.unwrap();
        let listed = client.get_inbound_users(query()).await.unwrap().into_inner().users;
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].level, 7);
        let account = xray_core::protocol::vmess::Account::from_user_id("new-user", "").unwrap();
        let mut live = xray_core::protocol::vmess::stream::connect(Box::new(TcpStream::connect(proxy).await.unwrap()), &account, &echo.into()).await.unwrap();
        live.write_all(b"before remove").await.unwrap();
        let mut echoed = [0;13]; live.read_exact(&mut echoed).await.unwrap(); assert_eq!(&echoed,b"before remove");
        client.alter_inbound(AlterInboundRequest { tag: "users".into(), operation: Some(TypedMessage::pack(&RemoveUserOperation { email: "added@EXAMPLE.TEST".into() })) }).await.unwrap();
        assert_eq!(client.get_inbound_users_count(query()).await.unwrap().into_inner().count, 0);
        live.write_all(b"after remove").await.unwrap();
        let mut echoed = [0;12]; live.read_exact(&mut echoed).await.unwrap(); assert_eq!(&echoed,b"after remove");
        let mut blocked = xray_core::protocol::vmess::stream::connect(Box::new(TcpStream::connect(proxy).await.unwrap()), &account, &echo.into()).await.unwrap();
        blocked.write_all(b"removed").await.unwrap();
        let mut byte = [0]; let result = timeout(Duration::from_secs(2), blocked.read(&mut byte)).await.unwrap();
        assert!(matches!(result, Ok(0)) || result.is_err());
        server.shutdown().await.unwrap();
    }).await.expect("VMess live edits must finish within their operation budget");
}

#[tokio::test]
async fn port_range_is_one_handler_with_one_udp_listener_per_port() {
    timeout(ENVELOPE, async {
        let mut attempts = 0;
        let (server, from, to) = loop {
            attempts += 1;
            assert!(
                attempts <= common::PORT_ATTEMPTS,
                "no adjacent TCP+UDP port pair after {} attempts",
                common::PORT_ATTEMPTS
            );
            // UDP first: on Windows a TCP-chosen ephemeral port is frequently
            // unusable for the UDP listener this fixture also needs.
            let Ok(udp_first) = std::net::UdpSocket::bind(("127.0.0.1", 0)) else {
                continue;
            };
            let from = udp_first.local_addr().unwrap().port();
            if from == u16::MAX {
                continue;
            }
            let to = from + 1;
            let Ok(first) = std::net::TcpListener::bind(("127.0.0.1", from)) else {
                continue;
            };
            let Ok(udp_second) = std::net::UdpSocket::bind(("127.0.0.1", to)) else {
                continue;
            };
            let Ok(second) = std::net::TcpListener::bind(("127.0.0.1", to)) else {
                continue;
            };
            drop((first, second, udp_first, udp_second));
            let config = Config::from_json(&json!({
            "inbounds":[{"tag":"range","listen":"127.0.0.1","port":format!("{from}-{to}"),"protocol":"shadowsocks","settings":{"method":"aes-128-gcm","password":"range-test","network":"tcp,udp"}}],
            "outbounds":[{"protocol":"blackhole"}],
            "api":{"tag":"management","listen":"127.0.0.1:0","services":["HandlerService"]}
            }).to_string()).unwrap();
            match Server::start(config).await {
                Ok(server) => break (server, from, to),
                Err(error) if common::bind_conflict(&error) => continue,
                Err(error) => panic!("port-range startup failed: {error:#}"),
            }
        };
        assert_eq!(server.local_addresses().len(), 2);
        let mut client = HandlerServiceClient::connect(format!("http://{}", server.api_address().unwrap())).await.unwrap();
        let listed = client.list_inbounds(ListInboundsRequest { is_only_tags: false }).await.unwrap().into_inner().inbounds;
        assert_eq!(listed.len(), 1);
        let receiver: ReceiverConfig = listed[0].receiver_settings.as_ref().unwrap().unpack().unwrap();
        let ranges = receiver.port_list.unwrap().range;
        assert_eq!(ranges.len(), 1);
        assert_eq!((ranges[0].from, ranges[0].to), (u32::from(from), u32::from(to)));
        client.remove_inbound(RemoveInboundRequest { tag: "range".into() }).await.unwrap();
        server.shutdown().await.unwrap();
    }).await.expect("port range startup must finish within its operation budget");
}

#[tokio::test]
async fn inbound_sockopt_proxy_protocol_controls_real_routing_source() {
    timeout(ENVELOPE, async {
        let echo = echo_server().await;
        let config = Config::from_json(&json!({
            "inbounds":[{"tag":"proxy","listen":"127.0.0.1","port":0,"protocol":"socks","streamSettings":{"sockopt":{"acceptProxyProtocol":true,"tcpKeepAliveIdle":30,"tcpKeepAliveInterval":15}},"settings":{"auth":"noauth"}}],
            "outbounds":[{"tag":"blocked","protocol":"blackhole"},{"tag":"direct","protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"port":echo.port(),"network":"tcp"}]},"streamSettings":{"sockopt":{"tcpKeepAliveIdle":30,"tcpKeepAliveInterval":15}}}],
            "routing":{"rules":[{"source":["192.0.2.17/32"],"sourcePort":12345,"outboundTag":"direct"}]}
        }).to_string()).unwrap();
        let server = Server::start(config).await.unwrap();
        let proxy = server.local_addresses()[0];
        let mut stream = TcpStream::connect(proxy).await.unwrap();
        stream.write_all(format!("PROXY TCP4 192.0.2.17 127.0.0.1 12345 {}\r\n",proxy.port()).as_bytes()).await.unwrap();
        stream.write_all(&[5,1,0]).await.unwrap();
        let mut greeting=[0;2]; stream.read_exact(&mut greeting).await.unwrap(); assert_eq!(greeting,[5,0]);
        stream.write_all(&[5,1,0]).await.unwrap();
        xray_core::address::Destination::from(echo).write_socks(&mut stream).await.unwrap();
        let mut status=[0;3]; stream.read_exact(&mut status).await.unwrap(); assert_eq!(status,[5,0,0]);
        xray_core::address::Destination::read_socks(&mut stream).await.unwrap();
        stream.write_all(b"proxy source").await.unwrap();
        let mut echoed=[0;12]; stream.read_exact(&mut echoed).await.unwrap(); assert_eq!(&echoed,b"proxy source");
        server.shutdown().await.unwrap();
    }).await.expect("PROXY metadata must precede the native transport handshake");
}
