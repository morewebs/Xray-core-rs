//! Actual RPC and authentication comparisons with an independently built core.
use super::*;
use prost::Message;
use tonic::{Code, transport::Channel};
use wire::handler_service_client::HandlerServiceClient;
use xray_proto::xray::{self as p, app::proxyman::command as wire};

const SEED_ID: &str = "54123380-4758-4a9b-aa06-042ef129d981";

#[derive(Debug, PartialEq)]
struct Snapshot {
    users: Vec<Vec<p::common::protocol::User>>,
    counts: Vec<i64>,
    errors: Vec<Code>,
}

fn account(case: Case, seed: bool) -> p::common::serial::TypedMessage {
    use p::common::serial::TypedMessage;
    match case {
        Case::Vless => TypedMessage::pack(&p::proxy::vless::Account {
            id: if seed { SEED_ID } else { USER_ID }.into(),
            ..Default::default()
        }),
        Case::Trojan => TypedMessage::pack(&p::proxy::trojan::Account {
            password: if seed { "seed-password" } else { PASSWORD }.into(),
        }),
        Case::Vmess(_) => TypedMessage::pack(&p::proxy::vmess::Account {
            id: if seed { SEED_ID } else { USER_ID }.into(),
            security_settings: Some(p::common::protocol::SecurityConfig { r#type: 2 }),
            ..Default::default()
        }),
        _ => unreachable!(),
    }
}

async fn query(
    client: &mut HandlerServiceClient<Channel>,
    email: &str,
) -> Vec<p::common::protocol::User> {
    let mut users = client
        .get_inbound_users(wire::GetInboundUserRequest {
            tag: "entry".into(),
            email: email.into(),
        })
        .await
        .unwrap()
        .into_inner()
        .users;
    users.sort_by_key(Message::encode_to_vec);
    users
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

async fn add(
    client: &mut HandlerServiceClient<Channel>,
    case: Case,
    email: &str,
) -> Result<(), tonic::Status> {
    client
        .alter_inbound(wire::AlterInboundRequest {
            tag: "entry".into(),
            operation: Some(p::common::serial::TypedMessage::pack(
                &wire::AddUserOperation {
                    user: Some(p::common::protocol::User {
                        level: 3,
                        email: email.into(),
                        account: Some(account(case, false)),
                    }),
                },
            )),
        })
        .await
        .map(|_| ())
}

async fn remove(
    client: &mut HandlerServiceClient<Channel>,
    email: &str,
) -> Result<(), tonic::Status> {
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
        .map(|_| ())
}

fn authenticate(client: SocketAddr, echo: SocketAddr, success: bool) {
    // A fresh SOCKS session authenticates at the remote core each time. Use a
    // transformed response, so local SOCKS acceptance cannot pass this check.
    let deadline = Instant::now() + Duration::from_secs(if success { 5 } else { 2 });
    let outcome = (|| -> io::Result<()> {
        let mut stream = socks_connect(client, echo, deadline)?;
        let payload = b"handler-mutation-auth";
        write_all(&mut stream, payload, deadline)?;
        let mut response = vec![0; payload.len()];
        read_exact(&mut stream, &mut response, deadline)?;
        if payload
            .iter()
            .zip(response)
            .any(|(sent, received)| sent ^ 0xa5 != received)
        {
            return Err(io::Error::other(
                "authentication payload was not served by the owned echo",
            ));
        }
        Ok(())
    })();
    assert_eq!(
        outcome.is_ok(),
        success,
        "unexpected live authentication outcome: {outcome:?}"
    );
}

async fn backend(binary: &Path, label: &str, case: Case) -> Snapshot {
    let mut fixture = Fixture::new().unwrap();
    let deadline = Instant::now() + CASE_TIMEOUT;
    let echo = Echo::start(deadline).unwrap();
    let server_port = ports::acquire("handler server reservation", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    let client_port = ports::acquire("handler client reservation", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    let api_port = ports::acquire("handler API reservation", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    let server_address = server_port.local_addr().unwrap();
    let client_address = client_port.local_addr().unwrap();
    let api_address = api_port.local_addr().unwrap();
    let (mut server_config, client_config) = configs(case, server_address, client_address);
    let seed_account = if matches!(case, Case::Trojan) {
        json!({"password":"seed-password","email":"seed@example.test"})
    } else {
        json!({"id":SEED_ID,"email":"seed@example.test"})
    };
    server_config["inbounds"][0]["tag"] = json!("entry");
    server_config["inbounds"][0]["settings"]["clients"] = json!([seed_account]);
    server_config["api"] =
        json!({"tag":"api","listen":api_address.to_string(),"services":["HandlerService"]});
    server_config["outbounds"][0]["tag"] = json!("direct");
    server_config["outbounds"][0]["settings"]["finalRules"] = json!([{
        "action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo.address.port()
    }]);
    drop(server_port);
    drop(api_port);
    fixture.spawn(label, binary, &server_config).unwrap();
    fixture
        .wait_ready(server_address, deadline)
        .unwrap_or_else(|error| panic!("server failed: {error}{}", fixture.diagnostics()));
    fixture
        .wait_ready(api_address, deadline)
        .unwrap_or_else(|error| panic!("API failed: {error}{}", fixture.diagnostics()));
    drop(client_port);
    fixture
        .spawn(
            "native-client",
            Path::new(env!("CARGO_BIN_EXE_xray")),
            &client_config,
        )
        .unwrap();
    fixture.wait_ready(client_address, deadline).unwrap();
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{api_address}"))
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
        errors: vec![],
    };
    record(&mut client, &mut snapshot).await;
    assert_eq!(snapshot.counts, [1]);
    assert_eq!(
        query(&mut client, "missing@example.test").await,
        [p::common::protocol::User::default()]
    );
    authenticate(client_address, echo.address, false);
    add(&mut client, case, "Mixed@Example.test").await.unwrap();
    authenticate(client_address, echo.address, true);
    snapshot
        .users
        .push(query(&mut client, "mIXED@eXAMPLE.TEST").await);
    assert_eq!(
        snapshot.users.last().unwrap()[0].email,
        "Mixed@Example.test"
    );
    assert_eq!(snapshot.users.last().unwrap()[0].level, 3);
    record(&mut client, &mut snapshot).await;
    let duplicate = add(&mut client, case, "MIXED@example.TEST")
        .await
        .unwrap_err();
    assert!(
        duplicate.message().contains("already exists"),
        "{duplicate}"
    );
    snapshot.errors.push(duplicate.code());
    let empty_remove = remove(&mut client, "").await.unwrap_err();
    assert!(
        empty_remove.message().contains("Email must not be empty"),
        "{empty_remove}"
    );
    snapshot.errors.push(empty_remove.code());
    let missing_remove = remove(&mut client, "missing@example.test")
        .await
        .unwrap_err();
    assert!(
        missing_remove.message().contains("not found"),
        "{missing_remove}"
    );
    snapshot.errors.push(missing_remove.code());
    remove(&mut client, "MIXED@EXAMPLE.TEST").await.unwrap();
    authenticate(client_address, echo.address, false);
    snapshot
        .users
        .push(query(&mut client, "mixed@example.test").await);
    record(&mut client, &mut snapshot).await;
    add(&mut client, case, "").await.unwrap();
    authenticate(client_address, echo.address, true);
    record(&mut client, &mut snapshot).await;
    let expected_count = if matches!(case, Case::Vmess(_)) { 2 } else { 1 };
    assert_eq!(
        *snapshot.counts.last().unwrap(),
        expected_count,
        "empty-email source admission differs by family"
    );
    // Full listings retain the configured proxy Any, rather than returning a
    // tag-only placeholder. Mutation affects live accounts, not that snapshot.
    let listings = client
        .list_inbounds(wire::ListInboundsRequest {
            is_only_tags: false,
        })
        .await
        .unwrap()
        .into_inner();
    let inbound = listings
        .inbounds
        .iter()
        .find(|inbound| inbound.tag == "entry")
        .unwrap();
    assert!(inbound.receiver_settings.is_some());
    assert!(inbound.proxy_settings.is_some());
    let listings = client
        .list_outbounds(wire::ListOutboundsRequest {})
        .await
        .unwrap()
        .into_inner();
    assert!(
        listings
            .outbounds
            .iter()
            .find(|outbound| outbound.tag == "direct")
            .unwrap()
            .proxy_settings
            .is_some()
    );
    for (stored, requested, matches) in [
        ("Key@example.test", "key@example.test", true),
        ("ſmith@example.test", "smith@example.test", false),
        ("Σ@example.test", "ς@example.test", false),
        ("i@example.test", "İ@example.test", true),
    ] {
        add(&mut client, case, stored).await.unwrap();
        let users = query(&mut client, requested).await;
        assert_eq!(
            users[0].email == stored,
            matches,
            "Go's email map uses simple lowercase rather than EqualFold"
        );
        snapshot.users.push(users);
        remove(&mut client, if matches { requested } else { stored })
            .await
            .unwrap();
    }
    // VMess's email map and ordered authentication list use different Unicode
    // comparisons. Removing the ASCII alias can leave a listed/cache ghost.
    add(&mut client, case, "ſmith@example.test").await.unwrap();
    add(&mut client, case, "smith@example.test").await.unwrap();
    remove(&mut client, "smith@example.test").await.unwrap();
    snapshot
        .users
        .push(query(&mut client, "ſmith@example.test").await);
    snapshot
        .users
        .push(query(&mut client, "smith@example.test").await);
    record(&mut client, &mut snapshot).await;
    remove(&mut client, "ſmith@example.test").await.unwrap();
    record(&mut client, &mut snapshot).await;
    fixture.check_alive().unwrap();
    snapshot
}

fn compare(case: Case) {
    let go = PathBuf::from(
        env::var_os("XRAY_GO_BINARY")
            .expect("XRAY_GO_BINARY required for actual HandlerService parity"),
    );
    assert!(go.is_file());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let reference = backend(&go, "go-server", case).await;
        let native = backend(Path::new(env!("CARGO_BIN_EXE_xray")), "rust-server", case).await;
        assert_eq!(
            native, reference,
            "HandlerService source snapshot mismatch for {case:?}"
        );
    });
    eprintln!(
        "HANDLER INTEROP PASSED {case:?}: RPC/account snapshots and actual authentication add/remove/readd"
    );
}

#[test]
#[ignore = "requires XRAY_GO_BINARY; strict driver runs explicit HandlerService cases"]
fn handler_service_vless_rpc_and_live_auth_match_go() {
    compare(Case::Vless);
}
#[test]
#[ignore = "requires XRAY_GO_BINARY; strict driver runs explicit HandlerService cases"]
fn handler_service_trojan_rpc_and_live_auth_match_go() {
    compare(Case::Trojan);
}
#[test]
#[ignore = "requires XRAY_GO_BINARY; strict driver runs explicit HandlerService cases"]
fn handler_service_vmess_rpc_and_live_auth_match_go() {
    compare(Case::Vmess("auto"));
}
