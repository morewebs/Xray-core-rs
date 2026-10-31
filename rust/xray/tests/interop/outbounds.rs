//! Manager mutations must affect real dispatch without closing existing links.
use super::*;
use tonic::{Code, transport::Endpoint};
use wire::handler_service_client::HandlerServiceClient;
use xray_proto::xray::{app::proxyman::command as wire, core::OutboundHandlerConfig};

#[derive(Debug, PartialEq)]
struct Snapshot {
    listings: Vec<Vec<(String, String)>>,
    errors: Vec<(Code, String)>,
    exchanges: Vec<bool>,
}

fn outbound(tag: &str, protocol: &str, port: u16) -> OutboundHandlerConfig {
    let config = xray_core::Config::from_json(&json!({"outbounds":[{
        "tag":tag,"protocol":protocol,"settings": if protocol == "freedom" {
            json!({"finalRules":[{"action":"allow","network":"tcp,udp","ip":["127.0.0.1/32"],"port":port}]})
        } else { json!({}) }
    }]}).to_string()).unwrap();
    xray_core::config::protobuf_encode::to_core_config(&config)
        .unwrap()
        .outbound
        .remove(0)
}

async fn listing(
    client: &mut HandlerServiceClient<tonic::transport::Channel>,
    snapshot: &mut Snapshot,
) {
    let mut listed: Vec<_> = client
        .list_outbounds(wire::ListOutboundsRequest {})
        .await
        .unwrap()
        .into_inner()
        .outbounds
        .into_iter()
        .map(|entry| (entry.tag, entry.proxy_settings.unwrap().r#type))
        .collect();
    listed.sort();
    snapshot.listings.push(listed);
}

fn exchange(stream: &mut TcpStream, deadline: Instant) -> bool {
    let payload = b"outbound-lifetime";
    let mut reply = [0; 17];
    if write_all(stream, payload, deadline).is_err()
        || read_exact(stream, &mut reply, deadline).is_err()
    {
        return false;
    }
    reply
        .iter()
        .copied()
        .eq(payload.iter().map(|byte| byte ^ 0xa5))
}

fn fresh(proxy: SocketAddr, target: SocketAddr) -> bool {
    let deadline = Instant::now() + Duration::from_secs(2);
    socks_connect(proxy, target, deadline).is_ok_and(|mut stream| exchange(&mut stream, deadline))
}

async fn backend(binary: &Path, label: &str) -> Snapshot {
    let mut fixture = Fixture::new().unwrap();
    let deadline = Instant::now() + CASE_TIMEOUT;
    let echo = Echo::start(deadline).unwrap();
    let reservations: Vec<_> = (0..3)
        .map(|_| {
            ports::acquire("outbound fixture reservation", || {
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            })
            .unwrap()
        })
        .collect();
    let addresses: Vec<_> = reservations
        .iter()
        .map(|socket| socket.local_addr().unwrap())
        .collect();
    let config = json!({
        "api":{"tag":"api","listen":addresses[0].to_string(),"services":["HandlerService"]},
        "inbounds":[
            {"tag":"default","listen":"127.0.0.1","port":addresses[1].port(),"protocol":"socks","settings":{"auth":"noauth"}},
            {"tag":"routed","listen":"127.0.0.1","port":addresses[2].port(),"protocol":"socks","settings":{"auth":"noauth"}}
        ],
        "outbounds":[
            {"tag":"seed","protocol":"freedom","settings":{"finalRules":[{"action":"allow","network":"tcp,udp","ip":["127.0.0.1/32"],"port":echo.address.port()}]}},
            {"tag":"spare","protocol":"blackhole"}
        ],
        "routing":{"rules":[{"inboundTag":["routed"],"outboundTag":"future"}]}
    });
    drop(reservations);
    fixture.spawn(label, binary, &config).unwrap();
    fixture
        .wait_ready(addresses[0], deadline)
        .unwrap_or_else(|error| panic!("{error}{}", fixture.diagnostics()));
    let channel = Endpoint::from_shared(format!("http://{}", addresses[0]))
        .unwrap()
        .timeout(Duration::from_secs(2))
        .connect()
        .await
        .unwrap();
    let mut client = HandlerServiceClient::new(channel);
    let mut snapshot = Snapshot {
        listings: vec![],
        errors: vec![],
        exchanges: vec![],
    };
    listing(&mut client, &mut snapshot).await;
    let mut existing = socks_connect(addresses[1], echo.address, deadline).unwrap();
    assert!(exchange(&mut existing, deadline));
    client
        .remove_outbound(wire::RemoveOutboundRequest { tag: "seed".into() })
        .await
        .unwrap();
    snapshot.exchanges.push(exchange(&mut existing, deadline));
    assert!(
        snapshot.exchanges[0],
        "removal closed established connection"
    );
    drop(existing);
    snapshot.exchanges.push(fresh(addresses[1], echo.address));
    assert!(
        !snapshot.exchanges[1],
        "removal unexpectedly chose another default"
    );
    client
        .remove_outbound(wire::RemoveOutboundRequest {
            tag: "missing".into(),
        })
        .await
        .unwrap();
    let error = client
        .remove_outbound(wire::RemoveOutboundRequest { tag: String::new() })
        .await
        .unwrap_err();
    snapshot
        .errors
        .push((error.code(), error.message().to_owned()));
    listing(&mut client, &mut snapshot).await;
    client
        .add_outbound(wire::AddOutboundRequest {
            outbound: Some(outbound("future", "freedom", echo.address.port())),
        })
        .await
        .unwrap();
    snapshot.exchanges.push(fresh(addresses[2], echo.address));
    snapshot.exchanges.push(fresh(addresses[1], echo.address));
    assert!(snapshot.exchanges[2..].iter().all(|value| *value));
    let error = client
        .add_outbound(wire::AddOutboundRequest {
            outbound: Some(outbound("future", "blackhole", echo.address.port())),
        })
        .await
        .unwrap_err();
    snapshot
        .errors
        .push((error.code(), error.message().to_owned()));
    listing(&mut client, &mut snapshot).await;
    client
        .remove_outbound(wire::RemoveOutboundRequest {
            tag: "future".into(),
        })
        .await
        .unwrap();
    let error = client
        .add_outbound(wire::AddOutboundRequest {
            outbound: Some(outbound("spare", "freedom", echo.address.port())),
        })
        .await
        .unwrap_err();
    snapshot
        .errors
        .push((error.code(), error.message().to_owned()));
    snapshot.exchanges.push(fresh(addresses[1], echo.address));
    assert!(
        *snapshot.exchanges.last().unwrap(),
        "source duplicate-default restoration was lost"
    );
    listing(&mut client, &mut snapshot).await;
    client
        .remove_outbound(wire::RemoveOutboundRequest {
            tag: "spare".into(),
        })
        .await
        .unwrap();
    client
        .add_outbound(wire::AddOutboundRequest {
            outbound: Some(outbound("", "freedom", echo.address.port())),
        })
        .await
        .unwrap();
    client
        .add_outbound(wire::AddOutboundRequest {
            outbound: Some(outbound("", "blackhole", echo.address.port())),
        })
        .await
        .unwrap();
    snapshot.exchanges.push(fresh(addresses[1], echo.address));
    assert!(*snapshot.exchanges.last().unwrap());
    listing(&mut client, &mut snapshot).await;
    assert_eq!(snapshot.listings.last().unwrap().len(), 2);
    fixture.check_alive().unwrap();
    snapshot
}

#[test]
fn outbound_manager_mutation_and_established_connection_lifetime_match_go() {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED outbound manager parity: XRAY_GO_BINARY not configured");
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let reference = backend(Path::new(&go), "go-outbounds").await;
        let native = backend(Path::new(env!("CARGO_BIN_EXE_xray")), "rust-outbounds").await;
        assert_eq!(
            native, reference,
            "outbound manager source contract mismatch"
        );
    });
    eprintln!(
        "OUTBOUND INTEROP PASSED: real dispatch, late routing tags, removal lifetime, default restoration and anonymous handlers"
    );
}
