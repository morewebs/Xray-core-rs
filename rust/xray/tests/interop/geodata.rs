//! Actual scheduled matcher reloads in both independently built executables.
use super::*;
use prost::Message;
use tonic::transport::Endpoint;
use xray_core::dns::wire::{self, Question, RecordData, RecordType};
use xray_proto::xray::{app::router::command as api, common::geodata as data};

fn asset(path: &Path, name: &str) {
    fs::write(
        path,
        data::GeoSiteList {
            entry: vec![data::GeoSite {
                code: "DYNAMIC".into(),
                domain: vec![data::Domain {
                    r#type: 3,
                    value: name.into(),
                    ..Default::default()
                }],
            }],
        }
        .encode_to_vec(),
    )
    .unwrap();
}
async fn route(
    client: &mut api::routing_service_client::RoutingServiceClient<tonic::transport::Channel>,
    name: &str,
) -> String {
    client
        .test_route(api::TestRouteRequest {
            routing_context: Some(api::RoutingContext {
                inbound_tag: "probe".into(),
                network: 2,
                target_domain: name.into(),
                target_port: 443,
                ..Default::default()
            }),
            field_selectors: vec!["outbound".into()],
            ..Default::default()
        })
        .await
        .unwrap()
        .into_inner()
        .outbound_tag
}
fn dns(address: SocketAddr, name: &str) -> io::Result<bool> {
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(1))?;
    let packet = wire::encode_query(
        77,
        &Question {
            name: name.into(),
            record_type: RecordType::A,
            class: wire::CLASS_IN,
        },
        None,
    )
    .map_err(io::Error::other)?;
    write_all(
        &mut stream,
        &u16::try_from(packet.len()).unwrap().to_be_bytes(),
        deadline,
    )?;
    write_all(&mut stream, &packet, deadline)?;
    let mut size = [0; 2];
    read_exact(&mut stream, &mut size, deadline)?;
    let mut response = vec![0; usize::from(u16::from_be_bytes(size))];
    read_exact(&mut stream, &mut response, deadline)?;
    let response = wire::decode(&response).map_err(io::Error::other)?;
    Ok(response
        .answers
        .iter()
        .any(|answer| matches!(answer.data,RecordData::A(ip) if ip==Ipv4Addr::new(198,51,100,7))))
}
async fn backend(binary: &Path, label: &str) {
    let mut fixture = Fixture::new().unwrap();
    let path = fixture.root.join("geosite.dat");
    asset(&path, "before.geodata.test");
    let api_listener = ports::acquire("geodata API reservation", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    let api_address = api_listener.local_addr().unwrap();
    let dns_listener = ports::acquire("geodata DNS reservation", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    let dns_address = dns_listener.local_addr().unwrap();
    let denied_upstream = ports::acquire("geodata denied-upstream reservation", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    let denied_address = denied_upstream.local_addr().unwrap();
    let config = json!({"env":{"XRAY_LOCATION_ASSET":fixture.root},"log":{"access":"none","error":"none"},
        "geodata":{"cron":"@every 1s"},"api":{"tag":"api","listen":api_address.to_string(),"services":["RoutingService"]},
        "dns":{"queryStrategy":"UseIPv4","hosts":{"geosite:dynamic":"198.51.100.7"},"servers":[{"address":format!("tcp+local://{denied_address}"),"timeoutMs":100}]},
        "inbounds":[{"tag":"dns-edge","listen":"127.0.0.1","port":dns_address.port(),"protocol":"dokodemo-door","settings":{"address":"1.1.1.1","port":53,"network":"tcp"}}],
        "outbounds":[{"tag":"blocked","protocol":"blackhole"},{"tag":"direct","protocol":"freedom"},{"tag":"dns","protocol":"dns"}],
        "routing":{"rules":[{"inboundTag":["dns-edge"],"outboundTag":"dns"},{"domain":["geosite:dynamic"],"outboundTag":"direct"},{"network":"tcp","outboundTag":"blocked"}]}});
    drop((api_listener, dns_listener, denied_upstream));
    fixture.spawn(label, binary, &config).unwrap();
    fixture
        .wait_ready(api_address, Instant::now() + CASE_TIMEOUT)
        .unwrap_or_else(|error| panic!("{error}{}", fixture.diagnostics()));
    fixture
        .wait_ready(dns_address, Instant::now() + CASE_TIMEOUT)
        .unwrap();
    let channel = Endpoint::from_shared(format!("http://{api_address}"))
        .unwrap()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(2))
        .connect()
        .await
        .unwrap();
    let mut client = api::routing_service_client::RoutingServiceClient::new(channel);
    assert_eq!(route(&mut client, "before.geodata.test").await, "direct");
    assert_eq!(route(&mut client, "after.geodata.test").await, "blocked");
    assert!(dns(dns_address, "before.geodata.test").unwrap());
    // A failed reload retains already working handles.
    fs::write(&path, [0x0a, 0xff]).unwrap();
    tokio::time::sleep(Duration::from_millis(1300)).await;
    assert_eq!(route(&mut client, "before.geodata.test").await, "direct");
    assert!(dns(dns_address, "before.geodata.test").unwrap());
    asset(&path, "after.geodata.test");
    let deadline = Instant::now() + Duration::from_secs(5);
    while route(&mut client, "after.geodata.test").await != "direct" {
        assert!(
            Instant::now() < deadline,
            "{label} did not reload routing{}",
            fixture.diagnostics()
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    assert_eq!(route(&mut client, "before.geodata.test").await, "blocked");
    while !dns(dns_address, "after.geodata.test").unwrap_or(false) {
        assert!(
            Instant::now() < deadline,
            "{label} did not reload DNS{}",
            fixture.diagnostics()
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    fixture.check_alive().unwrap();
}
#[test]
fn scheduled_geodata_reload_updates_router_and_dns_like_go() {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED scheduled geodata: XRAY_GO_BINARY absent");
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        backend(Path::new(&go), "go-geodata").await;
        backend(Path::new(env!("CARGO_BIN_EXE_xray")), "rust-geodata").await;
    });
    eprintln!(
        "INTEROP PASSED geodata: scheduled router/DNS reload, failed-reload retention and recovery in both cores"
    );
}
