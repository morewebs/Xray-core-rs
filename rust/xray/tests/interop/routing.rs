//! RoutingService contracts compared against the independently built Go core.
use super::*;
use tonic::{Code, transport::Endpoint};
use wire::routing_service_client::RoutingServiceClient;
use xray_proto::xray::{self as p, app::router::command as wire};

#[derive(Debug, PartialEq)]
struct Snapshot {
    contexts: Vec<wire::RoutingContext>,
    rules: Vec<Vec<(String, String)>>,
    balancers: Vec<wire::GetBalancerInfoResponse>,
    errors: Vec<Code>,
}

fn rule(
    tag: &str,
    network: i32,
    target: p::app::router::routing_rule::TargetTag,
) -> p::app::router::RoutingRule {
    p::app::router::RoutingRule {
        rule_tag: tag.into(),
        networks: vec![network],
        target_tag: Some(target),
        ..Default::default()
    }
}
fn direct(tag: &str) -> p::app::router::routing_rule::TargetTag {
    p::app::router::routing_rule::TargetTag::Tag(tag.into())
}
fn request(config: p::app::router::Config, append: bool) -> wire::AddRuleRequest {
    wire::AddRuleRequest {
        config: Some(p::common::serial::TypedMessage::pack(&config)),
        should_append: append,
    }
}
fn context(network: i32) -> wire::RoutingContext {
    wire::RoutingContext {
        inbound_tag: "entry".into(),
        network,
        source_i_ps: vec![vec![127, 0, 0, 1]],
        target_i_ps: vec![vec![192, 0, 2, 1]],
        source_port: 12345,
        target_port: 443,
        protocol: "tls".into(),
        user: "route@example.test".into(),
        vless_route: 99,
        outbound_tag: "untrusted-input".into(),
        outbound_group_tags: vec!["untrusted-group".into()],
        ..Default::default()
    }
}
async fn routes(
    client: &mut RoutingServiceClient<tonic::transport::Channel>,
    snapshot: &mut Snapshot,
) {
    snapshot.rules.push(
        client
            .list_rule(wire::ListRuleRequest {})
            .await
            .unwrap()
            .into_inner()
            .rules
            .into_iter()
            .map(|rule| (rule.rule_tag, rule.tag))
            .collect(),
    );
}
async fn route(
    client: &mut RoutingServiceClient<tonic::transport::Channel>,
    snapshot: &mut Snapshot,
    network: i32,
    selectors: &[&str],
) {
    snapshot.contexts.push(
        client
            .test_route(wire::TestRouteRequest {
                routing_context: Some(context(network)),
                field_selectors: selectors.iter().map(|s| (*s).into()).collect(),
                publish_result: true,
            })
            .await
            .unwrap()
            .into_inner(),
    );
}
async fn no_route(
    client: &mut RoutingServiceClient<tonic::transport::Channel>,
    snapshot: &mut Snapshot,
    network: i32,
) {
    let error = client
        .test_route(wire::TestRouteRequest {
            routing_context: Some(context(network)),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), Code::Unknown);
    snapshot.errors.push(error.code());
}
async fn backend(binary: &Path, label: &str) -> Snapshot {
    let mut fixture = Fixture::new().unwrap();
    let deadline = Instant::now() + CASE_TIMEOUT;
    let reserved = ports::acquire("routing API reservation", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    let address = reserved.local_addr().unwrap();
    let config = json!({
        "api":{"tag":"api","listen":address.to_string(),"services":["RoutingService"]},
        "outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"blocked","protocol":"blackhole"}],
        "dns":{"hosts":{"api.test":"192.0.2.44"},"servers":["localhost"]},
        "routing":{"domainStrategy":"IPOnDemand","rules":[{"ruleTag":"seed","network":"tcp","outboundTag":"direct"}]}
    });
    drop(reserved);
    fixture.spawn(label, binary, &config).unwrap();
    fixture
        .wait_ready(address, deadline)
        .unwrap_or_else(|error| panic!("Routing API failed: {error}{}", fixture.diagnostics()));
    let channel = Endpoint::from_shared(format!("http://{address}"))
        .unwrap()
        .connect_timeout(Duration::from_secs(2))
        .timeout(Duration::from_secs(2))
        .connect()
        .await
        .unwrap();
    let mut client = RoutingServiceClient::new(channel);
    let mut snapshot = Snapshot {
        contexts: vec![],
        rules: vec![],
        balancers: vec![],
        errors: vec![],
    };
    routes(&mut client, &mut snapshot).await;
    route(&mut client, &mut snapshot, 2, &[]).await;
    assert_eq!(snapshot.contexts[0].outbound_tag, "direct");
    assert_eq!(snapshot.contexts[0].vless_route, 0);
    assert!(snapshot.contexts[0].outbound_group_tags.is_empty());
    snapshot.contexts.push(
        client
            .test_route(wire::TestRouteRequest {
                routing_context: Some(wire::RoutingContext {
                    target_domain: "api.test".into(),
                    target_i_ps: vec![vec![203, 0, 113, 1]],
                    ..context(2)
                }),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner(),
    );
    assert_eq!(
        snapshot.contexts.last().unwrap().target_i_ps,
        vec![vec![192, 0, 2, 44]]
    );
    no_route(&mut client, &mut snapshot, 3).await;
    client
        .add_rule(request(
            p::app::router::Config {
                domain_strategy: 3,
                rule: vec![rule("udp", 3, direct("blocked"))],
                balancing_rule: vec![p::app::router::BalancingRule {
                    tag: "lb".into(),
                    outbound_selector: vec!["dir".into()],
                    strategy: "roundrobin".into(),
                    ..Default::default()
                }],
            },
            false,
        ))
        .await
        .unwrap();
    routes(&mut client, &mut snapshot).await;
    assert_eq!(
        snapshot.rules.last().unwrap(),
        &[("udp".into(), "blocked".into())]
    );
    route(&mut client, &mut snapshot, 3, &["outbound", "port_target"]).await;
    assert_eq!(
        snapshot.contexts.last().unwrap(),
        &wire::RoutingContext {
            outbound_tag: "blocked".into(),
            target_port: 443,
            ..Default::default()
        }
    );
    no_route(&mut client, &mut snapshot, 2).await;
    snapshot.balancers.push(
        client
            .get_balancer_info(wire::GetBalancerInfoRequest { tag: "lb".into() })
            .await
            .unwrap()
            .into_inner(),
    );
    client
        .override_balancer_target(wire::OverrideBalancerTargetRequest {
            balancer_tag: "lb".into(),
            target: "blocked".into(),
        })
        .await
        .unwrap();
    client
        .add_rule(request(
            p::app::router::Config {
                rule: vec![rule(
                    "tcp",
                    2,
                    p::app::router::routing_rule::TargetTag::BalancingTag("lb".into()),
                )],
                ..Default::default()
            },
            true,
        ))
        .await
        .unwrap();
    snapshot.balancers.push(
        client
            .get_balancer_info(wire::GetBalancerInfoRequest { tag: "lb".into() })
            .await
            .unwrap()
            .into_inner(),
    );
    route(&mut client, &mut snapshot, 2, &["out"]).await;
    assert_eq!(snapshot.contexts.last().unwrap().outbound_tag, "blocked");
    routes(&mut client, &mut snapshot).await;
    let duplicate = client
        .add_rule(request(
            p::app::router::Config {
                rule: vec![
                    rule("never-published", 3, direct("direct")),
                    rule("tcp", 2, direct("direct")),
                ],
                ..Default::default()
            },
            true,
        ))
        .await
        .unwrap_err();
    assert_eq!(duplicate.code(), Code::Unknown);
    snapshot.errors.push(duplicate.code());
    routes(&mut client, &mut snapshot).await;
    assert_eq!(
        snapshot.rules[snapshot.rules.len() - 1],
        snapshot.rules[snapshot.rules.len() - 2]
    );
    client
        .remove_rule(wire::RemoveRuleRequest {
            rule_tag: "missing".into(),
        })
        .await
        .unwrap();
    let empty = client
        .remove_rule(wire::RemoveRuleRequest {
            rule_tag: String::new(),
        })
        .await
        .unwrap_err();
    snapshot.errors.push(empty.code());
    client
        .remove_rule(wire::RemoveRuleRequest {
            rule_tag: "udp".into(),
        })
        .await
        .unwrap();
    routes(&mut client, &mut snapshot).await;
    no_route(&mut client, &mut snapshot, 3).await;
    route(&mut client, &mut snapshot, 2, &["unknown-selector"]).await;
    assert_eq!(
        snapshot.contexts.last().unwrap(),
        &wire::RoutingContext::default()
    );
    let cidr = |ip| p::common::geodata::IpRule {
        value: Some(p::common::geodata::ip_rule::Value::Custom(
            p::common::geodata::CidrRule {
                cidr: Some(p::common::geodata::Cidr { ip, prefix: 24 }),
                ..Default::default()
            },
        )),
    };
    client
        .add_rule(request(
            p::app::router::Config {
                rule: vec![p::app::router::RoutingRule {
                    rule_tag: "ip-vectors".into(),
                    target_tag: Some(direct("direct")),
                    ip: vec![cidr(vec![192, 0, 2, 0])],
                    source_ip: vec![cidr(vec![198, 51, 100, 0])],
                    ..Default::default()
                }],
                ..Default::default()
            },
            false,
        ))
        .await
        .unwrap();
    snapshot.contexts.push(
        client
            .test_route(wire::TestRouteRequest {
                routing_context: Some(wire::RoutingContext {
                    target_i_ps: vec![vec![203, 0, 113, 1], vec![192, 0, 2, 1]],
                    source_i_ps: vec![vec![203, 0, 113, 1], vec![198, 51, 100, 1]],
                    target_port: 0,
                    ..context(2)
                }),
                ..Default::default()
            })
            .await
            .unwrap()
            .into_inner(),
    );
    assert_eq!(snapshot.contexts.last().unwrap().outbound_tag, "direct");
    client
        .add_rule(request(p::app::router::Config::default(), false))
        .await
        .unwrap();
    routes(&mut client, &mut snapshot).await;
    assert!(snapshot.rules.last().unwrap().is_empty());
    no_route(&mut client, &mut snapshot, 2).await;
    snapshot.errors.push(
        client
            .get_balancer_info(wire::GetBalancerInfoRequest { tag: "lb".into() })
            .await
            .unwrap_err()
            .code(),
    );
    let disabled = match client
        .subscribe_routing_stats(wire::SubscribeRoutingStatsRequest::default())
        .await
    {
        Err(error) => error,
        Ok(response) => response.into_inner().message().await.unwrap_err(),
    };
    assert!(
        disabled
            .message()
            .contains("Routing statistics not enabled")
    );
    snapshot.errors.push(disabled.code());
    snapshot.errors.push(
        client
            .test_route(wire::TestRouteRequest::default())
            .await
            .unwrap_err()
            .code(),
    );
    fixture.check_alive().unwrap();
    snapshot
}
#[test]
#[ignore = "requires XRAY_GO_BINARY; strict driver runs explicit RoutingService parity"]
fn routing_service_reload_selectors_and_balancer_lifecycle_match_go() {
    let go = PathBuf::from(
        env::var_os("XRAY_GO_BINARY").expect("XRAY_GO_BINARY required for RoutingService parity"),
    );
    assert!(go.is_file());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let reference = backend(&go, "go-routing").await;
        let native = backend(Path::new(env!("CARGO_BIN_EXE_xray")), "rust-routing").await;
        assert_eq!(
            native, reference,
            "RoutingService account-independent API contract mismatch"
        );
    });
    eprintln!(
        "ROUTING INTEROP PASSED: full config replacement/append, atomic rejection, field selectors and balancer lifetime"
    );
}
