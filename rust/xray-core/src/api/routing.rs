//! Native RoutingService (app/router/command): runtime routing-rule and
//! balancer management over gRPC.
//!
//! The source `RouterService` forwards every RPC to the router's managers.
//! The runtime backing is supplied through [`RoutingStore`]: rule
//! mutations recompile the routing configuration and swap the compiled
//! router through the runtime's swappable handle, so live connections pick
//! up the new rules on their next route. SubscribeRoutingStats requires the
//! dispatcher's statistics channel, which is not integrated in this runtime
//! build — the subscription fails explicitly instead of streaming nothing.

use std::sync::Arc;

use anyhow::Result;
use tokio_stream::Stream;
use tonic::{Request, Response, Status, service::Routes};

use xray_proto::xray::app::router::command::{
    AddRuleRequest, AddRuleResponse, BalancerMsg, GetBalancerInfoRequest, GetBalancerInfoResponse,
    ListRuleItem, ListRuleRequest, ListRuleResponse, OverrideBalancerTargetRequest,
    OverrideBalancerTargetResponse, RemoveRuleRequest, RemoveRuleResponse, RoutingContext,
    SubscribeRoutingStatsRequest, TestRouteRequest,
    routing_service_server::{RoutingService, RoutingServiceServer},
};

/// One entry of the routing configuration the store exposes: a compiled rule
/// with its `ruleTag` and the target (outbound or balancer) it selects.
#[derive(Clone, Debug)]
pub struct RoutingRuleEntry {
    pub rule_tag: String,
    pub outbound_tag: String,
    pub balancer_tag: String,
}

/// The runtime backing for RoutingService. Implementations own the routing
/// configuration and the swappable router handle; `reload_rules`/`remove_rule`
/// recompile and swap atomically (an invalid rule fails without touching the
/// live router).
#[tonic::async_trait]
pub trait RoutingStore: Send + Sync + 'static {
    /// The compiled rules in configuration order (Go's manager listing).
    async fn list_rules(&self) -> Vec<RoutingRuleEntry>;

    /// Atomically append or replace rules and balancers decoded from the
    /// source's app.router.Config. Reload leaves domain strategy unchanged.
    async fn reload_rules(
        &self,
        config: crate::router::RoutingConfig,
        should_append: bool,
    ) -> Result<(), String>;

    /// Remove all rules with a nonempty tag; missing tags succeed.
    async fn remove_rule(&self, rule_tag: &str) -> Result<(), String>;

    /// The balancer's override target and its selector tags (Go's
    /// `GetBalancerInfo`); unknown balancers fail.
    async fn balancer_info(&self, balancer_tag: &str) -> Result<BalancerSnapshot, String>;

    /// Pin the balancer to one outbound tag (Go's `OverrideBalancerTarget`).
    async fn override_balancer(&self, balancer_tag: &str, target: &str) -> Result<(), String>;

    /// Route one context through the current rules (Go's `TestRoute`).
    /// Returns the selected outbound tag.
    async fn test_route_result(
        &self,
        context: RoutingContext,
        include_target_ips: bool,
    ) -> Result<RoutingContext, String>;

    async fn test_route(&self, context: RoutingContext) -> Result<String, String> {
        self.test_route_result(context, false)
            .await
            .map(|result| result.outbound_tag)
    }
}

/// A balancer's observable state (Go's `BalancerMsg`).
#[derive(Clone, Debug, Default)]
pub struct BalancerSnapshot {
    /// The pinned override target, when set.
    pub override_target: Option<String>,
    /// The selector's current candidate tags.
    pub principle_targets: Option<Vec<String>>,
}

pub struct RoutingServiceBackend {
    store: Arc<dyn RoutingStore>,
}

impl RoutingServiceBackend {
    pub fn new(store: Arc<dyn RoutingStore>) -> Self {
        Self { store }
    }

    pub fn into_server(self) -> RoutingServiceServer<Self> {
        RoutingServiceServer::new(self)
    }
}

#[tonic::async_trait]
impl RoutingService for RoutingServiceBackend {
    type SubscribeRoutingStatsStream =
        Box<dyn Stream<Item = Result<RoutingContext, Status>> + Send + Unpin>;

    async fn subscribe_routing_stats(
        &self,
        _request: Request<SubscribeRoutingStatsRequest>,
    ) -> Result<Response<Self::SubscribeRoutingStatsStream>, Status> {
        Err(Status::unknown("Routing statistics not enabled."))
    }

    async fn test_route(
        &self,
        request: Request<TestRouteRequest>,
    ) -> Result<Response<RoutingContext>, Status> {
        let request = request.into_inner();
        let context = request
            .routing_context
            .ok_or_else(|| Status::unknown("Invalid routing request."))?;
        let include_target_ips = field_selected("ip_target", &request.field_selectors);
        let mut result = self
            .store
            .test_route_result(context, include_target_ips)
            .await
            .map_err(Status::unknown)?;
        result.outbound_group_tags.clear();
        result.source_port = u32::from(result.source_port as u16);
        result.target_port = u32::from(result.target_port as u16);
        result.local_port = u32::from(result.local_port as u16);
        Ok(Response::new(select_fields(
            result,
            &request.field_selectors,
        )))
    }

    async fn get_balancer_info(
        &self,
        request: Request<GetBalancerInfoRequest>,
    ) -> Result<Response<GetBalancerInfoResponse>, Status> {
        let tag = request.into_inner().tag;
        let snapshot = self
            .store
            .balancer_info(&tag)
            .await
            .map_err(Status::unknown)?;
        let mut balancer = BalancerMsg::default();
        if let Some(target) = snapshot.override_target {
            balancer.r#override = Some(OverrideInfo { target });
        }
        if let Some(tag) = snapshot.principle_targets {
            balancer.principle_target = Some(PrincipleTargetInfo { tag });
        }
        Ok(Response::new(GetBalancerInfoResponse {
            balancer: Some(balancer),
        }))
    }

    async fn override_balancer_target(
        &self,
        request: Request<OverrideBalancerTargetRequest>,
    ) -> Result<Response<OverrideBalancerTargetResponse>, Status> {
        let request = request.into_inner();
        self.store
            .override_balancer(&request.balancer_tag, &request.target)
            .await
            .map_err(Status::unknown)?;
        Ok(Response::new(OverrideBalancerTargetResponse {}))
    }

    async fn add_rule(
        &self,
        request: Request<AddRuleRequest>,
    ) -> Result<Response<AddRuleResponse>, Status> {
        let request = request.into_inner();
        let config = request
            .config
            .ok_or_else(|| Status::unknown("AddRule requires a rule config"))?;
        let type_url = config
            .r#type
            .trim_start_matches('/')
            .trim_start_matches("type.googleapis.com/");
        if type_url != "xray.app.router.Config" {
            return Err(Status::unknown("AddRule: config type error"));
        }
        let wire: xray_proto::xray::app::router::Config =
            prost::Message::decode(config.value.as_slice())
                .map_err(|error| Status::unknown(format!("invalid routing config: {error}")))?;
        let value = crate::config::protobuf::routing(wire)
            .map_err(|error| Status::unknown(format!("{error:#}")))?;
        let config = serde_json::from_value(value)
            .map_err(|error| Status::unknown(format!("invalid routing config: {error}")))?;
        self.store
            .reload_rules(config, request.should_append)
            .await
            .map_err(Status::unknown)?;
        Ok(Response::new(AddRuleResponse {}))
    }

    async fn remove_rule(
        &self,
        request: Request<RemoveRuleRequest>,
    ) -> Result<Response<RemoveRuleResponse>, Status> {
        let tag = request.into_inner().rule_tag;
        self.store
            .remove_rule(&tag)
            .await
            .map_err(Status::unknown)?;
        Ok(Response::new(RemoveRuleResponse {}))
    }

    async fn list_rule(
        &self,
        _request: Request<ListRuleRequest>,
    ) -> Result<Response<ListRuleResponse>, Status> {
        let entries = self.store.list_rules().await;
        let rules = entries
            .into_iter()
            .map(|entry| ListRuleItem {
                tag: entry.outbound_tag,
                rule_tag: entry.rule_tag,
            })
            .collect();
        Ok(Response::new(ListRuleResponse { rules }))
    }
}

use xray_proto::xray::app::router::command::{OverrideInfo, PrincipleTargetInfo};

fn field_selected(name: &str, selectors: &[String]) -> bool {
    selectors.is_empty() || selectors.iter().any(|selector| name.starts_with(selector))
}

/// Go uses case-sensitive prefix selectors over its field map. VlessRoute
/// has no initializer in that map, even when every other field is requested.
fn select_fields(mut context: RoutingContext, selectors: &[String]) -> RoutingContext {
    let selected = |name: &str| field_selected(name, selectors);
    if !selected("inbound") {
        context.inbound_tag.clear();
    }
    if !selected("network") {
        context.network = 0;
    }
    if !selected("ip_source") {
        context.source_i_ps.clear();
    }
    if !selected("ip_target") {
        context.target_i_ps.clear();
    }
    if !selected("ip_local") {
        context.local_i_ps.clear();
    }
    if !selected("port_source") {
        context.source_port = 0;
    }
    if !selected("port_target") {
        context.target_port = 0;
    }
    if !selected("port_local") {
        context.local_port = 0;
    }
    if !selected("domain") {
        context.target_domain.clear();
    }
    if !selected("protocol") {
        context.protocol.clear();
    }
    if !selected("user") {
        context.user.clear();
    }
    if !selected("attributes") {
        context.attributes.clear();
    }
    if !selected("outbound_group") {
        context.outbound_group_tags.clear();
    }
    if !selected("outbound") {
        context.outbound_tag.clear();
    }
    context.vless_route = 0;
    context
}

/// Start a router containing both source service-name aliases (the Xray
/// `RoutingService` name).
pub fn routing_routes(service: RoutingServiceBackend) -> Routes {
    let server = service.into_server();
    tonic::service::Routes::default().add_service(server)
}

/// Add the RoutingService to a router that already contains other services.
pub fn add_routing_routes(routes: Routes, service: RoutingServiceBackend) -> Routes {
    let server = service.into_server();
    routes.add_service(server)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MemoryStore {
        rules: std::sync::Mutex<Vec<RoutingRuleEntry>>,
    }

    #[tonic::async_trait]
    impl RoutingStore for MemoryStore {
        async fn list_rules(&self) -> Vec<RoutingRuleEntry> {
            self.rules.lock().unwrap().clone()
        }

        async fn reload_rules(
            &self,
            config: crate::router::RoutingConfig,
            should_append: bool,
        ) -> Result<(), String> {
            let entries = config.rules.into_iter().map(|rule| RoutingRuleEntry {
                rule_tag: rule.rule_tag,
                outbound_tag: rule.outbound_tag,
                balancer_tag: rule.balancer_tag,
            });
            let mut rules = self.rules.lock().unwrap();
            if !should_append {
                rules.clear();
            }
            rules.extend(entries);
            Ok(())
        }

        async fn remove_rule(&self, rule_tag: &str) -> Result<(), String> {
            let mut rules = self.rules.lock().unwrap();
            if rule_tag.is_empty() {
                return Err("empty tag name!".into());
            }
            rules.retain(|entry| entry.rule_tag != rule_tag);
            Ok(())
        }

        async fn balancer_info(&self, _tag: &str) -> Result<BalancerSnapshot, String> {
            Ok(BalancerSnapshot::default())
        }

        async fn override_balancer(
            &self,
            _balancer_tag: &str,
            _target: &str,
        ) -> Result<(), String> {
            Ok(())
        }

        async fn test_route_result(
            &self,
            mut context: RoutingContext,
            _include_target_ips: bool,
        ) -> Result<RoutingContext, String> {
            context.outbound_tag = "direct".into();
            Ok(context)
        }
    }

    fn rule_wire(tag: &str, outbound: &str) -> AddRuleRequest {
        let rule = xray_proto::xray::app::router::RoutingRule {
            rule_tag: tag.to_owned(),
            target_tag: Some(xray_proto::xray::app::router::routing_rule::TargetTag::Tag(
                outbound.to_owned(),
            )),
            ..Default::default()
        };
        AddRuleRequest {
            config: Some(xray_proto::xray::common::serial::TypedMessage {
                r#type: "xray.app.router.Config".to_owned(),
                value: prost::Message::encode_to_vec(&xray_proto::xray::app::router::Config {
                    rule: vec![rule],
                    ..Default::default()
                }),
            }),
            should_append: true,
        }
    }

    #[tokio::test]
    async fn add_list_and_remove_rules_round_trip() {
        let store = Arc::new(MemoryStore {
            rules: std::sync::Mutex::new(vec![RoutingRuleEntry {
                rule_tag: "seed".to_owned(),
                outbound_tag: "direct".to_owned(),
                balancer_tag: String::new(),
            }]),
        });
        let service = RoutingServiceBackend::new(store.clone());
        service
            .add_rule(Request::new(rule_wire("added", "proxy")))
            .await
            .unwrap();
        let response = service
            .list_rule(Request::new(ListRuleRequest {}))
            .await
            .unwrap();
        let rules = response.into_inner().rules;
        assert_eq!(rules.len(), 2);
        assert_eq!(rules[1].rule_tag, "added");
        assert_eq!(rules[1].tag, "proxy");
        service
            .remove_rule(Request::new(RemoveRuleRequest {
                rule_tag: "added".to_owned(),
            }))
            .await
            .unwrap();
        let response = service
            .list_rule(Request::new(ListRuleRequest {}))
            .await
            .unwrap();
        assert_eq!(response.into_inner().rules.len(), 1);
        // Missing nonempty tags are idempotent, as in Go.
        service
            .remove_rule(Request::new(RemoveRuleRequest {
                rule_tag: "missing".to_owned(),
            }))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn wrong_typed_messages_and_missing_configs_fail() {
        let service = RoutingServiceBackend::new(Arc::new(MemoryStore {
            rules: std::sync::Mutex::new(Vec::new()),
        }));
        let error = service
            .add_rule(Request::new(AddRuleRequest {
                config: Some(xray_proto::xray::common::serial::TypedMessage {
                    r#type: "type.googleapis.com/xray.app.stats.command.GetStats".to_owned(),
                    value: Vec::new(),
                }),
                should_append: true,
            }))
            .await
            .unwrap_err();
        assert!(error.message().contains("config type error"));
        let error = service
            .add_rule(Request::new(AddRuleRequest {
                config: None,
                should_append: true,
            }))
            .await
            .unwrap_err();
        assert!(error.message().contains("requires"));
    }
}
