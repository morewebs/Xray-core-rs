//! Runtime backing for the HandlerService management API.
//!
//! AddInbound decodes the wire config through the startup protobuf
//! conversion (which fails closed on everything it cannot represent),
//! compiles it with the ordinary config validation, and binds a listener
//! through the runtime's own accept loop on a child of the server token;
//! RemoveInbound cancels exactly that tag's listeners (startup and
//! runtime-added alike). Listings and user queries are served from the raw
//! inbound settings (the compiled accounts keep only key material hashes,
//! which cannot be listed back).
//!
//! Live VLESS/Trojan validators serve authentication and user edits from the
//! same indexes. Other protocol mutations and outbound changes are handled
//! separately from this listener registry.

use std::sync::{Arc, Mutex};

use tokio_util::sync::CancellationToken;
use xray_proto::xray::{
    common::{protocol::User, serial::TypedMessage},
    core::{InboundHandlerConfig, OutboundHandlerConfig},
};

use super::Dispatcher;
use crate::api::handler::{HandlerStore, HandlerStoreError, InboundOperation};
use crate::api::routing::{BalancerSnapshot, RoutingRuleEntry, RoutingStore};
use crate::config::{Inbound, InboundConfig, OutboundConfig};
use crate::router::RouterHandle;
use crate::transport::InboundTransport;

/// One startup inbound as the registry sees it: the raw JSON config (the
/// source of the account sets), the compiled protocol inbound and transport.
struct SeededInbound {
    raw: InboundConfig,
    inbound: Inbound,
    #[allow(dead_code)] // pairs with the future dynamic-listener path
    transport: InboundTransport,
}

#[derive(Default)]
struct RegistryState {
    inbounds: Vec<SeededInbound>,
    outbounds: Vec<OutboundConfig>,
    /// One cancellation token per inbound tag: RemoveInbound cancels exactly
    /// this inbound's listeners (startup and runtime-added alike).
    inbound_tokens: std::collections::HashMap<String, CancellationToken>,
}

pub(super) struct RuntimeRegistry {
    state: Arc<Mutex<RegistryState>>,
    routing: Arc<RuntimeRoutingStore>,
    /// The runtime dispatcher spawned listeners dispatch through.
    dispatcher: Arc<Dispatcher>,
    /// The server token; runtime-added inbounds get children of it.
    cancel: CancellationToken,
}

/// The runtime backing for RoutingService: the original routing config plus
/// the compiled outbound-tag registry and the swappable router handle. Rule
/// mutations recompile the whole routing config (validating against the
/// outbound tags exactly like startup) and swap the handle atomically.
pub(super) struct RuntimeRoutingStore {
    config: Mutex<crate::router::RoutingConfig>,
    update_gate: tokio::sync::Mutex<()>,
    outbounds: Vec<String>,
    router: std::sync::OnceLock<Arc<RouterHandle>>,
    dns: Option<Arc<crate::dns::app::DnsApp>>,
    geodata: std::sync::OnceLock<Arc<crate::geodata::GeoDataRegistry>>,
}

impl RuntimeRoutingStore {
    fn new(
        routing: crate::router::RoutingConfig,
        outbounds: Vec<String>,
        dns: Option<Arc<crate::dns::app::DnsApp>>,
    ) -> Self {
        Self {
            config: Mutex::new(routing),
            update_gate: Default::default(),
            outbounds,
            router: Default::default(),
            dns,
            geodata: Default::default(),
        }
    }

    /// The runtime installs the swappable handle after construction.
    fn attach(&self, handle: Arc<RouterHandle>) {
        let _ = self.router.set(handle);
    }

    async fn update_config(
        &self,
        retain_balancers: bool,
        update: impl FnOnce(&mut crate::router::RoutingConfig) -> Result<(), String>,
    ) -> Result<(), String> {
        let _gate = self.update_gate.lock().await;
        let handle = self
            .router
            .get()
            .ok_or_else(|| "the routing store is not attached to the runtime".to_owned())?;
        // Serialize validation with publication, so failed or concurrent edits
        // cannot leave a poisoned config or overwrite a newer routing table.
        let (previous, published) = {
            let mut current = self.config.lock().unwrap_or_else(|p| p.into_inner());
            let mut candidate = current.clone();
            update(&mut candidate)?;
            let outbounds = self
                .outbounds
                .iter()
                .map(|tag| crate::config::OutboundConfig {
                    tag: tag.clone(),
                    protocol: "registry".into(),
                    settings: serde_json::json!({}),
                    stream_settings: Default::default(),
                    mux: None,
                    wire_loopback_sniffing: None,
                    wire_shadowsocks_user: None,
                    wire_sender_settings_absent: false,
                })
                .collect::<Vec<_>>();
            let mut router = if let Some(registry) = self.geodata.get() {
                crate::router::Router::compile_with_registry(&candidate, &outbounds, registry)
            } else {
                crate::router::Router::compile(&candidate, &outbounds)
            }
            .map_err(|error| format!("{error:#}"))?;
            let previous = handle.get();
            if retain_balancers {
                router.retain_balancers_from(&previous);
                router.retain_webhooks_from(&previous);
            }
            *current = candidate;
            let published = Arc::new(router);
            handle.swap(published.clone());
            (previous, published)
        };
        previous.close_retired_webhooks(Some(&published)).await;
        Ok(())
    }
}

#[tonic::async_trait]
impl RoutingStore for RuntimeRoutingStore {
    async fn list_rules(&self) -> Vec<RoutingRuleEntry> {
        self.config
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .rules
            .iter()
            .map(|rule| RoutingRuleEntry {
                rule_tag: rule.rule_tag.clone(),
                outbound_tag: rule.outbound_tag.clone(),
                balancer_tag: rule.balancer_tag.clone(),
            })
            .collect()
    }

    async fn reload_rules(
        &self,
        incoming: crate::router::RoutingConfig,
        should_append: bool,
    ) -> Result<(), String> {
        self.update_config(should_append, move |config| {
            if !should_append {
                config.rules.clear();
                config.balancers.clear();
            }
            for balancer in incoming.balancers {
                if config
                    .balancers
                    .iter()
                    .any(|existing| existing.tag == balancer.tag)
                {
                    return Err("duplicate balancer tag".into());
                }
                config.balancers.push(balancer);
            }
            for rule in incoming.rules {
                if !rule.rule_tag.is_empty()
                    && config
                        .rules
                        .iter()
                        .any(|existing| existing.rule_tag == rule.rule_tag)
                {
                    return Err(format!("duplicate ruleTag {}", rule.rule_tag));
                }
                config.rules.push(rule);
            }
            Ok(())
        })
        .await
    }

    async fn remove_rule(&self, rule_tag: &str) -> Result<(), String> {
        self.update_config(true, |config| {
            if rule_tag.is_empty() {
                return Err("empty tag name!".into());
            }
            config.rules.retain(|rule| rule.rule_tag != rule_tag);
            Ok(())
        })
        .await
    }

    async fn balancer_info(&self, balancer_tag: &str) -> Result<BalancerSnapshot, String> {
        let router = self
            .router
            .get()
            .ok_or("the routing store is not attached to the runtime")?
            .get();
        let balancer = router
            .balancer(balancer_tag)
            .ok_or_else(|| format!("balancer {balancer_tag} not found"))?;
        Ok(BalancerSnapshot {
            override_target: Some(balancer.override_target()),
            principle_targets: router.principle_targets(balancer_tag).ok(),
        })
    }

    async fn override_balancer(&self, balancer_tag: &str, target: &str) -> Result<(), String> {
        let handle = self
            .router
            .get()
            .cloned()
            .ok_or_else(|| "the routing store is not attached to the runtime".to_owned())?;
        // The compiled router owns the live balancer state; the override
        // pins its pick (Go's Balancer override, empty target clears).
        let router = handle.get();
        let balancer = router
            .balancer(balancer_tag)
            .ok_or_else(|| format!("balancer {balancer_tag} not found"))?;
        balancer.set_override(target);
        Ok(())
    }

    async fn test_route_result(
        &self,
        context: xray_proto::xray::app::router::command::RoutingContext,
        include_target_ips: bool,
    ) -> Result<xray_proto::xray::app::router::command::RoutingContext, String> {
        let router = self
            .router
            .get()
            .ok_or("the routing store is not attached to the runtime")?
            .get();
        router
            .test_route_context(context, include_target_ips, |host| async move {
                if let Some(app) = &self.dns {
                    app.lookup_real_ip(&host, crate::dns::QueryOptions::BOTH)
                        .await
                        .map(|answer| answer.ips)
                        .map_err(std::io::Error::other)
                } else {
                    Ok(tokio::net::lookup_host((host.as_str(), 0))
                        .await?
                        .map(|address| address.ip())
                        .collect())
                }
            })
            .await
            .map_err(|error| format!("{error:#}"))
    }
}

impl RuntimeRegistry {
    pub(super) fn new(
        dispatcher: Arc<Dispatcher>,
        cancel: CancellationToken,
        routing: crate::router::RoutingConfig,
        outbound_tags: Vec<String>,
    ) -> Arc<Self> {
        // The dispatcher and server token feed the dynamic-listener path:
        // AddInbound binds and spawns through the runtime's own accept loop.
        Arc::new(Self {
            state: Arc::default(),
            routing: Arc::new(RuntimeRoutingStore::new(
                routing,
                outbound_tags,
                dispatcher.dns.clone(),
            )),
            dispatcher,
            cancel,
        })
    }

    /// The RoutingService backing; the router handle attaches after the
    /// dispatcher is constructed.
    pub(super) fn routing_store(&self) -> Arc<RuntimeRoutingStore> {
        self.routing.clone()
    }

    pub(super) fn attach_router(&self, handle: Arc<RouterHandle>) {
        let _ = self.routing.geodata.set(self.dispatcher.geodata.clone());
        self.routing.attach(handle);
    }

    /// Record one startup inbound for listings and user queries.
    pub(super) fn seed_inbound(
        &self,
        raw: InboundConfig,
        inbound: Inbound,
        transport: InboundTransport,
    ) -> Result<(), HandlerStoreError> {
        let users = super::user_management::UserManager::from_inbound(&raw, &inbound)?;
        if !raw.tag.is_empty()
            && let Some(users) = users
        {
            self.dispatcher
                .users
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(raw.tag.clone(), Arc::new(users));
        }
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .inbounds
            .push(SeededInbound {
                raw,
                inbound,
                transport,
            });
        Ok(())
    }

    /// Record the startup outbound list for listings.
    pub(super) fn seed_outbounds(&self, outbounds: Vec<OutboundConfig>) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .outbounds = outbounds;
    }

    /// Record one startup inbound's cancellation token so RemoveInbound can
    /// close exactly that inbound's listeners.
    pub(super) fn attach_inbound_cancel(&self, tag: String, token: CancellationToken) {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .inbound_tokens
            .insert(tag, token);
    }

    /// The store backing HandlerService; it shares the registry's snapshot.
    pub(super) fn store(&self) -> Arc<dyn HandlerStore> {
        Arc::new(StoreHandle {
            state: self.state.clone(),
            dispatcher: self.dispatcher.clone(),
            cancel: self.cancel.clone(),
        })
    }
}

struct StoreHandle {
    state: Arc<Mutex<RegistryState>>,
    /// The runtime dispatcher the spawned listeners dispatch through.
    dispatcher: Arc<Dispatcher>,
    /// The server token; every runtime-added inbound gets a child of it.
    cancel: CancellationToken,
}

/// Encode one proto message as a TypedMessage, like Go's `serial.ToTypedMessage`.
fn typed<M: prost::Message + prost::Name>(message: &M) -> TypedMessage {
    TypedMessage::pack(message)
}

/// The user records one inbound's raw settings carry, in Go's manager order.
fn inbound_users(raw: &InboundConfig, inbound: &Inbound) -> Vec<User> {
    // Level zero everywhere: the config layer rejects non-zero user levels.
    let settings = &raw.settings;
    let user_list = settings
        .get("clients")
        .or_else(|| settings.get("users"))
        .and_then(|value| value.as_array())
        .cloned()
        .unwrap_or_default();
    let mut users = Vec::new();
    match inbound {
        Inbound::Vless { .. } => {
            for entry in &user_list {
                if let (Some(email), Some(id)) = (
                    entry.get("email").and_then(|value| value.as_str()),
                    entry.get("id").and_then(|value| value.as_str()),
                ) {
                    let account = xray_proto::xray::proxy::vless::Account {
                        id: id.to_owned(),
                        flow: entry
                            .get("flow")
                            .and_then(|value| value.as_str())
                            .unwrap_or_default()
                            .to_owned(),
                        ..Default::default()
                    };
                    users.push(User {
                        level: 0,
                        email: email.to_owned(),
                        account: Some(typed(&account)),
                    });
                }
            }
        }
        Inbound::Trojan { .. } => {
            for entry in &user_list {
                if let (Some(email), Some(password)) = (
                    entry.get("email").and_then(|value| value.as_str()),
                    entry.get("password").and_then(|value| value.as_str()),
                ) {
                    let account = xray_proto::xray::proxy::trojan::Account {
                        password: password.to_owned(),
                    };
                    users.push(User {
                        level: 0,
                        email: email.to_owned(),
                        account: Some(typed(&account)),
                    });
                }
            }
        }
        Inbound::Shadowsocks { .. }
        | Inbound::Shadowsocks2022 { .. }
        | Inbound::Shadowsocks2022Multi { .. } => {
            // The single-account settings carry the email at the top level or
            // inside the one user entry; Go's shadowsocks manager lists that
            // account. The password itself stays out of the listing (Go's
            // shadowsocks Account proto is cipher-specific).
            if let Some(email) = settings
                .get("email")
                .and_then(|value| value.as_str())
                .or_else(|| {
                    user_list
                        .first()
                        .and_then(|entry| entry.get("email"))
                        .and_then(|value| value.as_str())
                })
            {
                users.push(User {
                    level: 0,
                    email: email.to_owned(),
                    account: None,
                });
            }
        }
        _ => {
            // Non-user-managed inbounds have no user records.
        }
    }
    users
}

#[tonic::async_trait]
impl HandlerStore for StoreHandle {
    /// `core.AddInboundHandler` over the runtime's own listener machinery:
    /// decode the wire config through the startup protobuf conversion (which
    /// fails closed on everything it cannot represent), compile it with the
    /// ordinary config validation, bind, spawn the accept loop on a child of
    /// the server token, and register the seed. A bind failure cancels the
    /// inbound's child token and registers nothing.
    async fn add_inbound(&self, config: InboundHandlerConfig) -> Result<(), HandlerStoreError> {
        let error = |error: anyhow::Error| HandlerStoreError::Message(format!("{error:#}"));
        let raw = crate::config::protobuf::inbound_handler_config(config).map_err(error)?;
        if !raw.tag.is_empty() {
            let state = self
                .state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if state
                .inbounds
                .iter()
                .any(|existing| existing.raw.tag == raw.tag)
            {
                return Err(HandlerStoreError::ExistingTag(raw.tag));
            }
        }
        let sniff = super::sniffing::SniffingRequest::compile_with_registry(
            raw.sniffing.as_ref(),
            &self.dispatcher.geodata,
        )
        .map_err(error)?
        .map(Arc::new);
        let (inbound, transport) = crate::config::compile_inbound(&raw).map_err(error)?;
        let cancel = self.cancel.child_token();
        // If any subsequent bind or registration fails, stop every listener
        // already spawned for this multi-port/multi-network inbound.
        let rollback = cancel.clone().drop_guard();
        let users = super::user_management::UserManager::from_inbound(&raw, &inbound)?;
        let tag: Arc<str> = Arc::from(raw.tag.as_str());
        // A path listen binds the source-advertised Unix stream worker;
        // compile_inbound guards families without Network_UNIX.
        if let Some(path) = raw.listen.path() {
            let address =
                crate::transport::unix_listener::UnixListenAddress::parse(path).map_err(error)?;
            let listener = crate::transport::unix_listener::UnixListener::bind(&address)
                .await
                .map_err(error)?;
            tokio::spawn(super::accept_loop(
                crate::transport::InboundListener::Unix(listener),
                inbound.clone(),
                raw.tag.clone(),
                transport.clone(),
                sniff.clone(),
                self.dispatcher.clone(),
                cancel.clone(),
            ));
        }
        // TUN owns a device, not a socket: one serve task, no port loop.
        if let crate::config::Inbound::Tun { entry } = &inbound {
            let serve = super::tun_inbound::serve(
                (**entry).clone(),
                self.dispatcher.clone(),
                tag.clone(),
                sniff.clone(),
                cancel.clone(),
            );
            tokio::spawn(async move {
                if let Err(ended) = serve.await {
                    tracing::warn!(%ended, "tun listener ended");
                }
            });
        }
        // WireGuard owns one UDP endpoint per port.
        if let crate::config::Inbound::Wireguard { entry } = &inbound {
            for port in raw.port.ports() {
                let bound = entry.clone().listen_on(std::net::SocketAddr::new(
                    raw.listen.ip().map_err(error)?,
                    *port,
                ));
                let serve = super::wireguard_inbound::serve(
                    bound,
                    self.dispatcher.clone(),
                    tag.clone(),
                    sniff.clone(),
                    cancel.clone(),
                );
                tokio::spawn(async move {
                    if let Err(ended) = serve.await {
                        tracing::warn!(%ended, "wireguard listener ended");
                    }
                });
            }
        }
        let binds_tcp = raw.listen.path().is_none()
            && inbound.tcp_enabled()
            && !matches!(&inbound, Inbound::Tun { .. } | Inbound::Wireguard { .. });
        for port in raw.port.ports().iter().filter(|_| binds_tcp) {
            let address = std::net::SocketAddr::new(raw.listen.ip().map_err(error)?, *port);
            if let crate::config::Inbound::Hysteria { users, validator } = &inbound {
                let listener =
                    super::hysteria_seam::bind_inbound(&raw, users, validator.clone(), *port)
                        .map_err(error)?;
                let serve = super::hysteria_seam::serve(
                    listener,
                    inbound.clone(),
                    tag.clone(),
                    sniff.clone(),
                    self.dispatcher.clone(),
                    cancel.clone(),
                );
                tokio::spawn(async move {
                    if let Err(ended) = serve.await {
                        tracing::warn!(%ended, "hysteria listener ended");
                    }
                });
                continue;
            }
            let listener = transport.bind(address).await.map_err(|e| error(e.into()))?;
            tokio::spawn(super::accept_loop(
                listener,
                inbound.clone(),
                raw.tag.clone(),
                transport.clone(),
                sniff.clone(),
                self.dispatcher.clone(),
                cancel.clone(),
            ));
        }
        // The UDP sidecars the seeds loop binds beside their TCP listener.
        match &inbound {
            crate::config::Inbound::Shadowsocks {
                validator,
                udp: true,
                ..
            } => {
                for port in raw.port.ports() {
                    let bound = super::plain_udp::LegacyShadowsocksUdp::bind(
                        std::net::SocketAddr::new(raw.listen.ip().map_err(error)?, *port),
                        validator.clone(),
                    )
                    .map_err(error)?;
                    let dispatcher = self.dispatcher.clone();
                    let tag = tag.clone();
                    let stop = cancel.clone();
                    tokio::spawn(async move {
                        let _ = bound.run(dispatcher, tag, stop).await;
                    });
                }
            }
            crate::config::Inbound::Dokodemo {
                destination,
                udp: true,
                level,
            } => {
                for port in raw.port.ports() {
                    let dispatcher = self.dispatcher.clone();
                    let tag = tag.clone();
                    let destination = destination.clone();
                    let level = *level;
                    let stop = cancel.clone();
                    let address = std::net::SocketAddr::new(raw.listen.ip().map_err(error)?, *port);
                    tokio::spawn(async move {
                        let _ = super::plain_udp::serve_dokodemo_udp(
                            address,
                            destination,
                            level,
                            dispatcher,
                            tag,
                            stop,
                        )
                        .await;
                    });
                }
            }
            crate::config::Inbound::Shadowsocks2022 { udp: true, .. }
            | crate::config::Inbound::Shadowsocks2022Multi { udp: true, .. }
            | crate::config::Inbound::Shadowsocks2022Relay { udp: true, .. } => {
                // Relay receives the same socket-owned forwarding lifecycle.
                for port in raw.port.ports() {
                    let udp_masks = transport
                        .finalmask
                        .as_deref()
                        .filter(|chain| chain.has_udp())
                        .map_or(&[][..], |chain| chain.udp_masks());
                    let bound = super::ss2022_udp_runtime::Ss2022UdpListener::bind_inbound(
                        std::net::SocketAddr::new(raw.listen.ip().map_err(error)?, *port),
                        &inbound,
                        udp_masks,
                    )
                    .map_err(error)?;
                    let dispatcher = self.dispatcher.clone();
                    let stop = cancel.clone();
                    let tag = tag.clone();
                    tokio::spawn(async move {
                        let _ = bound.run(dispatcher, tag, stop).await;
                    });
                }
            }
            _ => (),
        }
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // Re-check under the lock: a concurrent add of the same tag loses.
        if !raw.tag.is_empty()
            && state
                .inbounds
                .iter()
                .any(|existing| existing.raw.tag == raw.tag)
        {
            drop(state);
            cancel.cancel();
            return Err(HandlerStoreError::ExistingTag(raw.tag));
        }
        if !raw.tag.is_empty()
            && let Some(users) = users
        {
            self.dispatcher
                .users
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .insert(raw.tag.clone(), Arc::new(users));
        }
        self.dispatcher.udp_sniffing.register(&raw.tag, sniff);
        state.inbounds.push(SeededInbound {
            raw,
            inbound,
            transport,
        });
        if !tag.is_empty() {
            state.inbound_tokens.insert(tag.to_string(), cancel);
        }
        let _ = rollback.disarm();
        Ok(())
    }

    /// `inbound.Manager.RemoveHandler`: cancel the tag's listeners and drop
    /// the seed; an empty or unknown tag is `common.ErrNoClue`.
    async fn remove_inbound(&self, tag: &str) -> Result<(), HandlerStoreError> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // The store contract: an unknown or empty tag fails with NoClue.
        if tag.is_empty() || !state.inbounds.iter().any(|seeded| seeded.raw.tag == tag) {
            return Err(HandlerStoreError::NoClue);
        }
        if let Some(token) = state.inbound_tokens.remove(tag) {
            token.cancel();
        }
        state.inbounds.retain(|seeded| seeded.raw.tag != tag);
        self.dispatcher
            .users
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .remove(tag);
        self.dispatcher.udp_sniffing.remove(tag);
        Ok(())
    }

    async fn alter_inbound(
        &self,
        tag: &str,
        operation: InboundOperation,
    ) -> Result<(), HandlerStoreError> {
        // The store contract: an unknown tag fails with HandlerNotFound.
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if tag.is_empty() || !state.inbounds.iter().any(|seeded| seeded.raw.tag == tag) {
            return Err(HandlerStoreError::HandlerNotFound(tag.to_owned()));
        }
        let users = self
            .dispatcher
            .users
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(tag)
            .cloned()
            .ok_or(HandlerStoreError::NotAUserManager)?;
        match operation {
            InboundOperation::AddUser(operation) => users.add(
                operation
                    .user
                    .ok_or_else(|| HandlerStoreError::ParseUser("Account is missing".into()))?,
            ),
            InboundOperation::RemoveUser(operation) => users.remove(&operation.email),
        }
    }

    async fn list_inbound_tags(&self) -> Result<Vec<InboundHandlerConfig>, HandlerStoreError> {
        let state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        Ok(state
            .inbounds
            .iter()
            .map(|seeded| InboundHandlerConfig {
                tag: seeded.raw.tag.clone(),
                ..Default::default()
            })
            .collect())
    }

    async fn list_inbounds(&self) -> Result<Vec<InboundHandlerConfig>, HandlerStoreError> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state
            .inbounds
            .iter()
            .map(|seeded| {
                crate::config::protobuf_encode::inbound_handler(&seeded.raw).map_err(|error| {
                    HandlerStoreError::Message(format!(
                        "listing inbound {} > {error:#}",
                        seeded.raw.tag
                    ))
                })
            })
            .collect()
    }

    async fn get_inbound_users(
        &self,
        tag: &str,
        email: &str,
    ) -> Result<Vec<User>, HandlerStoreError> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(seeded) = state
            .inbounds
            .iter()
            .find(|seeded| !tag.is_empty() && seeded.raw.tag == tag)
        else {
            return Err(HandlerStoreError::HandlerNotFound(tag.to_owned()));
        };
        if let Some(users) = self
            .dispatcher
            .users
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(tag)
            .cloned()
        {
            return Ok(users.users(email));
        }
        if !matches!(
            seeded.inbound,
            Inbound::Vmess(_) | Inbound::Shadowsocks { .. } | Inbound::Hysteria { .. }
        ) {
            return Err(HandlerStoreError::NotAUserManager);
        }
        Ok(inbound_users(&seeded.raw, &seeded.inbound)
            .into_iter()
            .filter(|user| email.is_empty() || user.email.eq_ignore_ascii_case(email))
            .collect())
    }

    async fn get_inbound_users_count(&self, tag: &str) -> Result<i64, HandlerStoreError> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let Some(seeded) = state
            .inbounds
            .iter()
            .find(|seeded| !tag.is_empty() && seeded.raw.tag == tag)
        else {
            return Err(HandlerStoreError::HandlerNotFound(tag.to_owned()));
        };
        if let Some(users) = self
            .dispatcher
            .users
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(tag)
            .cloned()
        {
            return Ok(users.users("").len() as i64);
        }
        if !matches!(
            seeded.inbound,
            Inbound::Vmess(_) | Inbound::Shadowsocks { .. } | Inbound::Hysteria { .. }
        ) {
            return Err(HandlerStoreError::NotAUserManager);
        }
        Ok(inbound_users(&seeded.raw, &seeded.inbound).len() as i64)
    }

    async fn add_outbound(&self, config: OutboundHandlerConfig) -> Result<(), HandlerStoreError> {
        let raw = crate::config::protobuf::outbound_handler_config(config)
            .map_err(|error| HandlerStoreError::Message(format!("{error:#}")))?;
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        self.dispatcher
            .add_outbound(&raw)
            .map_err(HandlerStoreError::Message)?;
        state.outbounds.push(raw);
        Ok(())
    }

    async fn remove_outbound(&self, tag: &str) -> Result<(), HandlerStoreError> {
        if tag.is_empty() {
            return Err(HandlerStoreError::Message(
                "common: not enough information for making a decision".into(),
            ));
        }
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        for index in self.dispatcher.outbounds.remove(tag) {
            self.dispatcher.udp_routes.retire(index);
        }
        state.outbounds.retain(|raw| raw.tag != tag);
        Ok(())
    }

    async fn list_outbounds(&self) -> Result<Vec<OutboundHandlerConfig>, HandlerStoreError> {
        let state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        state
            .outbounds
            .iter()
            .map(|raw| {
                crate::config::protobuf_encode::outbound_handler(raw).map_err(|error| {
                    HandlerStoreError::Message(format!("listing outbound {} > {error:#}", raw.tag))
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod routing_tests {
    use super::*;

    #[tokio::test]
    async fn test_route_preserves_protobuf_network_values() {
        let config = crate::Config::from_json(r#"{
            "outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"tcp","protocol":"blackhole"},{"tag":"udp","protocol":"blackhole"}],
            "routing":{"rules":[
                {"network":"tcp","outboundTag":"tcp"},
                {"network":"udp","outboundTag":"udp"}
            ]}
        }"#).unwrap();
        let router = crate::router::Router::compile(&config.routing, &config.outbounds).unwrap();
        let store = RuntimeRoutingStore::new(
            config.routing,
            vec!["direct".into(), "tcp".into(), "udp".into()],
            None,
        );
        store.attach(Arc::new(RouterHandle::new(Arc::new(router))));
        for (network, expected) in [(2, Some("tcp")), (3, Some("udp")), (0, None), (4, None)] {
            let context = xray_proto::xray::app::router::command::RoutingContext {
                target_i_ps: vec![vec![192, 0, 2, 1]],
                target_port: 80,
                network,
                ..Default::default()
            };
            assert_eq!(store.test_route(context).await.ok().as_deref(), expected);
        }
    }

    #[tokio::test]
    async fn test_route_uses_configured_dns_and_supplied_protocol() {
        let config = crate::config::Config::from_json(r#"{
            "outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"blocked","protocol":"blackhole"}],
            "routing":{"domainStrategy":"IPOnDemand","rules":[{
                "protocol":["tls"],"domain":["full:routing.test"],"ip":["192.0.2.0/24"],
                "outboundTag":"blocked"
            }]}
        }"#).unwrap();
        let dns = Arc::new(
            crate::dns::app::DnsApp::from_value(&serde_json::json!({
                "hosts":{"routing.test":"192.0.2.4"}, "servers":["192.0.2.53"]
            }))
            .unwrap(),
        );
        let router = crate::router::Router::compile(&config.routing, &config.outbounds).unwrap();
        let store = RuntimeRoutingStore::new(
            config.routing,
            vec!["direct".into(), "blocked".into()],
            Some(dns),
        );
        store.attach(Arc::new(RouterHandle::new(Arc::new(router))));
        let context = xray_proto::xray::app::router::command::RoutingContext {
            target_domain: "routing.test".into(),
            target_port: 443,
            protocol: "tls".into(),
            network: 2,
            ..Default::default()
        };
        assert_eq!(store.test_route(context.clone()).await.unwrap(), "blocked");
        assert_eq!(
            store
                .test_route(xray_proto::xray::app::router::command::RoutingContext {
                    protocol: "http1".into(),
                    ..context
                })
                .await
                .err()
                .unwrap(),
            "not enough information for making a decision"
        );
    }
}

#[cfg(test)]
mod routing_attribute_tests {
    use super::*;
    #[tokio::test]
    async fn failed_rule_validation_preserves_config_and_live_router() {
        let config = crate::Config::from_json(r#"{"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"matched","protocol":"blackhole"}]}"#).unwrap();
        let router = crate::router::Router::compile(&config.routing, &config.outbounds).unwrap();
        let store = RuntimeRoutingStore::new(
            config.routing,
            vec!["direct".into(), "matched".into()],
            None,
        );
        store.attach(Arc::new(RouterHandle::new(Arc::new(router))));
        let invalid = crate::router::RuleConfig {
            rule_tag: "retry".into(),
            outbound_tag: "matched".into(),
            attrs: std::collections::HashMap::from([("host".into(), "[".into())]),
            ..Default::default()
        };
        assert!(
            store
                .reload_rules(
                    crate::router::RoutingConfig {
                        rules: vec![invalid],
                        ..Default::default()
                    },
                    true
                )
                .await
                .is_err()
        );
        assert!(store.list_rules().await.is_empty());
        let context = xray_proto::xray::app::router::command::RoutingContext {
            target_i_ps: vec![vec![192, 0, 2, 1]],
            target_port: 80,
            network: 2,
            ..Default::default()
        };
        assert!(store.test_route(context.clone()).await.is_err());
        // The failed tag is available for a valid retry and can be removed.
        store
            .reload_rules(
                crate::router::RoutingConfig {
                    rules: vec![crate::router::RuleConfig {
                        rule_tag: "retry".into(),
                        outbound_tag: "matched".into(),
                        ip: vec!["192.0.2.0/24".into()],
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                true,
            )
            .await
            .unwrap();
        assert_eq!(store.test_route(context.clone()).await.unwrap(), "matched");
        store.remove_rule("retry").await.unwrap();
        assert!(store.list_rules().await.is_empty());
        assert!(store.test_route(context).await.is_err());
    }

    #[tokio::test]
    async fn add_rule_and_test_route_keep_attribute_conditions() {
        let config=crate::Config::from_json(r#"{"outbounds":[{"tag":"direct","protocol":"freedom"},{"tag":"matched","protocol":"blackhole"}]}"#).unwrap();
        let router = crate::router::Router::compile(&config.routing, &config.outbounds).unwrap();
        let store = RuntimeRoutingStore::new(
            config.routing,
            vec!["direct".into(), "matched".into()],
            None,
        );
        store.attach(Arc::new(RouterHandle::new(Arc::new(router))));
        store
            .reload_rules(
                crate::router::RoutingConfig {
                    rules: vec![crate::router::RuleConfig {
                        rule_tag: "headers".into(),
                        outbound_tag: "matched".into(),
                        attrs: std::collections::HashMap::from([
                            ("User-Agent".into(), "^Client/".into()),
                            (":method".into(), "^GET$".into()),
                        ]),
                        ..Default::default()
                    }],
                    ..Default::default()
                },
                true,
            )
            .await
            .unwrap();
        let context = xray_proto::xray::app::router::command::RoutingContext {
            target_i_ps: vec![vec![192, 0, 2, 1]],
            target_port: 80,
            network: 2,
            attributes: std::collections::HashMap::from([
                ("USER-AGENT".into(), "Client/1".into()),
                (":Method".into(), "GET".into()),
            ]),
            ..Default::default()
        };
        assert_eq!(store.test_route(context.clone()).await.unwrap(), "matched");
        assert_eq!(
            store
                .test_route(xray_proto::xray::app::router::command::RoutingContext {
                    attributes: Default::default(),
                    ..context.clone()
                })
                .await
                .err()
                .unwrap(),
            "not enough information for making a decision"
        );
        assert_eq!(
            store
                .test_route(xray_proto::xray::app::router::command::RoutingContext {
                    attributes: std::collections::HashMap::from([
                        ("user-agent".into(), "client/1".into()),
                        (":method".into(), "GET".into())
                    ]),
                    ..context
                })
                .await
                .err()
                .unwrap(),
            "not enough information for making a decision"
        );
    }
}
