// Config-to-protobuf encoder: the exact inverse of `config/protobuf.rs`,
// powering `xray convert pb` (main/commands/all/convert/protobuf.go).
//! One validated JSON [`Config`] becomes the bytes of the `xray.core.Config`
//! message Go's `proto.Marshal` writes to a `.pb` file. The decoder in
//! `config/protobuf.rs` is the specification: every proto shape it fails
//! closed on (`supported_rest`/`bail!`) is refused here with a named error on
//! the corresponding JSON key, so a config that validates round-trips:
//! `to_bytes(config) -> from_bytes(bytes) -> an equivalent config`. No field
//! is ever silently dropped to fit the wire format.

use std::net::IpAddr;

use anyhow::{Context, Result, bail, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use prost::Message;
use serde::Deserialize;
use serde_json::Value;

use crate::dns::fakedns::FakeDnsSettings;
use crate::proto::xray::{self as p, common::serial::TypedMessage};
use crate::router::{PortSpec as RulePortSpec, RoutingConfig, RuleConfig};

use super::{
    ApiConfig, Config, DokodemoSettings, FreedomSettings, HttpSettings, InboundConfig,
    ListenAddress, LogConfig, OutboundConfig, SocksSettings, StreamSettings,
};

/// Encode one validated JSON [`Config`] into the `xray.core.Config`
/// protobuf message. Everything the decoder cannot consume fails with a
/// named error here, never a lossy encoding.
pub fn to_core_config(config: &Config) -> Result<p::core::Config> {
    // Root keys whose apps the decoder refuses ("is not integrated") are
    // refused by name instead of emitting a config the runtime could not
    // read back.
    if config.metrics.is_some() {
        bail!(
            "\"metrics\" has no representation in the protobuf decoder envelope (the pprof app is not integrated)"
        );
    }
    if config.version.is_some() {
        bail!(
            "\"version\" has no representation in the protobuf decoder envelope (the version app is not integrated)"
        );
    }
    if let Some(env) = &config.env {
        ensure!(
            env.is_empty(),
            "the \"env\" map is consumed by the config loader before encoding; the protobuf carries no environment"
        );
    }
    // Go's Build always emits the logger first (DefaultLogConfig when the
    // JSON has no log object), then dispatcher/proxyman, then the optional
    // apps in infra/conf/xray.go's order.
    let mut app = vec![
        TypedMessage::pack(&log_app(config.log.as_ref())),
        TypedMessage::pack(&p::app::dispatcher::Config::default()),
        TypedMessage::pack(&p::app::proxyman::InboundConfig::default()),
        TypedMessage::pack(&p::app::proxyman::OutboundConfig::default()),
    ];
    if let Some(api) = &config.api {
        app.push(TypedMessage::pack(&api_app(api)?));
    }
    if config.stats.is_some() {
        app.push(TypedMessage::pack(&p::app::stats::Config::default()));
    }
    if let Some(value) = &config.dns {
        app.push(TypedMessage::pack(&dns_app(value)?));
    }
    if !config.routing.rules.is_empty()
        || !config.routing.domain_strategy.is_empty()
        || !config.routing.balancers.is_empty()
    {
        app.push(TypedMessage::pack(&routing_app(&config.routing)?));
    }
    if let Some(policy) = &config.policy {
        app.push(TypedMessage::pack(&policy_app(policy)?));
    }
    if let Some(observatory) = &config.observatory {
        app.push(TypedMessage::pack(&observatory_app(observatory)?));
    }
    if let Some(value) = &config.reverse {
        let raw = crate::reverse::bridge::ReverseConfig::from_value(value)?;
        app.push(TypedMessage::pack(&p::app::reverse::Config {
            bridge_config: raw
                .bridges
                .into_iter()
                .map(|bridge| p::app::reverse::BridgeConfig {
                    tag: bridge.tag,
                    domain: bridge.domain,
                })
                .collect(),
            portal_config: raw
                .portals
                .into_iter()
                .map(|portal| p::app::reverse::PortalConfig {
                    tag: portal.tag,
                    domain: portal.domain,
                })
                .collect(),
        }));
    }
    if let Some(value) = &config.burst_observatory {
        let raw = crate::features::observatory_burst::BurstObservatoryConfig::from_value(value)?;
        let ping_config = raw
            .ping_config
            .map(|ping| -> Result<_> {
                let duration = |value: Option<String>| -> Result<i64> {
                    Ok(value
                        .map(|text| crate::router::balancer::parse_duration(&text))
                        .transpose()?
                        .unwrap_or(0))
                };
                Ok(p::core::app::observatory::burst::HealthPingConfig {
                    destination: ping.destination,
                    connectivity: ping.connectivity,
                    interval: duration(ping.interval)?,
                    timeout: duration(ping.timeout)?,
                    sampling_count: ping.sampling,
                    http_method: ping.http_method,
                })
            })
            .transpose()?;
        app.push(TypedMessage::pack(
            &p::core::app::observatory::burst::Config {
                subject_selector: raw.subject_selector,
                ping_config,
            },
        ));
    }
    if let Some(settings) = post_processed_fake_dns(config)? {
        app.push(TypedMessage::pack(
            &p::app::dns::fakedns::FakeDnsPoolMulti {
                pools: settings
                    .pools
                    .iter()
                    .map(|pool| p::app::dns::fakedns::FakeDnsPool {
                        ip_pool: pool.ip_pool.clone(),
                        lru_size: pool.pool_size,
                    })
                    .collect(),
            },
        ));
    }
    if let Some(geodata) = &config.geodata {
        app.push(TypedMessage::pack(&crate::geodata::update::build_config(
            geodata,
        )?));
    }
    Ok(p::core::Config {
        app,
        inbound: config
            .inbounds
            .iter()
            .map(inbound_handler)
            .collect::<Result<_>>()?,
        outbound: config
            .outbounds
            .iter()
            .map(outbound_handler)
            .collect::<Result<_>>()?,
        extension: Vec::new(),
    })
}

/// Marshal to the bytes the `xray convert pb` command writes.
pub fn to_bytes(config: &Config) -> Result<Vec<u8>> {
    Ok(to_core_config(config)?.encode_to_vec())
}

// ---------------------------------------------------------------------------
// Go's configure-file post-processing
// ---------------------------------------------------------------------------

/// The root `fakeDns` object Go's `Build` would emit, including the defaults
/// its post-processing stage synthesises.
///
/// `conf.Config.Build` runs `PostProcessConfigureFile` before it assembles
/// `core.Config` (`infra/conf/xray.go:546`), and `xray convert pb` writes the
/// result of `Build` (`core.LoadConfig` for a non-protobuf input). At the
/// pinned revision exactly one stage is registered - `"FakeDNS"` at
/// `infra/conf/init.go:4` - whose `Process` (`infra/conf/fakedns.go:73`)
/// creates the default pools when a `fakedns` DNS server is configured and the
/// root `fakeDns` object is absent: one pool per enabled family, 32768 slots
/// each, or a single 65535-slot pool when the DNS query strategy narrows the
/// families. Without it the marshaled config has a `fakedns` nameserver and no
/// `FakeDnsPoolMulti` app, and both runtimes reject the result with an
/// unresolved `FakeDNSEngine` dependency.
///
/// A configuration decoded from protobuf (`Config::wire_origin`) never runs the
/// JSON pipeline: Go's protobuf `core.LoadConfig` unmarshals a `core.Config`
/// and hands it straight to `core.New`. Re-encoding such a config therefore
/// must not invent a pool the wire did not carry, so the stage is skipped and
/// the decoded root object (usually absent) is returned unchanged.
fn post_processed_fake_dns(config: &Config) -> Result<Option<FakeDnsSettings>> {
    if config.wire_origin || config.fake_dns.is_some() {
        return Ok(config.fake_dns.clone());
    }
    let Some(value) = &config.dns else {
        return Ok(None);
    };
    let dns: crate::dns::app::DnsAppConfig =
        serde_json::from_value(value.clone()).context("DNS app configuration")?;
    let uses_fakedns = dns.servers.iter().any(|server| match server {
        crate::dns::app::NameServerConfig::Address(address) => {
            address.eq_ignore_ascii_case("fakedns")
        }
        crate::dns::app::NameServerConfig::Options(options) => {
            options.address.eq_ignore_ascii_case("fakedns")
        }
    });
    if !uses_fakedns {
        return Ok(None);
    }
    // `FakeDNSPostProcessingStage`'s family selection: the IPv4-only and
    // IPv6-only query-strategy aliases narrow the default pools; every other
    // strategy (including `USE_SYS` and unknown spellings) keeps both
    // families. The alias set is the stage's own list.
    let (ipv4, ipv6) = match dns.query_strategy.to_ascii_lowercase().as_str() {
        "useip4" | "useipv4" | "use_ip4" | "use_ipv4" | "use_ip_v4" | "use-ip4" | "use-ipv4"
        | "use-ip-v4" => (true, false),
        "useip6" | "useipv6" | "use_ip6" | "use_ipv6" | "use_ip_v6" | "use-ip6" | "use-ipv6"
        | "use-ip-v6" => (false, true),
        _ => (true, true),
    };
    Ok(Some(FakeDnsSettings::defaults(ipv4, ipv6)))
}

// ---------------------------------------------------------------------------
// Handler wrappers
// ---------------------------------------------------------------------------

pub(crate) fn inbound_handler(raw: &InboundConfig) -> Result<p::core::InboundHandlerConfig> {
    let listen = match &raw.listen {
        ListenAddress::Ip(ip) => ip_or_domain(&ip.to_string(), "inbound listen")?,
        ListenAddress::Path(path) => {
            crate::transport::unix_listener::UnixListenAddress::parse(path)?;
            p::common::net::IpOrDomain {
                address: Some(p::common::net::ip_or_domain::Address::Domain(path.clone())),
            }
        }
    };
    let ports = raw.port.ports();
    let from = *ports.first().context("inbound port range is empty")?;
    let to = *ports.last().unwrap();
    ensure!(
        ports.len() == usize::from(to) - usize::from(from) + 1,
        "inbound port range is not contiguous"
    );
    let receiver = p::app::proxyman::ReceiverConfig {
        port_list: Some(p::common::net::PortList {
            range: vec![p::common::net::PortRange {
                from: u32::from(from),
                to: u32::from(to),
            }],
        }),
        listen: Some(listen),
        stream_settings: stream_config(&raw.stream_settings)?,
        receive_original_destination: false,
        sniffing_settings: raw.sniffing.as_ref().map(sniffing_config).transpose()?,
    };
    Ok(p::core::InboundHandlerConfig {
        tag: raw.tag.clone(),
        receiver_settings: Some(TypedMessage::pack(&receiver)),
        proxy_settings: Some(if raw.wire_fallbacks && raw.protocol == "vless" {
            TypedMessage::pack(&vless_inbound_with_origin(&raw.settings, true)?)
        } else if raw.wire_fallbacks && raw.protocol == "trojan" {
            TypedMessage::pack(&trojan_inbound_with_origin(&raw.settings, true)?)
        } else if let Some(value) = &raw.wire_shadowsocks2022_relay {
            super::proxies::shadowsocks2022_relay_wire(value)?;
            TypedMessage::pack(value)
        } else if let Some(value) = &raw.wire_shadowsocks2022_multi {
            super::proxies::shadowsocks2022_multi_wire(value)?;
            TypedMessage::pack(value)
        } else if let Some(level) = raw.wire_shadowsocks2022_level {
            let mut value: p::proxy::shadowsocks_2022::ServerConfig =
                shadowsocks_inbound(&raw.settings)?.unpack()?;
            value.level = level;
            TypedMessage::pack(&value)
        } else if let Some(users) = &raw.wire_shadowsocks_users {
            ensure!(
                raw.protocol == "shadowsocks",
                "legacy wire accounts require Shadowsocks inbound"
            );
            let settings: ShadowsocksInbound = serde_json::from_value(raw.settings.clone())?;
            TypedMessage::pack(&p::proxy::shadowsocks::ServerConfig {
                users: users
                    .iter()
                    .map(canonical_shadowsocks_user)
                    .collect::<Result<_>>()?,
                network: super::proxies::shadowsocks_wire_networks(settings.network.as_ref()),
            })
        } else {
            inbound_proxy(&raw.protocol, &raw.settings)?
        }),
    })
}

pub(crate) fn outbound_handler(raw: &OutboundConfig) -> Result<p::core::OutboundHandlerConfig> {
    let mux = match &raw.mux {
        None => None,
        Some(mux) => Some(p::app::proxyman::MultiplexingConfig {
            enabled: mux.enabled,
            concurrency: i32::from(mux.concurrency),
            xudp_concurrency: i32::from(mux.xudp_concurrency),
            xudp_proxy_udp443: match mux.xudp_proxy_udp443.as_str() {
                "" | "reject" => "reject".into(),
                policy @ ("allow" | "skip") => policy.into(),
                other => bail!("unknown \"xudpProxyUDP443\": {other}"),
            },
        }),
    };
    let sender = p::app::proxyman::SenderConfig {
        stream_settings: stream_config(&raw.stream_settings)?,
        multiplex_settings: mux,
        ..Default::default()
    };
    Ok(p::core::OutboundHandlerConfig {
        tag: raw.tag.clone(),
        sender_settings: (!raw.wire_sender_settings_absent).then(|| TypedMessage::pack(&sender)),
        proxy_settings: Some(outbound_proxy(
            &raw.protocol,
            &raw.settings,
            raw.wire_loopback_sniffing.as_ref(),
            raw.wire_shadowsocks_user.as_ref(),
        )?),
        ..Default::default()
    })
}

/// An address string: an IP becomes the `ip` oneof arm (IPv4-mapped IPv6
/// collapses to four bytes like Go's `ParseAddress`); anything else is a
/// domain, which must be non-empty so the decoder can retain its type.
fn ip_or_domain(address: &str, context: &str) -> Result<p::common::net::IpOrDomain> {
    let address = match address.parse::<IpAddr>() {
        Ok(IpAddr::V4(value)) => p::common::net::ip_or_domain::Address::Ip(value.octets().to_vec()),
        Ok(IpAddr::V6(value)) => match value.to_ipv4_mapped() {
            Some(v4) => p::common::net::ip_or_domain::Address::Ip(v4.octets().to_vec()),
            None => p::common::net::ip_or_domain::Address::Ip(value.octets().to_vec()),
        },
        Err(_) => {
            ensure!(
                !address.is_empty(),
                "{context} address cannot be empty (the protobuf domain would be empty)"
            );
            p::common::net::ip_or_domain::Address::Domain(address.to_owned())
        }
    };
    Ok(p::common::net::IpOrDomain {
        address: Some(address),
    })
}

fn user_message(email: &str, level: u32, account: TypedMessage) -> p::common::protocol::User {
    p::common::protocol::User {
        level,
        email: email.to_owned(),
        account: Some(account),
    }
}

fn server_endpoint(
    address: &str,
    port: u16,
    user: Option<p::common::protocol::User>,
    context: &str,
) -> Result<p::common::protocol::ServerEndpoint> {
    Ok(p::common::protocol::ServerEndpoint {
        address: Some(ip_or_domain(address, context)?),
        port: u32::from(port),
        user,
    })
}

// ---------------------------------------------------------------------------
// Inbound proxy settings
// ---------------------------------------------------------------------------

fn inbound_proxy(protocol: &str, settings: &Value) -> Result<TypedMessage> {
    match protocol {
        "socks" | "mixed" => Ok(TypedMessage::pack(&socks_inbound(settings)?)),
        "http" => Ok(TypedMessage::pack(&http_inbound(settings)?)),
        "dokodemo-door" | "tunnel" => Ok(TypedMessage::pack(&dokodemo_inbound(settings)?)),
        "vless" => Ok(TypedMessage::pack(&vless_inbound(settings)?)),
        "vmess" => Ok(TypedMessage::pack(&vmess_inbound(settings)?)),
        "trojan" => Ok(TypedMessage::pack(&trojan_inbound(settings)?)),
        // shadowsocks_inbound already returns the packed TypedMessage: the
        // legacy and 2022 shapes are different message types.
        "shadowsocks" => shadowsocks_inbound(settings),
        "hysteria" => {
            let raw =
                crate::protocol::hysteria_runtime::HysteriaInboundSettings::from_value(settings)?;
            raw.validate()?;
            Ok(TypedMessage::pack(&p::proxy::hysteria::ServerConfig {
                users: raw
                    .effective_users()
                    .iter()
                    .map(|user| {
                        user_message(
                            &user.email,
                            user.level,
                            TypedMessage::pack(&p::proxy::hysteria::account::Account {
                                auth: user.auth.clone(),
                            }),
                        )
                    })
                    .collect(),
            }))
        }
        "tun" => {
            let entry = crate::runtime::tun_inbound::compile_inbound(settings)?;
            Ok(TypedMessage::pack(&p::proxy::tun::Config {
                name: entry.config.name,
                mtu: u32::from(entry.config.mtu),
                gateway: entry
                    .config
                    .gateway
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                user_level: entry.user_level,
                ..Default::default()
            }))
        }
        "wireguard" => Ok(TypedMessage::pack(&wireguard_config(settings, false)?)),
        "dns" => Ok(TypedMessage::pack(&dns_proxy_config(settings)?)),
        "loopback" => {
            bail!("loopback is an outbound protocol only; Go registers no loopback inbound")
        }
        other => {
            bail!("inbound protocol {other:?} is not integrated in the protobuf decoder envelope")
        }
    }
}

/// The effective accounts of a SOCKS/HTTP inbound: the `accounts` list wins
/// over `users`, exactly like `compile_inbound`.
fn password_accounts<A>(accounts: &mut Vec<A>, users: &mut Option<Vec<A>>) -> Vec<A> {
    if !accounts.is_empty() {
        std::mem::take(accounts)
    } else {
        users.take().unwrap_or_default()
    }
}

fn socks_inbound(settings: &Value) -> Result<p::proxy::socks::ServerConfig> {
    let mut raw: SocksSettings =
        serde_json::from_value(settings.clone()).context("SOCKS inbound settings")?;
    let auth = match raw.auth.as_str() {
        "" | "noauth" => 0,
        "password" => 1,
        other => bail!("unknown SOCKS authentication method {other:?}"),
    };
    let accounts = password_accounts(&mut raw.accounts, &mut raw.users);
    let mut proto_accounts = std::collections::HashMap::new();
    for account in accounts {
        proto_accounts.insert(account.user, account.pass);
    }
    Ok(p::proxy::socks::ServerConfig {
        auth_type: auth,
        accounts: proto_accounts,
        address: match raw.ip {
            Some(ip) => Some(ip_or_domain(&ip.to_string(), "SOCKS inbound ip")?),
            None => None,
        },
        udp_enabled: raw.udp,
        user_level: raw.user_level,
    })
}

fn http_inbound(settings: &Value) -> Result<p::proxy::http::ServerConfig> {
    let mut raw: HttpSettings =
        serde_json::from_value(settings.clone()).context("HTTP inbound settings")?;
    ensure!(
        !raw.allow_transparent,
        "allowTransparent is not carried by the protobuf decoder envelope (transparent HTTP is not migrated)"
    );
    let accounts = password_accounts(&mut raw.accounts, &mut raw.users);
    let mut proto_accounts = std::collections::HashMap::new();
    for account in accounts {
        proto_accounts.insert(account.user, account.pass);
    }
    Ok(p::proxy::http::ServerConfig {
        accounts: proto_accounts,
        allow_transparent: false,
        user_level: raw.user_level,
    })
}

fn dokodemo_inbound(settings: &Value) -> Result<p::proxy::dokodemo::Config> {
    let raw: DokodemoSettings =
        serde_json::from_value(settings.clone()).context("dokodemo inbound settings")?;
    ensure!(
        !raw.follow_redirect,
        "dokodemo followRedirect is not carried by the protobuf decoder envelope (transparent socket redirection is not migrated)"
    );
    let address = raw
        .address
        .clone()
        .or(raw.rewrite_address.clone())
        .context("dokodemo requires address")?;
    let port = if raw.port == 0 {
        raw.rewrite_port
    } else {
        raw.port
    };
    Ok(p::proxy::dokodemo::Config {
        allowed_networks: dokodemo_network(raw.network.as_ref().or(raw.allowed_network.as_ref()))?,
        rewrite_address: Some(ip_or_domain(&address, "dokodemo address")?),
        rewrite_port: u32::from(port),
        follow_redirect: false,
        user_level: raw.user_level,
        ..Default::default()
    })
}

/// The dokodemo `network` list: `tcp`/`udp` entries in order; `unix` is
/// refused (the proto `Network_UNIX` value is not integrated in the decoder)
/// and udp-only is refused, exactly like `compile_inbound`.
fn dokodemo_network(network: Option<&String>) -> Result<Vec<i32>> {
    let Some(network) = network else {
        return Ok(vec![2]);
    };
    let mut values = Vec::new();
    for entry in network.split(',') {
        match entry {
            "tcp" => values.push(2),
            "udp" => values.push(3),
            "unix" => bail!(
                "dokodemo network entry \"unix\" is not carried by the protobuf decoder envelope (Network_UNIX is not integrated)"
            ),
            other => bail!("unknown dokodemo network {other:?}"),
        }
    }
    ensure!(
        values.iter().any(|value| *value != 3),
        "udp-only dokodemo-door is not supported; use tcp,udp"
    );
    Ok(values)
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct VlessUser {
    id: String,
    email: String,
    level: u32,
    flow: String,
    encryption: String,
    seed: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct VlessInbound {
    clients: Option<Vec<VlessUser>>,
    users: Vec<VlessUser>,
    decryption: String,
    flow: String,
    fallbacks: Option<Vec<Value>>,
}

/// One VLESS user → `protocol.User` with a `vless.Account`. The account's
/// encryption/decryption strings are carried verbatim: the decoder rejects
/// the transformed xorMode/seconds/padding fields Go's builder produces, so
/// the full JSON spelling is the only form that survives the round trip.
fn vless_user(raw: &VlessUser, outbound: bool) -> Result<p::common::protocol::User> {
    ensure!(raw.seed.is_empty(), "VLESS seed flow is not migrated yet");
    ensure!(
        raw.flow.is_empty()
            || matches!(
                raw.flow.as_str(),
                "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
            ),
        "VLESS users: \"flow\" doesn't support {:?} in this version",
        raw.flow
    );
    if !outbound {
        ensure!(
            raw.encryption.is_empty(),
            "VLESS users: \"encryption\" should not be in inbound settings"
        );
    }
    Ok(user_message(
        &raw.email,
        raw.level,
        TypedMessage::pack(&p::proxy::vless::Account {
            id: raw.id.clone(),
            flow: raw.flow.clone(),
            encryption: if raw.encryption == "none" {
                String::new()
            } else {
                raw.encryption.clone()
            },
            ..Default::default()
        }),
    ))
}

fn vless_inbound(settings: &Value) -> Result<p::proxy::vless::inbound::Config> {
    vless_inbound_with_origin(settings, false)
}
fn vless_inbound_with_origin(
    settings: &Value,
    wire: bool,
) -> Result<p::proxy::vless::inbound::Config> {
    let raw: VlessInbound =
        serde_json::from_value(settings.clone()).context("VLESS inbound settings")?;
    ensure!(
        raw.flow.is_empty(),
        "VLESS inbound settings have no \"flow\" field; set flow per client"
    );
    ensure!(
        wire || raw.decryption == "none" || raw.fallbacks.is_none(),
        "VLESS fallbacks require decryption none"
    );
    let fallbacks = fallback_values(raw.fallbacks.as_deref().unwrap_or_default(), wire)?
        .into_iter()
        .map(|f| p::proxy::vless::inbound::Fallback {
            name: f.name,
            alpn: f.alpn,
            path: f.path,
            r#type: f.network,
            dest: f.dest,
            xver: f.xver,
        })
        .collect();
    let users = raw.clients.unwrap_or(raw.users);
    Ok(p::proxy::vless::inbound::Config {
        users: users
            .iter()
            .map(|user| vless_user(user, false))
            .collect::<Result<_>>()?,
        fallbacks,
        decryption: if raw.decryption == "none" {
            String::new()
        } else {
            raw.decryption
        },
        ..Default::default()
    })
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct VmessUser {
    id: String,
    email: String,
    level: u32,
    security: String,
    experiments: String,
    #[serde(rename = "alterId")]
    alter_id: u32,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct VmessDefaults {
    level: u32,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct VmessInbound {
    clients: Option<Vec<VmessUser>>,
    users: Vec<VmessUser>,
    default: Option<VmessDefaults>,
}

fn vmess_security(security: &str) -> Result<i32> {
    Ok(match security.to_ascii_lowercase().as_str() {
        "" | "auto" => 2,
        "aes-128-gcm" => 3,
        "chacha20-poly1305" => 4,
        other => bail!("unsupported VMess security {other:?}"),
    })
}

fn vmess_user(raw: &VmessUser) -> Result<p::common::protocol::User> {
    ensure!(
        raw.alter_id == 0,
        "legacy VMess alterId authentication is not supported"
    );
    ensure!(
        raw.experiments.is_empty(),
        "VMess experiments are not migrated yet"
    );
    Ok(user_message(
        &raw.email,
        raw.level,
        TypedMessage::pack(&p::proxy::vmess::Account {
            id: raw.id.clone(),
            security_settings: Some(p::common::protocol::SecurityConfig {
                r#type: vmess_security(&raw.security)?,
            }),
            ..Default::default()
        }),
    ))
}

fn vmess_inbound(settings: &Value) -> Result<p::proxy::vmess::inbound::Config> {
    let raw: VmessInbound =
        serde_json::from_value(settings.clone()).context("VMess inbound settings")?;
    if let Some(default) = &raw.default {
        ensure!(
            default.level == 0,
            "VMess default policy levels are not migrated yet"
        );
    }
    let users = raw.clients.unwrap_or(raw.users);
    Ok(p::proxy::vmess::inbound::Config {
        user: users.iter().map(vmess_user).collect::<Result<_>>()?,
        default: raw
            .default
            .as_ref()
            .map(|default| p::proxy::vmess::inbound::DefaultConfig {
                level: default.level,
            }),
    })
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TrojanUser {
    password: String,
    email: String,
    level: u32,
    flow: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TrojanInbound {
    clients: Option<Vec<TrojanUser>>,
    users: Vec<TrojanUser>,
    fallbacks: Option<Vec<Value>>,
}

fn trojan_user(raw: &TrojanUser) -> Result<p::common::protocol::User> {
    ensure!(!raw.password.is_empty(), "Trojan password is required");
    ensure!(
        raw.flow.is_empty(),
        "Trojan flow has been removed from the reference implementation"
    );
    Ok(user_message(
        &raw.email,
        raw.level,
        TypedMessage::pack(&p::proxy::trojan::Account {
            password: raw.password.clone(),
        }),
    ))
}

fn fallback_values(
    values: &[Value],
    wire: bool,
) -> Result<Vec<crate::runtime::fallback::Fallback>> {
    if wire {
        values
            .iter()
            .cloned()
            .map(|value| Ok(serde_json::from_value(value)?))
            .collect()
    } else {
        crate::runtime::fallback::build_json(values)
    }
}

fn trojan_inbound(settings: &Value) -> Result<p::proxy::trojan::ServerConfig> {
    trojan_inbound_with_origin(settings, false)
}
fn trojan_inbound_with_origin(
    settings: &Value,
    wire: bool,
) -> Result<p::proxy::trojan::ServerConfig> {
    let raw: TrojanInbound =
        serde_json::from_value(settings.clone()).context("Trojan inbound settings")?;
    let fallbacks = fallback_values(raw.fallbacks.as_deref().unwrap_or_default(), wire)?
        .into_iter()
        .map(|f| p::proxy::trojan::Fallback {
            name: f.name,
            alpn: f.alpn,
            path: f.path,
            r#type: f.network,
            dest: f.dest,
            xver: f.xver,
        })
        .collect();
    let users = raw.clients.unwrap_or(raw.users);
    Ok(p::proxy::trojan::ServerConfig {
        users: users.iter().map(trojan_user).collect::<Result<_>>()?,
        fallbacks,
    })
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ShadowsocksUser {
    method: String,
    password: String,
    email: String,
    level: u32,
    address: Option<String>,
    #[serde(rename = "port")]
    _port: u16,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ShadowsocksInbound {
    method: String,
    password: String,
    email: String,
    level: u32,
    network: Option<super::proxies::ShadowsocksNetworks>,
    clients: Option<Vec<ShadowsocksUser>>,
    users: Option<Vec<ShadowsocksUser>>,
}

/// The legacy AEAD cipher numbers.
fn shadowsocks_cipher(method: &str) -> Result<i32> {
    Ok(match method.to_ascii_lowercase().as_str() {
        "aes-128-gcm" | "aead_aes_128_gcm" => 5,
        "aes-256-gcm" | "aead_aes_256_gcm" => 6,
        "chacha20-poly1305" | "aead_chacha20_poly1305" | "chacha20-ietf-poly1305" => 7,
        "xchacha20-poly1305" | "aead_xchacha20_poly1305" | "xchacha20-ietf-poly1305" => 8,
        other => bail!("unknown Shadowsocks cipher {other:?}"),
    })
}

fn canonical_shadowsocks_user(
    user: &p::common::protocol::User,
) -> Result<p::common::protocol::User> {
    crate::protocol::shadowsocks_session::Account::from_wire(user)?;
    let mut account: p::proxy::shadowsocks::Account = user
        .account
        .as_ref()
        .context("Shadowsocks wire account is absent")?
        .unpack()?;
    account.iv_check = false;
    let mut canonical = user.clone();
    canonical.account = Some(TypedMessage::pack(&account));
    Ok(canonical)
}

fn shadowsocks_inbound(settings: &Value) -> Result<TypedMessage> {
    let raw: ShadowsocksInbound =
        serde_json::from_value(settings.clone()).context("Shadowsocks inbound settings")?;
    let network = super::proxies::shadowsocks_wire_networks(raw.network.as_ref());
    let users = raw.clients.or(raw.users);
    if matches!(
        raw.method.as_str(),
        "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305"
    ) {
        ensure!(
            raw.level <= 255,
            "Shadowsocks JSON user level exceeds byte range"
        );
        if let Some(users) = users.filter(|users| !users.is_empty()) {
            if users[0].address.is_some() {
                let destinations = users
                    .into_iter()
                    .map(|user| {
                        ensure!(
                            user.method.is_empty(),
                            "Shadowsocks2022 relay accounts must have an empty method"
                        );
                        ensure!(
                            user.level <= 255,
                            "Shadowsocks JSON user level exceeds byte range"
                        );
                        Ok(p::proxy::shadowsocks_2022::RelayDestination {
                            key: user.password,
                            address: Some(ip_or_domain(
                                &user.address.context(
                                    "all Shadowsocks2022 relay users require an address",
                                )?,
                                "Shadowsocks2022 relay address",
                            )?),
                            port: u32::from(user._port),
                            email: user.email,
                            level: 0,
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                return Ok(TypedMessage::pack(
                    &p::proxy::shadowsocks_2022::RelayServerConfig {
                        method: raw.method,
                        key: raw.password,
                        destinations,
                        network,
                    },
                ));
            }
            let users = users
                .into_iter()
                .map(|user| {
                    ensure!(
                        user.method.is_empty(),
                        "Shadowsocks2022 multi-user accounts must have an empty method"
                    );
                    ensure!(
                        user.level <= 255,
                        "Shadowsocks JSON user level exceeds byte range"
                    );
                    Ok(user_message(
                        &user.email,
                        user.level,
                        TypedMessage::pack(&p::proxy::shadowsocks_2022::Account {
                            key: user.password,
                        }),
                    ))
                })
                .collect::<Result<Vec<_>>>()?;
            return Ok(TypedMessage::pack(
                &p::proxy::shadowsocks_2022::MultiUserServerConfig {
                    method: raw.method,
                    key: raw.password,
                    users,
                    network,
                },
            ));
        }
        return Ok(TypedMessage::pack(
            &p::proxy::shadowsocks_2022::ServerConfig {
                method: raw.method,
                key: raw.password,
                email: raw.email,
                level: 0, // Go's modern JSON builder leaves this field unset.
                network,
            },
        ));
    }
    if let Some(users) = users {
        return Ok(TypedMessage::pack(&p::proxy::shadowsocks::ServerConfig {
            users: users
                .iter()
                .map(|user| {
                    ensure!(
                        !user.password.is_empty(),
                        "Shadowsocks password is not specified."
                    );
                    Ok(user_message(
                        &user.email,
                        user.level,
                        TypedMessage::pack(&p::proxy::shadowsocks::Account {
                            password: user.password.clone(),
                            cipher_type: shadowsocks_cipher(&user.method)?,
                            iv_check: false,
                        }),
                    ))
                })
                .collect::<Result<_>>()?,
            network,
        }));
    }
    ensure!(
        !raw.password.is_empty(),
        "Shadowsocks password is not specified."
    );
    Ok(TypedMessage::pack(&p::proxy::shadowsocks::ServerConfig {
        users: vec![user_message(
            &raw.email,
            raw.level,
            TypedMessage::pack(&p::proxy::shadowsocks::Account {
                password: raw.password,
                cipher_type: shadowsocks_cipher(&raw.method)?,
                iv_check: false,
            }),
        )],
        network,
    }))
}

// ---------------------------------------------------------------------------
// Outbound proxy settings
// ---------------------------------------------------------------------------

fn outbound_proxy(
    protocol: &str,
    settings: &Value,
    wire_loopback_sniffing: Option<&super::SniffingConfig>,
    wire_shadowsocks_user: Option<&p::common::protocol::User>,
) -> Result<TypedMessage> {
    match protocol {
        "freedom" | "direct" => Ok(TypedMessage::pack(&freedom_outbound(settings)?)),
        "blackhole" | "block" => Ok(TypedMessage::pack(&blackhole_outbound(settings)?)),
        "socks" => Ok(TypedMessage::pack(&socks_outbound(settings)?)),
        "http" => Ok(TypedMessage::pack(&http_outbound(settings)?)),
        "vless" => Ok(TypedMessage::pack(&vless_outbound(settings)?)),
        "vmess" => Ok(TypedMessage::pack(&vmess_outbound(settings)?)),
        "trojan" => Ok(TypedMessage::pack(&trojan_outbound(settings)?)),
        // shadowsocks_outbound already returns the packed TypedMessage: the
        // legacy and 2022 shapes are different message types.
        "shadowsocks" => shadowsocks_outbound(settings, wire_shadowsocks_user),
        "masque" => {
            let raw = crate::protocol::masque::Settings::from_value(settings)?;
            Ok(TypedMessage::pack(&p::proxy::masque::ClientConfig {
                server: Some(server_endpoint(
                    raw.address.as_deref().context("MASQUE address")?,
                    raw.port,
                    None,
                    "MASQUE",
                )?),
                remote_dns: raw.remote_dns,
            }))
        }
        "dns" => Ok(TypedMessage::pack(&dns_proxy_config(settings)?)),
        "loopback" => {
            let raw = crate::protocol::loopback::LoopbackSettings::from_value(settings)?;
            Ok(TypedMessage::pack(&p::proxy::loopback::Config {
                inbound_tag: raw.inbound_tag,
                sniffing: wire_loopback_sniffing
                    .or(raw.sniffing.as_ref())
                    .map(sniffing_config)
                    .transpose()?,
            }))
        }
        "wireguard" => Ok(TypedMessage::pack(&wireguard_config(settings, true)?)),
        "hysteria" => {
            let raw =
                crate::protocol::hysteria_runtime::HysteriaOutboundSettings::from_value(settings)?;
            raw.validate()?;
            Ok(TypedMessage::pack(&p::proxy::hysteria::ClientConfig {
                server: Some(server_endpoint(&raw.address, raw.port, None, "Hysteria")?),
            }))
        }
        other => {
            bail!("outbound protocol {other:?} is not integrated in the protobuf decoder envelope")
        }
    }
}

/// Materialize the exact account/default shape used by Go's directional
/// WireGuard builder. The runtime validates keys and peer routes first.
fn wireguard_config(settings: &Value, client: bool) -> Result<p::proxy::wireguard::DeviceConfig> {
    use crate::protocol::wireguard::{Role, WireGuardConfig, parse_key};
    let raw: WireGuardConfig =
        serde_json::from_value(settings.clone()).context("WireGuard settings")?;
    raw.build(if client { Role::Client } else { Role::Server })?;
    ensure!(
        raw.domain_strategy.is_empty() || raw.domain_strategy.eq_ignore_ascii_case("ForceIP"),
        "WireGuard domainStrategy has no field in the pinned protobuf; only the source default ForceIP is representable"
    );
    let key = |value: &str| -> Result<String> {
        Ok(parse_key(value)?
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    };
    let mut peers = Vec::new();
    let mut users = Vec::new();
    for peer in &raw.peers {
        let account = p::proxy::wireguard::PeerConfig {
            public_key: key(&peer.public_key)?,
            pre_shared_key: if peer.pre_shared_key.is_empty() {
                String::new()
            } else {
                key(&peer.pre_shared_key)?
            },
            endpoint: peer.endpoint.clone(),
            keep_alive: if peer.keep_alive == 0 {
                String::new()
            } else {
                peer.keep_alive.to_string()
            },
            allowed_ips: peer
                .allowed_ips
                .clone()
                .unwrap_or_else(|| vec!["0.0.0.0/0".into(), "::0/0".into()]),
        };
        if client {
            peers.push(account);
        } else {
            users.push(user_message(
                &peer.email,
                peer.level,
                TypedMessage::pack(&account),
            ));
        }
    }
    Ok(p::proxy::wireguard::DeviceConfig {
        secret_key: key(&raw.secret_key)?,
        endpoint: raw
            .address
            .unwrap_or_else(|| vec!["10.0.0.1".into(), "fd59:7153:2388:b5fd::1".into()]),
        peers,
        users,
        mtu: if raw.mtu == 0 { 1420 } else { raw.mtu },
        reserved: raw.reserved,
        is_client: client,
        no_kernel_tun: raw.no_kernel_tun,
        dns: raw.remote_dns,
    })
}

fn dns_proxy_config(settings: &Value) -> Result<p::proxy::dns::Config> {
    let raw = crate::protocol::dns_proxy::DnsProxySettings::from_value(settings)?;
    ensure!(
        !raw.non_dns_query,
        "native DNS nonDNSQuery raw-stream forwarding has no field in the pinned protobuf; use source nonIPQuery rules for DNS traffic"
    );
    let network = raw
        .network
        .as_deref()
        .filter(|value| !value.is_empty())
        .or(raw.rewrite_network.as_deref())
        .unwrap_or("");
    let network = match network.to_ascii_lowercase().as_str() {
        "" => 0,
        "tcp" => 2,
        "udp" => 3,
        other => bail!("invalid DNS rewrite network {other:?}"),
    };
    let addr = raw.address.as_ref().or(raw.rewrite_address.as_ref());
    let mut rules = Vec::new();
    if raw.non_ip_query.is_some() || raw.block_types.is_some() || raw.non_dns_query {
        ensure!(
            raw.rules.is_empty(),
            "legacy nonIPQuery and blockTypes cannot be mixed with rules"
        );
        let mode = raw
            .non_ip_query
            .as_deref()
            .filter(|value| !value.is_empty())
            .unwrap_or(if raw.non_dns_query { "skip" } else { "reject" });
        let action = match mode {
            "reject" => 2,
            "drop" => 1,
            "skip" => 0,
            other => bail!("unknown nonIPQuery: {other}"),
        };
        let r_code = if mode == "reject" { 5 } else { 0 };
        if let Some(types) = raw.block_types.filter(|types| !types.is_empty()) {
            ensure!(
                types.iter().all(|value| (0..=65535).contains(value)),
                "legacy blockTypes qType out of range"
            );
            rules.push(p::proxy::dns::DnsRuleConfig {
                action: if mode == "reject" { 2 } else { 1 },
                q_type: types,
                r_code,
                ..Default::default()
            });
        }
        rules.push(p::proxy::dns::DnsRuleConfig {
            action: 3,
            q_type: vec![1, 28],
            ..Default::default()
        });
        rules.push(p::proxy::dns::DnsRuleConfig {
            action,
            r_code,
            ..Default::default()
        });
    } else {
        for rule in raw.rules {
            let action = match rule.action.to_ascii_lowercase().as_str() {
                "direct" => 0,
                "drop" => 1,
                "return" => 2,
                "hijack" => 3,
                other => bail!("unknown DNS action {other:?}"),
            };
            ensure!(rule.r_code <= 65535, "DNS rCode out of range");
            rules.push(p::proxy::dns::DnsRuleConfig {
                action,
                q_type: rule
                    .wire_q_types
                    .unwrap_or(rule.q_type)
                    .into_iter()
                    .map(i32::from)
                    .collect(),
                domain: rule
                    .domain
                    .iter()
                    .map(|rule| domain_rule(rule))
                    .collect::<Result<_>>()?,
                r_code: rule.r_code,
            });
        }
    }
    Ok(p::proxy::dns::Config {
        user_level: raw.user_level,
        rule: rules,
        rewrite_server: Some(p::common::net::Endpoint {
            network,
            address: addr
                .map(|address| ip_or_domain(address, "DNS rewrite"))
                .transpose()?,
            port: u32::from(if raw.port == 0 {
                raw.rewrite_port
            } else {
                raw.port
            }),
        }),
    })
}

fn freedom_outbound(settings: &Value) -> Result<p::proxy::freedom::Config> {
    let raw: FreedomSettings =
        serde_json::from_value(settings.clone()).context("freedom settings")?;
    // Go's FreedomConfig.Build: targetStrategy falls back to domainStrategy;
    // the freedom message's own field carries the result (the sockopt mirror
    // the current Go builder also writes is rejected by the decoder).
    let strategy = if raw.target_strategy.is_empty() {
        &raw.domain_strategy
    } else {
        &raw.target_strategy
    };
    let strategy = match strategy.to_ascii_lowercase().as_str() {
        "" | "asis" => 0,
        "useip" => 1,
        "useipv4" => 2,
        "useipv6" => 3,
        "useipv4v6" => 4,
        "useipv6v4" => 5,
        "forceip" => 6,
        "forceipv4" => 7,
        "forceipv6" => 8,
        "forceipv4v6" => 9,
        "forceipv6v4" => 10,
        other => bail!("unsupported domain strategy: {other}"),
    };
    let mut out = p::proxy::freedom::Config {
        domain_strategy: strategy,
        user_level: raw.user_level,
        ..Default::default()
    };
    if !raw.redirect.is_empty() {
        let (host, port) = split_authority(&raw.redirect)?;
        ensure!(
            !host.is_empty() && port != 0,
            "freedom redirect {:?} is not carried by the protobuf decoder envelope (address-only redirects are rejected)",
            raw.redirect
        );
        out.destination_override = Some(p::proxy::freedom::DestinationOverride {
            server: Some(server_endpoint(&host, port, None, "freedom redirect")?),
        });
    }
    out.final_rules = raw
        .final_rules
        .iter()
        .map(freedom_final_rule)
        .collect::<Result<_>>()?;
    Ok(out)
}

/// Split `host:port` like Go's `net.SplitHostPort` for the freedom `redirect`.
fn split_authority(redirect: &str) -> Result<(String, u16)> {
    if let Some(rest) = redirect.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .with_context(|| format!("invalid redirect address {redirect:?}"))?;
        let port = tail
            .strip_prefix(':')
            .with_context(|| format!("invalid redirect address {redirect:?}"))?;
        let port = port
            .parse::<u16>()
            .with_context(|| format!("invalid redirect port {port:?}"))?;
        return Ok((host.to_owned(), port));
    }
    let (host, port) = redirect
        .rsplit_once(':')
        .with_context(|| format!("invalid redirect address {redirect:?}"))?;
    ensure!(
        !host.contains(':'),
        "invalid redirect address {redirect:?}: the IPv6 host must be bracketed"
    );
    let port = port
        .parse::<u16>()
        .with_context(|| format!("invalid redirect port {port:?}"))?;
    Ok((host.to_owned(), port))
}

fn freedom_final_rule(
    rule: &crate::protocol::freedom::RuleConfig,
) -> Result<p::proxy::freedom::FinalRuleConfig> {
    let action = match rule.action.to_ascii_lowercase().as_str() {
        "allow" => 0,
        "block" => 1,
        other => bail!("unknown freedom final rule action {other:?}"),
    };
    let mut networks = Vec::new();
    for entry in rule
        .network
        .iter()
        .flat_map(|value| value.split(','))
        .map(str::trim)
    {
        match entry {
            "tcp" => networks.push(2),
            "udp" => networks.push(3),
            "" => (),
            other => bail!("unknown freedom final rule network {other:?}"),
        }
    }
    let block_delay = rule
        .block_delay
        .as_ref()
        .map(|delay| {
            let (min, max) = match delay {
                crate::protocol::freedom::Delay::Seconds(seconds) => {
                    (u64::from(*seconds), u64::from(*seconds))
                }
                crate::protocol::freedom::Delay::Range(range) => match range.split_once('-') {
                    Some((min, max)) => (
                        min.parse::<u64>()
                            .with_context(|| format!("invalid blockDelay {range:?}"))?,
                        max.parse::<u64>()
                            .with_context(|| format!("invalid blockDelay {range:?}"))?,
                    ),
                    None => {
                        let seconds = range
                            .parse::<u64>()
                            .with_context(|| format!("invalid blockDelay {range:?}"))?;
                        (seconds, seconds)
                    }
                },
            };
            ensure!(
                min <= i64::from(i32::MAX) as u64 && max <= i64::from(i32::MAX) as u64,
                "blockDelay exceeds int32 range"
            );
            Ok(p::proxy::freedom::Range { min, max })
        })
        .transpose()?;
    Ok(p::proxy::freedom::FinalRuleConfig {
        action,
        networks,
        port_list: rule
            .port
            .as_ref()
            .map(rule_port_list)
            .transpose()?
            .map(|range| p::common::net::PortList { range }),
        ip: rule
            .ip
            .iter()
            .map(|value| ip_rule(value))
            .collect::<Result<_>>()?,
        block_delay,
    })
}

fn blackhole_outbound(settings: &Value) -> Result<p::proxy::blackhole::Config> {
    let raw: super::BlackholeSettings =
        serde_json::from_value(settings.clone()).context("blackhole settings")?;
    let Some(response) = raw.response else {
        return Ok(p::proxy::blackhole::Config::default());
    };
    let response = match response.r#type.to_ascii_lowercase().as_str() {
        "" | "none" => p::proxy::blackhole::Response {
            r#type: "none".into(),
            custom_response_data: Vec::new(),
        },
        "http" => p::proxy::blackhole::Response {
            r#type: "http".into(),
            custom_response_data: Vec::new(),
        },
        "custom" => p::proxy::blackhole::Response {
            r#type: "custom".into(),
            custom_response_data: STANDARD
                .decode(response.custom_response_data)
                .context("invalid blackhole response base64")?,
        },
        other => bail!("unknown blackhole response {other:?}"),
    };
    Ok(p::proxy::blackhole::Config {
        response: Some(response),
    })
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PasswordUser {
    user: String,
    pass: String,
    level: u32,
    email: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PasswordServer {
    address: String,
    port: u16,
    users: Vec<PasswordUser>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PasswordOutbound {
    address: Option<String>,
    port: u16,
    user: String,
    pass: String,
    level: u32,
    email: String,
    servers: Vec<PasswordServer>,
}

impl PasswordOutbound {
    /// One effective server: the flat form synthesizes it (a non-empty `user`
    /// carries the single account, exactly like Go's client builders).
    fn server(self) -> Result<PasswordServer> {
        Ok(match self.address {
            Some(address) => PasswordServer {
                address,
                port: self.port,
                users: if self.user.is_empty() {
                    Vec::new()
                } else {
                    vec![PasswordUser {
                        user: self.user,
                        pass: self.pass,
                        level: self.level,
                        email: self.email,
                    }]
                },
            },
            None => {
                ensure!(
                    self.servers.len() == 1,
                    "SOCKS/HTTP requires exactly one server"
                );
                self.servers.into_iter().next().unwrap()
            }
        })
    }
}

fn socks_outbound(settings: &Value) -> Result<p::proxy::socks::ClientConfig> {
    let raw: PasswordOutbound =
        serde_json::from_value(settings.clone()).context("SOCKS outbound settings")?;
    let server = raw.server()?;
    ensure!(
        server.users.len() <= 1,
        "SOCKS/HTTP supports at most one outbound account"
    );
    let user = server
        .users
        .first()
        .map(|user| {
            ensure!(
                (1..=255).contains(&user.user.len()) && (1..=255).contains(&user.pass.len()),
                "SOCKS credentials must contain 1..255 bytes"
            );
            Ok::<_, anyhow::Error>(user_message(
                &user.email,
                user.level,
                TypedMessage::pack(&p::proxy::socks::Account {
                    username: user.user.clone(),
                    password: user.pass.clone(),
                }),
            ))
        })
        .transpose()?;
    Ok(p::proxy::socks::ClientConfig {
        server: Some(server_endpoint(
            &server.address,
            server.port,
            user,
            "SOCKS server",
        )?),
    })
}

fn http_outbound(settings: &Value) -> Result<p::proxy::http::ClientConfig> {
    let raw: PasswordOutbound =
        serde_json::from_value(settings.clone()).context("HTTP outbound settings")?;
    let server = raw.server()?;
    ensure!(
        server.users.len() <= 1,
        "SOCKS/HTTP supports at most one outbound account"
    );
    let user = server.users.first().map(|user| {
        user_message(
            &user.email,
            user.level,
            TypedMessage::pack(&p::proxy::http::Account {
                username: user.user.clone(),
                password: user.pass.clone(),
            }),
        )
    });
    Ok(p::proxy::http::ClientConfig {
        server: Some(server_endpoint(
            &server.address,
            server.port,
            user,
            "HTTP server",
        )?),
        // Custom HTTP headers are refused by the decoder's envelope.
        header: Vec::new(),
    })
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct VlessServer {
    address: String,
    port: u16,
    users: Vec<VlessUser>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct VlessOutbound {
    address: Option<String>,
    port: u16,
    id: String,
    email: String,
    level: u32,
    flow: String,
    encryption: String,
    seed: String,
    vnext: Vec<VlessServer>,
}

fn vless_outbound(settings: &Value) -> Result<p::proxy::vless::outbound::Config> {
    let raw: VlessOutbound =
        serde_json::from_value(settings.clone()).context("VLESS outbound settings")?;
    let server = match raw.address {
        Some(address) => VlessServer {
            address,
            port: raw.port,
            users: vec![VlessUser {
                id: raw.id,
                email: raw.email,
                level: raw.level,
                flow: raw.flow,
                encryption: raw.encryption,
                seed: raw.seed,
            }],
        },
        None => {
            ensure!(
                raw.vnext.len() == 1,
                "VLESS requires exactly one vnext server"
            );
            raw.vnext.into_iter().next().unwrap()
        }
    };
    ensure!(
        server.users.len() == 1,
        "VLESS requires exactly one outbound user"
    );
    let user = vless_user(&server.users[0], true)?;
    Ok(p::proxy::vless::outbound::Config {
        vnext: Some(server_endpoint(
            &server.address,
            server.port,
            Some(user),
            "VLESS vnext",
        )?),
    })
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct VmessServer {
    address: String,
    port: u16,
    users: Vec<VmessUser>,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct VmessOutbound {
    address: Option<String>,
    port: u16,
    id: String,
    email: String,
    level: u32,
    security: String,
    experiments: String,
    #[serde(rename = "alterId")]
    alter_id: u32,
    vnext: Vec<VmessServer>,
}

fn vmess_outbound(settings: &Value) -> Result<p::proxy::vmess::outbound::Config> {
    let raw: VmessOutbound =
        serde_json::from_value(settings.clone()).context("VMess outbound settings")?;
    let server = match raw.address {
        Some(address) => VmessServer {
            address,
            port: raw.port,
            users: vec![VmessUser {
                id: raw.id,
                email: raw.email,
                level: raw.level,
                security: raw.security,
                experiments: raw.experiments,
                alter_id: raw.alter_id,
            }],
        },
        None => {
            ensure!(raw.vnext.len() == 1, "VMess requires exactly one server");
            raw.vnext.into_iter().next().unwrap()
        }
    };
    ensure!(
        server.users.len() == 1,
        "VMess requires exactly one outbound user"
    );
    let user = vmess_user(&server.users[0])?;
    Ok(p::proxy::vmess::outbound::Config {
        receiver: Some(server_endpoint(
            &server.address,
            server.port,
            Some(user),
            "VMess vnext",
        )?),
    })
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TrojanServer {
    address: String,
    port: u16,
    password: String,
    email: String,
    level: u32,
    flow: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TrojanOutbound {
    address: Option<String>,
    port: u16,
    password: String,
    email: String,
    level: u32,
    flow: String,
    servers: Vec<TrojanServer>,
}

fn trojan_outbound(settings: &Value) -> Result<p::proxy::trojan::ClientConfig> {
    let raw: TrojanOutbound =
        serde_json::from_value(settings.clone()).context("Trojan outbound settings")?;
    let server = match raw.address {
        Some(address) => TrojanServer {
            address,
            port: raw.port,
            password: raw.password,
            email: raw.email,
            level: raw.level,
            flow: raw.flow,
        },
        None => {
            ensure!(raw.servers.len() == 1, "Trojan requires exactly one server");
            raw.servers.into_iter().next().unwrap()
        }
    };
    let user = trojan_user(&TrojanUser {
        password: server.password,
        email: server.email,
        level: server.level,
        flow: server.flow,
    })?;
    Ok(p::proxy::trojan::ClientConfig {
        server: Some(server_endpoint(
            &server.address,
            server.port,
            Some(user),
            "Trojan server",
        )?),
    })
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ShadowsocksServer {
    address: String,
    port: u16,
    method: String,
    password: String,
    email: String,
    level: u32,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ShadowsocksOutbound {
    address: Option<String>,
    port: u16,
    method: String,
    password: String,
    email: String,
    level: u32,
    servers: Vec<ShadowsocksServer>,
}

fn shadowsocks_outbound(
    settings: &Value,
    wire_user: Option<&p::common::protocol::User>,
) -> Result<TypedMessage> {
    let raw: ShadowsocksOutbound =
        serde_json::from_value(settings.clone()).context("Shadowsocks outbound settings")?;
    let server = match raw.address {
        Some(address) => ShadowsocksServer {
            address,
            port: raw.port,
            method: raw.method,
            password: raw.password,
            email: raw.email,
            level: raw.level,
        },
        None => {
            ensure!(
                raw.servers.len() == 1,
                "Shadowsocks requires exactly one server"
            );
            raw.servers.into_iter().next().unwrap()
        }
    };
    if matches!(
        server.method.as_str(),
        "2022-blake3-aes-128-gcm" | "2022-blake3-aes-256-gcm" | "2022-blake3-chacha20-poly1305"
    ) {
        // The 2022 client message carries address/port/method/key only; the
        // account identity fields have no place in it.
        ensure!(
            server.email.is_empty(),
            "Shadowsocks 2022 outbound \"email\" has no representation in the protobuf decoder envelope (the 2022 client message carries address/port/method/password only)"
        );
        ensure!(
            server.level == 0,
            "Shadowsocks 2022 outbound \"level\" has no representation in the protobuf decoder envelope (the 2022 client message carries address/port/method/password only)"
        );
        return Ok(TypedMessage::pack(
            &p::proxy::shadowsocks_2022::ClientConfig {
                address: Some(ip_or_domain(
                    &server.address,
                    "Shadowsocks 2022 server address",
                )?),
                port: u32::from(server.port),
                method: server.method,
                key: server.password,
            },
        ));
    }
    let user = if let Some(user) = wire_user {
        canonical_shadowsocks_user(user)?
    } else {
        ensure!(
            !server.password.is_empty(),
            "Shadowsocks password is not specified."
        );
        user_message(
            &server.email,
            server.level,
            TypedMessage::pack(&p::proxy::shadowsocks::Account {
                password: server.password,
                cipher_type: shadowsocks_cipher(&server.method)?,
                iv_check: false,
            }),
        )
    };
    Ok(TypedMessage::pack(&p::proxy::shadowsocks::ClientConfig {
        server: Some(server_endpoint(
            &server.address,
            server.port,
            Some(user),
            "Shadowsocks server",
        )?),
    }))
}

// ---------------------------------------------------------------------------
// Stream settings (transports and security)
// ---------------------------------------------------------------------------

fn stream_config(stream: &StreamSettings) -> Result<Option<p::transport::internet::StreamConfig>> {
    let network = stream.network.as_str();
    let protocol = match network {
        "" | "tcp" | "raw" => "tcp",
        "ws" | "websocket" => "websocket",
        "httpupgrade" => "httpupgrade",
        "grpc" => "grpc",
        "kcp" | "mkcp" => "mkcp",
        "xhttp" | "splithttp" => "splithttp",
        "masque" => "masque",
        "hysteria" => "hysteria",
        other => bail!("unknown transport {other:?}"),
    };
    // Consistency between each settings object and the selected transport,
    // mirroring `StreamSettings::validate`, so an unvalidated input cannot
    // produce a mixed shape.
    ensure!(
        stream.ws_settings.is_none() || matches!(network, "ws" | "websocket"),
        "wsSettings requires the WebSocket transport"
    );
    ensure!(
        stream.httpupgrade_settings.is_none() || network == "httpupgrade",
        "httpupgradeSettings requires the HTTP Upgrade transport"
    );
    ensure!(
        stream.grpc_settings.is_none() || network == "grpc",
        "grpcSettings requires the gRPC transport"
    );
    ensure!(
        stream.kcp_settings.is_none() || matches!(network, "kcp" | "mkcp"),
        "kcpSettings requires the KCP transport"
    );
    ensure!(
        stream.xhttp_settings.is_none() || matches!(network, "xhttp" | "splithttp"),
        "xhttpSettings requires the xhttp transport"
    );
    ensure!(
        stream.masque_settings.is_none() || network == "masque",
        "masqueSettings requires the MASQUE transport"
    );
    ensure!(
        stream.hysteria_settings.is_none() || network == "hysteria",
        "hysteriaSettings requires the Hysteria transport"
    );
    ensure!(
        stream.tls_settings.is_none() || stream.security == "tls",
        "tlsSettings requires security \"tls\""
    );
    ensure!(
        stream.reality_settings.is_none() || stream.security == "reality",
        "realitySettings requires security \"reality\""
    );
    if network.is_empty()
        && stream.security.is_empty()
        && stream.tls_settings.is_none()
        && stream.reality_settings.is_none()
        && stream.xhttp_settings.is_none()
        && stream.ws_settings.is_none()
        && stream.httpupgrade_settings.is_none()
        && stream.grpc_settings.is_none()
        && stream.kcp_settings.is_none()
        && stream.tcp_settings.is_none()
        && stream.masque_settings.is_none()
        && stream.hysteria_settings.is_none()
        && stream.finalmask.is_none()
        && stream.sockopt.is_none()
        && !stream.wire_http_header_identity
    {
        // An all-default streamSettings is absent from the proto, exactly like
        // Go's builder when the JSON key is missing.
        return Ok(None);
    }
    let mut config = p::transport::internet::StreamConfig {
        protocol_name: protocol.to_owned(),
        socket_settings: stream.sockopt.as_ref().map(socket_settings).transpose()?,
        ..Default::default()
    };
    let mut transport = match protocol {
        "tcp" => stream.tcp_settings.as_ref().map(tcp_settings).transpose()?,
        "websocket" => stream
            .ws_settings
            .as_ref()
            .map(websocket_settings)
            .transpose()?,
        "httpupgrade" => stream
            .httpupgrade_settings
            .as_ref()
            .map(httpupgrade_settings)
            .transpose()?,
        "grpc" => stream
            .grpc_settings
            .as_ref()
            .map(grpc_settings)
            .transpose()?,
        "mkcp" => stream.kcp_settings.as_ref().map(kcp_settings).transpose()?,
        "masque" => stream
            .masque_settings
            .as_ref()
            .map(masque_settings)
            .transpose()?,
        "hysteria" => stream
            .hysteria_settings
            .as_ref()
            .map(hysteria_settings)
            .transpose()?,
        _ => stream
            .xhttp_settings
            .as_ref()
            .map(xhttp_settings)
            .transpose()?,
    };
    if stream.wire_http_header_identity {
        ensure!(
            protocol == "tcp",
            "protobuf HTTP identity header requires TCP"
        );
        let mut tcp: p::transport::internet::tcp::Config = transport
            .as_ref()
            .map(|typed| typed.unpack())
            .transpose()?
            .unwrap_or_default();
        tcp.header_settings = Some(TypedMessage::pack(
            &p::transport::internet::headers::http::Config::default(),
        ));
        transport = Some(TypedMessage::pack(&tcp));
    }
    if let Some(value) = &stream.finalmask {
        let mask = crate::transport::finalmask::FinalMaskSettings::from_value(value)?;
        mask.validate()?;
        config.quic_params = mask.quic_params.as_ref().map(quic_params).transpose()?;
    }
    if let Some(settings) = transport {
        config.transport_settings = vec![p::transport::internet::TransportConfig {
            protocol_name: protocol.to_owned(),
            settings: Some(settings),
        }];
    }
    match stream.security.as_str() {
        "" | "none" => (),
        "tls" => {
            let tls = tls_config(
                stream
                    .tls_settings
                    .as_ref()
                    .unwrap_or(&serde_json::json!({})),
            )?;
            config.security_type = "xray.transport.internet.tls.Config".into();
            config.security_settings = vec![TypedMessage::pack(&tls)];
        }
        "reality" => {
            let reality = reality_config(
                stream
                    .reality_settings
                    .as_ref()
                    .context("REALITY requires realitySettings")?,
            )?;
            config.security_type = "xray.transport.internet.reality.Config".into();
            config.security_settings = vec![TypedMessage::pack(&reality)];
        }
        other => bail!("unknown security {other:?}"),
    }
    Ok(Some(config))
}

fn socket_settings(value: &Value) -> Result<p::transport::internet::SocketConfig> {
    use crate::transport::sockopt::{
        AddressPortStrategy, DomainStrategy, SockoptSettings, TProxyMode, TfoSetting,
    };
    let raw = SockoptSettings::from_value(value)?;
    // Validation of application/backend support belongs to StreamSettings;
    // conversion retains every socket field and materializes Go defaults.
    let happy = raw.happy_eyeballs.unwrap_or_default();
    Ok(p::transport::internet::SocketConfig {
        mark: raw.mark,
        tfo: match raw.tcp_fast_open.unwrap_or(TfoSetting::Skip) {
            TfoSetting::Skip => 0,
            TfoSetting::Disable => -1,
            TfoSetting::Enable(queue) => queue,
        },
        tproxy: TProxyMode::parse(&raw.tproxy) as i32,
        receive_original_dest_address: raw.receive_original_dest_address,
        accept_proxy_protocol: raw.accept_proxy_protocol,
        domain_strategy: DomainStrategy::parse(&raw.domain_strategy)? as i32,
        dialer_proxy: raw.dialer_proxy,
        tcp_keep_alive_interval: raw.tcp_keep_alive_interval,
        tcp_keep_alive_idle: raw.tcp_keep_alive_idle,
        tcp_congestion: raw.tcp_congestion,
        interface: raw.interface,
        v6only: raw.v6only,
        tcp_window_clamp: raw.tcp_window_clamp,
        tcp_user_timeout: raw.tcp_user_timeout,
        tcp_max_seg: raw.tcp_max_seg,
        penetrate: raw.penetrate,
        tcp_mptcp: raw.tcp_mptcp,
        custom_sockopt: raw
            .custom_sockopt
            .into_iter()
            .map(|entry| p::transport::internet::CustomSockopt {
                system: entry.system,
                network: entry.network,
                level: entry.level,
                opt: entry.opt,
                value: entry.value,
                r#type: entry.kind,
            })
            .collect(),
        address_port_strategy: AddressPortStrategy::parse(&raw.address_port_strategy)? as i32,
        happy_eyeballs: Some(p::transport::internet::HappyEyeballsConfig {
            prioritize_ipv6: happy.prioritize_ipv6,
            interleave: happy.interleave,
            try_delay_ms: happy.try_delay_ms,
            max_concurrent_try: happy.max_concurrent_try,
        }),
        trusted_x_forwarded_for: raw.trusted_x_forwarded_for,
    })
}

fn tcp_settings(value: &Value) -> Result<TypedMessage> {
    let parsed = crate::transport::headers::HeaderSettings::from_value(
        value
            .get("header")
            .context("tcpSettings.header is absent")?,
    )?;
    Ok(TypedMessage::pack(&p::transport::internet::tcp::Config {
        header_settings: Some(parsed.to_protobuf()?),
        accept_proxy_protocol: value
            .get("acceptProxyProtocol")
            .and_then(Value::as_bool)
            .unwrap_or(false),
    }))
}

fn masque_settings(value: &Value) -> Result<TypedMessage> {
    let raw = crate::transport::masque::Settings::from_value(value)?;
    let mut path = raw.path;
    for (from, to) in [
        ("{target}", "*"),
        ("{ipproto}", "*"),
        ("{?target,ipproto}", "?target=*&ipproto=*"),
        ("{?ipproto,target}", "?ipproto=*&target=*"),
        ("{&target,ipproto}", "&target=*&ipproto=*"),
        ("{&ipproto,target}", "&ipproto=*&target=*"),
    ] {
        path = path.replace(from, to);
    }
    ensure!(
        !path.contains(['{', '}']),
        "MASQUE path has an unsupported URI template expression"
    );
    Ok(TypedMessage::pack(
        &p::transport::internet::masque::Config {
            host: raw.host,
            path,
            headers: raw.headers.into_iter().collect(),
        },
    ))
}

fn hysteria_settings(value: &Value) -> Result<TypedMessage> {
    let raw = crate::transport::hysteria_endpoint::HysteriaTransportSettings::from_value(value)?;
    raw.validate()?;
    Ok(TypedMessage::pack(
        &p::transport::internet::hysteria::Config {
            auth: raw.auth,
            udp_idle_timeout: if raw.udp_idle_timeout == 0 {
                60
            } else {
                raw.udp_idle_timeout
            },
            masq_type: raw.masquerade.kind,
            masq_file: raw.masquerade.dir,
            masq_url: raw.masquerade.url,
            masq_url_rewrite_host: raw.masquerade.rewrite_host,
            masq_url_x_forwarded: raw.masquerade.x_forwarded,
            masq_url_insecure: raw.masquerade.insecure,
            masq_string: raw.masquerade.content,
            masq_string_headers: raw.masquerade.headers.into_iter().collect(),
            masq_string_status_code: raw.masquerade.status_code,
        },
    ))
}

fn quic_params(
    raw: &crate::transport::finalmask::QuicParamsSettings,
) -> Result<p::transport::internet::QuicParams> {
    raw.validate()?;
    Ok(p::transport::internet::QuicParams {
        congestion: raw.congestion.to_ascii_lowercase(),
        bbr_profile: raw.bbr_profile.to_ascii_lowercase(),
        brutal_up: crate::transport::finalmask::parse_bandwidth(&raw.brutal_up)?,
        brutal_down: crate::transport::finalmask::parse_bandwidth(&raw.brutal_down)?,
        brutal_disable_loss_compensation: raw.brutal_disable_loss_compensation,
        init_stream_receive_window: raw.init_stream_receive_window,
        max_stream_receive_window: raw.max_stream_receive_window,
        init_conn_receive_window: raw.init_connection_receive_window,
        max_conn_receive_window: raw.max_connection_receive_window,
        max_idle_timeout: raw.max_idle_timeout,
        keep_alive_period: raw.keep_alive_period,
        disable_path_mtu_discovery: raw.disable_path_mtu_discovery,
        disable_chrome_parrot: raw.disable_chrome_parrot,
        disable_gso: raw.disable_gso,
        max_incoming_streams: raw.max_incoming_streams,
        disable_stateless_reset: raw.disable_stateless_reset,
    })
}

/// `wsSettings` → the websocket message, through the native parser so the
/// `?ed=` extraction and the legacy `headers.host` migration match Go.
fn websocket_settings(value: &Value) -> Result<TypedMessage> {
    let parsed = crate::transport::websocket::Config::from_json(value)
        .map_err(|error| anyhow::anyhow!("invalid WebSocket settings: {error}"))?;
    Ok(TypedMessage::pack(
        &p::transport::internet::websocket::Config {
            host: parsed.host,
            path: parsed.path,
            header: parsed.headers.into_iter().collect(),
            ed: u32::try_from(parsed.early_data_limit)
                .context("WebSocket early-data limit exceeds the protobuf uint32")?,
            heartbeat_period: u32::try_from(parsed.heartbeat_period.as_secs())
                .context("WebSocket heartbeat period exceeds the protobuf uint32")?,
            accept_proxy_protocol: false,
        },
    ))
}

fn httpupgrade_settings(value: &Value) -> Result<TypedMessage> {
    let parsed = crate::transport::httpupgrade::HttpUpgradeConfig::from_json(value)
        .map_err(|error| anyhow::anyhow!("invalid HTTP Upgrade settings: {error}"))?;
    Ok(TypedMessage::pack(
        &p::transport::internet::httpupgrade::Config {
            host: parsed.host,
            path: parsed.path,
            header: parsed.headers.into_iter().collect(),
            ed: parsed.early_data,
            accept_proxy_protocol: false,
        },
    ))
}

/// `kcpSettings` → the mkcp message with Go's defaults materialized (Go's
/// builder starts from `CreateTransportConfig`, so the six numeric fields
/// are always present on the wire).
fn kcp_settings(value: &Value) -> Result<TypedMessage> {
    let parsed = crate::transport::kcp::Config::from_json(value)?;
    Ok(TypedMessage::pack(&p::transport::internet::kcp::Config {
        mtu: u32::try_from(parsed.mtu).context("KCP MTU exceeds the protobuf uint32")?,
        tti: parsed.tti_ms,
        uplink_capacity: parsed.uplink_capacity,
        downlink_capacity: parsed.downlink_capacity,
        cwnd_multiplier: parsed.cwnd_multiplier,
        max_sending_window: u32::try_from(parsed.max_sending_window)
            .context("KCP maxSendingWindow exceeds the protobuf uint32")?,
    }))
}

/// `grpcSettings` → the gRPC message; the native gate rejects keepalive
/// settings the decoder carries but the round trip could not re-validate.
fn grpc_settings(value: &Value) -> Result<TypedMessage> {
    let raw: crate::transport::grpc::Config =
        serde_json::from_value(value.clone()).context("invalid gRPC settings")?;
    raw.validate()
        .map_err(|error| anyhow::anyhow!("unsupported gRPC settings: {error}"))?;
    Ok(TypedMessage::pack(
        &p::transport::internet::grpc::encoding::Config {
            authority: raw.authority,
            service_name: raw.service_name,
            multi_mode: raw.multi_mode,
            // Go's GRPCConfig.Build clamps nonpositive values to zero.
            idle_timeout: raw.idle_timeout.max(0),
            health_check_timeout: raw.health_check_timeout.max(0),
            permit_without_stream: raw.permit_without_stream,
            initial_windows_size: raw.initial_windows_size.max(0),
            user_agent: raw.user_agent,
        },
    ))
}

/// One `from-to` range in either the number or string form the native XHTTP
/// parser accepts; zero is the parser's default (absent).
#[derive(Deserialize)]
#[serde(untagged)]
enum RangeJson {
    Number(i64),
    Text(String),
}

fn range(
    value: Option<&RangeJson>,
    key: &str,
) -> Result<Option<p::transport::internet::splithttp::RangeConfig>> {
    let Some(value) = value else {
        return Ok(None);
    };
    let (from, to) = match value {
        RangeJson::Number(number) => (*number, *number),
        RangeJson::Text(text) => match text.parse::<i64>() {
            Ok(number) => (number, number),
            Err(_) => {
                let separator = text
                    .char_indices()
                    .skip(1)
                    .find(|(_, ch)| *ch == '-')
                    .map(|(index, _)| index)
                    .with_context(|| format!("invalid {key} range {text:?}"))?;
                (
                    text[..separator]
                        .parse::<i64>()
                        .with_context(|| format!("invalid {key} range {text:?}"))?,
                    text[separator + 1..]
                        .parse::<i64>()
                        .with_context(|| format!("invalid {key} range {text:?}"))?,
                )
            }
        },
    };
    if from == 0 && to == 0 {
        return Ok(None);
    }
    ensure!(
        to != 0,
        "{key} range with a zero upper bound is not carried by the protobuf decoder envelope (the decoder drops it)"
    );
    Ok(Some(p::transport::internet::splithttp::RangeConfig {
        from: i32::try_from(from).with_context(|| format!("{key} range exceeds int32"))?,
        to: i32::try_from(to).with_context(|| format!("{key} range exceeds int32"))?,
    }))
}

/// `xhttpSettings` under the decoder's key set: the keys the decoder refuses
/// (xmux/downloadSettings/sessionIDTable/sessionIDLength) are unknown here
/// and named by serde, and `extra` merges like Go's builder.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct XhttpJson {
    host: String,
    path: String,
    mode: String,
    headers: Option<std::collections::BTreeMap<String, String>>,
    #[serde(rename = "noGRPCHeader")]
    no_grpc_header: bool,
    #[serde(rename = "noSSEHeader")]
    no_sse_header: bool,
    #[serde(rename = "xPaddingBytes")]
    x_padding_bytes: Option<RangeJson>,
    #[serde(rename = "xPaddingObfsMode")]
    x_padding_obfs_mode: bool,
    #[serde(rename = "xPaddingKey")]
    x_padding_key: String,
    #[serde(rename = "xPaddingHeader")]
    x_padding_header: String,
    #[serde(rename = "xPaddingPlacement")]
    x_padding_placement: String,
    #[serde(rename = "xPaddingMethod")]
    x_padding_method: String,
    #[serde(rename = "uplinkHTTPMethod")]
    uplink_http_method: String,
    #[serde(rename = "sessionIDPlacement")]
    session_id_placement: String,
    #[serde(rename = "sessionIDKey")]
    session_id_key: String,
    #[serde(rename = "seqPlacement")]
    seq_placement: String,
    #[serde(rename = "seqKey")]
    seq_key: String,
    #[serde(rename = "uplinkDataPlacement")]
    uplink_data_placement: String,
    #[serde(rename = "uplinkDataKey")]
    uplink_data_key: String,
    #[serde(rename = "uplinkChunkSize")]
    uplink_chunk_size: Option<RangeJson>,
    #[serde(rename = "scMaxEachPostBytes")]
    sc_max_each_post_bytes: Option<RangeJson>,
    #[serde(rename = "scMinPostsIntervalMs")]
    sc_min_posts_interval_ms: Option<RangeJson>,
    #[serde(rename = "scStreamUpServerSecs")]
    sc_stream_up_server_secs: Option<RangeJson>,
    #[serde(rename = "scMaxBufferedPosts")]
    sc_max_buffered_posts: i64,
    #[serde(rename = "serverMaxHeaderBytes")]
    server_max_header_bytes: i32,
    /// Go's `sessionIDTable` (predefined names are resolved by the transport).
    #[serde(rename = "sessionIDTable")]
    session_id_table: String,
    /// Go's `sessionIDLength` Int32Range.
    #[serde(rename = "sessionIDLength")]
    session_id_length: Option<RangeJson>,
    /// Go's `xmux` object, validated and defaulted by the same policy the
    /// decoder and the transport itself use.
    xmux: Option<Value>,
    /// Go's `downloadSettings`: a nested full `StreamConfig`.
    #[serde(rename = "downloadSettings")]
    download_settings: Option<StreamSettings>,
}

fn xhttp_settings(value: &Value) -> Result<TypedMessage> {
    let object = value
        .as_object()
        .context("xhttpSettings must be an object")?;
    // Go replaces the settings with `extra`, retaining only host/path/mode.
    let mut merged = if let Some(extra) = object.get("extra").filter(|value| !value.is_null()) {
        let mut extra = extra
            .as_object()
            .context("xhttpSettings extra must be an object")?
            .clone();
        for key in ["host", "path", "mode"] {
            extra.insert(
                key.into(),
                object
                    .get(key)
                    .cloned()
                    .unwrap_or(Value::String(String::new())),
            );
        }
        extra
    } else {
        object.clone()
    };
    // Null values are absent, like the native parser.
    merged.retain(|_, value| !value.is_null());
    let raw: XhttpJson =
        serde_json::from_value(Value::Object(merged)).context("invalid XHTTP settings")?;
    ensure!(
        raw.sc_max_buffered_posts >= 0,
        "scMaxBufferedPosts cannot be negative"
    );
    ensure!(
        raw.server_max_header_bytes >= 0,
        "serverMaxHeaderBytes cannot be negative"
    );
    // Go's `SplitHTTPConfig.Build` validates `xmux` (mutual exclusion, its range
    // spellings) and materialises the all-zero defaults; the nested
    // `downloadSettings` goes through the same StreamConfig builder as the
    // outbound stream itself.
    let xmux = raw
        .xmux
        .as_ref()
        .map(|value| {
            crate::transport::xhttp::xmux::Config::from_json(Some(value))
                .context("invalid XHTTP xmux")
                .map(|config| config.ranges())
        })
        .transpose()?;
    let download = match raw.download_settings.as_ref() {
        None => None,
        Some(settings) => Some(stream_config(settings)?.with_context(|| {
            "downloadSettings must select a transport (Go's builder defaults it to tcp, which its XHTTP downloader refuses)"
        })?),
    };
    Ok(TypedMessage::pack(
        &p::transport::internet::splithttp::Config {
            host: raw.host,
            path: raw.path,
            mode: raw.mode,
            headers: raw.headers.unwrap_or_default().into_iter().collect(),
            no_grpc_header: raw.no_grpc_header,
            no_sse_header: raw.no_sse_header,
            x_padding_obfs_mode: raw.x_padding_obfs_mode,
            x_padding_key: raw.x_padding_key,
            x_padding_header: raw.x_padding_header,
            x_padding_placement: raw.x_padding_placement,
            x_padding_method: raw.x_padding_method,
            uplink_http_method: raw.uplink_http_method,
            session_id_placement: raw.session_id_placement,
            session_id_key: raw.session_id_key,
            seq_placement: raw.seq_placement,
            seq_key: raw.seq_key,
            uplink_data_placement: raw.uplink_data_placement,
            uplink_data_key: raw.uplink_data_key,
            x_padding_bytes: range(raw.x_padding_bytes.as_ref(), "xPaddingBytes")?,
            sc_max_each_post_bytes: range(
                raw.sc_max_each_post_bytes.as_ref(),
                "scMaxEachPostBytes",
            )?,
            sc_min_posts_interval_ms: range(
                raw.sc_min_posts_interval_ms.as_ref(),
                "scMinPostsIntervalMs",
            )?,
            sc_stream_up_server_secs: range(
                raw.sc_stream_up_server_secs.as_ref(),
                "scStreamUpServerSecs",
            )?,
            uplink_chunk_size: range(raw.uplink_chunk_size.as_ref(), "uplinkChunkSize")?,
            sc_max_buffered_posts: raw.sc_max_buffered_posts,
            server_max_header_bytes: raw.server_max_header_bytes,
            session_id_table: raw.session_id_table,
            session_id_length: range(raw.session_id_length.as_ref(), "sessionIDLength")?,
            xmux: xmux.map(|ranges| {
                let pair = |range: Option<(i32, i32)>| {
                    range.map(
                        |(from, to)| p::transport::internet::splithttp::RangeConfig { from, to },
                    )
                };
                p::transport::internet::splithttp::XmuxConfig {
                    max_concurrency: pair(ranges.max_concurrency),
                    max_connections: pair(ranges.max_connections),
                    c_max_reuse_times: pair(ranges.c_max_reuse_times),
                    h_max_request_times: pair(ranges.h_max_request_times),
                    h_max_reusable_secs: pair(ranges.h_max_reusable_secs),
                    h_keep_alive_period: ranges.h_keep_alive_period,
                }
            }),
            download_settings: download,
        },
    ))
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StringListJson {
    List(Vec<String>),
    Text(String),
}

fn string_list(value: Option<StringListJson>) -> Vec<String> {
    match value {
        Some(StringListJson::List(list)) => list,
        Some(StringListJson::Text(text)) => text.split(',').map(str::to_owned).collect(),
        None => Vec::new(),
    }
}

/// `tlsSettings` under the decoder's key set: the verification/ECH keys the
/// decoder rejects are unknown here and named by serde.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TlsJson {
    #[serde(rename = "allowInsecure")]
    allow_insecure: bool,
    certificates: Vec<TlsCertJson>,
    #[serde(rename = "serverName")]
    server_name: String,
    alpn: Option<StringListJson>,
    #[serde(rename = "enableSessionResumption")]
    enable_session_resumption: bool,
    #[serde(rename = "disableSystemRoot")]
    disable_system_root: bool,
    #[serde(rename = "minVersion")]
    min_version: String,
    #[serde(rename = "maxVersion")]
    max_version: String,
    #[serde(rename = "cipherSuites")]
    cipher_suites: String,
    fingerprint: String,
    #[serde(rename = "rejectUnknownSni")]
    reject_unknown_sni: bool,
    #[serde(rename = "curvePreferences")]
    curve_preferences: Option<StringListJson>,
    #[serde(rename = "masterKeyLog")]
    master_key_log: String,
    #[serde(rename = "pinnedPeerCertSha256")]
    pinned_peer_cert_sha256: String,
    #[serde(rename = "verifyPeerCertByName")]
    verify_peer_cert_by_name: String,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TlsCertJson {
    #[serde(rename = "certificateFile")]
    certificate_file: String,
    certificate: Vec<String>,
    #[serde(rename = "keyFile")]
    key_file: String,
    key: Vec<String>,
    usage: String,
    #[serde(rename = "ocspStapling")]
    ocsp_stapling: u64,
    #[serde(rename = "oneTimeLoading")]
    one_time_loading: bool,
    #[serde(rename = "buildChain")]
    build_chain: bool,
}

fn tls_config(value: &Value) -> Result<p::transport::internet::tls::Config> {
    let raw: TlsJson = serde_json::from_value(value.clone()).context("invalid TLS settings")?;
    ensure!(
        !raw.allow_insecure,
        "TLS allowInsecure has been removed; configure a trusted certificate instead"
    );
    let pinned_peer_cert_sha256 = raw
        .pinned_peer_cert_sha256
        .split(',')
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(|pin| {
            let pin = pin.replace(':', "");
            ensure!(
                pin.len() == 64,
                "TLS pinnedPeerCertSha256 must contain 32-byte SHA256 hashes"
            );
            pin.as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| {
                    let digit = |byte: u8| match byte {
                        b'0'..=b'9' => Some(byte - b'0'),
                        b'a'..=b'f' => Some(byte - b'a' + 10),
                        b'A'..=b'F' => Some(byte - b'A' + 10),
                        _ => None,
                    };
                    Ok(
                        (digit(pair[0]).context("invalid TLS certificate pin hex")? << 4)
                            | digit(pair[1]).context("invalid TLS certificate pin hex")?,
                    )
                })
                .collect::<Result<Vec<_>>>()
        })
        .collect::<Result<_>>()?;
    Ok(p::transport::internet::tls::Config {
        server_name: raw.server_name,
        next_protocol: string_list(raw.alpn),
        enable_session_resumption: raw.enable_session_resumption,
        disable_system_root: raw.disable_system_root,
        min_version: raw.min_version,
        max_version: raw.max_version,
        cipher_suites: raw.cipher_suites,
        fingerprint: raw.fingerprint.to_ascii_lowercase(),
        reject_unknown_sni: raw.reject_unknown_sni,
        master_key_log: raw.master_key_log,
        pinned_peer_cert_sha256,
        verify_peer_cert_by_name: raw
            .verify_peer_cert_by_name
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
            .collect(),
        curve_preferences: string_list(raw.curve_preferences),
        certificate: raw
            .certificates
            .iter()
            .map(tls_certificate)
            .collect::<Result<_>>()?,
        ..Default::default()
    })
}

/// One `certificates` entry → the TLS certificate message, mirroring Go's
/// `TLSCertConfig.Build`: files are read and embedded as the initial PEM
/// snapshot (Go embeds the snapshot even when reload paths exist), and
/// `oneTimeLoading` defaults to true when no paths are given.
fn tls_certificate(cert: &TlsCertJson) -> Result<p::transport::internet::tls::Certificate> {
    let certificate = if !cert.certificate_file.is_empty() {
        std::fs::read(crate::transport::tls::certificate_path(
            &cert.certificate_file,
        ))
        .with_context(|| {
            format!(
                "cannot read the TLS certificate file {:?}",
                cert.certificate_file
            )
        })?
    } else if !cert.certificate.is_empty() {
        cert.certificate.join("\n").into_bytes()
    } else {
        bail!(
            "TLS certificate with neither \"certificate\" nor \"certificateFile\" cannot be represented (both file and bytes are empty)"
        );
    };
    let key = if !cert.key_file.is_empty() {
        Some(
            std::fs::read(crate::transport::tls::certificate_path(&cert.key_file))
                .with_context(|| format!("cannot read the TLS key file {:?}", cert.key_file))?,
        )
    } else if !cert.key.is_empty() {
        Some(cert.key.join("\n").into_bytes())
    } else {
        None
    };
    let usage = match cert.usage.to_ascii_lowercase().as_str() {
        "" | "encipherment" => 0,
        "verify" => 1,
        "issue" => 2,
        other => bail!("TLS certificate usage {other:?} is not supported"),
    };
    ensure!(
        cert.ocsp_stapling == 0,
        "TLS certificate ocspStapling is not implemented in the native TLS transport"
    );
    Ok(p::transport::internet::tls::Certificate {
        certificate,
        key: key.unwrap_or_default(),
        usage,
        ocsp_stapling: cert.ocsp_stapling,
        certificate_path: cert.certificate_file.clone(),
        key_path: cert.key_file.clone(),
        one_time_loading: (cert.certificate_file.is_empty() && cert.key_file.is_empty())
            || cert.one_time_loading,
        build_chain: cert.build_chain,
    })
}

/// `realitySettings` under the decoder's client key set: the server keys
/// (dest/serverNames/privateKey/shortIds/...) are unknown here and named by
/// serde, which is how inbound REALITY is refused.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
struct RealityClientJson {
    show: bool,
    fingerprint: String,
    server_name: String,
    spider_x: String,
    master_key_log: String,
    password: String,
    public_key: String,
    short_id: String,
    mldsa65_verify: String,
}

fn reality_config(value: &Value) -> Result<p::transport::internet::reality::Config> {
    if value.get("target").is_some() || value.get("dest").is_some() {
        let config = crate::transport::reality_inbound::InboundConfig::from_value(value)?;
        let private_key = URL_SAFE_NO_PAD.decode(
            value
                .get("privateKey")
                .and_then(Value::as_str)
                .context("REALITY privateKey is required")?,
        )?;
        return Ok(p::transport::internet::reality::Config {
            dest: config.dest,
            r#type: config.dest_type,
            xver: u64::from(config.xver),
            server_names: config.server_names,
            private_key,
            min_client_ver: config.min_client_ver.map(Vec::from).unwrap_or_default(),
            max_client_ver: config.max_client_ver.map(Vec::from).unwrap_or_default(),
            max_time_diff: u64::try_from(config.max_time_diff.as_millis())?,
            short_ids: config.short_ids.into_iter().map(Vec::from).collect(),
            master_key_log: value
                .get("masterKeyLog")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .into(),
            ..Default::default()
        });
    }
    let raw: RealityClientJson =
        serde_json::from_value(value.clone()).context("invalid REALITY client settings")?;
    let key_input = if raw.password.is_empty() {
        raw.public_key.clone()
    } else {
        raw.password.clone()
    };
    let public_key = URL_SAFE_NO_PAD
        .decode(key_input)
        .context("invalid REALITY public key base64")?;
    ensure!(
        public_key.len() == 32,
        "REALITY public key must contain 32 bytes"
    );
    let short_id = crate::transport::reality::decode_short_id(&raw.short_id)
        .map_err(|error| anyhow::anyhow!("invalid REALITY shortId: {error:?}"))?;
    let mldsa65_verify = if raw.mldsa65_verify.is_empty() {
        Vec::new()
    } else {
        let key = URL_SAFE_NO_PAD
            .decode(&raw.mldsa65_verify)
            .context("invalid REALITY ML-DSA verification key base64")?;
        ensure!(
            key.len() == 1952,
            "REALITY ML-DSA-65 verification key must contain 1952 bytes"
        );
        key
    };
    // spiderX is carried verbatim: Go's builder also parses its query into
    // spiderY, which the decoder rejects, so the verbatim string (empty in
    // every validated config — the native client has no spider camouflage)
    // is the only form that survives the round trip.
    Ok(p::transport::internet::reality::Config {
        show: raw.show,
        fingerprint: raw.fingerprint.to_ascii_lowercase(),
        server_name: raw.server_name,
        spider_x: raw.spider_x,
        master_key_log: raw.master_key_log,
        public_key,
        short_id: short_id.to_vec(),
        mldsa65_verify,
        ..Default::default()
    })
}

// ---------------------------------------------------------------------------
// Apps
// ---------------------------------------------------------------------------

fn log_app(log: Option<&LogConfig>) -> p::app::log::Config {
    let Some(log) = log else {
        // Go's DefaultLogConfig: access disabled, error on the console at
        // warning severity.
        return p::app::log::Config {
            access_log_type: 0,
            error_log_type: 1,
            error_log_level: 2,
            ..Default::default()
        };
    };
    let destination = |value: &str| match value {
        "none" => (0, String::new()),
        "" => (1, String::new()),
        path => (2, path.to_owned()),
    };
    let (access_type, access_path) = destination(&log.access);
    let (error_type, error_path) = destination(&log.error);
    let mut out = p::app::log::Config {
        access_log_type: access_type,
        access_log_path: access_path,
        error_log_type: error_type,
        error_log_path: error_path,
        enable_dns_log: log.dns_log,
        mask_address: log.mask_address.clone(),
        error_log_level: 0,
    };
    match log.loglevel.to_ascii_lowercase().as_str() {
        "debug" => out.error_log_level = 4,
        "info" => out.error_log_level = 3,
        "error" => out.error_log_level = 1,
        "none" => {
            out.access_log_type = 0;
            out.error_log_type = 0;
        }
        _ => out.error_log_level = 2,
    }
    out
}

fn policy_app(policy: &crate::features::PolicyConfig) -> Result<p::app::policy::Config> {
    let mut out = p::app::policy::Config::default();
    for (level, entry) in &policy.levels {
        // A null level entry is ignored, as in Go's PolicyConfig.Build.
        let Some(entry) = entry else { continue };
        let buffer = match entry.buffer_size {
            None => None,
            Some(-1) => Some(p::app::policy::policy::Buffer { connection: -1 }),
            Some(kib) => {
                ensure!(
                    (0..=2_097_151).contains(&kib),
                    "policy level {level} bufferSize {kib} KiB exceeds the protobuf int32 byte field"
                );
                Some(p::app::policy::policy::Buffer {
                    connection: kib * 1024,
                })
            }
        };
        out.level.insert(
            *level,
            p::app::policy::Policy {
                timeout: Some(p::app::policy::policy::Timeout {
                    handshake: entry
                        .handshake
                        .map(|value| p::app::policy::Second { value }),
                    connection_idle: entry
                        .conn_idle
                        .map(|value| p::app::policy::Second { value }),
                    uplink_only: entry
                        .uplink_only
                        .map(|value| p::app::policy::Second { value }),
                    downlink_only: entry
                        .downlink_only
                        .map(|value| p::app::policy::Second { value }),
                }),
                stats: Some(p::app::policy::policy::Stats {
                    user_uplink: entry.stats_user_uplink,
                    user_downlink: entry.stats_user_downlink,
                    user_online: entry.stats_user_online,
                }),
                buffer,
            },
        );
    }
    if let Some(system) = &policy.system {
        out.system = Some(p::app::policy::SystemPolicy {
            stats: Some(p::app::policy::system_policy::Stats {
                inbound_uplink: system.stats_inbound_uplink,
                inbound_downlink: system.stats_inbound_downlink,
                outbound_uplink: system.stats_outbound_uplink,
                outbound_downlink: system.stats_outbound_downlink,
            }),
        });
    }
    Ok(out)
}

fn api_app(api: &ApiConfig) -> Result<p::app::commander::Config> {
    ensure!(!api.tag.is_empty(), "API tag cannot be empty");
    let mut services = Vec::new();
    for service in &api.services {
        match service.to_ascii_lowercase().as_str() {
            "statsservice" => services.push(TypedMessage::pack(
                &p::app::stats::command::Config::default(),
            )),
            "loggerservice" => {
                services.push(TypedMessage::pack(&p::app::log::command::Config::default()))
            }
            "observatoryservice" => services.push(TypedMessage::pack(
                &p::core::app::observatory::command::Config::default(),
            )),
            "handlerservice" => services.push(TypedMessage::pack(
                &p::app::proxyman::command::Config::default(),
            )),
            "routingservice" => services.push(TypedMessage::pack(
                &p::app::router::command::Config::default(),
            )),
            "reflectionservice" => services.push(TypedMessage::pack(
                &p::app::commander::ReflectionConfig::default(),
            )),
            other => bail!("unknown API service {other:?}"),
        }
    }
    Ok(p::app::commander::Config {
        tag: api.tag.clone(),
        listen: api.listen.clone(),
        service: services,
    })
}

fn observatory_app(
    observatory: &super::observatory::ObservatoryConfig,
) -> Result<p::core::app::observatory::Config> {
    let interval = crate::router::balancer::parse_duration(&observatory.probe_interval)
        .context("invalid observatory probeInterval")?;
    Ok(p::core::app::observatory::Config {
        subject_selector: observatory.subject_selector.clone(),
        probe_url: observatory.probe_url.clone(),
        probe_interval: interval,
        enable_concurrency: observatory.enable_concurrency,
    })
}

fn routing_app(routing: &RoutingConfig) -> Result<p::app::router::Config> {
    let strategy = match routing.domain_strategy.to_lowercase().as_str() {
        "" | "asis" => 0,
        "ipifnonmatch" => 2,
        "ipondemand" => 3,
        _ => 0,
    };
    Ok(p::app::router::Config {
        domain_strategy: strategy,
        rule: routing
            .rules
            .iter()
            .map(routing_rule)
            .collect::<Result<_>>()?,
        balancing_rule: routing
            .balancers
            .iter()
            .map(|config| {
                use crate::router::balancer::Strategy;
                config.validate()?;
                let (strategy, strategy_settings) = match &config.strategy {
                    Strategy::Random => ("random", None),
                    Strategy::RoundRobin => ("roundrobin", None),
                    Strategy::LeastPing => ("leastping", None),
                    Strategy::LeastLoad(settings) => {
                        ("leastload", Some(TypedMessage::pack(settings)))
                    }
                };
                Ok(p::app::router::BalancingRule {
                    tag: config.tag.clone(),
                    outbound_selector: config.selectors.clone(),
                    fallback_tag: config.fallback_tag.clone(),
                    strategy: strategy.into(),
                    strategy_settings,
                })
            })
            .collect::<Result<_>>()?,
    })
}

fn routing_rule(rule: &RuleConfig) -> Result<p::app::router::RoutingRule> {
    ensure!(
        matches!(rule.r#type.as_str(), "" | "field"),
        "routing rule type {:?} is not carried by the protobuf decoder envelope",
        rule.r#type
    );
    let target_tag = match (rule.outbound_tag.is_empty(), rule.balancer_tag.is_empty()) {
        (false, true) => p::app::router::routing_rule::TargetTag::Tag(rule.outbound_tag.clone()),
        (true, false) => {
            p::app::router::routing_rule::TargetTag::BalancingTag(rule.balancer_tag.clone())
        }
        _ => bail!("routing rule requires exactly one of outboundTag or balancerTag"),
    };
    let mut networks = Vec::new();
    for entry in rule.network.split(',') {
        match entry {
            "" => (),
            "tcp" => networks.push(2),
            "udp" => networks.push(3),
            other => bail!("unknown routing network {other:?}"),
        }
    }
    // Go's parseFieldRule: `sourceIP` falls back to `source`.
    let source = if rule.source_ip.is_empty() {
        &rule.source
    } else {
        &rule.source_ip
    };
    Ok(p::app::router::RoutingRule {
        target_tag: Some(target_tag),
        rule_tag: rule.rule_tag.clone(),
        domain: rule
            .domain
            .iter()
            .map(|value| domain_rule(value))
            .collect::<Result<_>>()?,
        ip: rule
            .ip
            .iter()
            .map(|value| ip_rule(value))
            .collect::<Result<_>>()?,
        source_ip: source
            .iter()
            .map(|value| ip_rule(value))
            .collect::<Result<_>>()?,
        networks,
        port_list: rule
            .port
            .as_ref()
            .map(rule_port_list)
            .transpose()?
            .map(|range| p::common::net::PortList { range }),
        source_port_list: rule
            .source_port
            .as_ref()
            .map(rule_port_list)
            .transpose()?
            .map(|range| p::common::net::PortList { range }),
        user_email: rule.user.clone(),
        inbound_tag: rule.inbound_tag.clone(),
        protocol: rule.protocol.clone(),
        attributes: rule.attrs.clone(),
        webhook: rule
            .webhook
            .as_ref()
            .filter(|webhook| !webhook.url.is_empty())
            .map(|webhook| p::app::router::WebhookConfig {
                url: webhook.url.clone(),
                deduplication: webhook.deduplication,
                headers: webhook.headers.clone().into_iter().collect(),
            }),
        ..Default::default()
    })
}

fn rule_port_list(spec: &RulePortSpec) -> Result<Vec<p::common::net::PortRange>> {
    match spec {
        RulePortSpec::Number(port) => Ok(vec![p::common::net::PortRange {
            from: u32::from(*port),
            to: u32::from(*port),
        }]),
        RulePortSpec::List(list) => list
            .split(',')
            .map(|item| {
                let (from, to) = match item.trim().split_once('-') {
                    Some((from, to)) => (
                        from.trim()
                            .parse::<u16>()
                            .with_context(|| format!("invalid port {item:?}"))?,
                        to.trim()
                            .parse::<u16>()
                            .with_context(|| format!("invalid port {item:?}"))?,
                    ),
                    None => {
                        let port = item
                            .trim()
                            .parse::<u16>()
                            .with_context(|| format!("invalid port {item:?}"))?;
                        (port, port)
                    }
                };
                ensure!(from <= to, "reversed port range {item:?}");
                Ok(p::common::net::PortRange {
                    from: u32::from(from),
                    to: u32::from(to),
                })
            })
            .collect(),
    }
}

// ---------------------------------------------------------------------------
// Geodata rule parsing (the inverse of the decoder's domain_rule/ip_rule)
// ---------------------------------------------------------------------------

/// Cut leading `!` prefixes, toggling the reverse flag for each one.
fn cut_reverse(rule: &str) -> (&str, bool) {
    let mut rest = rule;
    let mut reverse = false;
    while let Some(tail) = rest.strip_prefix('!') {
        rest = tail;
        reverse = !reverse;
    }
    (rest, reverse)
}

/// One routing `domain` entry → `DomainRule`, following Go's
/// `geodata.ParseDomainRule` (the default match type is Substr, Go's choice
/// for routing rules and sniffing exclusions).
fn domain_rule(rule: &str) -> Result<p::common::geodata::DomainRule> {
    let external = if let Some(code) = rule.strip_prefix("geosite:") {
        Some(format!("geosite.dat:{code}"))
    } else {
        ["ext-domain:", "ext-site:", "ext:"]
            .iter()
            .find_map(|prefix| rule.strip_prefix(prefix))
            .map(str::to_owned)
    };
    let value = if let Some(spec) = external {
        let (file, code) = spec
            .split_once(':')
            .with_context(|| format!("illegal domain rule {rule:?}: syntax error"))?;
        ensure!(!file.is_empty(), "illegal domain rule {rule:?}: empty file");
        ensure!(
            !code.ends_with('@') && !code.contains("@@"),
            "illegal domain rule {rule:?}: empty attr"
        );
        let (code, attrs) = code.split_once('@').unwrap_or((code, ""));
        ensure!(!code.is_empty(), "illegal domain rule {rule:?}: empty code");
        let code = code.to_uppercase();
        // The decoder refuses selectors it cannot format back.
        ensure!(
            !code.contains(':') && !code.contains('@') && !file.contains(':'),
            "domain rule {rule:?} is not representable in the protobuf decoder envelope (unrepresentable geosite selector)"
        );
        p::common::geodata::domain_rule::Value::Geosite(p::common::geodata::GeoSiteRule {
            file: file.to_owned(),
            code,
            attrs: attrs.to_lowercase(),
        })
    } else if let Some(value) = rule.strip_prefix("regexp:") {
        custom_domain(1, value)
    } else if let Some(value) = rule.strip_prefix("domain:") {
        custom_domain(2, value)
    } else if let Some(value) = rule.strip_prefix("full:") {
        custom_domain(3, value)
    } else if let Some(value) = rule.strip_prefix("keyword:") {
        custom_domain(0, value)
    } else if let Some(substr) = rule.strip_prefix("dotless:") {
        ensure!(
            !substr.contains('.'),
            "illegal domain rule {rule:?}: substr in dotless rule should not contain a dot"
        );
        let value = if substr.is_empty() {
            "^[^.]*$".to_owned()
        } else {
            format!("^[^.]*{substr}[^.]*$")
        };
        custom_domain(1, &value)
    } else {
        custom_domain(0, rule)
    };
    Ok(p::common::geodata::DomainRule { value: Some(value) })
}

fn custom_domain(kind: i32, value: &str) -> p::common::geodata::domain_rule::Value {
    p::common::geodata::domain_rule::Value::Custom(p::common::geodata::Domain {
        r#type: kind,
        value: value.to_owned(),
        ..Default::default()
    })
}

/// One routing `ip`/`source` entry → `IPRule`, following Go's
/// `geodata.ParseIPRule` (geoip/ext codes uppercased, CIDRs with the
/// family's full prefix when absent, IPv4-mapped IPv6 collapsed).
fn ip_rule(rule: &str) -> Result<p::common::geodata::IpRule> {
    let (rest, mut reverse) = cut_reverse(rule);
    let rest = if let Some(code) = rest.strip_prefix("geoip:") {
        format!("ext:geoip.dat:{code}")
    } else {
        rest.to_owned()
    };
    let external = ["ext-ip:", "ext:"]
        .iter()
        .find_map(|prefix| rest.strip_prefix(prefix));
    let value = if let Some(spec) = external {
        let (file, code) = spec
            .split_once(':')
            .with_context(|| format!("illegal IP rule {rule:?}: syntax error"))?;
        ensure!(!file.is_empty(), "illegal IP rule {rule:?}: empty file");
        let (code, code_reverse) = cut_reverse(code);
        reverse ^= code_reverse;
        ensure!(!code.is_empty(), "illegal IP rule {rule:?}: empty code");
        let code = code.to_uppercase();
        ensure!(
            !code.contains(':') && !code.starts_with('!') && !file.contains(':'),
            "IP rule {rule:?} is not representable in the protobuf decoder envelope (unrepresentable geoip selector)"
        );
        p::common::geodata::ip_rule::Value::Geoip(p::common::geodata::GeoIpRule {
            file: file.to_owned(),
            code,
            reverse_match: reverse,
        })
    } else {
        let (ip, prefix) = rest.split_once('/').unwrap_or((rest.as_str(), ""));
        let address = ip
            .parse::<IpAddr>()
            .with_context(|| format!("illegal IP rule {rule:?}: unsupported address family"))?;
        let (bytes, max) = match address {
            IpAddr::V4(value) => (value.octets().to_vec(), 32u32),
            IpAddr::V6(value) => match value.to_ipv4_mapped() {
                Some(v4) => (v4.octets().to_vec(), 32),
                None => (value.octets().to_vec(), 128),
            },
        };
        let prefix = if prefix.is_empty() {
            max
        } else {
            let prefix = prefix.parse::<u32>().with_context(|| {
                format!("illegal IP rule {rule:?}: invalid CIDR prefix length {prefix:?}")
            })?;
            ensure!(
                prefix <= max,
                "illegal IP rule {rule:?}: CIDR prefix length {prefix} exceeds max {max}"
            );
            prefix
        };
        p::common::geodata::ip_rule::Value::Custom(p::common::geodata::CidrRule {
            cidr: Some(p::common::geodata::Cidr { ip: bytes, prefix }),
            reverse_match: reverse,
        })
    };
    Ok(p::common::geodata::IpRule { value: Some(value) })
}

fn sniffing_config(sniffing: &super::SniffingConfig) -> Result<p::app::proxyman::SniffingConfig> {
    let mut dest_override = Vec::new();
    for protocol in sniffing
        .dest_override
        .iter()
        .filter(|_| sniffing.wire_dest_override.is_none())
    {
        match protocol.to_ascii_lowercase().as_str() {
            "http" => dest_override.push("http".to_owned()),
            "tls" | "https" | "ssl" => dest_override.push("tls".to_owned()),
            "quic" => dest_override.push("quic".to_owned()),
            "fakedns" => dest_override.push("fakedns".into()),
            "fakedns+others" => dest_override.push("fakedns".into()),
            other => bail!("unknown sniffing protocol {other:?}"),
        }
    }
    Ok(p::app::proxyman::SniffingConfig {
        enabled: sniffing.enabled,
        destination_override: sniffing.wire_dest_override.clone().unwrap_or(dest_override),
        metadata_only: sniffing.metadata_only,
        route_only: sniffing.route_only,
        domains_excluded: sniffing
            .domains_excluded
            .iter()
            .map(|value| domain_rule(value))
            .collect::<Result<_>>()?,
        ips_excluded: sniffing
            .ips_excluded
            .iter()
            .map(|value| ip_rule(value))
            .collect::<Result<_>>()?,
    })
}

fn dns_app(value: &Value) -> Result<p::app::dns::Config> {
    use crate::dns::app::{DnsAppConfig, HostValue, NameServerConfig, NameServerOptions};
    let raw: DnsAppConfig =
        serde_json::from_value(value.clone()).context("DNS app configuration")?;
    let bytes = |value: Option<IpAddr>| -> Vec<u8> {
        match value {
            None => vec![],
            Some(IpAddr::V4(ip)) => ip.octets().to_vec(),
            Some(IpAddr::V6(ip)) => ip
                .to_ipv4_mapped()
                .map(|ip| ip.octets().to_vec())
                .unwrap_or_else(|| ip.octets().to_vec()),
        }
    };
    let strategy = |value: &str| -> i32 {
        match value.to_ascii_lowercase().as_str() {
            "useip4" | "useipv4" | "use_ip4" | "use_ipv4" | "use_ip_v4" | "use-ip4"
            | "use-ipv4" | "use-ip-v4" => 1,
            "useip6" | "useipv6" | "use_ip6" | "use_ipv6" | "use_ip_v6" | "use-ip6"
            | "use-ipv6" | "use-ip-v6" => 2,
            "usesys" | "usesystem" | "use_sys" | "use_system" | "use-sys" | "use-system" => 3,
            _ => 0,
        }
    };
    let mut name_server = Vec::new();
    let policy_ids = crate::dns::app::assign_policy_ids(&raw.servers);
    for (entry, policy_id) in raw.servers.into_iter().zip(policy_ids) {
        let entry = match entry {
            NameServerConfig::Address(address) => NameServerOptions {
                address,
                ..Default::default()
            },
            NameServerConfig::Options(options) => options,
        };
        let expected = if entry.expected_ips.is_empty() {
            entry.expect_ips
        } else {
            entry.expected_ips
        };
        let filter = |rules: Vec<String>| -> Result<(bool, Vec<p::common::geodata::IpRule>)> {
            let prior = rules.iter().any(|value| value == "*");
            Ok((
                prior,
                rules
                    .iter()
                    .filter(|value| *value != "*")
                    .map(|value| ip_rule(value))
                    .collect::<Result<_>>()?,
            ))
        };
        let (act_prior, expected_ip) = filter(expected)?;
        let (act_unprior, unexpected_ip) = filter(entry.unexpected_ips)?;
        name_server.push(p::app::dns::NameServer {
            address: Some(p::common::net::Endpoint {
                network: 3,
                address: Some(ip_or_domain(&entry.address, "DNS server address")?),
                port: u32::from(entry.port),
            }),
            client_ip: bytes(entry.client_ip),
            skip_fallback: entry.skip_fallback,
            domain: entry
                .domains
                .iter()
                .map(|value| domain_rule(value))
                .collect::<Result<_>>()?,
            expected_ip,
            unexpected_ip,
            act_prior,
            act_unprior,
            query_strategy: strategy(&entry.query_strategy),
            tag: entry.tag,
            timeout_ms: entry.timeout_ms,
            disable_cache: entry.disable_cache,
            serve_stale: entry.serve_stale,
            serve_expired_ttl: entry.serve_expired_ttl,
            final_query: entry.final_query,
            policy_id,
        });
    }
    let mut static_hosts = Vec::new();
    let mut hosts: Vec<_> = raw.hosts.unwrap_or_default().into_iter().collect();
    hosts.extend(raw.host_entries);
    if raw.use_system_hosts {
        hosts.extend(crate::dns::system::read_hosts()?);
    }
    for (name, values) in hosts {
        let values = match values {
            HostValue::Address(value) => vec![value],
            HostValue::Addresses(values) => values,
        };
        let mut addresses = Vec::new();
        let mut proxied_domain = String::new();
        for value in values {
            match value.parse::<IpAddr>() {
                Ok(ip) => addresses.push(bytes(Some(ip))),
                Err(_) => {
                    proxied_domain = value;
                    addresses.clear();
                    break;
                }
            }
        }
        // Hosts use full matching for unprefixed keys, unlike route rules.
        let domain = domain_rule(&if name.contains(':') {
            name
        } else {
            format!("full:{name}")
        })?;
        static_hosts.push(p::app::dns::config::HostMapping {
            domain: Some(domain),
            ip: addresses,
            proxied_domain,
        });
    }
    Ok(p::app::dns::Config {
        name_server,
        static_hosts,
        client_ip: bytes(raw.client_ip),
        tag: raw.tag,
        disable_cache: raw.disable_cache,
        serve_stale: raw.serve_stale,
        serve_expired_ttl: raw.serve_expired_ttl,
        query_strategy: strategy(&raw.query_strategy),
        disable_fallback: raw.disable_fallback,
        disable_fallback_if_match: raw.disable_fallback_if_match,
        enable_parallel_query: raw.enable_parallel_query,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// Full round trip: parse, validate, encode, decode, re-validate.
    fn roundtrip(json: &str) -> Config {
        let config = Config::from_json(json).expect("parse");
        config.validate().expect("validate");
        let bytes = to_bytes(&config).expect("encode");
        let decoded = crate::config::protobuf::from_bytes(&bytes).expect("decode");
        decoded.validate().expect("re-validate");
        decoded
    }

    fn rejection(json: &str, expected: &str) {
        let config =
            Config::from_json(json).unwrap_or_else(|error| panic!("{json}: parse: {error}"));
        // The whole context chain, so nested serde errors name their field.
        let error = format!("{:#}", to_bytes(&config).unwrap_err());
        assert!(
            error.contains(expected),
            "{json}: {error:?} does not name {expected:?}"
        );
    }

    const ID: &str = "407b5891-80b8-4f87-b899-6f82e3a17025";

    #[test]
    fn raw_http_both_absent_headers_keep_identity_semantics_and_wire_shape() {
        let raw = Config::from_json(r#"{"inbounds":[{"protocol":"socks","port":10800}],"outbounds":[{"protocol":"freedom"}]}"#).unwrap();
        let mut wire = to_core_config(&raw).unwrap();
        let stream = p::transport::internet::StreamConfig {
            protocol_name: "tcp".into(),
            transport_settings: vec![p::transport::internet::TransportConfig {
                protocol_name: "tcp".into(),
                settings: Some(TypedMessage::pack(&p::transport::internet::tcp::Config {
                    header_settings: Some(TypedMessage::pack(
                        &p::transport::internet::headers::http::Config::default(),
                    )),
                    ..Default::default()
                })),
            }],
            ..Default::default()
        };
        let mut receiver: p::app::proxyman::ReceiverConfig = wire.inbound[0]
            .receiver_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        receiver.stream_settings = Some(stream.clone());
        wire.inbound[0].receiver_settings = Some(TypedMessage::pack(&receiver));
        let mut sender: p::app::proxyman::SenderConfig = wire.outbound[0]
            .sender_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        sender.stream_settings = Some(stream.clone());
        wire.outbound[0].sender_settings = Some(TypedMessage::pack(&sender));
        let decoded = crate::config::protobuf::from_bytes(&wire.encode_to_vec()).unwrap();
        decoded.validate().unwrap();
        assert!(
            decoded.inbounds[0]
                .stream_settings
                .wire_http_header_identity
        );
        assert!(
            decoded.outbounds[0]
                .stream_settings
                .wire_http_header_identity
        );
        let encoded = to_core_config(&decoded).unwrap();
        let receiver: p::app::proxyman::ReceiverConfig = encoded.inbound[0]
            .receiver_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        let sender: p::app::proxyman::SenderConfig = encoded.outbound[0]
            .sender_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        assert_eq!(receiver.stream_settings.unwrap(), stream);
        assert_eq!(sender.stream_settings.unwrap(), stream);
    }

    #[test]
    fn legacy_shadowsocks_empty_and_mixed_users_and_wire_network_defaults_are_supported() {
        let config = roundtrip(
            r#"{"inbounds":[{"protocol":"shadowsocks","port":10800,"settings":{"clients":[]}},
            {"protocol":"shadowsocks","port":10801,"settings":{"clients":[
                {"method":"aes-128-gcm","password":"first","email":"first@example.test","level":2},
                {"method":"xchacha20-poly1305","password":"second","email":"second@example.test","level":3}]}}],
            "outbounds":[{"protocol":"freedom"}]}"#,
        );
        assert_eq!(config.inbounds[0].settings["clients"], json!([]));
        assert_eq!(
            config.inbounds[1].settings["clients"][1]["method"],
            "xchacha20-ietf-poly1305"
        );
        assert_eq!(config.inbounds[1].settings["clients"][1]["level"], 3);
        let proxies = [
            TypedMessage::pack(&p::proxy::shadowsocks::ServerConfig::default()),
            TypedMessage::pack(&p::proxy::shadowsocks_2022::ServerConfig {
                method: "2022-blake3-aes-128-gcm".into(),
                key: STANDARD.encode([9u8; 16]),
                ..Default::default()
            }),
        ];
        for proxy in proxies {
            let wire = p::core::Config {
                inbound: vec![p::core::InboundHandlerConfig {
                    receiver_settings: Some(TypedMessage::pack(
                        &p::app::proxyman::ReceiverConfig {
                            port_list: Some(p::common::net::PortList {
                                range: vec![p::common::net::PortRange {
                                    from: 10800,
                                    to: 10800,
                                }],
                            }),
                            ..Default::default()
                        },
                    )),
                    proxy_settings: Some(proxy),
                    ..Default::default()
                }],
                outbound: vec![p::core::OutboundHandlerConfig {
                    proxy_settings: Some(TypedMessage::pack(&p::proxy::freedom::Config::default())),
                    ..Default::default()
                }],
                ..Default::default()
            };
            let decoded = crate::config::protobuf::from_bytes(&wire.encode_to_vec()).unwrap();
            assert_eq!(decoded.inbounds[0].settings["network"], json!([]));
            decoded.validate().unwrap();
        }
    }

    #[test]
    fn sniffing_json_aliases_canonicalize_but_raw_wire_selectors_survive() {
        let raw = Config::from_json(
            r#"{
            "inbounds":[{"tag":"entry","protocol":"socks","port":10800,
                "sniffing":{"enabled":false,"destOverride":["fakedns+others"]}}],
            "outbounds":[{"protocol":"loopback","settings":{"inboundTag":"entry",
                "sniffing":{"enabled":false,"destOverride":["fakedns+others"]}}}]
        }"#,
        )
        .unwrap();
        let mut wire = to_core_config(&raw).unwrap();
        let mut receiver: p::app::proxyman::ReceiverConfig = wire.inbound[0]
            .receiver_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        assert_eq!(
            receiver
                .sniffing_settings
                .as_ref()
                .unwrap()
                .destination_override,
            ["fakedns"]
        );
        let mut loopback: p::proxy::loopback::Config = wire.outbound[0]
            .proxy_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        assert_eq!(
            loopback.sniffing.as_ref().unwrap().destination_override,
            ["fakedns"]
        );
        let literal = vec![
            "fakedns+others".to_owned(),
            "HTTP".to_owned(),
            "custom-prefix".to_owned(),
        ];
        receiver
            .sniffing_settings
            .as_mut()
            .unwrap()
            .destination_override = literal.clone();
        loopback.sniffing.as_mut().unwrap().destination_override = literal.clone();
        wire.inbound[0].receiver_settings = Some(TypedMessage::pack(&receiver));
        wire.outbound[0].proxy_settings = Some(TypedMessage::pack(&loopback));
        let decoded = crate::config::protobuf::from_bytes(&wire.encode_to_vec()).unwrap();
        assert_eq!(
            decoded.inbounds[0]
                .sniffing
                .as_ref()
                .unwrap()
                .wire_dest_override
                .as_ref(),
            Some(&literal)
        );
        assert_eq!(
            decoded.outbounds[0]
                .wire_loopback_sniffing
                .as_ref()
                .unwrap()
                .wire_dest_override
                .as_ref(),
            Some(&literal)
        );
        decoded.validate().unwrap();
        let reencoded = to_core_config(&decoded).unwrap();
        let receiver: p::app::proxyman::ReceiverConfig = reencoded.inbound[0]
            .receiver_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        let loopback: p::proxy::loopback::Config = reencoded.outbound[0]
            .proxy_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        assert_eq!(
            receiver.sniffing_settings.unwrap().destination_override,
            literal
        );
        assert_eq!(loopback.sniffing.unwrap().destination_override, literal);
        let api = crate::config::protobuf::inbound_handler_config(wire.inbound.remove(0)).unwrap();
        assert_eq!(api.sniffing.unwrap().wire_dest_override, Some(literal));
    }

    #[test]
    fn every_socket_proto_field_is_retained_before_named_runtime_guards() {
        let socket = p::transport::internet::SocketConfig {
            mark: 7,
            tfo: 19,
            tproxy: 2,
            receive_original_dest_address: true,
            accept_proxy_protocol: true,
            domain_strategy: 9,
            dialer_proxy: "upstream".into(),
            tcp_keep_alive_interval: 11,
            tcp_keep_alive_idle: 17,
            tcp_congestion: "cubic".into(),
            interface: "ethernet".into(),
            v6only: true,
            tcp_window_clamp: 4096,
            tcp_user_timeout: 30,
            tcp_max_seg: 1200,
            penetrate: true,
            tcp_mptcp: true,
            custom_sockopt: vec![p::transport::internet::CustomSockopt {
                system: "linux".into(),
                network: "tcp".into(),
                level: "6".into(),
                opt: "13".into(),
                value: "23".into(),
                r#type: "int".into(),
            }],
            address_port_strategy: 6,
            happy_eyeballs: Some(p::transport::internet::HappyEyeballsConfig {
                prioritize_ipv6: true,
                interleave: 2,
                try_delay_ms: 17,
                max_concurrent_try: 3,
            }),
            trusted_x_forwarded_for: vec!["192.0.2.0/24".into()],
        };
        let config = p::core::Config {
            outbound: vec![p::core::OutboundHandlerConfig {
                sender_settings: Some(TypedMessage::pack(&p::app::proxyman::SenderConfig {
                    stream_settings: Some(p::transport::internet::StreamConfig {
                        protocol_name: "tcp".into(),
                        socket_settings: Some(socket.clone()),
                        ..Default::default()
                    }),
                    ..Default::default()
                })),
                proxy_settings: Some(TypedMessage::pack(&p::proxy::freedom::Config::default())),
                ..Default::default()
            }],
            ..Default::default()
        };
        let native = crate::config::protobuf::from_bytes(&config.encode_to_vec()).unwrap();
        assert!(
            native.validate().is_err(),
            "unwired socket options must fail native validation"
        );
        let encoded = to_core_config(&native).unwrap();
        let sender: p::app::proxyman::SenderConfig = encoded.outbound[0]
            .sender_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        assert_eq!(
            sender.stream_settings.unwrap().socket_settings.unwrap(),
            socket
        );
    }

    #[test]
    fn tcp_http_wire_headers_order_and_socket_fields_survive_projection() {
        use p::transport::internet::headers::http as h;
        let header = h::Config {
            request: Some(h::RequestConfig {
                version: Some(h::Version {
                    value: "1.1".into(),
                }),
                method: Some(h::Method {
                    value: "POST".into(),
                }),
                uri: vec!["/wire".into()],
                header: vec![
                    h::Header {
                        name: "Z-Last".into(),
                        value: vec!["one".into(), "two".into()],
                    },
                    h::Header {
                        name: "A-First".into(),
                        value: vec!["three".into()],
                    },
                ],
            }),
            response: Some(h::ResponseConfig {
                version: Some(h::Version {
                    value: "1.1".into(),
                }),
                status: Some(h::Status {
                    code: "201".into(),
                    reason: "Created".into(),
                }),
                header: vec![],
            }),
        };
        let tcp = p::transport::internet::tcp::Config {
            header_settings: Some(TypedMessage::pack(&header)),
            accept_proxy_protocol: true,
        };
        let stream = p::transport::internet::StreamConfig {
            protocol_name: "tcp".into(),
            transport_settings: vec![p::transport::internet::TransportConfig {
                protocol_name: "tcp".into(),
                settings: Some(TypedMessage::pack(&tcp)),
            }],
            socket_settings: Some(p::transport::internet::SocketConfig {
                tcp_keep_alive_idle: 17,
                tcp_keep_alive_interval: 13,
                happy_eyeballs: Some(p::transport::internet::HappyEyeballsConfig {
                    interleave: 1,
                    max_concurrent_try: 4,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let config = p::core::Config {
            inbound: vec![p::core::InboundHandlerConfig {
                receiver_settings: Some(TypedMessage::pack(&p::app::proxyman::ReceiverConfig {
                    port_list: Some(p::common::net::PortList {
                        range: vec![p::common::net::PortRange {
                            from: 10800,
                            to: 10800,
                        }],
                    }),
                    stream_settings: Some(stream.clone()),
                    ..Default::default()
                })),
                proxy_settings: Some(TypedMessage::pack(&p::proxy::socks::ServerConfig::default())),
                ..Default::default()
            }],
            outbound: vec![p::core::OutboundHandlerConfig {
                proxy_settings: Some(TypedMessage::pack(&p::proxy::freedom::Config::default())),
                ..Default::default()
            }],
            ..Default::default()
        };
        let native = crate::config::protobuf::from_bytes(&config.encode_to_vec()).unwrap();
        native.validate().unwrap();
        let encoded = to_core_config(&native).unwrap();
        let receiver: p::app::proxyman::ReceiverConfig = encoded.inbound[0]
            .receiver_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        let roundtrip = receiver.stream_settings.unwrap();
        assert_eq!(roundtrip, stream);
    }

    #[test]
    fn source_wireguard_defaults_accounts_and_tun_projection() {
        let secret = "11".repeat(32);
        let public = "22".repeat(32);
        let raw = json!({"secretKey":secret,"noKernelTun":true,"peers":[{
            "publicKey":public,"endpoint":"127.0.0.1:51820","email":"peer@example.test","level":7
        }]});
        let client = wireguard_config(&raw, true).unwrap();
        assert_eq!(client.mtu, 1420);
        assert_eq!(client.endpoint, ["10.0.0.1", "fd59:7153:2388:b5fd::1"]);
        assert_eq!(client.peers[0].allowed_ips, ["0.0.0.0/0", "::0/0"]);
        assert!(client.users.is_empty());
        let server = wireguard_config(&raw, false).unwrap();
        assert!(server.peers.is_empty());
        assert_eq!(server.users[0].email, "peer@example.test");
        assert_eq!(server.users[0].level, 7);
        assert_eq!(
            server.users[0].account.as_ref().unwrap().r#type,
            "xray.proxy.wireguard.PeerConfig"
        );
        let tun = roundtrip(
            r#"{"inbounds":[{"listen":"127.0.0.1","port":0,"protocol":"tun","settings":{
            "name":"pb-fixture","mtu":1500,"gateway":["172.19.0.1/30"],"userLevel":3}}],
            "outbounds":[{"protocol":"freedom"}]}"#,
        );
        assert_eq!(
            tun.inbounds[0].settings["gateway"],
            json!(["172.19.0.1/30"])
        );
        assert_eq!(tun.inbounds[0].settings["userLevel"], 3);
    }

    #[test]
    fn dns_legacy_order_and_modern_qtype_projection_follow_source() {
        let value =
            dns_proxy_config(&json!({"nonIPQuery":"reject","blockTypes":[15,16],"userLevel":2}))
                .unwrap();
        assert_eq!(
            value
                .rule
                .iter()
                .map(|rule| rule.action)
                .collect::<Vec<_>>(),
            [2, 3, 2]
        );
        assert_eq!(value.rule[0].r_code, 5);
        assert_eq!(value.rule[1].q_type, [1, 28]);
        assert_eq!(value.rule[2].r_code, 5);
        let legacy_zero = roundtrip(
            r#"{"outbounds":[{"protocol":"dns","settings":{"nonIPQuery":"skip","blockTypes":[0,15]}}]}"#,
        );
        assert_eq!(
            legacy_zero.outbounds[0].settings["rules"][0]["_qTypes"],
            json!([0, 15])
        );
        let decoded = roundtrip(
            r#"{"outbounds":[{"protocol":"dns","settings":{
            "rules":[{"action":"return","qType":"15-16,255","domain":"domain:blocked.test","rCode":5},
            {"action":"hijack","qType":"1,28"},{"action":"direct"}],"rewriteNetwork":"tcp","rewriteAddress":"127.0.0.1","rewritePort":5353}}]}"#,
        );
        assert_eq!(
            decoded.outbounds[0].settings["rules"][0]["qType"],
            "15,16,255"
        );
        assert_eq!(
            decoded.outbounds[0].settings["rules"][0]["domain"],
            json!(["domain:blocked.test"])
        );
        assert_eq!(decoded.outbounds[0].settings["rewritePort"], 5353);
    }

    #[test]
    fn socks_inbound_and_freedom_outbound_roundtrip() {
        let decoded = roundtrip(
            r#"{"inbounds":[{"listen":"127.0.0.1","port":10800,"tag":"socks-in","protocol":"socks",
                 "settings":{"auth":"password","accounts":[{"user":"alice","pass":"secret"},{"user":"bob","pass":"hunter2"}],"udp":true,"ip":"127.0.0.1","userLevel":3},
                 "sniffing":{"enabled":true,"destOverride":["http","quic"],"metadataOnly":true,"routeOnly":true}}],
               "outbounds":[{"tag":"direct","protocol":"freedom",
                 "settings":{"domainStrategy":"UseIPv4","redirect":"192.0.2.10:8080","userLevel":2,
                   "finalRules":[{"action":"block","network":["tcp"],"ip":["10.0.0.0/8"],"port":"80-90","blockDelay":"5-10"},
                                 {"action":"allow"}]}}]}"#,
        );
        let inbound = &decoded.inbounds[0];
        assert_eq!(inbound.protocol, "socks");
        assert_eq!(inbound.tag, "socks-in");
        assert_eq!(inbound.listen.to_string(), "127.0.0.1");
        assert_eq!(inbound.port.ports(), [10800]);
        assert_eq!(inbound.settings["auth"], "password");
        // The proto map sorts the accounts by user.
        assert_eq!(
            inbound.settings["accounts"],
            json!([{"user":"alice","pass":"secret"},{"user":"bob","pass":"hunter2"}])
        );
        assert_eq!(inbound.settings["udp"], true);
        assert_eq!(inbound.settings["ip"], "127.0.0.1");
        assert_eq!(inbound.settings["userLevel"], 3);
        let sniffing = inbound.sniffing.as_ref().unwrap();
        assert!(sniffing.enabled);
        assert_eq!(sniffing.dest_override, ["http", "quic"]);
        assert!(sniffing.metadata_only);
        assert!(sniffing.route_only);
        let outbound = &decoded.outbounds[0];
        assert_eq!(outbound.protocol, "freedom");
        assert_eq!(outbound.tag, "direct");
        assert_eq!(outbound.settings["domainStrategy"], "UseIPv4");
        assert_eq!(outbound.settings["redirect"], "192.0.2.10:8080");
        assert_eq!(outbound.settings["userLevel"], 2);
        assert_eq!(outbound.settings["finalRules"][0]["action"], "block");
        assert_eq!(
            outbound.settings["finalRules"][0]["network"],
            json!(["tcp"])
        );
        assert_eq!(
            outbound.settings["finalRules"][0]["ip"],
            json!(["10.0.0.0/8"])
        );
        assert_eq!(outbound.settings["finalRules"][0]["port"], "80-90");
        assert_eq!(outbound.settings["finalRules"][0]["blockDelay"], "5-10");
        assert_eq!(outbound.settings["finalRules"][1]["action"], "allow");
    }

    #[test]
    fn vless_roundtrip_with_ws_tls_and_reality() {
        let key = URL_SAFE_NO_PAD.encode([7u8; 32]);
        let seed = URL_SAFE_NO_PAD.encode([9u8; 32]);
        let decrypted = roundtrip(&format!(
            r#"{{"inbounds":[{{"listen":"0.0.0.0","port":443,"tag":"vless-in","protocol":"vless",
                 "settings":{{"decryption":"mlkem768x25519plus.native.0-0s.{seed}","clients":[{{"id":"{ID}","email":"u@example.test","level":2,"flow":"xtls-rprx-vision"}}]}}}}],

               "outbounds":[
                 {{"tag":"ws-tls","protocol":"vless","streamSettings":{{"network":"ws","security":"tls",
                   "wsSettings":{{"path":"/ws?ed=2048&token=fixture","host":"example.test","headers":{{"X-Token":"value"}},"heartbeatPeriod":17}},
                   "tlsSettings":{{"serverName":"example.test","alpn":["http/1.1"]}}}},
                   "settings":{{"vnext":[{{"address":"example.test","port":443,"users":[{{"id":"{ID}","encryption":"none","flow":"xtls-rprx-vision","email":"u@example.test","level":1}}]}}]}}}},
                 {{"tag":"reality","protocol":"vless","streamSettings":{{"network":"tcp","security":"reality",
                   "realitySettings":{{"fingerprint":"native","serverName":"example.test","publicKey":"{key}","shortId":"0102030405060708"}}}},
                   "settings":{{"address":"example.test","port":443,"id":"{ID}","encryption":"none"}}}}]}}"#
        ));
        let inbound = &decrypted.inbounds[0];
        assert_eq!(inbound.protocol, "vless");
        // The decryption string is carried verbatim (the decoder rejects the
        // transformed xorMode/seconds/padding fields).
        assert_eq!(
            inbound.settings["decryption"],
            format!("mlkem768x25519plus.native.0-0s.{seed}")
        );
        assert_eq!(inbound.settings["clients"][0]["id"], ID);
        assert_eq!(inbound.settings["clients"][0]["flow"], "xtls-rprx-vision");
        assert_eq!(inbound.settings["clients"][0]["email"], "u@example.test");
        assert_eq!(inbound.settings["clients"][0]["level"], 2);
        let ws = &decrypted.outbounds[0];
        assert_eq!(ws.tag, "ws-tls");
        assert_eq!(ws.settings["vnext"][0]["address"], "example.test");
        assert_eq!(ws.settings["vnext"][0]["port"], 443);
        assert_eq!(ws.settings["vnext"][0]["users"][0]["id"], ID);
        assert_eq!(ws.settings["vnext"][0]["users"][0]["encryption"], "none");
        let stream = &ws.stream_settings;
        assert_eq!(stream.network, "websocket");
        assert_eq!(stream.security, "tls");
        // The decoder re-appends the extracted early-data parameter.
        assert!(
            stream.ws_settings.as_ref().unwrap()["path"]
                .as_str()
                .unwrap()
                .contains("ed=2048")
        );
        assert_eq!(
            stream.tls_settings.as_ref().unwrap()["serverName"],
            "example.test"
        );
        let reality = &decrypted.outbounds[1];
        assert_eq!(reality.tag, "reality");
        assert_eq!(reality.stream_settings.security, "reality");
        let settings = reality.stream_settings.reality_settings.as_ref().unwrap();
        assert_eq!(settings["fingerprint"], "native");
        assert_eq!(settings["serverName"], "example.test");
        assert_eq!(settings["publicKey"], key);
        assert_eq!(settings["shortId"], "0102030405060708");
    }

    #[test]
    fn vmess_trojan_shadowsocks_roundtrip() {
        let key2022 = STANDARD.encode([7u8; 32]);
        let decoded = roundtrip(&format!(
            r#"{{"inbounds":[
                 {{"listen":"127.0.0.1","port":10801,"protocol":"vmess","tag":"vmess-in",
                   "settings":{{"clients":[{{"id":"{ID}","email":"vm@example.test","security":"auto"}}],"default":{{"level":0}}}}}},
                 {{"listen":"127.0.0.1","port":10802,"protocol":"trojan","tag":"trojan-in",
                   "settings":{{"clients":[{{"password":"trojan-fixture","email":"tj@example.test","level":4}}]}}}},
                 {{"listen":"127.0.0.1","port":10803,"protocol":"shadowsocks","tag":"ss-legacy",
                   "settings":{{"method":"aes-256-gcm","password":"legacy-fixture","email":"ss@example.test","level":1,"network":"tcp,udp"}}}},
                 {{"listen":"127.0.0.1","port":10804,"protocol":"shadowsocks","tag":"ss-2022",
                   "settings":{{"method":"2022-blake3-aes-256-gcm","password":"{key2022}","email":"ss22@example.test","level":2,"network":"tcp"}}}}],
               "outbounds":[
                 {{"tag":"vmess-out","protocol":"vmess","settings":{{"vnext":[{{"address":"vm.example.test","port":443,
                   "users":[{{"id":"{ID}","security":"chacha20-poly1305","email":"vm@example.test"}}]}}]}}}},
                 {{"tag":"trojan-out","protocol":"trojan","settings":{{"servers":[{{"address":"tj.example.test","port":443,"password":"trojan-fixture","email":"tj@example.test","level":3}}]}}}},
                 {{"tag":"ss-out","protocol":"shadowsocks","settings":{{"servers":[{{"address":"ss.example.test","port":8388,"method":"aes-128-gcm","password":"legacy-fixture","email":"ss@example.test","level":1}}]}}}},
                 {{"tag":"ss2022-out","protocol":"shadowsocks","settings":{{"address":"ss22.example.test","port":8388,"method":"2022-blake3-aes-256-gcm","password":"{key2022}"}}}}]}}"#
        ));
        let vmess = &decoded.inbounds[0];
        assert_eq!(vmess.protocol, "vmess");
        assert_eq!(vmess.settings["clients"][0]["id"], ID);
        assert_eq!(vmess.settings["clients"][0]["security"], "auto");
        assert_eq!(vmess.settings["default"]["level"], 0);
        let trojan = &decoded.inbounds[1];
        assert_eq!(trojan.protocol, "trojan");
        assert_eq!(trojan.settings["clients"][0]["password"], "trojan-fixture");
        assert_eq!(trojan.settings["clients"][0]["level"], 4);
        let legacy = &decoded.inbounds[2];
        assert_eq!(legacy.protocol, "shadowsocks");
        assert_eq!(legacy.settings["clients"][0]["method"], "aes-256-gcm");
        assert_eq!(legacy.settings["clients"][0]["password"], "legacy-fixture");
        assert_eq!(legacy.settings["network"], json!(["tcp", "udp"]));
        let ss2022 = &decoded.inbounds[3];
        assert_eq!(ss2022.protocol, "shadowsocks");
        assert_eq!(ss2022.settings["method"], "2022-blake3-aes-256-gcm");
        assert_eq!(ss2022.settings["password"], key2022);
        assert_eq!(ss2022.settings["email"], "ss22@example.test");
        assert_eq!(ss2022.settings["level"], 0);
        assert_eq!(ss2022.settings["network"], json!(["tcp"]));
        let out = &decoded.outbounds[0];
        assert_eq!(out.protocol, "vmess");
        assert_eq!(
            out.settings["vnext"][0]["users"][0]["security"],
            "chacha20-poly1305"
        );
        let out = &decoded.outbounds[1];
        assert_eq!(out.protocol, "trojan");
        assert_eq!(out.settings["servers"][0]["password"], "trojan-fixture");
        assert_eq!(out.settings["servers"][0]["level"], 3);
        let out = &decoded.outbounds[2];
        assert_eq!(out.settings["servers"][0]["method"], "aes-128-gcm");
        let out = &decoded.outbounds[3];
        assert_eq!(out.settings["address"], "ss22.example.test");
        assert_eq!(out.settings["method"], "2022-blake3-aes-256-gcm");
    }

    #[test]
    fn dokodemo_http_and_blackhole_roundtrip() {
        let decoded = roundtrip(
            r#"{"inbounds":[
                 {"listen":"127.0.0.1","port":10805,"tag":"doko","protocol":"dokodemo-door",
                  "settings":{"address":"dst.example.test","port":443,"network":"tcp,udp","userLevel":1}},
                 {"listen":"127.0.0.1","port":10806,"tag":"http","protocol":"http",
                  "settings":{"accounts":[{"user":"alice","pass":"secret"}]}}],
               "outbounds":[{"tag":"block","protocol":"blackhole",
                 "settings":{"response":{"type":"custom","customResponseData":"Zm9vYmFy"}}}]}"#,
        );
        let doko = &decoded.inbounds[0];
        assert_eq!(doko.protocol, "dokodemo-door");
        assert_eq!(doko.settings["address"], "dst.example.test");
        assert_eq!(doko.settings["port"], 443);
        assert_eq!(doko.settings["network"], "tcp,udp");
        assert_eq!(doko.settings["userLevel"], 1);
        let http = &decoded.inbounds[1];
        assert_eq!(http.protocol, "http");
        assert_eq!(
            http.settings["accounts"],
            json!([{"user":"alice","pass":"secret"}])
        );
        let block = &decoded.outbounds[0];
        assert_eq!(block.protocol, "blackhole");
        assert_eq!(block.settings["response"]["type"], "custom");
        assert_eq!(block.settings["response"]["customResponseData"], "Zm9vYmFy");
    }

    #[test]
    fn transports_roundtrip() {
        let decoded = roundtrip(&format!(
            r#"{{"inbounds":[{{"listen":"127.0.0.1","port":10807,"protocol":"vless",
                 "settings":{{"decryption":"none","clients":[{{"id":"{ID}"}}]}}}}],
               "outbounds":[
                 {{"tag":"grpc","protocol":"vmess","streamSettings":{{"network":"grpc","grpcSettings":{{"serviceName":"svc","authority":"grpc.example.test","multiMode":true,"user_agent":"agent/1"}}}},
                   "settings":{{"address":"grpc.example.test","port":443,"id":"{ID}","security":"auto"}}}},
                 {{"tag":"kcp","protocol":"vless","streamSettings":{{"network":"kcp","kcpSettings":{{"mtu":1400,"tti":50}}}},
                   "settings":{{"address":"kcp.example.test","port":443,"id":"{ID}","encryption":"none"}}}},
                 {{"tag":"upgrade","protocol":"trojan","streamSettings":{{"network":"httpupgrade","httpupgradeSettings":{{"path":"/up?ed=256","host":"up.example.test"}}}},
                   "settings":{{"address":"up.example.test","port":443,"password":"pw"}}}},
                 {{"tag":"xhttp","protocol":"vless","streamSettings":{{"network":"xhttp","xhttpSettings":{{"mode":"packet-up","xPaddingBytes":"100-200","headers":{{"X-Pad":"1"}},"noGRPCHeader":true,"scMaxEachPostBytes":"1000000"}}}},
                   "settings":{{"address":"xh.example.test","port":443,"id":"{ID}","encryption":"none"}}}},
                 {{"tag":"raw","protocol":"freedom","streamSettings":{{"network":"tcp"}}}}]}}"#
        ));
        let grpc = &decoded.outbounds[0].stream_settings;
        assert_eq!(grpc.network, "grpc");
        let settings = grpc.grpc_settings.as_ref().unwrap();
        assert_eq!(settings["serviceName"], "svc");
        assert_eq!(settings["authority"], "grpc.example.test");
        assert_eq!(settings["multiMode"], true);
        assert_eq!(settings["user_agent"], "agent/1");
        let kcp = &decoded.outbounds[1].stream_settings;
        assert_eq!(kcp.network, "mkcp");
        let settings = kcp.kcp_settings.as_ref().unwrap();
        assert_eq!(settings["mtu"], 1400);
        assert_eq!(settings["tti"], 50);
        // Go materializes the KCP defaults in the message.
        assert_eq!(settings["uplinkCapacity"], 5);
        assert_eq!(settings["downlinkCapacity"], 20);
        assert_eq!(settings["cwndMultiplier"], 1);
        assert_eq!(settings["maxSendingWindow"], 2 * 1024 * 1024);
        let upgrade = &decoded.outbounds[2].stream_settings;
        assert_eq!(upgrade.network, "httpupgrade");
        let settings = upgrade.httpupgrade_settings.as_ref().unwrap();
        assert!(settings["path"].as_str().unwrap().contains("ed=256"));
        assert_eq!(settings["host"], "up.example.test");
        let xhttp = &decoded.outbounds[3].stream_settings;
        assert_eq!(xhttp.network, "splithttp");
        let settings = xhttp.xhttp_settings.as_ref().unwrap();
        assert_eq!(settings["mode"], "packet-up");
        assert_eq!(settings["xPaddingBytes"], "100-200");
        assert_eq!(settings["headers"]["X-Pad"], "1");
        assert_eq!(settings["noGRPCHeader"], true);
        // Single-number ranges come back in the decoder's canonical "a-b" form.
        assert_eq!(settings["scMaxEachPostBytes"], "1000000-1000000");
        let raw = &decoded.outbounds[4].stream_settings;
        assert_eq!(raw.network, "tcp");
        assert!(raw.tcp_settings.is_none());
    }

    #[test]
    fn apps_roundtrip_log_policy_stats_api_routing_observatory() {
        let decoded = roundtrip(
            r#"{"log":{"loglevel":"info","access":"none","error":"error.log","dnsLog":true},
               "stats":{},
               "policy":{"levels":{"0":{"handshake":4,"connIdle":300,"statsUserUplink":true,"bufferSize":2},
                                    "3":{"uplinkOnly":0,"bufferSize":-1}},
                          "system":{"statsInboundUplink":true,"statsOutboundDownlink":true}},
               "api":{"tag":"api","listen":"127.0.0.1:15490","services":["StatsService","LoggerService","ObservatoryService"]},
               "observatory":{"subjectSelector":["direct"],"probeURL":"http://probe.example/status","probeInterval":"1m","enableConcurrency":true},
               "routing":{"domainStrategy":"AsIs","rules":[
                 {"type":"field","ruleTag":"rule0","outboundTag":"direct",
                  "domain":["full:example.test","keyword:example","example.test"],
                  "ip":["10.0.0.0/8","!1.2.3.4/32","1.2.3.4"],
                  "port":"80-90","sourcePort":"1000","network":"tcp,udp",
                  "source":["192.0.2.0/24"],"user":["u@example.test"],"inboundTag":["socks-in"]},
                 {"type":"field","outboundTag":"api","ip":["2001:db8::/32"]}]},
               "inbounds":[{"listen":"127.0.0.1","port":10808,"tag":"socks-in","protocol":"socks","settings":{}}],
               "outbounds":[{"tag":"direct","protocol":"freedom"},
                            {"tag":"blocked","protocol":"blackhole"}]}"#,
        );
        let log = decoded.log.as_ref().unwrap();
        assert_eq!(log.loglevel, "info");
        assert_eq!(log.access, "none");
        assert_eq!(log.error, "error.log");
        assert!(log.dns_log);
        assert!(decoded.stats.is_some());
        let policy = decoded.policy.as_ref().unwrap();
        let level0 = policy.levels[&0].as_ref().unwrap();
        assert_eq!(level0.handshake, Some(4));
        assert_eq!(level0.conn_idle, Some(300));
        assert!(level0.stats_user_uplink);
        assert_eq!(level0.buffer_size, Some(2));
        let level3 = policy.levels[&3].as_ref().unwrap();
        assert_eq!(level3.uplink_only, Some(0));
        assert_eq!(level3.conn_idle, None);
        assert_eq!(level3.buffer_size, Some(-1));
        let system = policy.system.as_ref().unwrap();
        assert!(system.stats_inbound_uplink);
        assert!(system.stats_outbound_downlink);
        assert!(!system.stats_inbound_downlink);
        let api = decoded.api.as_ref().unwrap();
        assert_eq!(api.tag, "api");
        assert_eq!(api.listen, "127.0.0.1:15490");
        assert_eq!(
            api.services,
            ["StatsService", "LoggerService", "ObservatoryService"]
        );
        let observatory = decoded.observatory.as_ref().unwrap();
        assert_eq!(observatory.subject_selector, ["direct"]);
        assert_eq!(observatory.probe_url, "http://probe.example/status");
        assert_eq!(observatory.probe_interval, "60000000000ns");
        assert!(observatory.enable_concurrency);
        let routing = &decoded.routing;
        assert_eq!(routing.domain_strategy, "AsIs");
        assert_eq!(routing.rules[0].rule_tag, "rule0");
        assert_eq!(routing.rules[0].outbound_tag, "direct");
        assert_eq!(
            routing.rules[0].domain,
            [
                "full:example.test",
                "keyword:example",
                "keyword:example.test"
            ]
        );
        assert_eq!(
            routing.rules[0].ip,
            ["10.0.0.0/8", "!1.2.3.4/32", "1.2.3.4/32"]
        );
        assert!(
            matches!(&routing.rules[0].port, Some(RulePortSpec::List(list)) if list == "80-90")
        );
        assert_eq!(routing.rules[1].ip, ["2001:db8::/32"]);
    }

    #[test]
    fn absent_log_defaults_like_go_and_empty_routing_emits_no_app() {
        let decoded = roundtrip(
            r#"{"inbounds":[{"listen":"127.0.0.1","port":10809,"protocol":"socks","settings":{}}],
               "outbounds":[{"protocol":"freedom"}]}"#,
        );
        // Go always emits the logger app: DefaultLogConfig.
        let log = decoded.log.as_ref().unwrap();
        assert_eq!(log.loglevel, "warning");
        assert_eq!(log.access, "none");
        assert_eq!(log.error, "");
        // An empty routing object emits no router app at all.
        assert!(decoded.routing.rules.is_empty());
        assert_eq!(decoded.routing.domain_strategy, "");
    }

    // The CLI's client-CA fixture (a valid, parseable certificate), embedded
    // verbatim like the decoder's own protobuf fixture; the file's trailing
    // newline is not part of the PEM lines the JSON surface carries.
    const CA_PEM: &str = include_str!("../../../xray/src/commands/fixtures/ca.pem");

    #[test]
    fn tls_certificates_roundtrip_inline_and_from_files() {
        let expected = CA_PEM.trim_end();
        let pem_lines: Vec<&str> = expected.lines().collect();
        // Inline lines: Go embeds the snapshot with oneTimeLoading set.
        let inline = serde_json::to_string(&json!({
            "outbounds": [
                {
                    "tag": "ca",
                    "protocol": "freedom",
                    "streamSettings": {
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": "fixture.example",
                            "certificates": [
                                {"usage": "verify", "certificate": pem_lines},
                            ],
                        },
                    },
                },
            ],
        }))
        .unwrap();
        let decoded = roundtrip(&inline);
        let tls = decoded.outbounds[0]
            .stream_settings
            .tls_settings
            .as_ref()
            .unwrap();
        let certificate = tls["certificates"][0]["certificate"]
            .as_array()
            .unwrap()
            .iter()
            .map(|line| line.as_str().unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(certificate, expected);
        assert_eq!(tls["certificates"][0]["usage"], "verify");
        assert_eq!(tls["serverName"], "fixture.example");
        // Paths: Go reads and embeds the initial snapshot; the decoder
        // verifies the files still match before keeping the path form.
        let path =
            std::env::temp_dir().join(format!("xray-protobuf-encode-{}.pem", std::process::id()));
        std::fs::write(&path, CA_PEM).expect("write the certificate fixture");
        let from_file = serde_json::to_string(&json!({
            "outbounds": [
                {
                    "tag": "ca",
                    "protocol": "freedom",
                    "streamSettings": {
                        "security": "tls",
                        "tlsSettings": {
                            "serverName": "fixture.example",
                            "certificates": [
                                {
                                    "usage": "verify",
                                    "certificateFile": path.display().to_string(),
                                },
                            ],
                        },
                    },
                },
            ],
        }))
        .unwrap();
        let decoded = roundtrip(&from_file);
        let tls = decoded.outbounds[0]
            .stream_settings
            .tls_settings
            .as_ref()
            .unwrap();
        // A verify-usage certificate always comes back inline: the decoder's
        // reload form is for encipherment certificates only.
        assert_eq!(
            tls["certificates"][0]["certificate"]
                .as_array()
                .unwrap()
                .iter()
                .map(|line| line.as_str().unwrap())
                .collect::<Vec<_>>()
                .join("\n"),
            expected
        );
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn domain_and_ip_rules_follow_go_parsing() {
        // geosite: → ext:geosite.dat with an uppercased code.
        assert!(matches!(
            domain_rule("geosite:cn").unwrap().value,
            Some(p::common::geodata::domain_rule::Value::Geosite(ref rule))
                if rule.file == "geosite.dat" && rule.code == "CN" && rule.attrs.is_empty()
        ));
        assert!(matches!(
            domain_rule("ext:custom.dat:code@ATTRS").unwrap().value,
            Some(p::common::geodata::domain_rule::Value::Geosite(ref rule))
                if rule.file == "custom.dat" && rule.code == "CODE" && rule.attrs == "attrs"
        ));
        for (rule, kind, value) in [
            ("keyword:x", 0, "x"),
            ("regexp:^a.*b$", 1, "^a.*b$"),
            ("domain:x", 2, "x"),
            ("full:x", 3, "x"),
            ("plain.example", 0, "plain.example"),
        ] {
            assert!(
                matches!(
                    domain_rule(rule).unwrap().value,
                    Some(p::common::geodata::domain_rule::Value::Custom(ref domain))
                        if domain.r#type == kind && domain.value == value
                ),
                "{rule}"
            );
        }
        assert!(matches!(
            domain_rule("dotless:x").unwrap().value,
            Some(p::common::geodata::domain_rule::Value::Custom(ref domain))
                if domain.r#type == 1 && domain.value == "^[^.]*x[^.]*$"
        ));
        assert!(domain_rule("dotless:a.b").is_err());
        assert!(domain_rule("ext:file:code@").is_err());
        assert!(domain_rule("ext:file:a:b").is_err());

        assert!(matches!(
            ip_rule("geoip:cn").unwrap().value,
            Some(p::common::geodata::ip_rule::Value::Geoip(ref rule))
                if rule.file == "geoip.dat" && rule.code == "CN" && !rule.reverse_match
        ));
        assert!(matches!(
            ip_rule("!ext:geoip.dat:!cn").unwrap().value,
            Some(p::common::geodata::ip_rule::Value::Geoip(ref rule))
                if rule.code == "CN" && !rule.reverse_match
        ));
        assert!(matches!(
            ip_rule("10.0.0.0/8").unwrap().value,
            Some(p::common::geodata::ip_rule::Value::Custom(ref rule))
                if rule.cidr.as_ref().unwrap().prefix == 8
        ));
        // A bare IP gets its family's full prefix, like the decoder emits.
        assert!(matches!(
            ip_rule("1.2.3.4").unwrap().value,
            Some(p::common::geodata::ip_rule::Value::Custom(ref rule))
                if rule.cidr.as_ref().unwrap().prefix == 32
        ));
        assert!(matches!(
            ip_rule("!2001:db8::/32").unwrap().value,
            Some(p::common::geodata::ip_rule::Value::Custom(ref rule))
                if rule.reverse_match && rule.cidr.as_ref().unwrap().prefix == 32
        ));
        // IPv4-mapped IPv6 collapses to four bytes like Go's ParseAddress.
        assert!(matches!(
            ip_rule("::ffff:1.2.3.4/32").unwrap().value,
            Some(p::common::geodata::ip_rule::Value::Custom(ref rule))
                if rule.cidr.as_ref().unwrap().ip.len() == 4
        ));
        assert!(ip_rule("::ffff:1.2.3.4/120").is_err());
        assert!(ip_rule("example.test").is_err());
        assert!(ip_rule("10.0.0.0/40").is_err());
    }

    /// One named rejection per JSON surface the decoder envelope excludes.
    #[test]
    fn runtime_features_roundtrip_through_protobuf() {
        let decoded = roundtrip(
            r#"{
            "api":{"tag":"api","listen":"127.0.0.1:10085","services":["HandlerService","RoutingService","ReflectionService"]},
            "inbounds":[{"listen":"127.0.0.1","port":"10800-10802","protocol":"socks",
                "sniffing":{"enabled":true,"destOverride":["http","tls"],"domainsExcluded":["full:skip.example"],"ipsExcluded":["10.0.0.0/8"]}}],
            "outbounds":[{"tag":"proxy","protocol":"socks","settings":{"address":"127.0.0.1","port":10808},
                "mux":{"enabled":true,"concurrency":4,"xudpConcurrency":2,"xudpProxyUDP443":"allow"}}],
            "routing":{"balancers":[{"tag":"pool","selector":["proxy"],"strategy":{"type":"roundrobin"}}],
                "rules":[{"balancerTag":"pool","protocol":["http","tls"]}]}
        }"#,
        );
        assert_eq!(
            decoded.api.unwrap().services,
            ["HandlerService", "RoutingService", "ReflectionService"]
        );
        assert_eq!(decoded.inbounds[0].port.ports(), [10800, 10801, 10802]);
        let sniffing = decoded.inbounds[0].sniffing.as_ref().unwrap();
        assert_eq!(sniffing.domains_excluded, ["full:skip.example"]);
        assert_eq!(sniffing.ips_excluded, ["10.0.0.0/8"]);
        let mux = decoded.outbounds[0].mux.as_ref().unwrap();
        assert!(mux.enabled);
        assert_eq!((mux.concurrency, mux.xudp_concurrency), (4, 2));
        assert_eq!(mux.xudp_proxy_udp443, "allow");
        assert_eq!(decoded.routing.rules[0].balancer_tag, "pool");
        assert_eq!(decoded.routing.rules[0].protocol, ["http", "tls"]);
        assert_eq!(
            decoded.routing.balancers[0].strategy,
            crate::router::balancer::Strategy::RoundRobin
        );
    }

    /// The `FakeDnsPoolMulti` app an encoded core config carries, as
    /// `(ipPool, lruSize)` pairs; empty when the app is absent.
    fn fakedns_pools(core: &p::core::Config) -> Vec<(String, i64)> {
        core.app
            .iter()
            .find(|app| app.r#type == "xray.app.dns.fakedns.FakeDnsPoolMulti")
            .map(|app| {
                app.unpack::<p::app::dns::fakedns::FakeDnsPoolMulti>()
                    .expect("decode the FakeDnsPoolMulti app")
                    .pools
                    .into_iter()
                    .map(|pool| (pool.ip_pool, pool.lru_size))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn encoded_fakedns_pools(json: &str) -> Vec<(String, i64)> {
        let config = Config::from_json(json).expect("parse");
        fakedns_pools(&to_core_config(&config).expect("encode"))
    }

    #[test]
    fn fakedns_nameserver_materialises_go_post_processing_defaults() {
        // `FakeDNSPostProcessingStage`: both families get 198.18.0.0/15 and
        // 2001:2::/48 with 32768 slots each.
        assert_eq!(
            encoded_fakedns_pools(r#"{"dns":{"servers":["fakedns"]}}"#),
            vec![
                ("198.18.0.0/15".to_owned(), 32768),
                ("2001:2::/48".to_owned(), 32768),
            ]
        );
        // A single-family strategy gets one 65535-slot pool; the stage's alias
        // list is case-insensitive and spelling-tolerant.
        for (strategy, expected) in [
            ("UseIPv4", ("198.18.0.0/15", 65535)),
            ("use-ip-v6", ("2001:2::/48", 65535)),
            ("USE_IP4", ("198.18.0.0/15", 65535)),
            ("use_ip_v6", ("2001:2::/48", 65535)),
        ] {
            assert_eq!(
                encoded_fakedns_pools(&format!(
                    r#"{{"dns":{{"queryStrategy":"{strategy}","servers":["fakedns"]}}}}"#
                )),
                vec![(expected.0.to_owned(), expected.1)],
                "{strategy}"
            );
        }
        // `USE_SYS` and unknown spellings keep both families.
        for strategy in ["UseSystem", "not-a-strategy"] {
            assert_eq!(
                encoded_fakedns_pools(&format!(
                    r#"{{"dns":{{"queryStrategy":"{strategy}","servers":["fakedns"]}}}}"#
                ))
                .len(),
                2,
                "{strategy}"
            );
        }
        // The advanced nameserver object form names the same server, matched
        // case-insensitively like Go's `strings.EqualFold`.
        assert_eq!(
            encoded_fakedns_pools(
                r#"{"dns":{"servers":[{"address":"FakeDNS","skipFallback":true}]}}"#
            ),
            vec![
                ("198.18.0.0/15".to_owned(), 32768),
                ("2001:2::/48".to_owned(), 32768),
            ]
        );
        // An explicit root `fakeDns` object wins; defaults are never merged in.
        assert_eq!(
            encoded_fakedns_pools(
                r#"{"dns":{"servers":["fakedns"]},"fakeDns":[{"ipPool":"203.0.113.0/24","poolSize":8}]}"#
            ),
            vec![("203.0.113.0/24".to_owned(), 8)]
        );
        // No `fakedns` nameserver (or no DNS app) means no stage at all.
        assert!(encoded_fakedns_pools(r#"{"dns":{"servers":["1.1.1.1"]}}"#).is_empty());
        assert!(encoded_fakedns_pools(r#"{"outbounds":[{"protocol":"freedom"}]}"#).is_empty());
    }

    #[test]
    fn wire_origin_fakedns_nameserver_does_not_gain_default_pools() {
        // A protobuf carrying the `fakedns` nameserver but no
        // `FakeDnsPoolMulti` app: Go's protobuf `core.LoadConfig` never runs
        // the JSON stage, so the FakeDNSEngine dependency stays unresolved.
        // Re-encoding must keep it that way instead of inventing the pool.
        let dns = p::app::dns::Config {
            name_server: vec![p::app::dns::NameServer {
                address: Some(p::common::net::Endpoint {
                    network: 3,
                    address: Some(p::common::net::IpOrDomain {
                        address: Some(p::common::net::ip_or_domain::Address::Domain(
                            "fakedns".into(),
                        )),
                    }),
                    port: 53,
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let wire = p::core::Config {
            app: vec![TypedMessage::pack(&dns)],
            ..Default::default()
        };
        let decoded = crate::config::protobuf::from_bytes(&wire.encode_to_vec())
            .expect("decode the wire config");
        assert!(decoded.wire_origin);
        assert!(decoded.fake_dns.is_none());

        let encoded = to_core_config(&decoded).expect("re-encode the wire config");
        assert!(
            fakedns_pools(&encoded).is_empty(),
            "a wire-origin config must not gain the JSON stage's default pools"
        );
        assert!(
            encoded
                .app
                .iter()
                .any(|app| app.r#type == "xray.app.dns.Config")
        );

        // The wire round trip is stable: encoding the decoded bytes again
        // changes nothing.
        let again = crate::config::protobuf::from_bytes(&encoded.encode_to_vec())
            .expect("decode the re-encoded config");
        assert!(again.wire_origin);
        assert!(again.fake_dns.is_none());
        assert_eq!(
            to_bytes(&again).expect("encode"),
            encoded.encode_to_vec(),
            "the wire-origin protobuf round trip must be idempotent"
        );
    }

    #[test]
    fn leastload_reverse_burst_and_fakedns_roundtrip() {
        let decoded = roundtrip(
            r#"{
            "outbounds":[{"tag":"proxy","protocol":"freedom"}],
            "reverse":{"portals":[{"tag":"portal","domain":"reverse.example"}]},
            "burstObservatory":{"subjectSelector":["proxy"],"pingConfig":{"destination":"http://probe.example/","interval":"30s","sampling":3,"timeout":"4s","httpMethod":"GET"}},
            "fakeDns":[{"ipPool":"198.18.0.0/15","poolSize":32768},{"ipPool":"2001:2::/48","poolSize":32768}],
            "routing":{"balancers":[{"tag":"pool","selector":["proxy"],"strategy":{"type":"leastload","settings":{"expected":2,"baselines":["10ms","50ms"],"maxRTT":"1s","tolerance":0.25,"costs":[{"match":"proxy","value":2}]}}}],"rules":[{"balancerTag":"pool","network":"tcp,udp"}]}
        }"#,
        );
        assert_eq!(
            decoded.reverse.unwrap()["portals"][0]["domain"],
            "reverse.example"
        );
        let burst = decoded.burst_observatory.unwrap();
        assert_eq!(burst["pingConfig"]["interval"], "30000000000ns");
        assert_eq!(burst["pingConfig"]["sampling"], 3);
        let pools = decoded.fake_dns.unwrap();
        assert_eq!(pools.pools.len(), 2);
        let encoded = serde_json::to_value(&pools).unwrap();
        let reloaded: crate::dns::fakedns::FakeDnsSettings =
            serde_json::from_value(encoded).unwrap();
        assert_eq!(reloaded.pools[1].ip_pool, "2001:2::/48");
        let crate::router::balancer::Strategy::LeastLoad(settings) =
            &decoded.routing.balancers[0].strategy
        else {
            panic!("leastload lost");
        };
        assert_eq!(settings.baselines, [10_000_000, 50_000_000]);
        assert_eq!(settings.max_rtt, 1_000_000_000);
        assert_eq!(settings.costs[0].value, 2.0);
    }

    #[test]
    fn disabled_mux_preserves_configuration() {
        let decoded = roundtrip(
            r#"{"outbounds":[{"protocol":"freedom","mux":{"enabled":false,"concurrency":-1,"xudpConcurrency":-1,"xudpProxyUDP443":"skip"}}]}"#,
        );
        let mux = decoded.outbounds[0].mux.as_ref().unwrap();
        assert!(!mux.enabled);
        assert_eq!((mux.concurrency, mux.xudp_concurrency), (-1, -1));
        assert_eq!(mux.xudp_proxy_udp443, "skip");
    }

    #[test]
    fn unix_listener_protobuf_representation_is_lossless() {
        // Encoding is platform-independent; runtime validation on Windows
        // still reports that a Unix build is required.
        let config = Config::from_json(r#"{"inbounds":[{"listen":"/tmp/xray-protobuf.sock,0600","port":0,"protocol":"dokodemo-door","settings":{"address":"example.test","port":443}}],"outbounds":[{"protocol":"freedom"}]}"#).unwrap();
        let decoded = crate::config::protobuf::from_bytes(&to_bytes(&config).unwrap()).unwrap();
        assert_eq!(
            decoded.inbounds[0].listen.to_string(),
            "/tmp/xray-protobuf.sock,0600"
        );
        assert_eq!(decoded.inbounds[0].port.ports(), [0]);
    }

    #[test]
    fn dns_app_roundtrip_preserves_hosts_filters_and_optional_cache_overrides() {
        let decoded = roundtrip(
            r##"{
            "dns":{"servers":[{"address":"1.1.1.1","port":5353,"domains":["domain:example.test"],
                "expectedIPs":["*","1.0.0.0/8"],"unexpectedIPs":["10.0.0.0/8"],"clientIp":"192.0.2.1",
                "queryStrategy":"UseIPv4","disableCache":false,"serveStale":true,"serveExpiredTTL":45,"timeoutMs":1200,"skipFallback":true},
                "https+local://1.1.1.1/dns-query"],
                "hosts":{"a.example.test":["192.0.2.2","2001:db8::2"],"domain:b.example.test":"alias.example.test","empty.example.test":[],"blocked.example.test":"#3"},
                "tag":"dns","clientIp":"192.0.2.10","disableCache":true,"serveStale":true,"serveExpiredTTL":60,"queryStrategy":"UseIP"},
            "outbounds":[{"protocol":"freedom"}]
        }"##,
        );
        let dns = decoded.dns.unwrap();
        let hosts: Vec<(String, Value)> =
            serde_json::from_value(dns["_hostEntries"].clone()).unwrap();
        let hosts: std::collections::BTreeMap<_, _> = hosts.into_iter().collect();
        assert_eq!(dns["servers"][0]["expectedIPs"], json!(["1.0.0.0/8", "*"]));
        assert_eq!(dns["servers"][0]["disableCache"], false);
        assert!(dns["servers"][1]["disableCache"].is_null());
        assert_eq!(dns["servers"][0]["clientIp"], "192.0.2.1");
        assert_eq!(
            hosts["full:a.example.test"],
            json!(["192.0.2.2", "2001:db8::2"])
        );
        assert_eq!(hosts["domain:b.example.test"], "alias.example.test");
        assert_eq!(hosts["full:blocked.example.test"], "#3");
        assert_eq!(dns["serveExpiredTTL"], 60);
        assert_eq!(dns["servers"][0]["port"], 5353);
    }

    #[test]
    fn tls_verification_and_explicit_key_log_roundtrip() {
        let pin = "ab".repeat(32);
        let openssl_pin = std::iter::repeat_n("AB", 32).collect::<Vec<_>>().join(":");
        let config = Config::from_json(&format!(r#"{{"outbounds":[{{"protocol":"socks","settings":{{"address":"127.0.0.1","port":443}},
            "streamSettings":{{"security":"tls","tlsSettings":{{"pinnedPeerCertSha256":"{openssl_pin}","verifyPeerCertByName":"a.example.test,b.example.test","masterKeyLog":"none"}}}}}}]}}"#)).unwrap();
        let bytes = to_bytes(&config).unwrap();
        let proto = p::core::Config::decode(bytes.as_slice()).unwrap();
        let sender: p::app::proxyman::SenderConfig = proto.outbound[0]
            .sender_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        let tls: p::transport::internet::tls::Config =
            sender.stream_settings.unwrap().security_settings[0]
                .unpack()
                .unwrap();
        assert_eq!(tls.pinned_peer_cert_sha256, vec![vec![0xab; 32]]);
        assert_eq!(
            tls.verify_peer_cert_by_name,
            ["a.example.test", "b.example.test"]
        );
        let decoded = crate::config::protobuf::from_bytes(&bytes).unwrap();
        let settings = decoded.outbounds[0]
            .stream_settings
            .tls_settings
            .as_ref()
            .unwrap();
        assert_eq!(settings["pinnedPeerCertSha256"], pin);
        assert_eq!(
            settings["verifyPeerCertByName"],
            "a.example.test,b.example.test"
        );
        decoded.validate().unwrap();
    }

    #[test]
    fn reality_server_protobuf_preserves_authentication_policy() {
        let private_key = URL_SAFE_NO_PAD.encode([7; 32]);
        let decoded = roundtrip(&format!(
            r#"{{
            "inbounds":[{{"listen":"127.0.0.1","port":10800,"protocol":"vless","settings":{{"decryption":"none","clients":[{{"id":"{ID}"}}]}},
            "streamSettings":{{"security":"reality","realitySettings":{{"target":"127.0.0.1:443","serverNames":["example.test"],"privateKey":"{private_key}","shortIds":["01","aabbccdd"],"maxTimeDiff":60000,"minClientVer":"1.2.3","maxClientVer":"26.9.9","xver":1}}}}}}],
            "outbounds":[{{"protocol":"freedom"}}]
        }}"#
        ));
        let reality = decoded.inbounds[0]
            .stream_settings
            .reality_settings
            .as_ref()
            .unwrap();
        assert_eq!(reality["dest"], "127.0.0.1:443");
        assert_eq!(reality["privateKey"], private_key);
        assert_eq!(reality["minClientVer"], "1.2.3");
        assert_eq!(reality["maxClientVer"], "26.9.9");
        assert_eq!(
            reality["shortIds"],
            json!(["0100000000000000", "aabbccdd00000000"])
        );
        assert_eq!(reality["maxTimeDiff"], 60000);
        assert_eq!(reality["xver"], 1);
    }

    #[test]
    fn issuer_certificate_protobuf_preserves_usage_and_chain_policy() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let certificate = params.self_signed(&key).unwrap();
        let config = Config::from_json(&serde_json::to_string(&json!({
            "inbounds":[{"listen":"127.0.0.1","port":10800,"protocol":"socks",
                "streamSettings":{"security":"tls","tlsSettings":{"certificates":[{"usage":"issue","buildChain":true,
                    "certificate":certificate.pem().lines().collect::<Vec<_>>(),"key":key.serialize_pem().lines().collect::<Vec<_>>()}]}}}],
            "outbounds":[{"protocol":"freedom"}]
        })).unwrap()).unwrap();
        config.validate().unwrap();
        let decoded = crate::config::protobuf::from_bytes(&to_bytes(&config).unwrap()).unwrap();
        decoded.validate().unwrap();
        let cert = &decoded.inbounds[0]
            .stream_settings
            .tls_settings
            .as_ref()
            .unwrap()["certificates"][0];
        assert_eq!(cert["usage"], "issue");
        assert_eq!(cert["buildChain"], true);
    }

    #[test]
    fn rejects_outside_the_decoder_envelope() {
        let cases: Vec<(&str, &str)> = vec![
            // Inbound shapes.
            (
                r#"{"inbounds":[{"listen":"127.0.0.1","port":1,"protocol":"dokodemo-door","settings":{"address":"d","port":1,"network":"unix"}}],"outbounds":[{"protocol":"freedom"}]}"#,
                "unix",
            ),
            (
                r#"{"inbounds":[{"listen":"127.0.0.1","port":1,"protocol":"dokodemo-door","settings":{"address":"d","port":1,"followRedirect":true}}],"outbounds":[{"protocol":"freedom"}]}"#,
                "followRedirect",
            ),
            (
                r#"{"inbounds":[{"listen":"127.0.0.1","port":1,"protocol":"tun","settings":{"name":"x","gateway":["172.19.0.1/30"],"mtu":1500,"dns":["1.1.1.1"]}}],"outbounds":[{"protocol":"freedom"}]}"#,
                "not implemented",
            ),
            (
                r#"{"inbounds":[{"listen":"127.0.0.1","port":1,"protocol":"vless","settings":{"decryption":"none","clients":[{"id":"407b5891-80b8-4f87-b899-6f82e3a17025","encryption":"x"}]}}],"outbounds":[{"protocol":"freedom"}]}"#,
                "encryption",
            ),
            (
                r#"{"inbounds":[{"listen":"127.0.0.1","port":1,"protocol":"vmess","settings":{"clients":[{"id":"407b5891-80b8-4f87-b899-6f82e3a17025","experiments":"x"}]}}],"outbounds":[{"protocol":"freedom"}]}"#,
                "experiments",
            ),
            // Outbound shapes.
            (
                r#"{"outbounds":[{"protocol":"shadowsocks","settings":{"address":"s","port":1,"method":"2022-blake3-aes-256-gcm","password":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","email":"a@b"}}]}"#,
                "email",
            ),
            (
                r#"{"outbounds":[{"protocol":"freedom","settings":{"redirect":"example.test:0"}}]}"#,
                "redirect",
            ),
            (
                r#"{"outbounds":[{"protocol":"freedom","settings":{"fragment":{}}}]}"#,
                "fragment",
            ),
            // Stream settings.
            (
                r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"ws","security":"tls","wsSettings":{"acceptProxyProtocol":true}}}]}"#,
                "acceptProxyProtocol",
            ),
            (
                r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"grpc","grpcSettings":{"idle_timeout":90}}}]}"#,
                "keepalive",
            ),
            (
                r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"xhttp","xhttpSettings":{"downloadSettings":{}}}}]}"#,
                "downloadSettings",
            ),
            (
                r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"xhttp","xhttpSettings":{"xPaddingBytes":"100-0"}}}]}"#,
                "zero upper bound",
            ),
            // TLS fields the decoder or the runtime does not carry.
            (
                r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"security":"tls","tlsSettings":{"echServerKeys":"x"}}}]}"#,
                "echServerKeys",
            ),
            (
                r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"security":"tls","tlsSettings":{"pinnedPeerCertSha256":"x"}}}]}"#,
                "pinnedPeerCertSha256",
            ),
            (
                r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":true}}}]}"#,
                "allowInsecure",
            ),
            (
                r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"security":"tls","tlsSettings":{"certificates":[{"certificate":["x"],"ocspStapling":5}]}}}]}"#,
                "ocspStapling",
            ),
            // Sniffing exclusions.
            // Routing surface.
            // Root apps without a decoder arm.
            (
                r#"{"metrics":{"tag":"m","listen":"127.0.0.1:1"},"outbounds":[{"protocol":"freedom"}]}"#,
                "metrics",
            ),
            (
                r#"{"version":{"min":"1.0.0"},"outbounds":[{"protocol":"freedom"}]}"#,
                "version",
            ),
            (
                r#"{"env":{"XRAY_LOCATION_ASSET":"."},"outbounds":[{"protocol":"freedom"}]}"#,
                "env",
            ),
            // API services without a decoder arm.
        ];
        for (json, expected) in cases {
            rejection(json, expected);
        }
    }

    /// `xmux` and `downloadSettings` are now carried by the encoder with the
    /// same shapes the decoder accepts, so a config that survives the JSON
    /// pipeline also survives the protobuf round trip.
    #[test]
    fn xhttp_xmux_and_download_settings_encode_to_the_decoder_shapes() {
        let config = Config::from_json(
            r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"xhttp","xhttpSettings":{"path":"/up","xmux":{"maxConnections":"2-4","hKeepAlivePeriod":30},"downloadSettings":{"network":"xhttp","xhttpSettings":{"mode":"packet-up","path":"/down"}}}}}]}"#,
        )
        .unwrap();
        let bytes = to_bytes(&config).unwrap();
        let proto = p::core::Config::decode(bytes.as_slice()).unwrap();
        let sender: p::app::proxyman::SenderConfig = proto.outbound[0]
            .sender_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        let xhttp: p::transport::internet::splithttp::Config =
            sender.stream_settings.as_ref().unwrap().transport_settings[0]
                .settings
                .as_ref()
                .unwrap()
                .unpack()
                .unwrap();
        let xmux = xhttp.xmux.expect("xmux encoded");
        assert_eq!(xmux.max_connections.unwrap().to, 4);
        assert_eq!(xmux.h_keep_alive_period, 30);
        let download = xhttp.download_settings.expect("downloadSettings encoded");
        assert_eq!(download.protocol_name, "splithttp");
        assert_eq!(download.transport_settings.len(), 1);

        let decoded = crate::config::protobuf::from_bytes(&bytes).unwrap();
        let xhttp_settings = decoded.outbounds[0]
            .stream_settings
            .xhttp_settings
            .clone()
            .expect("xhttpSettings survives the decode");
        let native = crate::transport::xhttp::Config::from_json(&xhttp_settings).unwrap();
        assert_eq!(native.xmux().ranges().max_connections, Some((2, 4)));
        assert_eq!(
            native.download().unwrap().mode(),
            crate::transport::xhttp::Mode::PacketUp
        );
    }

    #[test]
    fn xhttp_custom_session_id_settings_encode_and_decode() {
        let config = Config::from_json(
            r#"{"outbounds":[{"protocol":"freedom","streamSettings":{"network":"xhttp","xhttpSettings":{"sessionIDTable":"hex","sessionIDLength":"8-16"}}}]}"#,
        )
        .unwrap();
        let bytes = to_bytes(&config).unwrap();
        let proto = p::core::Config::decode(bytes.as_slice()).unwrap();
        let sender: p::app::proxyman::SenderConfig = proto.outbound[0]
            .sender_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        let xhttp: p::transport::internet::splithttp::Config =
            sender.stream_settings.as_ref().unwrap().transport_settings[0]
                .settings
                .as_ref()
                .unwrap()
                .unpack()
                .unwrap();
        assert_eq!(xhttp.session_id_table, "hex");
        assert_eq!(
            xhttp.session_id_length.unwrap(),
            p::transport::internet::splithttp::RangeConfig { from: 8, to: 16 }
        );
        // The decoder accepts the shape this encoder wrote back.
        let decoded = crate::config::protobuf::from_bytes(&bytes).unwrap();
        let xhttp_settings = decoded.outbounds[0]
            .stream_settings
            .xhttp_settings
            .clone()
            .expect("xhttpSettings survives the decode");
        assert_eq!(xhttp_settings["sessionIDTable"], "hex");
        assert_eq!(xhttp_settings["sessionIDLength"], "8-16");
        crate::transport::xhttp::Config::from_json(&xhttp_settings).unwrap();
    }
}
