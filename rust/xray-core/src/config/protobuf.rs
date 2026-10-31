//! Native conversion of the reference core.Config protobuf into the runtime model.
//!
//! Conversion does not start listeners or open logs. Call `Config::validate` (as
//! for JSON) before use. Nondefault settings with no native representation fail
//! closed instead of disappearing during conversion.

use std::{collections::HashSet, mem::take, net::IpAddr};

use anyhow::{Context, Result, bail, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use prost::Message;
use serde_json::{Map, Value, json};

use crate::proto::xray::{self as p, common::serial::TypedMessage};

use super::Config;

fn unpack<M: Message + prost::Name + Default>(message: &TypedMessage) -> Result<M> {
    message
        .unpack()
        .with_context(|| format!("decode protobuf {}", message.r#type))
}

fn supported_rest<M: Default + PartialEq>(rest: M, context: &str) -> Result<()> {
    ensure!(
        rest == M::default(),
        "{context} contains unsupported protobuf settings"
    );
    Ok(())
}

macro_rules! fields {
    ($output:ident, $source:ident; $($key:literal => $field:ident),* $(,)?) => {
        $($output.insert($key.into(), json!(take(&mut $source.$field)));)*
    };
}

/// Decode a binary `xray.core.Config` without invoking Go or any subprocess.
pub fn from_bytes(bytes: &[u8]) -> Result<Config> {
    let source = p::core::Config::decode(bytes).context("invalid Xray protobuf configuration")?;
    ensure!(
        source.extension.is_empty(),
        "protobuf extensions are not integrated"
    );
    let mut output = json!({"inbounds":[], "outbounds":[]});
    let mut apps = HashSet::new();
    let mut wire_geodata = None;
    for app in source.app {
        ensure!(
            apps.insert(app.r#type.clone()),
            "duplicate protobuf app {}",
            app.r#type
        );
        match app.r#type.as_str() {
            "xray.app.dispatcher.Config" => {
                let mut value: p::app::dispatcher::Config = unpack(&app)?;
                if let Some(session) = value.settings.take() {
                    supported_rest(session, "dispatcher session")?;
                }
                supported_rest(value, "dispatcher")?;
            }
            "xray.app.proxyman.InboundConfig" => supported_rest(
                unpack::<p::app::proxyman::InboundConfig>(&app)?,
                "inbound manager",
            )?,
            "xray.app.proxyman.OutboundConfig" => supported_rest(
                unpack::<p::app::proxyman::OutboundConfig>(&app)?,
                "outbound manager",
            )?,
            "xray.app.stats.Config" => {
                supported_rest(unpack::<p::app::stats::Config>(&app)?, "stats")?;
                output["stats"] = json!({});
            }
            "xray.app.log.Config" => output["log"] = logging(unpack(&app)?)?,
            "xray.app.policy.Config" => output["policy"] = policy(unpack(&app)?)?,
            "xray.app.router.Config" => output["routing"] = routing(unpack(&app)?)?,
            "xray.app.geodata.Config" => {
                let value: p::app::geodata::Config = unpack(&app)?;
                output["geodata"] = json!({"cron":if value.cron.is_empty(){None}else{Some(value.cron.clone())},
                    "outbound":value.outbound,"assets":value.assets.iter().map(|asset|json!({"url":asset.url,"file":asset.file})).collect::<Vec<_>>()});
                wire_geodata = Some(value);
            }
            "xray.app.dns.Config" => output["dns"] = dns(unpack(&app)?)?,
            "xray.app.commander.Config" => output["api"] = api(unpack(&app)?)?,
            "xray.core.app.observatory.Config" => {
                output["observatory"] = observatory(unpack(&app)?)?
            }
            "xray.app.reverse.Config" => {
                let value: p::app::reverse::Config = unpack(&app)?;
                output["reverse"] = json!({"bridges": value.bridge_config.into_iter().map(|entry| json!({"tag":entry.tag,"domain":entry.domain})).collect::<Vec<_>>(),
                    "portals": value.portal_config.into_iter().map(|entry| json!({"tag":entry.tag,"domain":entry.domain})).collect::<Vec<_>>()});
            }
            "xray.core.app.observatory.burst.Config" => {
                let value: p::core::app::observatory::burst::Config = unpack(&app)?;
                let ping = value.ping_config.map(|entry| json!({"destination":entry.destination,"connectivity":entry.connectivity,
                    "interval":format!("{}ns",entry.interval),"timeout":format!("{}ns",entry.timeout),"sampling":entry.sampling_count,"httpMethod":entry.http_method}));
                output["burstObservatory"] =
                    json!({"subjectSelector":value.subject_selector,"pingConfig":ping});
            }
            "xray.app.dns.fakedns.FakeDnsPoolMulti" => {
                let value: p::app::dns::fakedns::FakeDnsPoolMulti = unpack(&app)?;
                output["fakeDns"] = json!(
                    value
                        .pools
                        .into_iter()
                        .map(|pool| json!({"ipPool":pool.ip_pool,"poolSize":pool.lru_size}))
                        .collect::<Vec<_>>()
                );
            }
            "xray.app.dns.fakedns.FakeDnsPool" => {
                let value: p::app::dns::fakedns::FakeDnsPool = unpack(&app)?;
                output["fakeDns"] = json!({"ipPool":value.ip_pool,"poolSize":value.lru_size});
            }
            other => bail!("protobuf app {other:?} is not integrated"),
        }
    }
    let inbounds = source
        .inbound
        .into_iter()
        .map(inbound_handler_config)
        .collect::<Result<_>>()?;
    let outbounds = source
        .outbound
        .into_iter()
        .map(outbound_handler_config)
        .collect::<Result<_>>()?;
    let mut config: Config = serde_json::from_value(output)
        .context("protobuf configuration cannot be represented by the native runtime")?;
    // Preserve typed wire-origin metadata; a JSON serialization round trip
    // would erase the serde-skipped distinction from source JSON aliases.
    config.wire_origin = true;
    config.inbounds = inbounds;
    config.outbounds = outbounds;
    if let Some(geodata) = &mut config.geodata {
        geodata.wire_config = wire_geodata;
    }
    Ok(config)
}

fn ip(bytes: &[u8]) -> Result<IpAddr> {
    match bytes.len() {
        4 => Ok(IpAddr::from(<[u8; 4]>::try_from(bytes).unwrap())),
        16 => Ok(IpAddr::from(<[u8; 16]>::try_from(bytes).unwrap())),
        _ => bail!("protobuf IP address must have 4 or 16 bytes"),
    }
}

fn address(value: p::common::net::IpOrDomain) -> Result<String> {
    use p::common::net::ip_or_domain::Address;
    match value.address.context("protobuf address is absent")? {
        Address::Ip(bytes) => {
            let address = match ip(&bytes)? {
                IpAddr::V6(value) => value
                    .to_ipv4_mapped()
                    .map(IpAddr::V4)
                    .unwrap_or(IpAddr::V6(value)),
                value => value,
            };
            Ok(address.to_string())
        }
        Address::Domain(domain) => {
            ensure!(!domain.is_empty(), "empty protobuf domain");
            ensure!(
                domain.parse::<IpAddr>().is_err(),
                "a protobuf domain containing an IP literal cannot retain its address type in the native configuration"
            );
            Ok(domain)
        }
    }
}

fn port(value: u32) -> Result<u16> {
    u16::try_from(value).context("protobuf port exceeds 65535")
}

fn ports(value: p::common::net::PortList) -> Result<String> {
    ensure!(
        !value.range.is_empty(),
        "empty protobuf port list is not representable"
    );
    value
        .range
        .into_iter()
        .map(|range| {
            let from = port(range.from)?;
            let to = port(range.to)?;
            ensure!(from <= to, "reversed protobuf port range");
            Ok(if from == to {
                from.to_string()
            } else {
                format!("{from}-{to}")
            })
        })
        .collect::<Result<Vec<_>>>()
        .map(|ranges| ranges.join(","))
}

fn networks(values: Vec<i32>) -> Result<String> {
    values
        .into_iter()
        .map(|value| match value {
            2 => Ok("tcp"),
            3 => Ok("udp"),
            _ => bail!("unsupported protobuf network {value}"),
        })
        .collect::<Result<Vec<_>>>()
        .map(|values| values.join(","))
}

/// Preserve source NetworkList order and the family-specific empty-list defaults.
fn shadowsocks_networks(values: Vec<i32>) -> Result<Vec<&'static str>> {
    values
        .into_iter()
        .map(|value| match value {
            0 => Ok(""),
            2 => Ok("tcp"),
            3 => Ok("udp"),
            4 => Ok("unix"),
            other => bail!("unsupported Shadowsocks protobuf network {other}"),
        })
        .collect()
}

/// Decode one `InboundHandlerConfig` (the AddInbound wire shape) into the
/// inbound JSON surface — the same conversion the startup protobuf config
/// uses, exposed for the HandlerService runtime path.
pub(crate) fn inbound_handler(handler: p::core::InboundHandlerConfig) -> Result<Value> {
    inbound(handler)
}

/// Typed AddInbound projection retaining protobuf-only sniff selector semantics.
pub(crate) fn inbound_handler_config(
    handler: p::core::InboundHandlerConfig,
) -> Result<super::InboundConfig> {
    let receiver = handler
        .receiver_settings
        .as_ref()
        .map(unpack::<p::app::proxyman::ReceiverConfig>)
        .transpose()?;
    let wire_http_header_identity = http_header_identity(
        receiver
            .as_ref()
            .and_then(|receiver| receiver.stream_settings.as_ref()),
    )?;
    let wire_dest_override = receiver
        .and_then(|receiver| receiver.sniffing_settings)
        .map(|sniffing| sniffing.destination_override);
    let wire_shadowsocks_users = handler
        .proxy_settings
        .as_ref()
        .filter(|typed| typed.r#type == "xray.proxy.shadowsocks.ServerConfig")
        .map(unpack::<p::proxy::shadowsocks::ServerConfig>)
        .transpose()?
        .map(|proxy| proxy.users);
    let wire_shadowsocks2022_multi = handler
        .proxy_settings
        .as_ref()
        .filter(|typed| typed.r#type == "xray.proxy.shadowsocks_2022.MultiUserServerConfig")
        .map(unpack::<p::proxy::shadowsocks_2022::MultiUserServerConfig>)
        .transpose()?;
    let wire_shadowsocks2022_level = handler
        .proxy_settings
        .as_ref()
        .filter(|typed| typed.r#type == "xray.proxy.shadowsocks_2022.ServerConfig")
        .map(unpack::<p::proxy::shadowsocks_2022::ServerConfig>)
        .transpose()?
        .map(|proxy| proxy.level);
    let wire_shadowsocks2022_relay = handler
        .proxy_settings
        .as_ref()
        .filter(|typed| typed.r#type == "xray.proxy.shadowsocks_2022.RelayServerConfig")
        .map(unpack::<p::proxy::shadowsocks_2022::RelayServerConfig>)
        .transpose()?;
    let mut raw: super::InboundConfig = serde_json::from_value(inbound_handler(handler)?)?;
    raw.stream_settings.wire_http_header_identity = wire_http_header_identity;
    raw.wire_shadowsocks_users = wire_shadowsocks_users;
    raw.wire_shadowsocks2022_multi = wire_shadowsocks2022_multi;
    raw.wire_shadowsocks2022_level = wire_shadowsocks2022_level;
    raw.wire_shadowsocks2022_relay = wire_shadowsocks2022_relay;
    raw.wire_unix_listen = raw.listen.path().is_some();
    raw.wire_fallbacks = matches!(raw.protocol.as_str(), "vless" | "trojan");
    if let Some(sniffing) = &mut raw.sniffing {
        sniffing.wire_dest_override = wire_dest_override;
    }
    Ok(raw)
}

pub(crate) fn outbound_handler_config(
    handler: p::core::OutboundHandlerConfig,
) -> Result<super::OutboundConfig> {
    let wire_sender_settings_absent = handler.sender_settings.is_none();
    let sender = handler
        .sender_settings
        .as_ref()
        .map(unpack::<p::app::proxyman::SenderConfig>)
        .transpose()?;
    let wire_http_header_identity = http_header_identity(
        sender
            .as_ref()
            .and_then(|sender| sender.stream_settings.as_ref()),
    )?;
    let wire_dest_override = handler
        .proxy_settings
        .as_ref()
        .filter(|typed| typed.r#type == "xray.proxy.loopback.Config")
        .map(unpack::<p::proxy::loopback::Config>)
        .transpose()?
        .and_then(|proxy| proxy.sniffing)
        .map(|sniffing| sniffing.destination_override);
    let wire_shadowsocks_user = handler
        .proxy_settings
        .as_ref()
        .filter(|typed| typed.r#type == "xray.proxy.shadowsocks.ClientConfig")
        .map(unpack::<p::proxy::shadowsocks::ClientConfig>)
        .transpose()?
        .and_then(|proxy| proxy.server)
        .and_then(|server| server.user);
    let mut raw: super::OutboundConfig = serde_json::from_value(outbound(handler)?)?;
    raw.stream_settings.wire_http_header_identity = wire_http_header_identity;
    raw.wire_shadowsocks_user = wire_shadowsocks_user;
    raw.wire_sender_settings_absent = wire_sender_settings_absent;
    if let Some(destination_override) = wire_dest_override {
        let mut settings = crate::protocol::loopback::LoopbackSettings::from_value(&raw.settings)?;
        if let Some(mut sniffing) = settings.sniffing.take() {
            sniffing.wire_dest_override = Some(destination_override);
            raw.wire_loopback_sniffing = Some(sniffing);
        }
    }
    Ok(raw)
}

fn http_header_identity(stream: Option<&p::transport::internet::StreamConfig>) -> Result<bool> {
    let Some(stream) = stream else {
        return Ok(false);
    };
    for transport in &stream.transport_settings {
        if !matches!(transport.protocol_name.as_str(), "tcp" | "raw") {
            continue;
        }
        if let Some(settings) = &transport.settings {
            let tcp: p::transport::internet::tcp::Config = unpack(settings)?;
            if let Some(header) = tcp
                .header_settings
                .filter(|header| header.r#type == "xray.transport.internet.headers.http.Config")
            {
                let http: p::transport::internet::headers::http::Config = unpack(&header)?;
                if http.request.is_none() && http.response.is_none() {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn inbound(mut handler: p::core::InboundHandlerConfig) -> Result<Value> {
    let receiver = handler
        .receiver_settings
        .take()
        .context("protobuf inbound receiver settings are required")?;
    let mut receiver: p::app::proxyman::ReceiverConfig = unpack(&receiver)?;
    let port_list = receiver
        .port_list
        .take()
        .context("protobuf inbound port list is required")?;
    // The native listener model accepts one contiguous range, including a
    // single port. Disjoint lists still have no lossless JSON representation.
    ensure!(
        port_list.range.len() == 1,
        "protobuf inbound requires one contiguous port range"
    );
    let listen_ports = ports(port_list)?;
    let listen = receiver
        .listen
        .take()
        .map(address)
        .transpose()?
        .unwrap_or_else(|| "0.0.0.0".into());
    if listen.parse::<IpAddr>().is_err() {
        // Go represents Unix listener paths with the domain arm.
        crate::transport::unix_listener::UnixListenAddress::parse(&listen)?;
    }
    let stream = stream(receiver.stream_settings.take())?;
    let sniffing = receiver
        .sniffing_settings
        .take()
        .map(sniffing)
        .transpose()?;
    ensure!(
        !receiver.receive_original_destination,
        "protobuf inbound original destination is not integrated"
    );
    supported_rest(receiver, "inbound receiver")?;
    let proxy = handler
        .proxy_settings
        .take()
        .context("protobuf inbound proxy settings are required")?;
    let (protocol, settings) = inbound_proxy(&proxy)?;
    let mut result = json!({"tag":take(&mut handler.tag), "listen":listen, "port":listen_ports,
        "protocol":protocol, "settings":settings, "streamSettings":stream});
    if let Some(sniffing) = sniffing {
        result["sniffing"] = sniffing;
    }
    supported_rest(handler, "inbound handler")?;
    Ok(result)
}

/// One receiver SniffingConfig proto → the `sniffing` JSON object. The
/// domain/IP exclusion rules use the same geodata conversion as routing.
fn sniffing(mut value: p::app::proxyman::SniffingConfig) -> Result<Value> {
    let result = json!({
        "enabled": take(&mut value.enabled),
        "destOverride": take(&mut value.destination_override),
        "metadataOnly": take(&mut value.metadata_only),
        "routeOnly": take(&mut value.route_only),
        "domainsExcluded": take(&mut value.domains_excluded).into_iter().map(domain_rule).collect::<Result<Vec<_>>>()?,
        "ipsExcluded": take(&mut value.ips_excluded).into_iter().map(ip_rule).collect::<Result<Vec<_>>>()?,
    });
    supported_rest(value, "sniffing")?;
    Ok(result)
}

fn outbound(mut handler: p::core::OutboundHandlerConfig) -> Result<Value> {
    let mut mux = None;
    let stream = if let Some(sender) = handler.sender_settings.take() {
        let mut sender: p::app::proxyman::SenderConfig = unpack(&sender)?;
        let stream = stream(sender.stream_settings.take())?;
        if let Some(settings) = sender.multiplex_settings.take() {
            // Preserve disabled settings too: encoding must not lose a
            // future enabling configuration or its UDP/443 policy.
            let concurrency = i16::try_from(settings.concurrency)
                .context("protobuf mux concurrency exceeds int16")?;
            let xudp_concurrency = i16::try_from(settings.xudp_concurrency)
                .context("protobuf mux xudpConcurrency exceeds int16")?;
            mux = Some(json!({"enabled":settings.enabled,"concurrency":concurrency,
                "xudpConcurrency":xudp_concurrency,"xudpProxyUDP443":settings.xudp_proxy_udp443}));
        }
        supported_rest(sender, "outbound sender (bind/strategy/mux)")?;
        stream
    } else {
        json!({})
    };
    let proxy = handler
        .proxy_settings
        .take()
        .context("protobuf outbound proxy settings are required")?;
    let (protocol, settings) = outbound_proxy(&proxy)?;
    let mut result = json!({"tag":take(&mut handler.tag),"protocol":protocol,"settings":settings,"streamSettings":stream});
    if let Some(mux) = mux {
        result["mux"] = mux;
    }
    // Source schema explicitly marks these metadata fields unused.
    handler.expire = 0;
    handler.comment.clear();
    supported_rest(handler, "outbound handler")?;
    Ok(result)
}

fn inbound_proxy(typed: &TypedMessage) -> Result<(&'static str, Value)> {
    match typed.r#type.as_str() {
        "xray.proxy.dns.Config" => Ok(("dns", dns_proxy(unpack(typed)?)?)),
        "xray.proxy.tun.Config" => {
            let value: p::proxy::tun::Config = unpack(typed)?;
            Ok((
                "tun",
                json!({"name":value.name,"mtu":value.mtu,"gateway":value.gateway,"dns":value.dns,
                "userLevel":value.user_level,"autoSystemRoutingTable":value.auto_system_routing_table,
                "autoOutboundsInterface":value.auto_outbounds_interface,"desc":value.desc}),
            ))
        }
        "xray.proxy.wireguard.DeviceConfig" => Ok(("wireguard", wireguard(unpack(typed)?, false)?)),
        "xray.proxy.hysteria.ServerConfig" => {
            let value: p::proxy::hysteria::ServerConfig = unpack(typed)?;
            let users = value
                .users
                .into_iter()
                .map(|user| {
                    let account: p::proxy::hysteria::account::Account = unpack(
                        user.account
                            .as_ref()
                            .context("Hysteria account is absent")?,
                    )?;
                    Ok(json!({"auth":account.auth,"email":user.email,"level":user.level}))
                })
                .collect::<Result<Vec<_>>>()?;
            Ok(("hysteria", json!({"version":2,"users":users})))
        }
        "xray.proxy.socks.ServerConfig" => {
            let mut value: p::proxy::socks::ServerConfig = unpack(typed)?;
            let auth = match take(&mut value.auth_type) {
                0 => "noauth",
                1 => "password",
                n => bail!("invalid SOCKS auth type {n}"),
            };
            let mut result = json!({"auth":auth,"accounts":passwords(take(&mut value.accounts)),"udp":take(&mut value.udp_enabled),"userLevel":take(&mut value.user_level)});
            if let Some(addr) = value.address.take() {
                result["ip"] = json!(address(addr)?);
            }
            supported_rest(value, "SOCKS inbound")?;
            Ok(("socks", result))
        }
        "xray.proxy.http.ServerConfig" => {
            let mut value: p::proxy::http::ServerConfig = unpack(typed)?;
            let result = json!({"accounts":passwords(take(&mut value.accounts)),"allowTransparent":take(&mut value.allow_transparent),"userLevel":take(&mut value.user_level)});
            supported_rest(value, "HTTP inbound")?;
            Ok(("http", result))
        }
        "xray.proxy.dokodemo.Config" => {
            let mut value: p::proxy::dokodemo::Config = unpack(typed)?;
            let result = json!({"address":address(value.rewrite_address.take().context("dokodemo address is required")?)?,
                "port":port(take(&mut value.rewrite_port))?,"network":networks(take(&mut value.allowed_networks))?,
                "followRedirect":take(&mut value.follow_redirect),"userLevel":take(&mut value.user_level)});
            supported_rest(value, "dokodemo inbound port-map")?;
            Ok(("dokodemo-door", result))
        }
        "xray.proxy.vless.inbound.Config" => {
            let mut value: p::proxy::vless::inbound::Config = unpack(typed)?;
            let clients = take(&mut value.users)
                .into_iter()
                .map(|u| user(u, "vless", false))
                .collect::<Result<Vec<_>>>()?;
            let decryption = take(&mut value.decryption);
            let fallbacks = take(&mut value.fallbacks).into_iter().map(|f| json!({"name":f.name,"alpn":f.alpn,"path":f.path,"type":f.r#type,"dest":f.dest,"xver":f.xver})).collect::<Vec<_>>();
            let result = json!({"clients":clients,"decryption":if decryption.is_empty() {"none".into()} else {decryption},"fallbacks":fallbacks});
            supported_rest(value, "VLESS inbound encryption")?;
            Ok(("vless", result))
        }
        "xray.proxy.vmess.inbound.Config" => {
            let mut value: p::proxy::vmess::inbound::Config = unpack(typed)?;
            let clients = take(&mut value.user)
                .into_iter()
                .map(|u| user(u, "vmess", false))
                .collect::<Result<Vec<_>>>()?;
            let mut result = json!({"clients":clients});
            if let Some(default) = value.default.take() {
                result["default"] = json!({"level":default.level});
            }
            supported_rest(value, "VMess inbound")?;
            Ok(("vmess", result))
        }
        "xray.proxy.trojan.ServerConfig" => {
            let mut value: p::proxy::trojan::ServerConfig = unpack(typed)?;
            let clients = take(&mut value.users)
                .into_iter()
                .map(|u| user(u, "trojan", false))
                .collect::<Result<Vec<_>>>()?;
            let fallbacks = take(&mut value.fallbacks).into_iter().map(|f| json!({"name":f.name,"alpn":f.alpn,"path":f.path,"type":f.r#type,"dest":f.dest,"xver":f.xver})).collect::<Vec<_>>();
            supported_rest(value, "Trojan inbound")?;
            Ok(("trojan", json!({"clients":clients,"fallbacks":fallbacks})))
        }
        "xray.proxy.shadowsocks.ServerConfig" => {
            let mut value: p::proxy::shadowsocks::ServerConfig = unpack(typed)?;
            let clients = take(&mut value.users)
                .into_iter()
                .map(|u| user(u, "shadowsocks", false))
                .collect::<Result<Vec<_>>>()?;
            let network = shadowsocks_networks(take(&mut value.network))?;
            supported_rest(value, "Shadowsocks inbound")?;
            Ok(("shadowsocks", json!({"clients":clients,"network":network})))
        }
        "xray.proxy.shadowsocks_2022.ServerConfig" => {
            let mut value: p::proxy::shadowsocks_2022::ServerConfig = unpack(typed)?;
            let network = shadowsocks_networks(take(&mut value.network))?;
            let _ = take(&mut value.level); // Typed origin retains the signed wire level.
            let result = json!({"method":take(&mut value.method),"password":take(&mut value.key),
                "email":take(&mut value.email),"level":0,"network":network});
            supported_rest(value, "Shadowsocks 2022 inbound")?;
            Ok(("shadowsocks", result))
        }
        "xray.proxy.shadowsocks_2022.MultiUserServerConfig" => {
            let mut value: p::proxy::shadowsocks_2022::MultiUserServerConfig = unpack(typed)?;
            let users = take(&mut value.users)
                .into_iter()
                .map(|mut user| {
                    let account = user
                        .account
                        .take()
                        .context("Shadowsocks2022 user account is absent")?
                        .unpack::<p::proxy::shadowsocks_2022::Account>()?;
                    Ok(json!({"password":account.key,"email":user.email,"level":user.level}))
                })
                .collect::<Result<Vec<_>>>()?;
            let network = shadowsocks_networks(take(&mut value.network))?;
            let result = json!({"method":take(&mut value.method),"password":take(&mut value.key),"clients":users,"network":network});
            supported_rest(value, "Shadowsocks2022 multi-user inbound")?;
            Ok(("shadowsocks", result))
        }
        "xray.proxy.shadowsocks_2022.RelayServerConfig" => {
            let mut value: p::proxy::shadowsocks_2022::RelayServerConfig = unpack(typed)?;
            let users=take(&mut value.destinations).into_iter().map(|destination|{
                Ok(json!({"password":destination.key,"address":match destination.address.context("Shadowsocks2022 relay address is absent")? { p::common::net::IpOrDomain { address:Some(p::common::net::ip_or_domain::Address::Domain(value)) }=>value, value=>address(value)? },"port":destination.port as u16,"email":destination.email,"level":0}))
            }).collect::<Result<Vec<_>>>()?;
            let network = shadowsocks_networks(take(&mut value.network))?;
            let result = json!({"method":take(&mut value.method),"password":take(&mut value.key),"clients":users,"network":network});
            supported_rest(value, "Shadowsocks2022 relay inbound")?;
            Ok(("shadowsocks", result))
        }
        other => bail!("protobuf inbound {other:?} is not integrated"),
    }
}

fn passwords(values: std::collections::HashMap<String, String>) -> Vec<Value> {
    let mut values = values.into_iter().collect::<Vec<_>>();
    values.sort();
    values
        .into_iter()
        .map(|(user, pass)| json!({"user":user,"pass":pass}))
        .collect()
}

fn user(mut value: p::common::protocol::User, protocol: &str, outbound: bool) -> Result<Value> {
    let account = value
        .account
        .take()
        .context("protobuf user account is required")?;
    let mut result = json!({"email":take(&mut value.email),"level":take(&mut value.level)});
    supported_rest(value, "user")?;
    match protocol {
        "vless" => {
            let mut account: p::proxy::vless::Account = unpack(&account)?;
            result["id"] = json!(take(&mut account.id));
            result["flow"] = json!(take(&mut account.flow));
            let encryption = take(&mut account.encryption);
            // The Go handler treats both empty and "none" as plaintext, while
            // the native JSON interface requires the explicit "none" value.
            result["encryption"] = json!(if outbound && encryption.is_empty() {
                "none".into()
            } else {
                encryption
            });
            supported_rest(account, "VLESS account encryption/reverse/test settings")?;
        }
        "vmess" => {
            let mut account: p::proxy::vmess::Account = unpack(&account)?;
            result["id"] = json!(take(&mut account.id));
            let security = account
                .security_settings
                .take()
                .map(|s| s.r#type)
                .unwrap_or(2);
            result["security"] = json!(match security {
                2 => "auto",
                3 => "aes-128-gcm",
                4 => "chacha20-poly1305",
                n => bail!("unsupported VMess protobuf security {n}"),
            });
            supported_rest(account, "VMess account experiments")?;
        }
        "trojan" => {
            let mut account: p::proxy::trojan::Account = unpack(&account)?;
            result["password"] = json!(take(&mut account.password));
            supported_rest(account, "Trojan account")?;
        }
        "shadowsocks" => {
            let mut account: p::proxy::shadowsocks::Account = unpack(&account)?;
            result["password"] = json!(take(&mut account.password));
            result["method"] = json!(match take(&mut account.cipher_type) {
                5 => "aes-128-gcm",
                6 => "aes-256-gcm",
                7 => "chacha20-ietf-poly1305",
                8 => "xchacha20-ietf-poly1305",
                n => bail!("unsupported Shadowsocks protobuf cipher {n}"),
            });
            account.iv_check = false; // Go AsAccount ignores this legacy wire flag.
            supported_rest(account, "Shadowsocks account IV checking")?;
        }
        "socks" => {
            let mut account: p::proxy::socks::Account = unpack(&account)?;
            result["user"] = json!(take(&mut account.username));
            result["pass"] = json!(take(&mut account.password));
            supported_rest(account, "SOCKS account")?;
        }
        "http" => {
            let mut account: p::proxy::http::Account = unpack(&account)?;
            result["user"] = json!(take(&mut account.username));
            result["pass"] = json!(take(&mut account.password));
            supported_rest(account, "HTTP account")?;
        }
        _ => unreachable!(),
    }
    Ok(result)
}

fn endpoint(value: Option<p::common::protocol::ServerEndpoint>, protocol: &str) -> Result<Value> {
    let mut value = value.context("protobuf outbound server is required")?;
    let mut result = json!({"address":address(value.address.take().context("protobuf server address is required")?)?,"port":port(take(&mut value.port))?});
    let user = value
        .user
        .take()
        .map(|u| user(u, protocol, true))
        .transpose()?;
    if matches!(protocol, "vless" | "vmess") {
        result["users"] = json!([user.context("protobuf outbound user is required")?]);
    } else if matches!(protocol, "socks" | "http") {
        result["users"] = json!(user.into_iter().collect::<Vec<_>>());
    } else {
        for (key, value) in user
            .context("protobuf outbound user is required")?
            .as_object()
            .unwrap()
        {
            result[key] = value.clone();
        }
    }
    supported_rest(value, "outbound server")?;
    Ok(result)
}

fn outbound_proxy(typed: &TypedMessage) -> Result<(&'static str, Value)> {
    match typed.r#type.as_str() {
        "xray.proxy.dns.Config" => Ok(("dns", dns_proxy(unpack(typed)?)?)),
        "xray.proxy.wireguard.DeviceConfig" => Ok(("wireguard", wireguard(unpack(typed)?, true)?)),
        "xray.proxy.loopback.Config" => {
            let value: p::proxy::loopback::Config = unpack(typed)?;
            let mut result = json!({"inboundTag":value.inbound_tag});
            if let Some(value) = value.sniffing {
                result["sniffing"] = sniffing(value)?;
            }
            Ok(("loopback", result))
        }
        "xray.proxy.hysteria.ClientConfig" => {
            let value: p::proxy::hysteria::ClientConfig = unpack(typed)?;
            let mut result = bare_endpoint(value.server)?;
            result["version"] = json!(2);
            Ok(("hysteria", result))
        }
        "xray.proxy.masque.ClientConfig" => {
            let value: p::proxy::masque::ClientConfig = unpack(typed)?;
            let mut result = bare_endpoint(value.server)?;
            result["remoteDNS"] = json!(value.remote_dns);
            Ok(("masque", result))
        }
        "xray.proxy.freedom.Config" => {
            let mut value: p::proxy::freedom::Config = unpack(typed)?;
            let mut result = json!({"domainStrategy":domain_strategy(take(&mut value.domain_strategy))?,"userLevel":take(&mut value.user_level)});
            if let Some(mut dest) = value.destination_override.take() {
                let mut server = dest
                    .server
                    .take()
                    .context("freedom destination override server is absent")?;
                let host = address(
                    server
                        .address
                        .take()
                        .context("freedom destination override address is absent")?,
                )?;
                let port = port(take(&mut server.port))?;
                ensure!(
                    port != 0,
                    "address-only freedom redirects are not integrated"
                );
                result["redirect"] = json!(if host.contains(':') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                });
                supported_rest(server, "freedom redirect server")?;
                supported_rest(dest, "freedom destination override")?;
            }
            result["finalRules"] = Value::Array(
                take(&mut value.final_rules)
                    .into_iter()
                    .map(final_rule)
                    .collect::<Result<_>>()?,
            );
            supported_rest(value, "freedom fragmentation/noise/proxy protocol")?;
            Ok(("freedom", result))
        }
        "xray.proxy.blackhole.Config" => {
            let mut value: p::proxy::blackhole::Config = unpack(typed)?;
            let result = if let Some(response) = value.response.take() {
                json!({"response":{"type":response.r#type,"customResponseData":STANDARD.encode(response.custom_response_data)}})
            } else {
                json!({})
            };
            supported_rest(value, "blackhole")?;
            Ok(("blackhole", result))
        }
        "xray.proxy.vless.outbound.Config" => {
            let mut value: p::proxy::vless::outbound::Config = unpack(typed)?;
            let server = endpoint(value.vnext.take(), "vless")?;
            supported_rest(value, "VLESS outbound")?;
            Ok(("vless", json!({"vnext":[server]})))
        }
        "xray.proxy.vmess.outbound.Config" => {
            let mut value: p::proxy::vmess::outbound::Config = unpack(typed)?;
            let server = endpoint(value.receiver.take(), "vmess")?;
            supported_rest(value, "VMess outbound")?;
            Ok(("vmess", json!({"vnext":[server]})))
        }
        "xray.proxy.trojan.ClientConfig" => {
            let mut value: p::proxy::trojan::ClientConfig = unpack(typed)?;
            let server = endpoint(value.server.take(), "trojan")?;
            supported_rest(value, "Trojan outbound")?;
            Ok(("trojan", json!({"servers":[server]})))
        }
        "xray.proxy.shadowsocks.ClientConfig" => {
            let mut value: p::proxy::shadowsocks::ClientConfig = unpack(typed)?;
            let server = endpoint(value.server.take(), "shadowsocks")?;
            supported_rest(value, "Shadowsocks outbound")?;
            Ok(("shadowsocks", json!({"servers":[server]})))
        }
        "xray.proxy.shadowsocks_2022.ClientConfig" => {
            let mut value: p::proxy::shadowsocks_2022::ClientConfig = unpack(typed)?;
            let result = json!({"address":address(value.address.take().context("Shadowsocks 2022 server address is absent")?)?,
                "port":port(take(&mut value.port))?,"method":take(&mut value.method),"password":take(&mut value.key)});
            supported_rest(value, "Shadowsocks 2022 outbound")?;
            Ok(("shadowsocks", result))
        }
        "xray.proxy.socks.ClientConfig" => {
            let mut value: p::proxy::socks::ClientConfig = unpack(typed)?;
            let server = endpoint(value.server.take(), "socks")?;
            supported_rest(value, "SOCKS outbound")?;
            Ok(("socks", json!({"servers":[server]})))
        }
        "xray.proxy.http.ClientConfig" => {
            let mut value: p::proxy::http::ClientConfig = unpack(typed)?;
            let server = endpoint(value.server.take(), "http")?;
            supported_rest(value, "HTTP outbound custom headers")?;
            Ok(("http", json!({"servers":[server]})))
        }
        other => bail!("protobuf outbound {other:?} is not integrated"),
    }
}

fn bare_endpoint(value: Option<p::common::protocol::ServerEndpoint>) -> Result<Value> {
    let mut value = value.context("protobuf server endpoint is absent")?;
    let result = json!({"address":address(value.address.take().context("protobuf server address is absent")?)?, "port":port(take(&mut value.port))?});
    supported_rest(value, "account-free server endpoint")?;
    Ok(result)
}

fn wireguard(value: p::proxy::wireguard::DeviceConfig, client: bool) -> Result<Value> {
    ensure!(
        value.is_client == client,
        "WireGuard protobuf role does not match the handler direction"
    );
    ensure!(
        (client && value.users.is_empty()) || (!client && value.peers.is_empty()),
        "WireGuard protobuf contains accounts for the opposite role"
    );
    let peer = |value: p::proxy::wireguard::PeerConfig| -> Result<Value> {
        let keep_alive: u32 = if value.keep_alive.is_empty() {
            0
        } else {
            value
                .keep_alive
                .parse()
                .context("invalid WireGuard keepAlive")?
        };
        Ok(
            json!({"publicKey":value.public_key,"preSharedKey":value.pre_shared_key,"endpoint":value.endpoint,"keepAlive":keep_alive,"allowedIPs":value.allowed_ips}),
        )
    };
    let peers = if client {
        value
            .peers
            .into_iter()
            .map(peer)
            .collect::<Result<Vec<_>>>()?
    } else {
        value
            .users
            .into_iter()
            .map(|user| {
                let mut result = peer(unpack(
                    user.account
                        .as_ref()
                        .context("WireGuard peer account is absent")?,
                )?)?;
                result["email"] = json!(user.email);
                result["level"] = json!(user.level);
                Ok(result)
            })
            .collect::<Result<Vec<_>>>()?
    };
    Ok(
        json!({"secretKey":value.secret_key,"address":value.endpoint,"peers":peers,"mtu":value.mtu,"reserved":value.reserved,"noKernelTun":value.no_kernel_tun,"remoteDNS":value.dns}),
    )
}

fn dns_proxy(value: p::proxy::dns::Config) -> Result<Value> {
    let mut result = json!({"userLevel":value.user_level});
    let rules = value.rule.into_iter().map(|rule| {
        let action = match rule.action { 0 => "direct", 1 => "drop", 2 => "return", 3 => "hijack", other => bail!("unknown protobuf DNS rule action {other}") };
        let types = rule.q_type.into_iter().map(|value| {
            u16::try_from(value).context("DNS protobuf qType exceeds uint16")
        }).collect::<Result<Vec<_>>>()?;
        let mut result = json!({"action":action,"domain":rule.domain.into_iter().map(domain_rule).collect::<Result<Vec<_>>>()?,"rCode":rule.r_code});
        if !types.is_empty() {
            if types.contains(&0) {
                result["_qTypes"] = json!(types);
            } else {
                result["qType"] = json!(types.iter().map(ToString::to_string).collect::<Vec<_>>().join(","));
            }
        }
        Ok(result)
    }).collect::<Result<Vec<_>>>()?;
    result["rules"] = json!(rules);
    if let Some(endpoint) = value.rewrite_server {
        match endpoint.network {
            0 => (),
            2 => result["rewriteNetwork"] = json!("tcp"),
            3 => result["rewriteNetwork"] = json!("udp"),
            other => bail!("unsupported DNS rewrite network {other}"),
        }
        if let Some(addr) = endpoint.address {
            result["rewriteAddress"] = json!(address(addr)?);
        }
        result["rewritePort"] = json!(port(endpoint.port)?);
    }
    Ok(result)
}

fn domain_strategy(value: i32) -> Result<&'static str> {
    Ok(match value {
        0 => "AsIs",
        1 => "UseIP",
        2 => "UseIPv4",
        3 => "UseIPv6",
        4 => "UseIPv4v6",
        5 => "UseIPv6v4",
        6 => "ForceIP",
        7 => "ForceIPv4",
        8 => "ForceIPv6",
        9 => "ForceIPv4v6",
        10 => "ForceIPv6v4",
        other => bail!("unknown protobuf domain strategy {other}"),
    })
}

fn stream(value: Option<p::transport::internet::StreamConfig>) -> Result<Value> {
    let Some(mut value) = value else {
        return Ok(json!({}));
    };
    let protocol = take(&mut value.protocol_name);
    let protocol = if protocol.is_empty() {
        "tcp".to_owned()
    } else {
        protocol
    };
    ensure!(
        matches!(
            protocol.as_str(),
            "tcp"
                | "raw"
                | "ws"
                | "websocket"
                | "httpupgrade"
                | "grpc"
                | "xhttp"
                | "splithttp"
                | "kcp"
                | "mkcp"
                | "masque"
                | "hysteria"
        ),
        "protobuf transport {protocol:?} is not integrated"
    );
    let mut result = json!({"network":protocol});
    let mut seen = false;
    for mut config in take(&mut value.transport_settings) {
        let name = take(&mut config.protocol_name);
        let same_network = name == protocol
            || matches!(
                (name.as_str(), protocol.as_str()),
                ("tcp", "raw")
                    | ("raw", "tcp")
                    | ("xhttp", "splithttp")
                    | ("splithttp", "xhttp")
                    | ("websocket", "ws")
                    | ("ws", "websocket")
                    | ("kcp", "mkcp")
                    | ("mkcp", "kcp")
            );
        ensure!(
            same_network && !seen,
            "inactive or duplicate protobuf transport settings {name:?}"
        );
        seen = true;
        let settings = config
            .settings
            .take()
            .context("protobuf transport settings are absent")?;
        supported_rest(config, "transport")?;
        let (key, settings) = transport(&name, &settings)?;
        if let Some(key) = key {
            result[key] = settings;
        }
    }
    let security = take(&mut value.security_type);
    let mut security_settings = take(&mut value.security_settings);
    ensure!(
        security_settings.len() <= 1,
        "multiple protobuf security settings are not supported"
    );
    match security.as_str() {
        "" => ensure!(
            security_settings.is_empty(),
            "inactive protobuf security settings are not supported"
        ),
        "xray.transport.internet.tls.Config" => {
            result["security"] = json!("tls");
            result["tlsSettings"] = tls(security_settings
                .pop()
                .map(|s| unpack(&s))
                .transpose()?
                .unwrap_or_default())?;
        }
        "xray.transport.internet.reality.Config" => {
            result["security"] = json!("reality");
            result["realitySettings"] = reality(
                security_settings
                    .pop()
                    .map(|s| unpack(&s))
                    .transpose()?
                    .unwrap_or_default(),
            )?;
        }
        other => bail!("protobuf security {other:?} is not integrated"),
    }
    if let Some(params) = value.quic_params.take() {
        let bandwidth = |value: u64| -> Result<String> {
            Ok(format!(
                "{}bps",
                value
                    .checked_mul(8)
                    .context("QUIC bandwidth overflows JSON bitrate")?
            ))
        };
        result["finalmask"] = json!({"quicParams":{
            "congestion":params.congestion,"bbrProfile":params.bbr_profile,
            "brutalUp":bandwidth(params.brutal_up)?,"brutalDown":bandwidth(params.brutal_down)?,
            "brutalDisableLossCompensation":params.brutal_disable_loss_compensation,
            "initStreamReceiveWindow":params.init_stream_receive_window,"maxStreamReceiveWindow":params.max_stream_receive_window,
            "initConnectionReceiveWindow":params.init_conn_receive_window,"maxConnectionReceiveWindow":params.max_conn_receive_window,
            "maxIdleTimeout":params.max_idle_timeout,"keepAlivePeriod":params.keep_alive_period,
            "disablePathMTUDiscovery":params.disable_path_mtu_discovery,"disableChromeParrot":params.disable_chrome_parrot,
            "disableGSO":params.disable_gso,"maxIncomingStreams":params.max_incoming_streams,"disableStatelessReset":params.disable_stateless_reset
        }});
    }
    if let Some(options) = value.socket_settings.take() {
        result["sockopt"] = socket_options(options)?;
    }
    supported_rest(
        value,
        "stream (address/port override, socket options, masks, QUIC)",
    )?;
    Ok(result)
}

fn socket_options(value: p::transport::internet::SocketConfig) -> Result<Value> {
    let tproxy = match value.tproxy {
        0 => "off",
        1 => "tproxy",
        2 => "redirect",
        other => bail!("invalid protobuf tproxy {other}"),
    };
    let address_strategy = match value.address_port_strategy {
        0 => "none",
        1 => "srvportonly",
        2 => "srvaddressonly",
        3 => "srvportandaddress",
        4 => "txtportonly",
        5 => "txtaddressonly",
        6 => "txtportandaddress",
        other => bail!("invalid protobuf addressPortStrategy {other}"),
    };
    let mut result = json!({"mark":value.mark,"tcpFastOpen":value.tfo,"tproxy":tproxy,
        "_receiveOriginalDestAddress":value.receive_original_dest_address,"acceptProxyProtocol":value.accept_proxy_protocol,
        "domainStrategy":domain_strategy(value.domain_strategy)?,"dialerProxy":value.dialer_proxy,
        "tcpKeepAliveInterval":value.tcp_keep_alive_interval,"tcpKeepAliveIdle":value.tcp_keep_alive_idle,
        "tcpCongestion":value.tcp_congestion,"interface":value.interface,"v6only":value.v6only,
        "tcpWindowClamp":value.tcp_window_clamp,"tcpUserTimeout":value.tcp_user_timeout,"tcpMaxSeg":value.tcp_max_seg,
        "penetrate":value.penetrate,"tcpMptcp":value.tcp_mptcp,"addressPortStrategy":address_strategy,
        "customSockopt":value.custom_sockopt.into_iter().map(|entry| json!({"system":entry.system,"network":entry.network,
            "level":entry.level,"opt":entry.opt,"value":entry.value,"type":entry.r#type})).collect::<Vec<_>>(),
        "trustedXForwardedFor":value.trusted_x_forwarded_for});
    if let Some(happy) = value.happy_eyeballs {
        result["happyEyeballs"] = json!({"prioritizeIPv6":happy.prioritize_ipv6,"interleave":happy.interleave,
            "tryDelayMs":happy.try_delay_ms,"maxConcurrentTry":happy.max_concurrent_try});
    }
    Ok(result)
}

fn transport(name: &str, settings: &TypedMessage) -> Result<(Option<&'static str>, Value)> {
    match name {
        "masque" => {
            let value: p::transport::internet::masque::Config = unpack(settings)?;
            Ok((
                Some("masqueSettings"),
                json!({"host":value.host,"path":value.path,"headers":value.headers}),
            ))
        }
        "hysteria" => {
            let value: p::transport::internet::hysteria::Config = unpack(settings)?;
            Ok((
                Some("hysteriaSettings"),
                json!({"version":2,"auth":value.auth,"udpIdleTimeout":value.udp_idle_timeout,
                "masquerade":{"type":value.masq_type,"dir":value.masq_file,"url":value.masq_url,
                "rewriteHost":value.masq_url_rewrite_host,"xForwarded":value.masq_url_x_forwarded,"insecure":value.masq_url_insecure,
                "content":value.masq_string,"headers":value.masq_string_headers,"statusCode":value.masq_string_status_code}}),
            ))
        }
        "tcp" | "raw" => {
            let value: p::transport::internet::tcp::Config = unpack(settings)?;
            let Some(header) = value.header_settings else {
                if value.accept_proxy_protocol {
                    return Ok((
                        Some("tcpSettings"),
                        json!({"header":{"type":"none"},"acceptProxyProtocol":true}),
                    ));
                }
                return Ok((None, json!({})));
            };
            let header = match header.r#type.as_str() {
                "xray.transport.internet.headers.noop.ConnectionConfig" => {
                    let value: p::transport::internet::headers::noop::ConnectionConfig =
                        unpack(&header)?;
                    supported_rest(value, "TCP noop header")?;
                    json!({"type":"none"})
                }
                "xray.transport.internet.headers.http.Config" => {
                    let value: p::transport::internet::headers::http::Config = unpack(&header)?;
                    if value.request.is_none() && value.response.is_none() {
                        json!({"type":"none"})
                    } else {
                        let request = value.request.context(
                            "protobuf HTTP nil request has no native camouflage configuration",
                        )?;
                        let response = value.response.context(
                            "protobuf HTTP nil response has no native camouflage configuration",
                        )?;
                        let status = response.status.unwrap_or_default();
                        json!({"type":"http","request":{"version":request.version.unwrap_or_default().value,
                        "method":request.method.unwrap_or_default().value,"_uris":request.uri,
                        "_headers":request.header.into_iter().map(|header| (header.name,header.value)).collect::<Vec<_>>()},
                        "response":{"version":response.version.unwrap_or_default().value,"status":status.code,"reason":status.reason,
                        "_headers":response.header.into_iter().map(|header| (header.name,header.value)).collect::<Vec<_>>()}})
                    }
                }
                other => bail!("unsupported protobuf TCP header {other:?}"),
            };
            Ok((
                Some("tcpSettings"),
                json!({"header":header,"acceptProxyProtocol":value.accept_proxy_protocol}),
            ))
        }
        "websocket" | "ws" => {
            let mut value: p::transport::internet::websocket::Config = unpack(settings)?;
            let result = json!({"host":take(&mut value.host),"path":early_data_path(take(&mut value.path),take(&mut value.ed),true)?,
                "headers":take(&mut value.header),"heartbeatPeriod":take(&mut value.heartbeat_period)});
            supported_rest(value, "WebSocket proxy protocol")?;
            Ok((Some("wsSettings"), result))
        }
        "httpupgrade" => {
            let mut value: p::transport::internet::httpupgrade::Config = unpack(settings)?;
            let result = json!({"host":take(&mut value.host),"path":early_data_path(take(&mut value.path),take(&mut value.ed),false)?,"headers":take(&mut value.header)});
            supported_rest(value, "HTTPUpgrade proxy protocol")?;
            Ok((Some("httpupgradeSettings"), result))
        }
        "grpc" => {
            let mut value: p::transport::internet::grpc::encoding::Config = unpack(settings)?;
            let mut result = Map::new();
            fields!(result,value; "authority"=>authority,"serviceName"=>service_name,"multiMode"=>multi_mode,
                "idle_timeout"=>idle_timeout,"health_check_timeout"=>health_check_timeout,"permit_without_stream"=>permit_without_stream,
                "initial_windows_size"=>initial_windows_size,"user_agent"=>user_agent);
            supported_rest(value, "gRPC")?;
            Ok((Some("grpcSettings"), result.into()))
        }
        "kcp" | "mkcp" => {
            let mut value: p::transport::internet::kcp::Config = unpack(settings)?;
            let mut result = Map::new();
            fields!(result,value; "mtu"=>mtu,"tti"=>tti,"uplinkCapacity"=>uplink_capacity,"downlinkCapacity"=>downlink_capacity,
                "cwndMultiplier"=>cwnd_multiplier,"maxSendingWindow"=>max_sending_window);
            supported_rest(value, "KCP")?;
            Ok((Some("kcpSettings"), result.into()))
        }
        "splithttp" | "xhttp" => Ok((Some("xhttpSettings"), xhttp(unpack(settings)?)?)),
        other => bail!("protobuf transport {other:?} is not integrated"),
    }
}

fn early_data_path(mut path: String, ed: u32, websocket: bool) -> Result<String> {
    // These native parsers consume the JSON ?ed= convention, while protobuf
    // stores Ed separately after the Go builder has removed that query item.
    let original = path.clone();
    if ed != 0 {
        ensure!(
            !path.contains('#'),
            "protobuf early-data path fragments are not supported"
        );
        path.push(if path.contains('?') { '&' } else { '?' });
        path.push_str(&format!("ed={ed}"));
    }
    let parsed = if websocket {
        let parsed = crate::transport::websocket::Config::from_json(&json!({"path":path}))?;
        (parsed.path, parsed.early_data_limit as u32)
    } else {
        let parsed =
            crate::transport::httpupgrade::HttpUpgradeConfig::from_json(&json!({"path":path}))?;
        (parsed.path, parsed.early_data)
    };
    ensure!(
        parsed == (original, ed),
        "protobuf early-data path cannot be represented without changing its query or early-data behavior"
    );
    Ok(path)
}

fn xhttp(mut value: p::transport::internet::splithttp::Config) -> Result<Value> {
    let mut output = Map::new();
    fields!(output,value; "host"=>host,"path"=>path,"mode"=>mode,"headers"=>headers,"noGRPCHeader"=>no_grpc_header,
        "noSSEHeader"=>no_sse_header,"xPaddingObfsMode"=>x_padding_obfs_mode,"xPaddingKey"=>x_padding_key,
        "xPaddingHeader"=>x_padding_header,"xPaddingPlacement"=>x_padding_placement,"xPaddingMethod"=>x_padding_method,
        "uplinkHTTPMethod"=>uplink_http_method,"sessionIDPlacement"=>session_id_placement,"sessionIDKey"=>session_id_key,
        "seqPlacement"=>seq_placement,"seqKey"=>seq_key,"uplinkDataPlacement"=>uplink_data_placement,"uplinkDataKey"=>uplink_data_key);
    for (key, range) in [
        ("xPaddingBytes", value.x_padding_bytes.take()),
        ("scMaxEachPostBytes", value.sc_max_each_post_bytes.take()),
        (
            "scMinPostsIntervalMs",
            value.sc_min_posts_interval_ms.take(),
        ),
        (
            "scStreamUpServerSecs",
            value.sc_stream_up_server_secs.take(),
        ),
        ("uplinkChunkSize", value.uplink_chunk_size.take()),
    ] {
        if let Some(range) = range.filter(|range| range.to != 0) {
            output.insert(key.into(), json!(format!("{}-{}", range.from, range.to)));
        }
    }
    // Both reference getters and JSON normalize zero to their defaults.
    if value.sc_max_buffered_posts != 0 {
        output.insert(
            "scMaxBufferedPosts".into(),
            json!(value.sc_max_buffered_posts),
        );
    }
    value.sc_max_buffered_posts = 0;
    if value.server_max_header_bytes != 0 {
        output.insert(
            "serverMaxHeaderBytes".into(),
            json!(value.server_max_header_bytes),
        );
    }
    value.server_max_header_bytes = 0;
    if let Some(xmux) = value.xmux.take() {
        let mut ranges = Map::new();
        for (key, range) in [
            ("maxConcurrency", xmux.max_concurrency),
            ("maxConnections", xmux.max_connections),
            ("cMaxReuseTimes", xmux.c_max_reuse_times),
            ("hMaxRequestTimes", xmux.h_max_request_times),
            ("hMaxReusableSecs", xmux.h_max_reusable_secs),
        ] {
            if let Some(range) = range {
                ranges.insert(key.into(), json!(format!("{}-{}", range.from, range.to)));
            }
        }
        if xmux.h_keep_alive_period != 0 {
            ranges.insert("hKeepAlivePeriod".into(), json!(xmux.h_keep_alive_period));
        }
        output.insert("xmux".into(), Value::Object(ranges));
    }
    // Go's downloadSettings is a full StreamConfig; project it with the same
    // stream decoder so its unsupported fields (address/port, socket options,
    // masks, QUIC) are named identically on both sides.
    if value.download_settings.is_some() {
        output.insert(
            "downloadSettings".into(),
            stream(value.download_settings.take())?,
        );
    }
    if !value.session_id_table.is_empty() {
        output.insert("sessionIDTable".into(), json!(value.session_id_table));
        value.session_id_table = String::new();
    }
    if let Some(range) = value
        .session_id_length
        .take()
        .filter(|range| range.from != 0 || range.to != 0)
    {
        output.insert(
            "sessionIDLength".into(),
            json!(format!("{}-{}", range.from, range.to)),
        );
    }
    supported_rest(value, "XHTTP protobuf settings")?;
    Ok(output.into())
}

fn tls(mut value: p::transport::internet::tls::Config) -> Result<Value> {
    let mut output = Map::new();
    fields!(output,value; "serverName"=>server_name,"alpn"=>next_protocol,"enableSessionResumption"=>enable_session_resumption,
        "disableSystemRoot"=>disable_system_root,"minVersion"=>min_version,"maxVersion"=>max_version,"cipherSuites"=>cipher_suites,
        "fingerprint"=>fingerprint,"rejectUnknownSni"=>reject_unknown_sni,"masterKeyLog"=>master_key_log,"curvePreferences"=>curve_preferences);
    let certs = take(&mut value.certificate).into_iter().map(|mut cert| {
        let usage = match take(&mut cert.usage) { 0=>"encipherment",1=>"verify",2=>"issue",n=>bail!("unknown TLS certificate usage {n}") };
        // Go embeds the initial PEM snapshot even when reload paths exist.
        // Preserve that snapshot for one-time/verification certificates. For
        // reloadable key pairs the native model accepts paths only: verify
        // both current files against the snapshot before choosing that model.
        let reload = matches!(usage, "encipherment" | "issue") && !cert.one_time_loading
            && !cert.certificate_path.is_empty() && !cert.key_path.is_empty();
        if reload {
            for (path,snapshot,label) in [(&cert.certificate_path,&cert.certificate,"certificate"),(&cert.key_path,&cert.key,"private key")] {
                let current = std::fs::read(crate::transport::tls::certificate_path(path)).with_context(||format!("cannot verify protobuf TLS {label} reload source {path:?}"))?;
                ensure!(current == *snapshot,"protobuf TLS {label} reload source differs from embedded snapshot; native conversion cannot preserve its initial certificate");
            }
            cert.certificate.clear();
            cert.key.clear();
        } else {
            cert.certificate_path.clear();
            cert.key_path.clear();
        }
        let pem = |bytes: Vec<u8>| -> Result<Vec<String>> { Ok(String::from_utf8(bytes).context("protobuf TLS certificate/key must contain PEM text")?.lines().map(str::to_owned).collect()) };
        let mut result = Map::new();
        result.insert("usage".into(),json!(usage));
        result.insert("certificate".into(),json!(pem(take(&mut cert.certificate))?));
        result.insert("key".into(),json!(pem(take(&mut cert.key))?));
        fields!(result,cert; "certificateFile"=>certificate_path,"keyFile"=>key_path,"ocspStapling"=>ocsp_stapling,
            "oneTimeLoading"=>one_time_loading,"buildChain"=>build_chain);
        supported_rest(cert,"TLS certificate")?;
        Ok(Value::Object(result))
    }).collect::<Result<Vec<_>>>()?;
    output.insert("certificates".into(), json!(certs));
    let pins = take(&mut value.pinned_peer_cert_sha256)
        .into_iter()
        .map(|pin| {
            ensure!(
                pin.len() == 32,
                "protobuf TLS certificate pin must contain 32 bytes"
            );
            Ok(pin
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>())
        })
        .collect::<Result<Vec<_>>>()?;
    output.insert("pinnedPeerCertSha256".into(), json!(pins.join(",")));
    let names = take(&mut value.verify_peer_cert_by_name);
    ensure!(
        names
            .iter()
            .all(|name| !name.is_empty() && name == name.trim() && !name.contains(',')),
        "protobuf TLS verification names cannot be empty or contain surrounding whitespace or commas"
    );
    output.insert("verifyPeerCertByName".into(), json!(names.join(",")));
    supported_rest(value, "TLS ECH/certificate pins/name overrides")?;
    Ok(output.into())
}

fn reality(mut value: p::transport::internet::reality::Config) -> Result<Value> {
    if !value.dest.is_empty() || !value.private_key.is_empty() {
        let version = |bytes: Vec<u8>| -> Result<String> {
            if bytes.is_empty() {
                return Ok(String::new());
            }
            ensure!(
                bytes.len() == 3,
                "protobuf REALITY client version must contain three bytes"
            );
            Ok(bytes
                .iter()
                .map(u8::to_string)
                .collect::<Vec<_>>()
                .join("."))
        };
        let mut output = json!({"dest":take(&mut value.dest),"type":take(&mut value.r#type),"xver":take(&mut value.xver),
            "serverNames":take(&mut value.server_names),"privateKey":URL_SAFE_NO_PAD.encode(take(&mut value.private_key)),
            "minClientVer":version(take(&mut value.min_client_ver))?,"maxClientVer":version(take(&mut value.max_client_ver))?,
            "maxTimeDiff":take(&mut value.max_time_diff),"shortIds":take(&mut value.short_ids).iter().map(|id| id.iter().map(|byte|format!("{byte:02x}")).collect::<String>()).collect::<Vec<_>>(),
            "mldsa65Seed":URL_SAFE_NO_PAD.encode(take(&mut value.mldsa65_seed)),"show":take(&mut value.show),"masterKeyLog":take(&mut value.master_key_log)});
        for (key, limit) in [
            ("limitFallbackUpload", value.limit_fallback_upload.take()),
            (
                "limitFallbackDownload",
                value.limit_fallback_download.take(),
            ),
        ] {
            if let Some(limit) = limit {
                output[key] = json!({"afterBytes":limit.after_bytes,"bytesPerSec":limit.bytes_per_sec,"burstBytesPerSec":limit.burst_bytes_per_sec});
            }
        }
        supported_rest(value, "REALITY mixed server/client settings")?;
        return Ok(output);
    }
    let mut output = Map::new();
    fields!(output,value; "show"=>show,"fingerprint"=>fingerprint,"serverName"=>server_name,"spiderX"=>spider_x,"masterKeyLog"=>master_key_log);
    output.insert(
        "publicKey".into(),
        json!(URL_SAFE_NO_PAD.encode(take(&mut value.public_key))),
    );
    output.insert(
        "shortId".into(),
        json!(
            take(&mut value.short_id)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        ),
    );
    output.insert(
        "mldsa65Verify".into(),
        json!(URL_SAFE_NO_PAD.encode(take(&mut value.mldsa65_verify))),
    );
    supported_rest(value, "REALITY server/spider settings")?;
    Ok(output.into())
}

fn logging(mut value: p::app::log::Config) -> Result<Value> {
    let destination = |kind: i32, path: String| -> Result<String> {
        match kind {
            0 => {
                ensure!(
                    path.is_empty(),
                    "unused protobuf log path is not representable"
                );
                Ok("none".into())
            }
            1 => {
                ensure!(
                    path.is_empty(),
                    "console protobuf log path is not representable"
                );
                Ok(String::new())
            }
            2 => {
                ensure!(!path.is_empty(), "protobuf file log path is empty");
                Ok(path)
            }
            _ => bail!("protobuf event/unknown log destination is not integrated"),
        }
    };
    let loglevel = match take(&mut value.error_log_level) {
        0 if value.error_log_type == 0 => "warning", // No error logger observes this level.
        1 => "error",
        2 => "warning",
        3 => "info",
        4 => "debug",
        n => bail!("protobuf log severity {n} cannot be represented by the JSON logger"),
    };
    let result = json!({"loglevel":loglevel,"access":destination(take(&mut value.access_log_type),take(&mut value.access_log_path))?,
        "error":destination(take(&mut value.error_log_type),take(&mut value.error_log_path))?,
        "dnsLog":take(&mut value.enable_dns_log),"maskAddress":take(&mut value.mask_address)});
    supported_rest(value, "logging")?;
    Ok(result)
}

fn policy(mut value: p::app::policy::Config) -> Result<Value> {
    let mut levels = Map::new();
    for (level, mut policy) in take(&mut value.level) {
        let mut out = Map::new();
        if let Some(mut timeout) = policy.timeout.take() {
            for (key, seconds) in [
                ("handshake", timeout.handshake.take()),
                ("connIdle", timeout.connection_idle.take()),
                ("uplinkOnly", timeout.uplink_only.take()),
                ("downlinkOnly", timeout.downlink_only.take()),
            ] {
                if let Some(seconds) = seconds {
                    out.insert(key.into(), json!(seconds.value));
                }
            }
            supported_rest(timeout, "policy timeouts")?;
        }
        if let Some(stats) = policy.stats.take() {
            out.insert("statsUserUplink".into(), json!(stats.user_uplink));
            out.insert("statsUserDownlink".into(), json!(stats.user_downlink));
            out.insert("statsUserOnline".into(), json!(stats.user_online));
        }
        if let Some(buffer) = policy.buffer.take() {
            ensure!(
                buffer.connection == -1 || buffer.connection >= 0 && buffer.connection % 1024 == 0,
                "protobuf policy buffer bytes must be -1 or an exact nonnegative KiB multiple"
            );
            out.insert(
                "bufferSize".into(),
                json!(if buffer.connection == -1 {
                    -1
                } else {
                    buffer.connection / 1024
                }),
            );
        }
        supported_rest(policy, "level policy")?;
        levels.insert(level.to_string(), out.into());
    }
    let mut result = json!({"levels":levels});
    if let Some(mut system) = value.system.take() {
        let stats = system.stats.take().unwrap_or_default();
        result["system"] = json!({"statsInboundUplink":stats.inbound_uplink,"statsInboundDownlink":stats.inbound_downlink,
            "statsOutboundUplink":stats.outbound_uplink,"statsOutboundDownlink":stats.outbound_downlink});
        supported_rest(system, "system policy")?;
    }
    supported_rest(value, "policy")?;
    Ok(result)
}

fn api(mut value: p::app::commander::Config) -> Result<Value> {
    let mut services = Vec::new();
    for service in take(&mut value.service) {
        let name = match service.r#type.as_str() {
            "xray.app.stats.command.Config" => {
                supported_rest(
                    unpack::<p::app::stats::command::Config>(&service)?,
                    "stats API",
                )?;
                "StatsService"
            }
            "xray.app.log.command.Config" => {
                supported_rest(
                    unpack::<p::app::log::command::Config>(&service)?,
                    "logger API",
                )?;
                "LoggerService"
            }
            "xray.app.proxyman.command.Config" => {
                supported_rest(
                    unpack::<p::app::proxyman::command::Config>(&service)?,
                    "handler API",
                )?;
                "HandlerService"
            }
            "xray.app.router.command.Config" => {
                supported_rest(
                    unpack::<p::app::router::command::Config>(&service)?,
                    "routing API",
                )?;
                "RoutingService"
            }
            "xray.app.commander.ReflectionConfig" => {
                supported_rest(
                    unpack::<p::app::commander::ReflectionConfig>(&service)?,
                    "reflection API",
                )?;
                "ReflectionService"
            }
            "xray.core.app.observatory.command.Config" => {
                supported_rest(
                    unpack::<p::core::app::observatory::command::Config>(&service)?,
                    "observatory API",
                )?;
                "ObservatoryService"
            }
            other => bail!("protobuf API service {other:?} is not integrated"),
        };
        services.push(name);
    }
    let result =
        json!({"tag":take(&mut value.tag),"listen":take(&mut value.listen),"services":services});
    supported_rest(value, "API")?;
    Ok(result)
}

fn observatory(mut value: p::core::app::observatory::Config) -> Result<Value> {
    let result = json!({"subjectSelector":take(&mut value.subject_selector),"probeURL":take(&mut value.probe_url),
        "probeInterval":format!("{}ns",take(&mut value.probe_interval)),"enableConcurrency":take(&mut value.enable_concurrency)});
    supported_rest(value, "ordinary observatory")?;
    Ok(result)
}

fn domain_rule(value: p::common::geodata::DomainRule) -> Result<String> {
    use p::common::geodata::domain_rule::Value;
    Ok(match value.value.context("empty protobuf domain rule")? {
        Value::Geosite(rule) => {
            ensure!(
                !rule.code.contains([':', '@']) && !rule.file.contains(':'),
                "unrepresentable protobuf geosite selector"
            );
            let suffix = if rule.attrs.is_empty() {
                String::new()
            } else {
                format!("@{}", rule.attrs)
            };
            format!("ext:{}:{}{suffix}", rule.file, rule.code)
        }
        Value::Custom(domain) => {
            ensure!(
                domain.attribute.is_empty(),
                "custom protobuf domain attributes are not representable"
            );
            let prefix = match domain.r#type {
                0 => "keyword",
                1 => "regexp",
                2 => "domain",
                3 => "full",
                n => bail!("unknown protobuf domain match type {n}"),
            };
            format!("{prefix}:{}", domain.value)
        }
    })
}

fn ip_rule(value: p::common::geodata::IpRule) -> Result<String> {
    use p::common::geodata::ip_rule::Value;
    Ok(match value.value.context("empty protobuf IP rule")? {
        Value::Geoip(rule) => {
            ensure!(
                !rule.file.contains(':') && !rule.code.contains(':') && !rule.code.starts_with('!'),
                "unrepresentable protobuf geoip selector"
            );
            format!(
                "{}ext:{}:{}",
                if rule.reverse_match { "!" } else { "" },
                rule.file,
                rule.code
            )
        }
        Value::Custom(rule) => {
            let cidr = rule.cidr.context("protobuf CIDR is absent")?;
            let address = ip(&cidr.ip)?;
            ensure!(
                cidr.prefix <= if address.is_ipv4() { 32 } else { 128 },
                "invalid protobuf CIDR prefix"
            );
            format!(
                "{}{address}/{}",
                if rule.reverse_match { "!" } else { "" },
                cidr.prefix
            )
        }
    })
}

pub(crate) fn routing(mut value: p::app::router::Config) -> Result<Value> {
    let strategy = match take(&mut value.domain_strategy) {
        0 => "AsIs",
        2 => "IPIfNonMatch",
        3 => "IPOnDemand",
        n => bail!("unknown protobuf routing domain strategy {n}"),
    };
    let mut rules = Vec::new();
    for mut rule in take(&mut value.rule) {
        let (target_key, target) = match rule
            .target_tag
            .take()
            .context("protobuf route target is absent")?
        {
            p::app::router::routing_rule::TargetTag::Tag(tag) => ("outboundTag", tag),
            p::app::router::routing_rule::TargetTag::BalancingTag(tag) => ("balancerTag", tag),
        };
        let mut result = json!({"type":"field","ruleTag":take(&mut rule.rule_tag),
            "domain":take(&mut rule.domain).into_iter().map(domain_rule).collect::<Result<Vec<_>>>()?,
            "ip":take(&mut rule.ip).into_iter().map(ip_rule).collect::<Result<Vec<_>>>()?,
            "source":take(&mut rule.source_ip).into_iter().map(ip_rule).collect::<Result<Vec<_>>>()?,
            "network":networks(take(&mut rule.networks))?,"user":take(&mut rule.user_email),"inboundTag":take(&mut rule.inbound_tag)});
        result[target_key] = json!(target);
        result["protocol"] = json!(take(&mut rule.protocol));
        result["attrs"] = json!(take(&mut rule.attributes));
        if let Some(list) = rule.port_list.take() {
            result["port"] = json!(ports(list)?);
        }
        if let Some(list) = rule.source_port_list.take() {
            result["sourcePort"] = json!(ports(list)?);
        }
        if let Some(webhook) = rule.webhook.take() {
            result["webhook"] = json!({"url":webhook.url,"deduplication":webhook.deduplication,"headers":webhook.headers});
        }
        supported_rest(rule, "routing rule local/process/VLESS fields")?;
        rules.push(result);
    }
    let balancers = take(&mut value.balancing_rule)
        .into_iter()
        .map(balancing_rule)
        .collect::<Result<Vec<_>>>()?;
    supported_rest(value, "routing")?;
    Ok(json!({"domainStrategy":strategy,"rules":rules,"balancers":balancers}))
}

fn balancing_rule(mut rule: p::app::router::BalancingRule) -> Result<Value> {
    use crate::router::balancer::{BalancerConfig, Strategy};
    let strategy = match rule.strategy.to_ascii_lowercase().as_str() {
        "" | "random" => Strategy::Random,
        "roundrobin" => Strategy::RoundRobin,
        "leastping" => Strategy::LeastPing,
        "leastload" => Strategy::LeastLoad(
            rule.strategy_settings
                .take()
                .as_ref()
                .map(unpack)
                .transpose()?
                .unwrap_or_default(),
        ),
        other => bail!("unknown protobuf balancing strategy {other:?}"),
    };
    ensure!(
        rule.strategy_settings.is_none(),
        "protobuf balancing strategy has unexpected settings"
    );
    let config = BalancerConfig {
        tag: take(&mut rule.tag),
        selectors: take(&mut rule.outbound_selector),
        fallback_tag: take(&mut rule.fallback_tag),
        strategy,
    };
    rule.strategy.clear();
    supported_rest(rule, "balancing rule")?;
    config.validate()?;
    Ok(crate::router::balancer_to_value(&config))
}

fn final_rule(mut rule: p::proxy::freedom::FinalRuleConfig) -> Result<Value> {
    let action = match take(&mut rule.action) {
        0 => "allow",
        1 => "block",
        n => bail!("unknown protobuf final rule action {n}"),
    };
    let network = networks(take(&mut rule.networks))?;
    let network = if network.is_empty() {
        vec![]
    } else {
        network.split(',').collect::<Vec<_>>()
    };
    let mut result = json!({"action":action,"network":network,
        "ip":take(&mut rule.ip).into_iter().map(ip_rule).collect::<Result<Vec<_>>>()?});
    if let Some(list) = rule.port_list.take() {
        result["port"] = json!(ports(list)?);
    }
    if let Some(delay) = rule.block_delay.take() {
        result["blockDelay"] = json!(format!("{}-{}", delay.min, delay.max));
    }
    supported_rest(rule, "freedom final rule")?;
    Ok(result)
}

fn dns(value: p::app::dns::Config) -> Result<Value> {
    let strategy = |value| -> Result<&str> {
        Ok(match value {
            0 => "UseIP",
            1 => "UseIPv4",
            2 => "UseIPv6",
            3 => "UseSystem",
            other => bail!("unknown protobuf DNS query strategy {other}"),
        })
    };
    let client_ip = |bytes: &[u8]| -> Result<Value> {
        if bytes.is_empty() {
            Ok(Value::Null)
        } else {
            Ok(json!(ip(bytes)?.to_string()))
        }
    };
    let mut servers = Vec::new();
    for mut server in value.name_server {
        let endpoint = server
            .address
            .take()
            .context("protobuf DNS server address is absent")?;
        ensure!(
            endpoint.network == 3,
            "protobuf DNS endpoint must use the UDP network selector"
        );
        let address = address(
            endpoint
                .address
                .context("protobuf DNS server address is absent")?,
        )?;
        let mut expected = take(&mut server.expected_ip)
            .into_iter()
            .map(ip_rule)
            .collect::<Result<Vec<_>>>()?;
        if take(&mut server.act_prior) {
            expected.push("*".into());
        }
        let mut unexpected = take(&mut server.unexpected_ip)
            .into_iter()
            .map(ip_rule)
            .collect::<Result<Vec<_>>>()?;
        if take(&mut server.act_unprior) {
            unexpected.push("*".into());
        }
        let result = json!({"address":address,"port":port(endpoint.port)?,"clientIp":client_ip(&take(&mut server.client_ip))?,
            "skipFallback":take(&mut server.skip_fallback),"domains":take(&mut server.domain).into_iter().map(domain_rule).collect::<Result<Vec<_>>>()?,
            "expectedIPs":expected,"unexpectedIPs":unexpected,"queryStrategy":strategy(take(&mut server.query_strategy))?,
            "tag":take(&mut server.tag),"timeoutMs":take(&mut server.timeout_ms),"disableCache":server.disable_cache.take(),
            "serveStale":server.serve_stale.take(),"serveExpiredTTL":server.serve_expired_ttl.take(),"finalQuery":take(&mut server.final_query),
            "_policyID":take(&mut server.policy_id)});
        supported_rest(server, "DNS server policy")?;
        servers.push(result);
    }
    let mut hosts = Vec::new();
    for host in value.static_hosts {
        let name = domain_rule(
            host.domain
                .context("protobuf DNS host selector is absent")?,
        )?;
        let ips = host
            .ip
            .iter()
            .map(|bytes| ip(bytes).map(|ip| ip.to_string()))
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            host.proxied_domain.is_empty() || ips.is_empty(),
            "protobuf DNS host cannot mix IPs and a proxied domain"
        );
        let response = if host.proxied_domain.is_empty() {
            json!(ips)
        } else {
            json!(host.proxied_domain)
        };
        hosts.push((name, response));
    }
    Ok(
        json!({"servers":servers,"_hostEntries":hosts,"clientIp":client_ip(&value.client_ip)?,"tag":value.tag,
        "queryStrategy":strategy(value.query_strategy)?,"disableCache":value.disable_cache,"serveStale":value.serve_stale,
        "serveExpiredTTL":value.serve_expired_ttl,"disableFallback":value.disable_fallback,
        "disableFallbackIfMatch":value.disable_fallback_if_match,"enableParallelQuery":value.enable_parallel_query}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_fallback_dest_type_and_extended_xver_survive_typed_projection() {
        for protocol in ["vless", "trojan"] {
            let settings = if protocol == "vless" {
                json!({"decryption":"none","clients":[],"fallbacks":[{"dest":80}]})
            } else {
                json!({"clients":[],"fallbacks":[{"dest":80}]})
            };
            let raw=Config::from_json(&json!({"inbounds":[{"protocol":protocol,"port":0,"settings":settings}],"outbounds":[{"protocol":"freedom"}]}).to_string()).unwrap();
            let mut core = super::super::protobuf_encode::to_core_config(&raw).unwrap();
            if protocol == "vless" {
                let mut value: p::proxy::vless::inbound::Config = core.inbound[0]
                    .proxy_settings
                    .as_ref()
                    .unwrap()
                    .unpack()
                    .unwrap();
                value.fallbacks[0].r#type.clear();
                value.fallbacks[0].dest = "80".into();
                value.fallbacks[0].xver = 9;
                core.inbound[0].proxy_settings = Some(TypedMessage::pack(&value));
            } else {
                let mut value: p::proxy::trojan::ServerConfig = core.inbound[0]
                    .proxy_settings
                    .as_ref()
                    .unwrap()
                    .unpack()
                    .unwrap();
                value.fallbacks[0].r#type.clear();
                value.fallbacks[0].dest = "80".into();
                value.fallbacks[0].xver = 9;
                core.inbound[0].proxy_settings = Some(TypedMessage::pack(&value));
            }
            let restored = from_bytes(&core.encode_to_vec()).unwrap();
            assert!(restored.inbounds[0].wire_fallbacks);
            super::super::compile_inbound(&restored.inbounds[0]).unwrap();
            let rebuilt = super::super::protobuf_encode::to_core_config(&restored).unwrap();
            assert_eq!(
                rebuilt.inbound[0].proxy_settings,
                core.inbound[0].proxy_settings
            );
        }
    }

    #[test]
    fn shadowsocks2022_wire_multi_empty_and_signed_single_level_retain_origin() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let key = STANDARD.encode([1; 16]);
        let raw = Config::from_json(&json!({"inbounds":[{"protocol":"shadowsocks","port":0,"settings":{"method":"2022-blake3-aes-128-gcm","password":key,"level":7}}],"outbounds":[{"protocol":"freedom"}]}).to_string()).unwrap();
        let mut core = super::super::protobuf_encode::to_core_config(&raw).unwrap();
        let mut single = core.inbound[0]
            .proxy_settings
            .as_ref()
            .unwrap()
            .unpack::<p::proxy::shadowsocks_2022::ServerConfig>()
            .unwrap();
        assert_eq!(single.level, 0); // Source JSON builder ignores modern root level.
        single.level = -1;
        core.inbound[0].proxy_settings = Some(TypedMessage::pack(&single));
        let restored = from_bytes(&core.encode_to_vec()).unwrap();
        let (inbound, _) = super::super::compile_inbound(&restored.inbounds[0]).unwrap();
        let super::super::Inbound::Shadowsocks2022 { account, .. } = inbound else {
            panic!("single origin lost")
        };
        assert_eq!(account.level(), u32::MAX);
        let encoded = super::super::protobuf_encode::to_core_config(&restored).unwrap();
        assert_eq!(
            encoded.inbound[0].proxy_settings,
            core.inbound[0].proxy_settings
        );
        let multi = p::proxy::shadowsocks_2022::MultiUserServerConfig {
            method: single.method,
            key: single.key,
            users: vec![],
            network: vec![],
        };
        core.inbound[0].proxy_settings = Some(TypedMessage::pack(&multi));
        let restored = from_bytes(&core.encode_to_vec()).unwrap();
        let (inbound, _) = super::super::compile_inbound(&restored.inbounds[0]).unwrap();
        let super::super::Inbound::Shadowsocks2022Multi {
            validator,
            tcp,
            udp,
        } = inbound
        else {
            panic!("empty multi origin lost")
        };
        assert_eq!(validator.count(), 0);
        assert!(tcp && udp);
        assert_eq!(
            super::super::protobuf_encode::to_core_config(&restored)
                .unwrap()
                .inbound[0]
                .proxy_settings,
            core.inbound[0].proxy_settings
        );
    }

    #[test]
    fn shadowsocks2022_relay_origin_keeps_empty_class_numeric_domain_and_wire_metadata() {
        use base64::{Engine, engine::general_purpose::STANDARD};
        let key = STANDARD.encode([1; 16]);
        let raw=Config::from_json(&json!({"inbounds":[{"protocol":"shadowsocks","port":0,"settings":{"method":"2022-blake3-aes-128-gcm","password":key,"clients":[{"password":key,"address":"127.0.0.1","port":1,"level":8}]}}],"outbounds":[{"protocol":"freedom"}]}).to_string()).unwrap();
        let mut core = super::super::protobuf_encode::to_core_config(&raw).unwrap();
        let mut relay = core.inbound[0]
            .proxy_settings
            .as_ref()
            .unwrap()
            .unpack::<p::proxy::shadowsocks_2022::RelayServerConfig>()
            .unwrap();
        assert_eq!(relay.destinations[0].level, 0); // Source JSON relay builder omits level.
        relay.destinations[0].level = -1;
        relay.destinations[0].port = 65537;
        relay.destinations[0].address = Some(p::common::net::IpOrDomain {
            address: Some(p::common::net::ip_or_domain::Address::Domain(
                "127.0.0.1".into(),
            )),
        });
        relay.network.clear();
        for empty in [false, true] {
            if empty {
                relay.destinations.clear();
            }
            core.inbound[0].proxy_settings = Some(TypedMessage::pack(&relay));
            let restored = from_bytes(&core.encode_to_vec()).unwrap();
            let (inbound, _) = super::super::compile_inbound(&restored.inbounds[0]).unwrap();
            assert!(matches!(
                inbound,
                super::super::Inbound::Shadowsocks2022Relay {
                    tcp: true,
                    udp: true,
                    ..
                }
            ));
            assert_eq!(
                super::super::protobuf_encode::to_core_config(&restored)
                    .unwrap()
                    .inbound[0]
                    .proxy_settings,
                core.inbound[0].proxy_settings
            );
        }
    }

    fn only_app<M: Message + prost::Name>(app: M) -> Vec<u8> {
        p::core::Config {
            app: vec![TypedMessage::pack(&app)],
            ..Default::default()
        }
        .encode_to_vec()
    }

    #[test]
    fn dns_wire_projection_preserves_zero_policy_identity_and_duplicate_hosts() {
        let host = p::common::geodata::DomainRule {
            value: Some(p::common::geodata::domain_rule::Value::Custom(
                p::common::geodata::Domain {
                    r#type: 3,
                    value: "duplicate.example.test".into(),
                    ..Default::default()
                },
            )),
        };
        let value = p::app::dns::Config {
            name_server: vec![p::app::dns::NameServer {
                address: Some(p::common::net::Endpoint {
                    network: 3,
                    address: server(None).address,
                    port: 53,
                }),
                policy_id: 0,
                ..Default::default()
            }],
            static_hosts: vec![
                p::app::dns::config::HostMapping {
                    domain: Some(host.clone()),
                    ip: vec![vec![192, 0, 2, 1]],
                    ..Default::default()
                },
                p::app::dns::config::HostMapping {
                    domain: Some(host),
                    ip: vec![vec![192, 0, 2, 2]],
                    ..Default::default()
                },
            ],
            enable_parallel_query: true,
            ..Default::default()
        };
        let projected = dns(value.clone()).unwrap();
        assert_eq!(projected["servers"][0]["_policyID"], 0);
        assert_eq!(projected["_hostEntries"].as_array().unwrap().len(), 2);
        let raw = Config::from_json(
            &json!({"dns":projected,"outbounds":[{"protocol":"freedom"}]}).to_string(),
        )
        .unwrap();
        raw.validate().unwrap();
        let encoded = super::super::protobuf_encode::to_core_config(&raw).unwrap();
        let reencoded: p::app::dns::Config = unpack(
            encoded
                .app
                .iter()
                .find(|app| app.r#type == "xray.app.dns.Config")
                .unwrap(),
        )
        .unwrap();
        assert_eq!(reencoded, value);
    }

    #[test]
    fn wireguard_direction_rejects_opposite_accounts_without_losing_credentials() {
        let client = p::proxy::wireguard::DeviceConfig {
            is_client: true,
            ..Default::default()
        };
        assert!(wireguard(client.clone(), false).is_err());
        let mut mixed = client;
        mixed
            .users
            .push(typed_user(p::proxy::wireguard::PeerConfig::default()));
        assert!(wireguard(mixed, true).is_err());
        let server = p::proxy::wireguard::DeviceConfig {
            peers: vec![p::proxy::wireguard::PeerConfig::default()],
            ..Default::default()
        };
        assert!(wireguard(server, false).is_err());
    }

    #[test]
    fn independent_wire_fixture_and_truncation() {
        // core.Config.outbound { tag:"direct", proxy_settings {
        // type:"xray.proxy.freedom.Config", value:<empty> } }. Hand-authored
        // wire bytes intentionally avoid encoder/decoder circularity.
        let bytes = b"\x12\x27\x0a\x06direct\x1a\x1d\x0a\x19xray.proxy.freedom.Config\x12\x00";
        let config = from_bytes(bytes).unwrap();
        assert_eq!(config.outbounds.len(), 1);
        assert_eq!(config.outbounds[0].tag, "direct");
        assert_eq!(config.outbounds[0].protocol, "freedom");
        assert_eq!(config.outbounds[0].settings["domainStrategy"], "AsIs");
        for length in 1..bytes.len() {
            assert!(from_bytes(&bytes[..length]).is_err(), "{length}");
        }
        assert!(from_bytes(b"\xff").is_err());
    }

    #[test]
    #[allow(invalid_from_utf8)] // deliberately asserting the binary fixture is not UTF-8
    fn real_go_binary_fixture_validates_and_preserves_binary_data() {
        let bytes = include_bytes!("../../../fixtures/protobuf/basic.pb");
        assert!(std::str::from_utf8(bytes).is_err());
        let config = from_bytes(bytes).unwrap();
        config.validate().unwrap();
        assert_eq!(config.inbounds[0].listen.to_string(), "127.0.0.1");
        assert_eq!(config.inbounds[0].port.ports(), [10800]);
        assert_eq!(
            config.outbounds[1].settings["response"]["customResponseData"],
            "/wABgA=="
        );
        assert_eq!(
            config.policy.unwrap().levels[&0]
                .as_ref()
                .unwrap()
                .handshake,
            Some(0)
        );
        assert_eq!(
            config.api.unwrap().services,
            vec!["StatsService", "LoggerService"]
        );
        assert_eq!(config.routing.rules[0].domain, vec!["full:example.test"]);
    }

    fn typed_user<M: Message + prost::Name>(account: M) -> p::common::protocol::User {
        p::common::protocol::User {
            account: Some(TypedMessage::pack(&account)),
            email: "fixture@example.test".into(),
            ..Default::default()
        }
    }

    fn server(user: Option<p::common::protocol::User>) -> p::common::protocol::ServerEndpoint {
        p::common::protocol::ServerEndpoint {
            address: Some(p::common::net::IpOrDomain {
                address: Some(p::common::net::ip_or_domain::Address::Ip(vec![
                    127, 0, 0, 1,
                ])),
            }),
            port: 443,
            user,
        }
    }

    #[test]
    fn supported_proxy_settings_pass_native_validation() {
        const ID: &str = "407b5891-80b8-4f87-b899-6f82e3a17025";
        let vless = typed_user(p::proxy::vless::Account {
            id: ID.into(),
            ..Default::default()
        });
        let vmess = typed_user(p::proxy::vmess::Account {
            id: ID.into(),
            ..Default::default()
        });
        let trojan = typed_user(p::proxy::trojan::Account {
            password: "owned fixture".into(),
        });
        let ss = typed_user(p::proxy::shadowsocks::Account {
            password: "owned fixture".into(),
            cipher_type: 5,
            ..Default::default()
        });
        let ss2022_key = STANDARD.encode([42; 16]);
        let inbound_proxies = vec![
            TypedMessage::pack(&p::proxy::socks::ServerConfig::default()),
            TypedMessage::pack(&p::proxy::http::ServerConfig::default()),
            TypedMessage::pack(&p::proxy::dokodemo::Config {
                rewrite_address: server(None).address,
                rewrite_port: 443,
                allowed_networks: vec![2],
                ..Default::default()
            }),
            TypedMessage::pack(&p::proxy::vless::inbound::Config {
                users: vec![vless.clone()],
                ..Default::default()
            }),
            TypedMessage::pack(&p::proxy::vmess::inbound::Config {
                user: vec![vmess.clone()],
                ..Default::default()
            }),
            TypedMessage::pack(&p::proxy::trojan::ServerConfig {
                users: vec![trojan.clone()],
                ..Default::default()
            }),
            TypedMessage::pack(&p::proxy::shadowsocks::ServerConfig {
                users: vec![ss.clone()],
                network: vec![2],
            }),
            TypedMessage::pack(&p::proxy::shadowsocks_2022::ServerConfig {
                method: "2022-blake3-aes-128-gcm".into(),
                key: ss2022_key.clone(),
                network: vec![2],
                ..Default::default()
            }),
        ];
        for proxy in inbound_proxies {
            let label = proxy.r#type.clone();
            let source = p::core::Config {
                inbound: vec![p::core::InboundHandlerConfig {
                    receiver_settings: Some(TypedMessage::pack(
                        &p::app::proxyman::ReceiverConfig {
                            port_list: Some(p::common::net::PortList {
                                range: vec![p::common::net::PortRange { from: 0, to: 0 }],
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
            let config = from_bytes(&source.encode_to_vec()).unwrap();
            assert_eq!(config.inbounds[0].listen.to_string(), "0.0.0.0");
            config
                .validate()
                .unwrap_or_else(|error| panic!("{label}: {error:#}"));
        }
        let outbound_proxies = vec![
            TypedMessage::pack(&p::proxy::socks::ClientConfig {
                server: Some(server(Some(typed_user(p::proxy::socks::Account {
                    username: "fixture".into(),
                    password: "password".into(),
                })))),
            }),
            TypedMessage::pack(&p::proxy::http::ClientConfig {
                server: Some(server(None)),
                ..Default::default()
            }),
            TypedMessage::pack(&p::proxy::vless::outbound::Config {
                vnext: Some(server(Some(vless))),
            }),
            TypedMessage::pack(&p::proxy::vmess::outbound::Config {
                receiver: Some(server(Some(vmess))),
            }),
            TypedMessage::pack(&p::proxy::trojan::ClientConfig {
                server: Some(server(Some(trojan))),
            }),
            TypedMessage::pack(&p::proxy::shadowsocks::ClientConfig {
                server: Some(server(Some(ss))),
            }),
            TypedMessage::pack(&p::proxy::shadowsocks_2022::ClientConfig {
                address: server(None).address,
                port: 443,
                method: "2022-blake3-aes-128-gcm".into(),
                key: ss2022_key,
            }),
        ];
        for proxy in outbound_proxies {
            let label = proxy.r#type.clone();
            let source = p::core::Config {
                outbound: vec![p::core::OutboundHandlerConfig {
                    proxy_settings: Some(proxy),
                    ..Default::default()
                }],
                ..Default::default()
            };
            from_bytes(&source.encode_to_vec())
                .unwrap()
                .validate()
                .unwrap_or_else(|error| panic!("{label}: {error:#}"));
        }
    }

    #[test]
    fn transport_settings_keep_early_data_and_default_ranges() {
        let ws = p::transport::internet::websocket::Config {
            path: "/ws?token=fixture".into(),
            ed: 2048,
            heartbeat_period: 17,
            ..Default::default()
        };
        let (_, value) = transport("websocket", &TypedMessage::pack(&ws)).unwrap();
        let native = crate::transport::websocket::Config::from_json(&value).unwrap();
        assert_eq!(native.path, ws.path);
        assert_eq!(native.early_data_limit, 2048);
        assert_eq!(native.heartbeat_period.as_secs(), 17);
        let upgrade = p::transport::internet::httpupgrade::Config {
            path: "/up?token=fixture".into(),
            ed: 1,
            ..Default::default()
        };
        let (_, value) = transport("httpupgrade", &TypedMessage::pack(&upgrade)).unwrap();
        let native = crate::transport::httpupgrade::HttpUpgradeConfig::from_json(&value).unwrap();
        assert_eq!(native.path, upgrade.path);
        assert_eq!(native.early_data, 1);
        for path in ["/x?ed=5", "/x?%65d=5", "/x?z=2&a=1"] {
            assert!(early_data_path(path.into(), 100, true).is_err(), "{path}");
        }
        let value = xhttp(p::transport::internet::splithttp::Config {
            x_padding_bytes: Some(Default::default()),
            ..Default::default()
        })
        .unwrap();
        assert!(value.get("xPaddingBytes").is_none());
        crate::transport::xhttp::Config::from_json(&value).unwrap();
        let (_, value) = transport(
            "kcp",
            &TypedMessage::pack(&p::transport::internet::kcp::Config {
                mtu: 1350,
                tti: 50,
                uplink_capacity: 5,
                downlink_capacity: 20,
                cwnd_multiplier: 1,
                max_sending_window: 2 * 1024 * 1024,
            }),
        )
        .unwrap();
        crate::transport::kcp::Config::from_json(&value).unwrap();
    }

    #[test]
    fn optional_policy_zero_and_byte_units_are_preserved() {
        let mut policy = p::app::policy::Config::default();
        policy.level.insert(
            3,
            p::app::policy::Policy {
                timeout: Some(p::app::policy::policy::Timeout {
                    handshake: Some(p::app::policy::Second { value: 0 }),
                    ..Default::default()
                }),
                buffer: Some(p::app::policy::policy::Buffer { connection: 2048 }),
                ..Default::default()
            },
        );
        let result = from_bytes(&only_app(policy.clone()))
            .unwrap()
            .policy
            .unwrap();
        let level = result.levels[&3].as_ref().unwrap();
        assert_eq!(level.handshake, Some(0));
        assert_eq!(level.conn_idle, None);
        assert_eq!(level.buffer_size, Some(2));
        policy
            .level
            .get_mut(&3)
            .unwrap()
            .buffer
            .as_mut()
            .unwrap()
            .connection = 1025;
        assert!(
            from_bytes(&only_app(policy))
                .unwrap_err()
                .to_string()
                .contains("KiB")
        );
    }

    #[test]
    fn observatory_duration_preserves_signed_nanoseconds_and_zero() {
        for interval in [0, 1, 1_500_000_001, -1, i64::MIN, i64::MAX] {
            let config = from_bytes(&only_app(p::core::app::observatory::Config {
                subject_selector: vec!["direct".into()],
                probe_url: "http://probe.example/status".into(),
                probe_interval: interval,
                enable_concurrency: true,
            }))
            .unwrap()
            .observatory
            .unwrap();
            assert_eq!(config.probe_interval, format!("{interval}ns"));
            assert_eq!(config.subject_selector, vec!["direct"]);
            assert!(config.enable_concurrency);
        }
    }

    #[test]
    fn wrong_types_unknown_apps_and_unsupported_fields_fail_closed() {
        let bad = p::core::Config {
            app: vec![TypedMessage {
                r#type: "unknown.Config".into(),
                value: vec![],
            }],
            ..Default::default()
        };
        assert!(from_bytes(&bad.encode_to_vec()).is_err());
        let mut handler = p::core::OutboundHandlerConfig {
            proxy_settings: Some(TypedMessage::pack(&p::proxy::freedom::Config::default())),
            sender_settings: Some(TypedMessage::pack(
                &p::app::proxyman::ReceiverConfig::default(),
            )),
            ..Default::default()
        };
        assert!(outbound(handler.clone()).is_err());
        handler.sender_settings = Some(TypedMessage::pack(&p::app::proxyman::SenderConfig {
            via_cidr: "192.0.2.0/24".into(),
            ..Default::default()
        }));
        assert!(
            outbound(handler)
                .unwrap_err()
                .to_string()
                .contains("unsupported")
        );
        let freedom = p::proxy::freedom::Config {
            proxy_protocol: 1,
            ..Default::default()
        };
        assert!(outbound_proxy(&TypedMessage::pack(&freedom)).is_err());
        let tls = p::transport::internet::tls::Config {
            pinned_peer_cert_sha256: vec![vec![0; 31]],
            ..Default::default()
        };
        assert!(super::tls(tls).is_err());
        let mapped = p::common::net::IpOrDomain {
            address: Some(p::common::net::ip_or_domain::Address::Ip(vec![
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 127, 0, 0, 1,
            ])),
        };
        assert_eq!(address(mapped).unwrap(), "127.0.0.1");
        let numeric_domain = p::common::net::IpOrDomain {
            address: Some(p::common::net::ip_or_domain::Address::Domain(
                "127.0.0.1".into(),
            )),
        };
        assert!(address(numeric_domain).is_err());
    }

    #[test]
    fn present_empty_logging_disables_both_destinations() {
        let config = from_bytes(&only_app(p::app::log::Config::default())).unwrap();
        let log = config.log.unwrap();
        assert_eq!(log.access, "none");
        assert_eq!(log.error, "none");
        let unknown = p::app::log::Config {
            error_log_type: 1,
            ..Default::default()
        };
        assert!(from_bytes(&only_app(unknown)).is_err());
        assert!(from_bytes(&[]).unwrap().log.is_none());
    }

    #[test]
    fn routing_and_transport_fields_retain_meaning() {
        let route = p::app::router::RoutingRule {
            target_tag: Some(p::app::router::routing_rule::TargetTag::Tag(
                "direct".into(),
            )),
            domain: vec![p::common::geodata::DomainRule {
                value: Some(p::common::geodata::domain_rule::Value::Custom(
                    p::common::geodata::Domain {
                        r#type: 3,
                        value: "example.test".into(),
                        ..Default::default()
                    },
                )),
            }],
            port_list: Some(p::common::net::PortList {
                range: vec![p::common::net::PortRange { from: 80, to: 443 }],
            }),
            ..Default::default()
        };
        let config = from_bytes(&only_app(p::app::router::Config {
            rule: vec![route],
            ..Default::default()
        }))
        .unwrap();
        assert_eq!(config.routing.rules[0].domain, vec!["full:example.test"]);
        let xhttp = super::xhttp(p::transport::internet::splithttp::Config {
            mode: "stream-one".into(),
            sc_stream_up_server_secs: Some(p::transport::internet::splithttp::RangeConfig {
                from: -2,
                to: -1,
            }),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(xhttp["scStreamUpServerSecs"], "-2--1");
        assert_eq!(xhttp["mode"], "stream-one");
    }

    #[test]
    fn sender_presence_survives_typed_projection_and_wire_without_json_marker() {
        let text = Config::from_json(r#"{"outbounds":[{"protocol":"freedom"}]}"#).unwrap();
        assert!(!text.outbounds[0].wire_sender_settings_absent);
        let baseline = super::super::protobuf_encode::to_core_config(&text).unwrap();
        assert!(baseline.outbound[0].sender_settings.is_some());
        for absent in [false, true] {
            let mut wire = baseline.clone();
            if absent {
                wire.outbound[0].sender_settings = None;
            }
            let native = from_bytes(&wire.encode_to_vec()).unwrap();
            assert_eq!(native.outbounds[0].wire_sender_settings_absent, absent);
            let encoded = super::super::protobuf_encode::to_core_config(&native).unwrap();
            assert_eq!(encoded.outbound[0].sender_settings.is_none(), absent);
            let json = serde_json::to_value(&native).unwrap();
            assert!(
                json["outbounds"][0]
                    .as_object()
                    .unwrap()
                    .keys()
                    .all(|key| !key.starts_with("wire") && !key.contains("Sender"))
            );
            let textual: Config = serde_json::from_value(json).unwrap();
            assert!(!textual.outbounds[0].wire_sender_settings_absent);
            assert!(
                super::super::protobuf_encode::to_core_config(&textual)
                    .unwrap()
                    .outbound[0]
                    .sender_settings
                    .is_some()
            );
        }
    }

    /// Go's protobuf configuration path hands `app.proxyman.SniffingConfig` to
    /// the dispatcher verbatim: `infra/conf/xray.go`'s `SniffingConfig.Build`
    /// alias builder (which folds `fakedns+others` into `fakedns`) only runs for
    /// JSON input. The projection therefore has to keep the wire list and its
    /// `metadataOnly`/`routeOnly` flags, or a missed FakeDNS lease would start
    /// overriding the target for a selector Go never matches (`shouldOverride`
    /// only takes its fake-DNS-missed branch for `p == "fakedns"`).
    #[test]
    fn wire_sniffing_selectors_bypass_the_json_alias_builder() {
        let raw = Config::from_json(
            &json!({
                "inbounds": [{
                    "protocol": "socks",
                    "port": 0,
                    "settings": {"auth": "noauth"},
                    "sniffing": {
                        "enabled": true,
                        "destOverride": ["fakedns+others"],
                        "metadataOnly": true,
                        "routeOnly": true
                    }
                }],
                "outbounds": [{"protocol": "freedom"}]
            })
            .to_string(),
        )
        .unwrap();
        let mut core = super::super::protobuf_encode::to_core_config(&raw).unwrap();
        let mut receiver: p::app::proxyman::ReceiverConfig = core.inbound[0]
            .receiver_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        // JSON input goes through Go's alias builder, so the wire carries the
        // canonical spelling.
        assert_eq!(
            receiver
                .sniffing_settings
                .as_ref()
                .unwrap()
                .destination_override,
            ["fakedns"]
        );
        // A raw protobuf producer may carry the composite spelling literally.
        receiver
            .sniffing_settings
            .as_mut()
            .unwrap()
            .destination_override = vec!["fakedns+others".to_owned()];
        core.inbound[0].receiver_settings = Some(TypedMessage::pack(&receiver));
        let restored = from_bytes(&core.encode_to_vec()).unwrap();
        let sniffing = restored.inbounds[0].sniffing.as_ref().unwrap();
        assert!(sniffing.enabled);
        assert!(sniffing.metadata_only);
        assert!(sniffing.route_only);
        assert_eq!(
            sniffing.wire_destination_override(),
            Some(["fakedns+others".to_owned()].as_slice())
        );
        // `xray convert` re-encoding keeps the literal instead of introducing
        // the JSON alias, so a decoded wire config round-trips unchanged.
        let encoded = super::super::protobuf_encode::to_core_config(&restored).unwrap();
        let receiver: p::app::proxyman::ReceiverConfig = encoded.inbound[0]
            .receiver_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        let sniffing = receiver.sniffing_settings.unwrap();
        assert_eq!(sniffing.destination_override, ["fakedns+others"]);
        assert!(sniffing.metadata_only);
        assert!(sniffing.route_only);
    }

    #[test]
    fn xhttp_xmux_and_download_settings_project_into_the_native_parser() {
        use p::transport::internet::splithttp::{
            Config as SplitHttpConfig, RangeConfig as SplitRange, XmuxConfig,
        };
        let range = |from: i32, to: i32| Some(SplitRange { from, to });
        let download = p::transport::internet::StreamConfig {
            protocol_name: "splithttp".into(),
            transport_settings: vec![p::transport::internet::TransportConfig {
                protocol_name: "splithttp".into(),
                settings: Some(TypedMessage::pack(&SplitHttpConfig {
                    mode: "packet-up".into(),
                    path: "/down".into(),
                    ..Default::default()
                })),
            }],
            ..Default::default()
        };
        let value = xhttp(SplitHttpConfig {
            xmux: Some(XmuxConfig {
                max_connections: range(2, 4),
                h_max_request_times: range(10, 20),
                h_max_reusable_secs: range(30, 40),
                h_keep_alive_period: 45,
                ..Default::default()
            }),
            download_settings: Some(download),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(value["xmux"]["maxConnections"], "2-4");
        assert_eq!(value["xmux"]["hMaxReusableSecs"], "30-40");
        assert_eq!(value["xmux"]["hKeepAlivePeriod"], 45);
        let native = crate::transport::xhttp::Config::from_json(&value).unwrap();
        let ranges = native.xmux().ranges();
        assert_eq!(ranges.max_connections, Some((2, 4)));
        assert_eq!(ranges.h_max_request_times, Some((10, 20)));
        assert_eq!(ranges.h_max_reusable_secs, Some((30, 40)));
        assert_eq!(ranges.h_keep_alive_period, 45);
        let downlink = native.download().expect("downloadSettings projected");
        assert_eq!(value["downloadSettings"]["network"], "splithttp");
        assert_eq!(value["downloadSettings"]["xhttpSettings"]["path"], "/down");
        assert_eq!(downlink.mode(), crate::transport::xhttp::Mode::PacketUp);

        // A protobuf message without xmux projects no key; the JSON Build
        // defaults then apply, matching Go's `Build` materialization.
        let value = xhttp(SplitHttpConfig::default()).unwrap();
        assert!(value.get("xmux").is_none());
        assert!(value.get("downloadSettings").is_none());
        assert_eq!(
            crate::transport::xhttp::Config::from_json(&value)
                .unwrap()
                .xmux()
                .ranges()
                .max_connections,
            Some((3, 3))
        );

        // The nested address/port is refused by the shared stream decoder, the
        // same named limitation the JSON path reports.
        let mut addressed = p::transport::internet::StreamConfig {
            protocol_name: "splithttp".into(),
            port: 443,
            ..Default::default()
        };
        addressed.address = Some(p::common::net::IpOrDomain {
            address: Some(p::common::net::ip_or_domain::Address::Domain(
                "down.example.test".into(),
            )),
        });
        let error = xhttp(SplitHttpConfig {
            download_settings: Some(addressed),
            ..Default::default()
        })
        .unwrap_err();
        assert!(
            error.to_string().contains("address/port"),
            "the second-dialer limitation must be named: {error}"
        );
    }

    #[test]
    fn xhttp_custom_session_id_settings_project_to_the_native_parser() {
        use p::transport::internet::splithttp::{
            Config as SplitHttpConfig, RangeConfig as SplitRange,
        };
        let value = xhttp(SplitHttpConfig {
            session_id_table: "hex".into(),
            session_id_length: Some(SplitRange { from: 8, to: 16 }),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(value["sessionIDTable"], "hex");
        assert_eq!(value["sessionIDLength"], "8-16");
        crate::transport::xhttp::Config::from_json(&value).unwrap();

        // Absent fields stay absent so the JSON defaults apply.
        let value = xhttp(SplitHttpConfig::default()).unwrap();
        assert!(value.get("sessionIDTable").is_none());
        assert!(value.get("sessionIDLength").is_none());
    }
}
