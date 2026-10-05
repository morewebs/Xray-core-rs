use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;

use super::{Account, Inbound, Outbound};
use crate::{
    address::Destination,
    protocol::{trojan, vless, vless_encryption},
    user::parse_id,
};

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PasswordUser {
    user: String,
    pass: String,
    level: u32,
    email: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct PasswordServer {
    address: String,
    port: u16,
    users: Vec<PasswordUser>,
}

#[derive(Clone, Debug, Default, Deserialize)]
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

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct VlessUser {
    id: String,
    email: String,
    level: u32,
    flow: String,
    encryption: String,
    seed: String,
}

impl VlessUser {
    fn compile(&self, outbound: bool) -> Result<vless::Account> {
        ensure!(self.seed.is_empty(), "VLESS seed flow is not migrated yet");
        // Go accepts only the two Vision spellings (infra/conf/vless.go).
        ensure!(
            self.flow.is_empty()
                || matches!(
                    self.flow.as_str(),
                    "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
                ),
            "VLESS users: \"flow\" doesn't support {:?} in this version",
            self.flow
        );
        if !outbound {
            ensure!(
                self.encryption.is_empty(),
                "VLESS users: \"encryption\" should not be in inbound settings"
            );
        }
        Ok(vless::Account {
            id: *parse_id(&self.id)?.as_bytes(),
            email: self.email.clone(),
            flow: self.flow.clone(),
            level: self.level,
        })
    }

    /// Outbound account encryption: `none` yields the plaintext session while
    /// valid `mlkem768x25519plus` profiles yield the shared encrypted session.
    /// An empty value keeps Go's explicit `please add/set "encryption":"none"`.
    fn compile_encryption(&self) -> Result<Option<Arc<vless_encryption::ClientEncryption>>> {
        if self.encryption == "none" {
            return Ok(None);
        }
        Ok(Some(Arc::new(
            vless_encryption::ClientEncryption::parse(&self.encryption)
                .context("VLESS users: unsupported \"encryption\"")?,
        )))
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct VlessInbound {
    clients: Option<Vec<VlessUser>>,
    users: Vec<VlessUser>,
    decryption: String,
    flow: String,
    fallbacks: Option<Vec<Value>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct VlessServer {
    address: String,
    port: u16,
    users: Vec<VlessUser>,
}

#[derive(Clone, Debug, Default, Deserialize)]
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

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TrojanUser {
    password: String,
    email: String,
    level: u32,
    flow: String,
}

impl TrojanUser {
    fn compile(&self) -> Result<trojan::Account> {
        ensure!(!self.password.is_empty(), "Trojan password is required");
        ensure!(
            self.flow.is_empty(),
            "Trojan flow has been removed from the reference implementation"
        );
        Ok(trojan::Account::with_level(
            &self.password,
            self.email.clone(),
            self.level,
        ))
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TrojanInbound {
    clients: Option<Vec<TrojanUser>>,
    users: Vec<TrojanUser>,
    fallbacks: Option<Vec<Value>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct TrojanServer {
    address: String,
    port: u16,
    password: String,
    email: String,
    level: u32,
    flow: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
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

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ShadowsocksUser {
    method: String,
    password: String,
    email: String,
    level: u32,
    address: Option<String>,
    port: u16,
}
impl ShadowsocksUser {
    fn compile(&self) -> Result<crate::protocol::shadowsocks_session::Account> {
        let account = crate::protocol::shadowsocks_session::Account::new(
            self.method.parse()?,
            &self.password,
            self.email.clone(),
        )?;
        Ok(account.with_level(self.level))
    }

    fn compile_2022(&self) -> Result<crate::protocol::shadowsocks2022::Account> {
        crate::protocol::shadowsocks2022::Account::new(
            self.method.parse()?,
            &self.password,
            self.email.clone(),
        )
    }
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ShadowsocksInbound {
    method: String,
    password: String,
    email: String,
    level: u32,
    network: Option<ShadowsocksNetworks>,
    clients: Option<Vec<ShadowsocksUser>>,
    users: Option<Vec<ShadowsocksUser>>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub(super) enum ShadowsocksNetworks {
    Single(String),
    Multiple(Vec<String>),
}

/// Go's NetworkList.Build preserves order, duplicates, and unknown networks.
pub(super) fn shadowsocks_wire_networks(network: Option<&ShadowsocksNetworks>) -> Vec<i32> {
    let names = match network {
        None => return vec![2],
        Some(ShadowsocksNetworks::Single(value)) => value.split(',').collect::<Vec<_>>(),
        Some(ShadowsocksNetworks::Multiple(values)) => values.iter().map(String::as_str).collect(),
    };
    names
        .into_iter()
        .map(|name| match name.to_ascii_lowercase().as_str() {
            "tcp" => 2,
            "udp" => 3,
            "unix" => 4,
            _ => 0,
        })
        .collect()
}

fn shadowsocks_networks(network: Option<&ShadowsocksNetworks>, modern: bool) -> (bool, bool) {
    let values = shadowsocks_wire_networks(network);
    if values.is_empty() {
        // The JSON [] list and direct protobuf empty list reach the proxy's
        // Network() fallback; missing/null JSON has already built [TCP].
        (true, modern)
    } else {
        (values.contains(&2), values.contains(&3))
    }
}
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct ShadowsocksServer {
    address: String,
    port: u16,
    method: String,
    password: String,
    email: String,
    level: u32,
}
#[derive(Clone, Debug, Default, Deserialize)]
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

pub(super) fn shadowsocks2022_multi_wire(
    value: &crate::proto::xray::proxy::shadowsocks_2022::MultiUserServerConfig,
) -> Result<Inbound> {
    let empty = value.network.is_empty();
    Ok(Inbound::Shadowsocks2022Multi {
        validator: Arc::new(crate::protocol::shadowsocks2022::MultiUserValidator::new(
            value.method.parse()?,
            &value.key,
            value.users.clone(),
        )?),
        tcp: empty || value.network.contains(&2),
        udp: empty || value.network.contains(&3),
    })
}

pub(super) fn shadowsocks2022_relay_wire(
    value: &crate::proto::xray::proxy::shadowsocks_2022::RelayServerConfig,
) -> Result<Inbound> {
    let empty = value.network.is_empty();
    Ok(Inbound::Shadowsocks2022Relay {
        relay: Arc::new(crate::protocol::shadowsocks2022::relay::RelayService::new(
            value.method.parse()?,
            &value.key,
            &value.destinations,
        )?),
        tcp: empty || value.network.contains(&2),
        udp: empty || value.network.contains(&3),
    })
}

pub(super) fn inbound(protocol: &str, settings: &Value) -> Result<Inbound> {
    inbound_with_origin(protocol, settings, false)
}

pub(super) fn inbound_with_origin(protocol: &str, settings: &Value, wire: bool) -> Result<Inbound> {
    match protocol {
        "shadowsocks" => {
            let settings: ShadowsocksInbound =
                serde_json::from_value(settings.clone()).context("Shadowsocks inbound settings")?;
            let users = settings.clients.or(settings.users);
            if matches!(
                settings.method.as_str(),
                "2022-blake3-aes-128-gcm"
                    | "2022-blake3-aes-256-gcm"
                    | "2022-blake3-chacha20-poly1305"
            ) {
                ensure!(
                    settings.level <= 255,
                    "Shadowsocks JSON user level exceeds byte range"
                );
                let (tcp, udp) = shadowsocks_networks(settings.network.as_ref(), true);
                if let Some(users) = users.filter(|users| !users.is_empty()) {
                    if users[0].address.is_some() {
                        use crate::proto::xray::{
                            common::net::{IpOrDomain, ip_or_domain},
                            proxy::shadowsocks_2022,
                        };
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
                                let address = user.address.context(
                                    "all Shadowsocks2022 relay users require an address",
                                )?;
                                let address = match address.parse::<std::net::IpAddr>() {
                                    Ok(std::net::IpAddr::V4(ip)) => {
                                        ip_or_domain::Address::Ip(ip.octets().to_vec())
                                    }
                                    Ok(std::net::IpAddr::V6(ip)) => {
                                        ip_or_domain::Address::Ip(ip.octets().to_vec())
                                    }
                                    Err(_) => ip_or_domain::Address::Domain(address),
                                };
                                Ok(shadowsocks_2022::RelayDestination {
                                    key: user.password,
                                    address: Some(IpOrDomain {
                                        address: Some(address),
                                    }),
                                    port: u32::from(user.port),
                                    email: user.email,
                                    level: 0,
                                })
                            })
                            .collect::<Result<Vec<_>>>()?;
                        return shadowsocks2022_relay_wire(&shadowsocks_2022::RelayServerConfig {
                            method: settings.method,
                            key: settings.password,
                            destinations,
                            network: shadowsocks_wire_networks(settings.network.as_ref()),
                        });
                    }
                    let users = users
                        .into_iter()
                        .map(|user| {
                            let _ = user.port; // Go ignores later per-user relay fields in multi mode.
                            ensure!(
                                user.method.is_empty(),
                                "Shadowsocks2022 multi-user accounts must have an empty method"
                            );
                            ensure!(
                                user.level <= 255,
                                "Shadowsocks JSON user level exceeds byte range"
                            );
                            Ok(crate::proto::xray::common::protocol::User {
                                email: user.email,
                                level: user.level,
                                account: Some(
                                    crate::proto::xray::common::serial::TypedMessage::pack(
                                        &crate::proto::xray::proxy::shadowsocks_2022::Account {
                                            key: user.password,
                                        },
                                    ),
                                ),
                            })
                        })
                        .collect::<Result<Vec<_>>>()?;
                    return Ok(Inbound::Shadowsocks2022Multi {
                        validator: Arc::new(
                            crate::protocol::shadowsocks2022::MultiUserValidator::new(
                                settings.method.parse()?,
                                &settings.password,
                                users,
                            )?,
                        ),
                        tcp,
                        udp,
                    });
                }
                let user = ShadowsocksUser {
                    method: settings.method,
                    password: settings.password,
                    email: settings.email,
                    level: settings.level,
                    ..Default::default()
                };
                Ok(Inbound::Shadowsocks2022 {
                    account: user.compile_2022()?,
                    tcp,
                    udp,
                })
            } else {
                let (tcp, udp) = shadowsocks_networks(settings.network.as_ref(), false);
                use crate::proto::xray::{
                    common::{protocol::User, serial::TypedMessage},
                    proxy::shadowsocks,
                };
                let users = users.unwrap_or_else(|| {
                    vec![ShadowsocksUser {
                        method: settings.method,
                        password: settings.password,
                        email: settings.email,
                        level: settings.level,
                        ..Default::default()
                    }]
                });
                let users = users
                    .into_iter()
                    .map(|user| {
                        let native = user.compile()?;
                        let cipher_type = match native.kind {
                            crate::protocol::shadowsocks::CipherKind::Aes128Gcm => 5,
                            crate::protocol::shadowsocks::CipherKind::Aes256Gcm => 6,
                            crate::protocol::shadowsocks::CipherKind::ChaCha20Poly1305 => 7,
                            crate::protocol::shadowsocks::CipherKind::XChaCha20Poly1305 => 8,
                        };
                        Ok(User {
                            email: user.email,
                            level: user.level,
                            account: Some(TypedMessage::pack(&shadowsocks::Account {
                                cipher_type,
                                password: user.password,
                                iv_check: false,
                            })),
                        })
                    })
                    .collect::<Result<Vec<_>>>()?;
                Ok(Inbound::Shadowsocks {
                    validator: Arc::new(crate::protocol::shadowsocks_session::UserValidator::new(
                        users,
                    )?),
                    tcp,
                    udp,
                })
            }
        }
        "vless" => {
            let settings: VlessInbound =
                serde_json::from_value(settings.clone()).context("VLESS inbound settings")?;
            let decryption = match settings.decryption.as_str() {
                "none" => None,
                // parse("") produces Go's `please add/set "decryption":"none"`.
                other => Some(Arc::new(
                    vless_encryption::ServerDecryption::parse(other)
                        .context("VLESS inbound decryption")?,
                )),
            };
            ensure!(
                settings.flow.is_empty(),
                "VLESS inbound settings have no \"flow\" field; set flow per client"
            );
            ensure!(
                wire || decryption.is_none() || settings.fallbacks.is_none(),
                "VLESS fallbacks require decryption none"
            );
            let fallbacks = crate::runtime::fallback::FallbackPlan::compile(
                settings.fallbacks.as_deref().unwrap_or_default(),
                wire,
            )?;
            let users = settings.clients.unwrap_or(settings.users);
            let accounts = users
                .iter()
                .map(|user| user.compile(false))
                .collect::<Result<Vec<_>>>()?;
            // Go allows another email to replace an existing credential.
            // The live validator keeps its credential and email indexes separate.
            Ok(Inbound::Vless {
                accounts,
                decryption,
                fallbacks,
            })
        }
        "trojan" => {
            let settings: TrojanInbound =
                serde_json::from_value(settings.clone()).context("Trojan inbound settings")?;
            let fallbacks = crate::runtime::fallback::FallbackPlan::compile(
                settings.fallbacks.as_deref().unwrap_or_default(),
                wire,
            )?;
            let users = settings.clients.unwrap_or(settings.users);
            // Go's Trojan inbound has no network gate: command 3 (UDP over
            // the Trojan connection) is always part of the protocol.
            Ok(Inbound::Trojan {
                accounts: users
                    .iter()
                    .map(TrojanUser::compile)
                    .collect::<Result<_>>()?,
                udp: true,
                fallbacks,
            })
        }
        _ => unreachable!("caller selects supported proxy type"),
    }
}

pub(super) fn shadowsocks_inbound_wire(
    settings: &Value,
    users: &[crate::proto::xray::common::protocol::User],
) -> Result<Inbound> {
    let settings: ShadowsocksInbound =
        serde_json::from_value(settings.clone()).context("Shadowsocks wire inbound settings")?;
    let (tcp, udp) = shadowsocks_networks(settings.network.as_ref(), false);
    Ok(Inbound::Shadowsocks {
        validator: Arc::new(crate::protocol::shadowsocks_session::UserValidator::new(
            users.to_vec(),
        )?),
        tcp,
        udp,
    })
}

pub(super) fn shadowsocks_outbound_wire(
    settings: &Value,
    user: &crate::proto::xray::common::protocol::User,
) -> Result<Outbound> {
    let settings: ShadowsocksOutbound =
        serde_json::from_value(settings.clone()).context("Shadowsocks wire outbound settings")?;
    let server = if let Some(address) = settings.address {
        Destination::new(&address, settings.port)?
    } else {
        ensure!(
            settings.servers.len() == 1,
            "Shadowsocks requires exactly one server"
        );
        let server = settings.servers.into_iter().next().unwrap();
        Destination::new(&server.address, server.port)?
    };
    Ok(Outbound::Shadowsocks {
        server,
        account: crate::protocol::shadowsocks_session::Account::from_wire(user)?,
    })
}

pub(super) fn outbound(protocol: &str, settings: &Value) -> Result<Outbound> {
    match protocol {
        "shadowsocks" => {
            let settings: ShadowsocksOutbound = serde_json::from_value(settings.clone())
                .context("Shadowsocks outbound settings")?;
            let server = if let Some(address) = settings.address {
                ShadowsocksServer {
                    address,
                    port: settings.port,
                    method: settings.method,
                    password: settings.password,
                    email: settings.email,
                    level: settings.level,
                }
            } else {
                ensure!(
                    settings.servers.len() == 1,
                    "Shadowsocks requires exactly one server"
                );
                settings.servers.into_iter().next().unwrap()
            };
            let user = ShadowsocksUser {
                method: server.method,
                password: server.password,
                email: server.email,
                level: server.level,
                ..Default::default()
            };
            let server = Destination::new(&server.address, server.port)?;
            if user.method.starts_with("2022-") {
                Ok(Outbound::Shadowsocks2022 {
                    server,
                    account: crate::protocol::shadowsocks2022::Account::new_client(
                        user.method.parse()?,
                        &user.password,
                        user.email,
                    )?,
                })
            } else {
                Ok(Outbound::Shadowsocks {
                    server,
                    account: user.compile()?,
                })
            }
        }
        "socks" | "http" => {
            let settings: PasswordOutbound =
                serde_json::from_value(settings.clone()).context("SOCKS/HTTP outbound settings")?;
            let server = if let Some(address) = settings.address {
                let users = if settings.user.is_empty() {
                    vec![]
                } else {
                    vec![PasswordUser {
                        user: settings.user,
                        pass: settings.pass,
                        email: settings.email,
                        level: settings.level,
                    }]
                };
                PasswordServer {
                    address,
                    port: settings.port,
                    users,
                }
            } else {
                ensure!(
                    settings.servers.len() == 1,
                    "SOCKS/HTTP requires exactly one server"
                );
                settings.servers.into_iter().next().unwrap()
            };
            ensure!(
                server.users.len() <= 1,
                "SOCKS/HTTP supports at most one outbound account"
            );
            let account = server
                .users
                .into_iter()
                .next()
                .map(|user| {
                    let _email = user.email;
                    if protocol == "socks" {
                        ensure!(
                            (1..=255).contains(&user.user.len())
                                && (1..=255).contains(&user.pass.len()),
                            "SOCKS credentials must contain 1..255 bytes"
                        );
                    }
                    Ok(Account {
                        user: user.user,
                        pass: user.pass,
                    })
                })
                .transpose()?;
            let server = Destination::new(&server.address, server.port)?;
            Ok(if protocol == "socks" {
                Outbound::Socks { server, account }
            } else {
                Outbound::Http { server, account }
            })
        }
        "vless" => {
            let settings: VlessOutbound =
                serde_json::from_value(settings.clone()).context("VLESS outbound settings")?;
            let server = if let Some(address) = settings.address {
                VlessServer {
                    address,
                    port: settings.port,
                    users: vec![VlessUser {
                        id: settings.id,
                        email: settings.email,
                        level: settings.level,
                        flow: settings.flow,
                        encryption: settings.encryption,
                        seed: settings.seed,
                    }],
                }
            } else {
                ensure!(
                    settings.vnext.len() == 1,
                    "VLESS requires exactly one vnext server"
                );
                settings.vnext.into_iter().next().unwrap()
            };
            ensure!(
                server.users.len() == 1,
                "VLESS requires exactly one outbound user"
            );
            let user = &server.users[0];
            Ok(Outbound::Vless {
                server: Destination::new(&server.address, server.port)?,
                account: user.compile(true)?,
                encryption: user.compile_encryption()?,
            })
        }
        "trojan" => {
            let settings: TrojanOutbound =
                serde_json::from_value(settings.clone()).context("Trojan outbound settings")?;
            let server = if let Some(address) = settings.address {
                TrojanServer {
                    address,
                    port: settings.port,
                    password: settings.password,
                    email: settings.email,
                    level: settings.level,
                    flow: settings.flow,
                }
            } else {
                ensure!(
                    settings.servers.len() == 1,
                    "Trojan requires exactly one server"
                );
                settings.servers.into_iter().next().unwrap()
            };
            let account = TrojanUser {
                password: server.password,
                email: server.email,
                level: server.level,
                flow: server.flow,
            }
            .compile()?;
            Ok(Outbound::Trojan {
                server: Destination::new(&server.address, server.port)?,
                account,
            })
        }
        _ => unreachable!("caller selects supported proxy type"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use serde_json::json;

    #[test]
    fn legacy_shadowsocks_accepts_ordered_mixed_users_and_empty_validator() {
        let empty = json!({"method":"aes-128-gcm","clients":[]});
        let Inbound::Shadowsocks { validator, .. } = inbound("shadowsocks", &empty).unwrap() else {
            panic!("legacy expected")
        };
        assert_eq!(validator.count(), 0);
        let settings = json!({"method":"aes-128-gcm","clients":[
            {"method":"aes-128-gcm","password":"first","email":"Name","level":7},
            {"method":"aes-256-gcm","password":"second","email":"NAME"},
            {"method":"xchacha20-ietf-poly1305","password":"third"}
        ]});
        let Inbound::Shadowsocks { validator, .. } = inbound("shadowsocks", &settings).unwrap()
        else {
            panic!("legacy expected")
        };
        assert_eq!(validator.count(), 3);
        assert_eq!(validator.accounts()[0].level, 7);
        assert_eq!(
            validator.accounts()[2].kind,
            crate::protocol::shadowsocks::CipherKind::XChaCha20Poly1305
        );
        assert!(
            inbound(
                "shadowsocks",
                &json!({"clients":[{"method":"aes-128-gcm","password":""}]})
            )
            .is_err()
        );
    }

    #[test]
    fn shadowsocks_2022_selects_native_accounts_and_rejects_unsupported_modes() {
        for (method, key_len) in [
            ("2022-blake3-aes-128-gcm", 16),
            ("2022-blake3-aes-256-gcm", 32),
        ] {
            let password = STANDARD.encode(vec![7; key_len]);
            let settings = json!({"method":method,"password":password,"email":"ss2022@test"});
            match inbound("shadowsocks", &settings).unwrap() {
                Inbound::Shadowsocks2022 { account, .. } => {
                    assert_eq!(account.email(), "ss2022@test")
                }
                _ => panic!("2022 cipher compiled as another protocol"),
            }
            let server =
                json!({"address":"example.org","port":443,"method":method,"password":password});
            assert!(matches!(
                outbound("shadowsocks", &server).unwrap(),
                Outbound::Shadowsocks2022 { .. }
            ));
            assert!(matches!(
                outbound("shadowsocks", &json!({"servers":[server]})).unwrap(),
                Outbound::Shadowsocks2022 { .. }
            ));
            for (field, value) in [
                ("password", json!("AA==")),
                ("password", json!(format!("{password}:{password}"))),
            ] {
                let mut invalid = settings.clone();
                invalid[field] = value;
                assert!(inbound("shadowsocks", &invalid).is_err(), "{field}");
            }
        }
    }

    #[test]
    fn shadowsocks_network_lists_follow_builder_and_proxy_fallbacks() {
        for modern in [false, true] {
            let method = if modern {
                "2022-blake3-aes-128-gcm"
            } else {
                "aes-128-gcm"
            };
            let password = if modern {
                STANDARD.encode([7; 16])
            } else {
                "password".into()
            };
            for (network, expected) in [
                (None, (true, false)),
                (Some(Value::Null), (true, false)),
                (Some(json!([])), (true, modern)),
                (Some(json!("udp")), (false, true)),
                (Some(json!(["UDP"])), (false, true)),
                (Some(json!(["udp", "TCP", "udp"])), (true, true)),
                (Some(json!("udp,tcp")), (true, true)),
                (Some(json!(["unix", "unknown"])), (false, false)),
                (Some(json!("")), (false, false)),
            ] {
                let mut settings = json!({"method":method,"password":password});
                if let Some(network) = network {
                    settings["network"] = network;
                }
                let compiled = inbound("shadowsocks", &settings).unwrap();
                let udp = match compiled {
                    Inbound::Shadowsocks { udp, .. } | Inbound::Shadowsocks2022 { udp, .. } => udp,
                    _ => unreachable!(),
                };
                assert_eq!((compiled.tcp_enabled(), udp), expected, "{settings}");
            }
        }
        let list: ShadowsocksNetworks =
            serde_json::from_value(json!(["UDP", "unknown", "TCP", "Unix", "udp"])).unwrap();
        assert_eq!(shadowsocks_wire_networks(Some(&list)), [3, 0, 2, 4, 3]);
        for network in [json!(42), json!(["tcp", 42])] {
            assert!(
                inbound(
                    "shadowsocks",
                    &json!({"method":"aes-128-gcm","password":"password","network":network})
                )
                .is_err()
            );
        }
    }

    #[test]
    fn vless_flow_and_encryption_follow_go_validation() {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64URL};

        // Missing/empty encryption keeps Go's explicit "add/set none" error.
        assert!(
            outbound(
                "vless",
                &json!({"address":"127.0.0.1","port":443,"id":"example"})
            )
            .is_err()
        );
        assert!(
            outbound(
                "vless",
                &json!({"address":"127.0.0.1","port":443,"id":"example","encryption":""})
            )
            .is_err()
        );
        // The two Vision spellings Go accepts, with plaintext sessions.
        for flow in ["xtls-rprx-vision", "xtls-rprx-vision-udp443"] {
            let Ok(Outbound::Vless {
                account,
                encryption,
                ..
            }) = outbound(
                "vless",
                &json!({"address":"127.0.0.1","port":443,"id":"example","encryption":"none","flow":flow}),
            )
            else {
                panic!("vision flow {flow} rejected");
            };
            assert_eq!(account.flow, flow);
            assert!(encryption.is_none());
        }
        // Unknown flow values keep Go's rejection text.
        assert!(outbound(
            "vless",
            &json!({"address":"127.0.0.1","port":443,"id":"example","encryption":"none","flow":"xtls-rprx-direct"})
        )
        .is_err());
        // A valid hybrid profile compiles into the encrypted session.
        let key = BASE64URL.encode([7u8; 32]);
        let encryption = format!("mlkem768x25519plus.native.1rtt.{key}");
        assert!(matches!(
            outbound(
                "vless",
                &json!({"address":"127.0.0.1","port":443,"id":"example","encryption":encryption})
            ),
            Ok(Outbound::Vless {
                encryption: Some(_),
                ..
            })
        ));
        // Inbound decryption mirrors the outbound account encryption surface.
        let seed = BASE64URL.encode([9u8; 32]);
        let decryption = format!("mlkem768x25519plus.native.0-0s.{seed}");
        assert!(matches!(
            inbound(
                "vless",
                &json!({"decryption":decryption,"clients":[{"id":"example","flow":"xtls-rprx-vision"}]})
            ),
            Ok(Inbound::Vless { .. })
        ));
        // Missing decryption and user-level inbound encryption still fail.
        assert!(inbound("vless", &json!({"clients":[{"id":"example"}]})).is_err());
        assert!(
            inbound(
                "vless",
                &json!({"decryption":"none","clients":[{"id":"example","encryption":"none"}]})
            )
            .is_err()
        );
        assert!(
            inbound(
                "vless",
                &json!({"decryption":"none","clients":[{"id":"example"},{"id":"example"}]})
            )
            .is_ok()
        );
    }

    #[test]
    fn trojan_and_shadowsocks_udp_flags() {
        assert!(matches!(
            inbound("trojan", &json!({"clients":[{"password":"pw"}]})),
            Ok(Inbound::Trojan { udp: true, .. })
        ));
        // 2022 ciphers opt into UDP via `tcp,udp`; legacy ciphers stay TCP-only.
        let password = STANDARD.encode(vec![7; 32]);
        let settings = json!({"method":"2022-blake3-aes-256-gcm","password":password});
        assert!(matches!(
            inbound("shadowsocks", &settings),
            Ok(Inbound::Shadowsocks2022 { udp: false, .. })
        ));
        let mut udp_settings = settings.clone();
        udp_settings["network"] = json!("tcp,udp");
        assert!(matches!(
            inbound("shadowsocks", &udp_settings),
            Ok(Inbound::Shadowsocks2022 { udp: true, .. })
        ));
        let mut legacy = json!({"method":"aes-128-gcm","password":"pw"});
        assert!(inbound("shadowsocks", &legacy).is_ok());
        legacy["network"] = json!("tcp,udp");
        assert!(matches!(
            inbound("shadowsocks", &legacy).unwrap(),
            Inbound::Shadowsocks { udp: true, .. }
        ));
    }
}
