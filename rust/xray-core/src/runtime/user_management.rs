//! Live user validators shared by authentication and HandlerService.
//!
//! Keep credential and email indexes separate, as Go does: another named user
//! may replace a credential without removing the previous email record.
use std::{collections::HashMap, sync::RwLock};

use crate::{
    api::handler::HandlerStoreError,
    config::{Inbound, InboundConfig},
    protocol::{trojan, vless, vmess},
};
use xray_proto::xray::{
    common::{protocol::User, serial::TypedMessage},
    proxy,
};

struct Entry<A, K> {
    wire: User,
    account: A,
    key: K,
}

pub(super) struct Validator<A, K> {
    credentials: HashMap<K, A>,
    emails: HashMap<String, Entry<A, K>>,
}

impl<A: Clone, K: Clone + Eq + std::hash::Hash> Validator<A, K> {
    fn new() -> Self {
        Self {
            credentials: HashMap::new(),
            emails: HashMap::new(),
        }
    }

    fn add(&mut self, entry: Entry<A, K>) -> Result<(), HandlerStoreError> {
        let email = crate::unicode::lower(&entry.wire.email);
        if !email.is_empty() && self.emails.contains_key(&email) {
            return Err(HandlerStoreError::Message(format!(
                "User {} already exists.",
                entry.wire.email
            )));
        }
        self.credentials
            .insert(entry.key.clone(), entry.account.clone());
        if !email.is_empty() {
            self.emails.insert(email, entry);
        }
        Ok(())
    }

    fn remove(&mut self, email: &str) -> Result<(), HandlerStoreError> {
        if email.is_empty() {
            return Err(HandlerStoreError::Message(
                "Email must not be empty.".into(),
            ));
        }
        let entry = self
            .emails
            .remove(&crate::unicode::lower(email))
            .ok_or_else(|| HandlerStoreError::Message(format!("User {email} not found.")))?;
        self.credentials.remove(&entry.key);
        Ok(())
    }

    fn users(&self, email: &str) -> Vec<User> {
        if email.is_empty() {
            self.emails
                .values()
                .map(|entry| entry.wire.clone())
                .collect()
        } else {
            // Go emits a nil proto user when lookup misses; on the wire this
            // is one empty User message, rather than an empty repeated field.
            vec![
                self.emails
                    .get(&crate::unicode::lower(email))
                    .map(|entry| entry.wire.clone())
                    .unwrap_or_default(),
            ]
        }
    }
}

#[derive(Default)]
pub(super) struct VmessUsers {
    users: Vec<User>,
    emails: HashMap<String, User>,
}

impl VmessUsers {
    fn check_email(&self, email: &str) -> Result<(), HandlerStoreError> {
        if !email.is_empty() && self.emails.contains_key(&crate::unicode::lower(email)) {
            return Err(HandlerStoreError::Message(format!(
                "User {email} already exists."
            )));
        }
        Ok(())
    }
    fn insert(&mut self, user: User) {
        if !user.email.is_empty() {
            self.emails
                .insert(crate::unicode::lower(&user.email), user.clone());
        }
        self.users.push(user);
    }
    fn remove(&mut self, email: &str) -> Result<(), HandlerStoreError> {
        if email.is_empty() {
            return Err(HandlerStoreError::Message(
                "Email must not be empty.".into(),
            ));
        }
        let normalized = crate::unicode::lower(email);
        self.emails
            .remove(&normalized)
            .ok_or_else(|| HandlerStoreError::Message(format!("User {email} not found.")))?;
        // The validator deliberately uses EqualFold rather than the email map's
        // lowercase equality. Those indexes can diverge for Unicode aliases.
        if let Some(index) = self
            .users
            .iter()
            .position(|user| crate::unicode::equal_fold(&user.email, &normalized))
        {
            self.users.swap_remove(index);
        }
        Ok(())
    }
    fn listed(&self, email: &str) -> Vec<User> {
        if email.is_empty() {
            self.users.clone()
        } else {
            vec![
                self.emails
                    .get(&crate::unicode::lower(email))
                    .cloned()
                    .unwrap_or_default(),
            ]
        }
    }
}

pub(super) enum UserManager {
    Shadowsocks(std::sync::Arc<crate::protocol::shadowsocks_session::UserValidator>),
    Shadowsocks2022(std::sync::Arc<crate::protocol::shadowsocks2022::MultiUserValidator>),
    Hysteria(std::sync::Arc<crate::protocol::hysteria_runtime::HysteriaUserValidator>),
    Vless(RwLock<Validator<vless::Account, [u8; 16]>>),
    Trojan(RwLock<Validator<trojan::Account, [u8; 56]>>),
    Vmess(RwLock<VmessUsers>, vmess::stream::SharedAuthenticator),
}

fn parse_error(error: impl std::fmt::Display) -> HandlerStoreError {
    HandlerStoreError::ParseUser(error.to_string())
}

impl UserManager {
    pub(super) fn from_inbound(
        raw: &InboundConfig,
        inbound: &Inbound,
    ) -> Result<Option<Self>, HandlerStoreError> {
        let manager = match inbound {
            Inbound::Shadowsocks { validator, .. } => {
                return Ok(Some(Self::Shadowsocks(validator.clone())));
            }
            Inbound::Shadowsocks2022Multi { validator, .. } => {
                return Ok(Some(Self::Shadowsocks2022(validator.clone())));
            }
            Inbound::Hysteria { validator, .. } => {
                return Ok(Some(Self::Hysteria(validator.clone())));
            }
            Inbound::Vless { .. } => Self::Vless(RwLock::new(Validator::new())),
            Inbound::Trojan { .. } => Self::Trojan(RwLock::new(Validator::new())),
            Inbound::Vmess(auth) => Self::Vmess(RwLock::default(), auth.clone()),
            _ => return Ok(None),
        };
        let users = raw
            .settings
            .get("clients")
            .filter(|value| !value.is_null())
            .or_else(|| raw.settings.get("users"))
            .and_then(|value| value.as_array());
        for value in users.into_iter().flatten() {
            let email = value
                .get("email")
                .and_then(|v| v.as_str())
                .unwrap_or_default()
                .to_owned();
            let level = value
                .get("level")
                .and_then(|v| v.as_u64())
                .unwrap_or_default() as u32;
            let account = match &manager {
                Self::Shadowsocks2022(_) => TypedMessage::pack(&proxy::shadowsocks_2022::Account {
                    key: value
                        .get("password")
                        .and_then(|value| value.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                }),
                Self::Vless(_) => TypedMessage::pack(&proxy::vless::Account {
                    id: value
                        .get("id")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                    flow: value
                        .get("flow")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                    ..Default::default()
                }),
                Self::Trojan(_) => TypedMessage::pack(&proxy::trojan::Account {
                    password: value
                        .get("password")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                }),
                Self::Vmess(_, _) => TypedMessage::pack(&proxy::vmess::Account {
                    id: value
                        .get("id")
                        .and_then(|v| v.as_str())
                        .unwrap_or_default()
                        .to_owned(),
                    security_settings: Some(xray_proto::xray::common::protocol::SecurityConfig {
                        r#type: match value
                            .get("security")
                            .and_then(|value| value.as_str())
                            .unwrap_or_default()
                            .to_ascii_lowercase()
                            .as_str()
                        {
                            "aes-128-gcm" => 3,
                            "chacha20-poly1305" => 4,
                            _ => 2,
                        },
                    }),
                    ..Default::default()
                }),
                Self::Hysteria(_) => unreachable!("Hysteria users share their compiled validator"),
                Self::Shadowsocks(_) => {
                    unreachable!("Shadowsocks users share their compiled validator")
                }
            };
            let wire = User {
                email,
                level,
                account: Some(account),
            };
            if let Self::Vmess(state, _) = &manager {
                let (wire, _) = parse_vmess(wire)?;
                let mut users = state.write().unwrap_or_else(|p| p.into_inner());
                users.check_email(&wire.email)?;
                users.insert(wire);
            } else {
                manager.add(wire)?;
            }
        }
        Ok(Some(manager))
    }

    pub(super) fn add(&self, mut wire: User) -> Result<(), HandlerStoreError> {
        let message = wire
            .account
            .as_ref()
            .ok_or_else(|| parse_error("Account is missing"))?;
        match self {
            Self::Shadowsocks(validator) => validator.add(wire).map_err(parse_error),
            Self::Shadowsocks2022(validator) => validator.add(wire).map_err(parse_error),
            Self::Hysteria(validator) => validator.add(wire).map_err(parse_error),
            Self::Vless(state) => {
                let account = message
                    .unpack::<proxy::vless::Account>()
                    .map_err(parse_error)?;
                let native = vless::Account {
                    id: *crate::user::parse_id(&account.id)
                        .map_err(parse_error)?
                        .as_bytes(),
                    email: wire.email.clone(),
                    level: wire.level,
                    flow: account.flow.clone(),
                };
                if !account.encryption.is_empty()
                    || account.reverse.is_some()
                    || !account.testseed.is_empty()
                    || account.testpre != 0
                    || account.xor_mode != 0
                    || account.seconds != 0
                    || !account.padding.is_empty()
                {
                    return Err(parse_error(
                        "VLESS inbound user encryption/reverse/test settings are not integrated",
                    ));
                }
                if !matches!(
                    native.flow.as_str(),
                    "" | "xtls-rprx-vision" | "xtls-rprx-vision-udp443"
                ) {
                    return Err(parse_error("unsupported VLESS user flow"));
                }
                wire.account = Some(TypedMessage::pack(&proxy::vless::Account {
                    id: uuid::Uuid::from_bytes(native.id).to_string(),
                    ..account
                }));
                let key = vless::authentication_id(native.id);
                state.write().unwrap_or_else(|p| p.into_inner()).add(Entry {
                    wire,
                    account: native,
                    key,
                })
            }
            Self::Trojan(state) => {
                let account = message
                    .unpack::<proxy::trojan::Account>()
                    .map_err(parse_error)?;
                let native =
                    trojan::Account::with_level(&account.password, wire.email.clone(), wire.level);
                let key = native.authentication_key();
                state.write().unwrap_or_else(|p| p.into_inner()).add(Entry {
                    wire,
                    account: native,
                    key,
                })
            }
            Self::Vmess(state, auth) => {
                let (wire, account) = parse_vmess(wire)?;
                let mut users = state.write().unwrap_or_else(|p| p.into_inner());
                users.check_email(&wire.email)?;
                auth.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .add_account(account);
                users.insert(wire);
                Ok(())
            }
        }
    }

    pub(super) fn remove(&self, email: &str) -> Result<(), HandlerStoreError> {
        match self {
            Self::Shadowsocks(validator) => validator
                .remove(email)
                .map_err(|error| HandlerStoreError::Message(error.to_string())),
            Self::Shadowsocks2022(validator) => validator
                .remove(email)
                .map_err(|error| HandlerStoreError::Message(error.to_string())),
            Self::Hysteria(validator) => {
                validator.remove(email);
                Ok(())
            }
            Self::Vless(state) => state
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .remove(email),
            Self::Trojan(state) => state
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .remove(email),
            Self::Vmess(state, auth) => {
                let mut users = state.write().unwrap_or_else(|p| p.into_inner());
                users.remove(email)?;
                auth.lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .remove_account(email);
                Ok(())
            }
        }
    }

    pub(super) fn users(&self, email: &str) -> Vec<User> {
        match self {
            Self::Shadowsocks(validator) => validator.users(email),
            Self::Shadowsocks2022(validator) => validator.users(email),
            Self::Hysteria(validator) => validator.users(email),
            Self::Vless(state) => state.read().unwrap_or_else(|p| p.into_inner()).users(email),
            Self::Trojan(state) => state.read().unwrap_or_else(|p| p.into_inner()).users(email),
            Self::Vmess(state, _) => state
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .listed(email),
        }
    }

    pub(super) fn vless(&self, id: [u8; 16]) -> Option<vless::Account> {
        match self {
            Self::Vless(state) => state
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .credentials
                .get(&vless::authentication_id(id))
                .cloned(),
            _ => None,
        }
    }

    pub(super) fn trojan(&self, key: [u8; 56]) -> Option<trojan::Account> {
        match self {
            Self::Trojan(state) => state
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .credentials
                .get(&key)
                .cloned(),
            _ => None,
        }
    }
}

fn parse_vmess(mut wire: User) -> Result<(User, vmess::Account), HandlerStoreError> {
    let mut account = wire
        .account
        .as_ref()
        .ok_or_else(|| parse_error("Account is missing"))?
        .unpack::<proxy::vmess::Account>()
        .map_err(parse_error)?;
    if !account.tests_enabled.is_empty() {
        return Err(parse_error("VMess experiments are not integrated"));
    }
    let id = crate::user::parse_id(&account.id).map_err(parse_error)?;
    account.id = id.to_string();
    let security = account
        .security_settings
        .as_ref()
        .map_or(2, |settings| settings.r#type);
    account.security_settings = Some(xray_proto::xray::common::protocol::SecurityConfig {
        r#type: if security == 2 {
            vmess::default_security() as i32
        } else {
            security
        },
    });
    let native = vmess::Account::new(*id.as_bytes(), wire.email.clone()).with_level(wire.level);
    wire.account = Some(TypedMessage::pack(&account));
    Ok((wire, native))
}

#[cfg(test)]
mod unicode_tests {
    use super::*;
    #[test]
    fn vmess_email_map_and_ordered_validator_keep_distinct_unicode_indexes() {
        let mut state = VmessUsers::default();
        for email in ["ſmith", "smith"] {
            state.check_email(email).unwrap();
            state.insert(User {
                email: email.into(),
                ..Default::default()
            });
        }
        state.remove("smith").unwrap();
        assert_eq!(state.listed("ſmith")[0].email, "ſmith");
        assert_eq!(state.listed("smith"), [User::default()]);
        assert_eq!(state.listed("")[0].email, "smith");
        state.remove("ſmith").unwrap();
        assert!(state.listed("").is_empty());
        state.insert(User {
            email: "i".into(),
            ..Default::default()
        });
        assert!(state.check_email("İ").is_err());
        state.remove("İ").unwrap();
    }
}
