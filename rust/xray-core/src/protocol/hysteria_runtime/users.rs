//! Go proxy/hysteria/account.Validator shared by live auth and management.
use super::HysteriaUser;
use anyhow::{Context, Result};
use std::{collections::HashMap, sync::RwLock};
use xray_proto::xray::{
    common::{protocol::User, serial::TypedMessage},
    proxy::hysteria::account::Account,
};

#[derive(Default)]
struct State {
    users: HashMap<String, User>,
    ids: HashMap<[u8; 16], User>,
}
#[derive(Default)]
pub struct HysteriaUserValidator(RwLock<State>);
impl std::fmt::Debug for HysteriaUserValidator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HysteriaUserValidator")
            .field("users", &self.count())
            .finish_non_exhaustive()
    }
}
fn normalized_id(auth: &str) -> Option<[u8; 16]> {
    let mut id = *uuid::Uuid::parse_str(auth).ok()?.as_bytes();
    id[6] = 0;
    id[7] = 0;
    Some(id)
}
fn auth(user: &User) -> Result<String> {
    Ok(user
        .account
        .as_ref()
        .context("Account is missing")?
        .unpack::<Account>()?
        .auth)
}
impl HysteriaUserValidator {
    pub fn new(users: &[HysteriaUser]) -> Self {
        let validator = Self::default();
        for user in users {
            validator
                .add(User {
                    email: user.email.clone(),
                    level: user.level,
                    account: Some(TypedMessage::pack(&Account {
                        auth: user.auth.clone(),
                    })),
                })
                .expect("constructed Hysteria account");
        }
        validator
    }
    pub fn add(&self, user: User) -> Result<()> {
        let key = auth(&user)?;
        let mut state = self.0.write().unwrap_or_else(|p| p.into_inner());
        if let Some(id) = normalized_id(&key) {
            state.ids.insert(id, user.clone());
        }
        state.users.insert(key, user);
        Ok(())
    }
    pub fn remove(&self, email: &str) {
        let mut state = self.0.write().unwrap_or_else(|p| p.into_inner());
        let key = state
            .users
            .iter()
            .find(|(_, user)| user.email == email)
            .map(|(key, _)| key.clone());
        if let Some(key) = key {
            state.users.remove(&key);
            if let Some(id) = normalized_id(&key) {
                state.ids.remove(&id);
            }
        }
    }
    pub fn users(&self, email: &str) -> Vec<User> {
        let state = self.0.read().unwrap_or_else(|p| p.into_inner());
        if email.is_empty() {
            state.users.values().cloned().collect()
        } else {
            vec![
                state
                    .users
                    .values()
                    .find(|user| user.email == email)
                    .cloned()
                    .unwrap_or_default(),
            ]
        }
    }
    pub fn count(&self) -> usize {
        self.0.read().unwrap_or_else(|p| p.into_inner()).users.len()
    }
    pub fn get(&self, auth: &str) -> Option<HysteriaUser> {
        let state = self.0.read().unwrap_or_else(|p| p.into_inner());
        let user = match normalized_id(auth) {
            Some(id) => state.ids.get(&id),
            None => state.users.get(auth),
        }?;
        Some(HysteriaUser {
            auth: auth.into(),
            level: user.level,
            email: user.email.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn wire(auth: &str, email: &str, level: u32) -> User {
        User {
            email: email.into(),
            level,
            account: Some(TypedMessage::pack(&Account { auth: auth.into() })),
        }
    }
    #[test]
    fn auth_replacement_email_case_and_uuid_route_match_go() {
        let validator = HysteriaUserValidator::default();
        validator.add(wire("secret", "Name", 3)).unwrap();
        assert_eq!(validator.get("secret").unwrap().level, 3);
        validator.add(wire("secret", "Other", 4)).unwrap();
        assert_eq!(validator.count(), 1);
        assert_eq!(validator.get("secret").unwrap().email, "Other");
        validator.remove("other");
        assert_eq!(validator.count(), 1);
        validator.remove("absent");
        assert_eq!(validator.count(), 1);
        validator.remove("Other");
        assert!(validator.get("secret").is_none());
        validator
            .add(wire("11111111-1111-4111-8111-111111111111", "Uuid", 9))
            .unwrap();
        let requested = "11111111-1111-2222-8111-111111111111";
        let found = validator.get(requested).unwrap();
        assert_eq!(found.auth, requested);
        assert_eq!(found.email, "Uuid");
        assert_eq!(found.level, 9);
        validator.remove("Uuid");
        assert!(validator.get(requested).is_none());
        validator.add(wire("", "", 0)).unwrap();
        assert!(validator.get("").is_some());
        validator.remove("");
        assert_eq!(validator.count(), 0);
    }
}
