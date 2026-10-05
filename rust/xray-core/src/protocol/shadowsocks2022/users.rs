//! Live multi-service accounts. The public ordered list and the last successful
//! cryptographic table are separate because Go ignores API refresh failures.
use super::{Account, CipherKind};
use anyhow::{Context, Result, ensure};
use std::{collections::HashMap, sync::RwLock};
use xray_proto::xray::{
    common::{protocol::User, serial::TypedMessage},
    proxy::shadowsocks_2022,
};

type UdpUserSnapshot = (u64, Vec<(String, Vec<u8>)>);

#[derive(Default)]
struct State {
    users: Vec<User>,
    accounts: Vec<(usize, Account)>,
    hashes: HashMap<[u8; 16], usize>,
    generation: u64,
}

pub struct MultiUserValidator {
    pub(super) root: Account,
    state: RwLock<State>,
}
impl std::fmt::Debug for MultiUserValidator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shadowsocks2022MultiUsers")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}
impl MultiUserValidator {
    pub fn new(kind: CipherKind, password: &str, users: Vec<User>) -> Result<Self> {
        ensure!(
            kind != CipherKind::ChaCha20Poly1305,
            "Shadowsocks2022 multi-user requires an AES method"
        );
        let mut state = State::default();
        for (index, mut user) in users.into_iter().enumerate() {
            if user.email.is_empty() {
                user.email = format!("unnamed-user-{index}-{}", uuid::Uuid::new_v4());
            }
            state.users.push(canonical_user(user)?);
        }
        let validator = Self {
            root: Account::new(kind, password, String::new())?,
            state: RwLock::new(state),
        };
        validator.refresh(&mut validator.state.write().unwrap_or_else(|p| p.into_inner()))?;
        Ok(validator)
    }
    fn refresh(&self, state: &mut State) -> Result<()> {
        let mut accounts = Vec::with_capacity(state.users.len());
        let mut hashes = HashMap::new();
        for (index, user) in state.users.iter().enumerate() {
            let wire = user
                .account
                .as_ref()
                .context("Account is missing")?
                .unpack::<shadowsocks_2022::Account>()?;
            let mut account =
                Account::new(self.root.kind, &wire.key, user.email.clone())?.with_level(user.level);
            // All keys in one listener share salt admission, including after
            // mutation; malformed ciphertext still cannot poison that guard.
            account.received = self.root.received.clone();
            account.generated = self.root.generated.clone();
            hashes.insert(
                crate::protocol::ss2022_udp::identity_hash(&account.key),
                accounts.len(),
            );
            accounts.push((index, account));
        }
        state.accounts = accounts;
        state.hashes = hashes;
        state.generation = state.generation.wrapping_add(1);
        Ok(())
    }
    pub fn add(&self, user: User) -> Result<()> {
        let user = canonical_user(user)?;
        let mut state = self.state.write().unwrap_or_else(|p| p.into_inner());
        ensure!(
            user.email.is_empty() || !state.users.iter().any(|old| old.email == user.email),
            "User {} already exists.",
            user.email
        );
        state.users.push(user);
        let _ = self.refresh(&mut state); // Source API intentionally ignores this error.
        Ok(())
    }
    pub fn remove(&self, email: &str) -> Result<()> {
        ensure!(!email.is_empty(), "Email must not be empty.");
        let mut state = self.state.write().unwrap_or_else(|p| p.into_inner());
        let index = state
            .users
            .iter()
            .position(|user| crate::unicode::equal_fold(&user.email, email))
            .with_context(|| format!("User {email} not found."))?;
        state.users.swap_remove(index);
        let _ = self.refresh(&mut state);
        Ok(())
    }
    pub fn users(&self, email: &str) -> Vec<User> {
        let state = self.state.read().unwrap_or_else(|p| p.into_inner());
        if email.is_empty() {
            state.users.clone()
        } else {
            vec![
                state
                    .users
                    .iter()
                    .find(|user| crate::unicode::equal_fold(&user.email, email))
                    .cloned()
                    .unwrap_or_default(),
            ]
        }
    }
    pub fn count(&self) -> usize {
        self.state
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .users
            .len()
    }
    pub(super) fn select(&self, hash: &[u8; 16]) -> Result<Account> {
        let state = self.state.read().unwrap_or_else(|p| p.into_inner());
        let selected = *state
            .hashes
            .get(hash)
            .context("invalid Shadowsocks2022 EIH user")?;
        let (index, account) = &state.accounts[selected];
        let user = state
            .users
            .get(*index)
            .context("stale Shadowsocks2022 user index")?;
        let mut account = account.clone();
        account.email = user.email.clone();
        account.level = user.level;
        Ok(account)
    }
    pub(super) fn udp_snapshot(&self) -> UdpUserSnapshot {
        let state = self.state.read().unwrap_or_else(|p| p.into_inner());
        (
            state.generation,
            state
                .accounts
                .iter()
                .map(|(index, account)| (index.to_string(), account.key.to_vec()))
                .collect(),
        )
    }
    /// Avoid cloning secret key tables for every accepted datagram. The read
    /// lock makes generation comparison and the occasional snapshot atomic.
    pub(super) fn udp_snapshot_if_changed(&self, generation: u64) -> Option<UdpUserSnapshot> {
        let state = self.state.read().unwrap_or_else(|p| p.into_inner());
        if state.generation == generation {
            return None;
        }
        Some((
            state.generation,
            state
                .accounts
                .iter()
                .map(|(index, account)| (index.to_string(), account.key.to_vec()))
                .collect(),
        ))
    }
    pub(super) fn user_at(&self, index: &str) -> Result<User> {
        let index: usize = index.parse()?;
        self.state
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .users
            .get(index)
            .cloned()
            .context("stale Shadowsocks2022 UDP user index")
    }
}
fn canonical_user(mut user: User) -> Result<User> {
    let account = user
        .account
        .as_ref()
        .context("Account is missing")?
        .unpack::<shadowsocks_2022::Account>()?;
    user.account = Some(TypedMessage::pack(&account));
    Ok(user)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    fn user(key: &str, email: &str) -> User {
        User {
            email: email.into(),
            level: 7,
            account: Some(TypedMessage::pack(&shadowsocks_2022::Account {
                key: key.into(),
            })),
        }
    }
    #[test]
    fn live_list_order_fold_and_failed_refresh_match_go() {
        let root = STANDARD.encode([1; 16]);
        let key = STANDARD.encode([2; 16]);
        let users = MultiUserValidator::new(
            CipherKind::Aes128Gcm,
            &root,
            vec![user(&key, "Name"), user(&key, "NAME")],
        )
        .unwrap();
        assert!(users.add(user(&key, "Name")).is_err());
        users.add(user("invalid!", "invalid")).unwrap();
        assert_eq!(users.count(), 3);
        assert_eq!(users.users("name")[0].email, "Name");
        let hash = crate::protocol::ss2022_udp::identity_hash(&[2; 16]);
        assert_eq!(users.select(&hash).unwrap().email(), "NAME");
        users.remove("invalid").unwrap();
        users.remove("nAmE").unwrap();
        assert_eq!(users.users("")[0].email, "NAME");
        assert_eq!(users.select(&hash).unwrap().email(), "NAME");
        users.add(user(&key, "İ")).unwrap();
        assert_eq!(users.users("i")[0], User::default());
        assert_eq!(users.users("İ")[0].email, "İ");
    }
    #[test]
    fn empty_multi_service_and_startup_anonymous_names() {
        let key = STANDARD.encode([2; 16]);
        let users = MultiUserValidator::new(CipherKind::Aes128Gcm, &key, vec![]).unwrap();
        assert_eq!(users.count(), 0);
        users.add(user(&key, "")).unwrap();
        assert_eq!(users.users("")[0].email, "");
        let users =
            MultiUserValidator::new(CipherKind::Aes128Gcm, &key, vec![user(&key, "")]).unwrap();
        let email = &users.users("")[0].email;
        assert!(email.starts_with("unnamed-user-0-"));
        assert!(uuid::Uuid::parse_str(email.strip_prefix("unnamed-user-0-").unwrap()).is_ok());
        assert!(MultiUserValidator::new(CipherKind::Aes128Gcm, &key, vec![user("", "")]).is_err());
    }
}
