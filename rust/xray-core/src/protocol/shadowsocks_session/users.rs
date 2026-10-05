//! The ordered, mutable Go legacy Shadowsocks Validator user list.
use super::Account;
#[cfg(test)]
use crate::protocol::shadowsocks::CipherKind;
use anyhow::{Context, Result, bail};
use std::sync::RwLock;
use xray_proto::xray::{
    common::{protocol::User, serial::TypedMessage},
    proxy::shadowsocks,
};

struct Entry {
    wire: User,
    account: Account,
}

#[derive(Default)]
struct ValidatorState {
    users: Vec<Entry>,
    behavior_seed: u64,
    behavior_fused: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    fn user(password: &str, email: &str, kind: i32) -> User {
        User {
            email: email.into(),
            level: 9,
            account: Some(TypedMessage::pack(&shadowsocks::Account {
                password: password.into(),
                cipher_type: kind,
                iv_check: true,
            })),
        }
    }
    #[test]
    fn ordered_duplicates_anonymous_empty_password_and_removal_match_go() {
        let validator = UserValidator::new(vec![
            user("first", "Name", 5),
            user("second", "NAME", 6),
            user("", "", 8),
        ])
        .unwrap();
        assert_eq!(validator.count(), 3);
        assert_eq!(
            validator.users("name")[0]
                .account
                .as_ref()
                .unwrap()
                .unpack::<shadowsocks::Account>()
                .unwrap()
                .password,
            "first"
        );
        assert!(
            !validator.users("name")[0]
                .account
                .as_ref()
                .unwrap()
                .unpack::<shadowsocks::Account>()
                .unwrap()
                .iv_check
        );
        assert_eq!(validator.users("").len(), 3);
        assert!(validator.remove("").is_err());
        validator.remove("nAmE").unwrap();
        assert_eq!(validator.count(), 2);
        assert_eq!(
            validator.users("name")[0]
                .account
                .as_ref()
                .unwrap()
                .unpack::<shadowsocks::Account>()
                .unwrap()
                .password,
            "second"
        );
        assert_eq!(validator.users("absent"), vec![User::default()]);
        assert!(validator.remove("absent").is_err());
        assert_eq!(validator.accounts()[0].level, 9);
        assert_eq!(validator.accounts()[0].kind, CipherKind::XChaCha20Poly1305);
    }
    #[tokio::test]
    async fn pending_credential_uses_live_users_and_retains_accepted_account() {
        use crate::{
            address::Destination,
            protocol::shadowsocks::{AeadWriter, password_to_key},
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let users = std::sync::Arc::new(UserValidator::default());
        let kind = CipherKind::XChaCha20Poly1305;
        let key = password_to_key(kind, b"new-key");
        let mut encoded = AeadWriter::with_salt(Vec::new(), kind, &key, &[7; 32]).unwrap();
        Destination::new("127.0.0.1", 80)
            .unwrap()
            .write_socks(&mut encoded)
            .await
            .unwrap();
        encoded
            .write_all(b"pending credential payload")
            .await
            .unwrap();
        encoded.flush().await.unwrap();
        let wire = encoded.into_inner();
        let (mut client, server) = tokio::io::duplex(1024);
        client.write_all(&wire[..49]).await.unwrap();
        let live = users.clone();
        let accepted =
            tokio::spawn(async move { super::super::accept_users(Box::new(server), &live).await });
        users.add(user("new-key", "Live", 8)).unwrap();
        client.write_all(&wire[49..]).await.unwrap();
        let (mut stream, request) = accepted.await.unwrap().unwrap();
        assert_eq!(request.user, "Live");
        assert_eq!(request.level, 9);
        users.remove("live").unwrap();
        let mut payload = [0; 26];
        stream.read_exact(&mut payload).await.unwrap();
        assert_eq!(&payload, b"pending credential payload");
        users.add(user("new-key", "New", 8)).unwrap();
        let (mut client, server) = tokio::io::duplex(1024);
        client.write_all(&wire[..49]).await.unwrap();
        let live = users.clone();
        let denied =
            tokio::spawn(async move { super::super::accept_users(Box::new(server), &live).await });
        users.remove("new").unwrap();
        client.write_all(&wire[49..]).await.unwrap();
        client.shutdown().await.unwrap();
        assert!(denied.await.unwrap().is_err());
    }
    #[test]
    fn adding_users_does_not_reset_existing_credential_replay_state() {
        let validator = UserValidator::new(vec![user("password", "first", 5)]).unwrap();
        validator.accounts()[0].admit_salt(&[5; 16]).unwrap();
        validator.add(user("other-password", "other", 8)).unwrap();
        validator.add(user("password", "duplicate", 5)).unwrap();
        let accounts = validator.accounts();
        assert!(accounts[0].admit_salt(&[5; 16]).is_err());
        assert!(accounts[2].admit_salt(&[5; 16]).is_err());
        accounts[1].admit_salt(&[5; 32]).unwrap();
    }
    #[test]
    fn behavior_seed_stops_changing_after_first_handshake_or_removal() {
        let validator = UserValidator::new(vec![user("password", "first", 5)]).unwrap();
        assert_eq!(
            validator.0.read().unwrap().behavior_seed,
            0x5410b6f29635f0a0
        );
        validator.add(user("password", "second", 6)).unwrap();
        assert_eq!(
            validator.0.read().unwrap().behavior_seed,
            0x524bce17e615e9b4
        );
        let _ = validator.failure_drainer();
        validator.add(user("third-password", "third", 8)).unwrap();
        validator.remove("first").unwrap();
        assert_eq!(
            validator.0.read().unwrap().behavior_seed,
            0x524bce17e615e9b4
        );
    }
    #[tokio::test]
    async fn replayed_authentication_is_drained_without_resetting_shared_guard() {
        use crate::{
            address::Destination,
            protocol::shadowsocks::{AeadWriter, password_to_key},
        };
        use tokio::io::AsyncWriteExt;
        let validator =
            std::sync::Arc::new(UserValidator::new(vec![user("password", "user", 5)]).unwrap());
        let key = password_to_key(CipherKind::Aes128Gcm, b"password");
        let mut writer =
            AeadWriter::with_salt(Vec::new(), CipherKind::Aes128Gcm, &key, &[11; 16]).unwrap();
        Destination::new("127.0.0.1", 80)
            .unwrap()
            .write_socks(&mut writer)
            .await
            .unwrap();
        writer.flush().await.unwrap();
        let wire = writer.into_inner();
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(&wire).await.unwrap();
        assert!(
            super::super::accept_users(Box::new(server), &validator)
                .await
                .is_ok()
        );
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(&wire).await.unwrap();
        let users = validator.clone();
        let mut task =
            tokio::spawn(async move { super::super::accept_users(Box::new(server), &users).await });
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut task)
                .await
                .is_err()
        );
        client.write_all(&[0; 1600]).await.unwrap();
        let error = tokio::time::timeout(std::time::Duration::from_secs(1), task)
            .await
            .unwrap()
            .unwrap()
            .err()
            .unwrap();
        assert!(format!("{error:#}").contains("replayed Shadowsocks salt"));
        assert!(validator.accounts()[0].admit_salt(&[11; 16]).is_err());
    }
}
#[derive(Default)]
pub struct UserValidator(RwLock<ValidatorState>);
impl std::fmt::Debug for UserValidator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ShadowsocksUserValidator")
            .field("users", &self.count())
            .finish_non_exhaustive()
    }
}
impl UserValidator {
    pub fn new(users: Vec<User>) -> Result<Self> {
        let validator = Self::default();
        for user in users {
            validator.add(user)?;
        }
        Ok(validator)
    }
    pub fn add(&self, mut wire: User) -> Result<()> {
        let account = wire
            .account
            .as_ref()
            .context("Account is missing")?
            .unpack::<shadowsocks::Account>()?;
        // Go's wire account constructor accepts empty passwords; JSON builders
        // enforce nonempty passwords before reaching this shared validator.
        let mut native = Account::from_wire(&wire)?;
        let kind = native.kind;
        let mut state = self.0.write().unwrap_or_else(|p| p.into_inner());
        if let Some(existing) = state.users.iter().find(|entry| {
            entry.account.kind == kind && entry.account.key.as_slice() == native.key.as_slice()
        }) {
            native.salts = existing.account.salts.clone();
            native.udp = existing.account.udp.clone();
        }
        wire.account = Some(TypedMessage::pack(&shadowsocks::Account {
            cipher_type: account.cipher_type,
            password: account.password,
            iv_check: false,
        }));
        if !state.behavior_fused {
            state.behavior_seed = super::drain::update_seed(state.behavior_seed, &native.key);
        }
        state.users.push(Entry {
            wire,
            account: native,
        });
        Ok(())
    }
    pub fn remove(&self, email: &str) -> Result<()> {
        if email.is_empty() {
            bail!("Email must not be empty.");
        }
        let email = crate::unicode::lower(email);
        let mut state = self.0.write().unwrap_or_else(|p| p.into_inner());
        let index = state
            .users
            .iter()
            .position(|entry| crate::unicode::equal_fold(&entry.wire.email, &email))
            .with_context(|| format!("User {} not found.", crate::unicode::lower(&email)))?;
        state.users.swap_remove(index);
        Ok(())
    }
    pub fn users(&self, email: &str) -> Vec<User> {
        let email = crate::unicode::lower(email);
        let state = self.0.read().unwrap_or_else(|p| p.into_inner());
        if email.is_empty() {
            state.users.iter().map(|entry| entry.wire.clone()).collect()
        } else {
            vec![
                state
                    .users
                    .iter()
                    .find(|entry| crate::unicode::equal_fold(&entry.wire.email, &email))
                    .map(|entry| entry.wire.clone())
                    .unwrap_or_default(),
            ]
        }
    }
    pub fn count(&self) -> usize {
        self.0.read().unwrap_or_else(|p| p.into_inner()).users.len()
    }
    pub fn accounts(&self) -> Vec<Account> {
        self.0
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .users
            .iter()
            .map(|entry| entry.account.clone())
            .collect()
    }
    pub(super) fn failure_drainer(&self) -> super::drain::FailureDrainer {
        let seed = {
            let mut state = self.0.write().unwrap_or_else(|p| p.into_inner());
            state.behavior_fused = true;
            if state.behavior_seed == 0 {
                state.behavior_seed = super::drain::random_seed();
            }
            state.behavior_seed
        };
        super::drain::FailureDrainer::new(seed)
    }
}
