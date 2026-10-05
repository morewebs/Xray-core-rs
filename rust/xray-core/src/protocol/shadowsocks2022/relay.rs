//! Transparent AES EIH relay, pinned to sing-shadowsocks v0.2.7/relay.go.
//! The relay selects a configured next hop and removes one identity header;
//! body authentication, timestamps, and replay admission belong downstream.
use super::{Account, CipherKind, codec};
use crate::{
    address::{Address, Destination},
    protocol::{Reply, Request},
    transport::BoxStream,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use tokio::io::AsyncReadExt;
use xray_proto::xray::{common::net::ip_or_domain, proxy::shadowsocks_2022};

struct Entry {
    account: Account,
    destination: Destination,
}
pub struct RelayService {
    root: Account,
    entries: Vec<Entry>,
    hashes: HashMap<[u8; 16], usize>,
}
impl std::fmt::Debug for RelayService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Shadowsocks2022Relay")
            .field("root", &self.root)
            .field("destinations", &self.entries.len())
            .finish_non_exhaustive()
    }
}
impl RelayService {
    pub fn new(
        kind: CipherKind,
        password: &str,
        destinations: &[shadowsocks_2022::RelayDestination],
    ) -> Result<Self> {
        ensure!(
            kind != CipherKind::ChaCha20Poly1305,
            "Shadowsocks2022 relay requires an AES method"
        );
        let root = Account::new(kind, password, String::new())?;
        let mut entries = Vec::with_capacity(destinations.len());
        let mut hashes = HashMap::new();
        for (index, wire) in destinations.iter().enumerate() {
            let email = if wire.email.is_empty() {
                format!("unnamed-destination-{index}-{}", uuid::Uuid::new_v4())
            } else {
                wire.email.clone()
            };
            let account = Account::new(kind, &wire.key, email)?.with_level(wire.level as u32);
            let address = match wire
                .address
                .as_ref()
                .and_then(|value| value.address.as_ref())
                .context("missing Shadowsocks2022 relay address")?
            {
                ip_or_domain::Address::Domain(value) => Address::Domain(value.clone()),
                ip_or_domain::Address::Ip(value) => match value.as_slice() {
                    [a, b, c, d] => Address::Ip(IpAddr::V4(Ipv4Addr::new(*a, *b, *c, *d))),
                    value if value.len() == 16 => Address::Ip(IpAddr::V6(Ipv6Addr::from(
                        <[u8; 16]>::try_from(value).unwrap(),
                    ))),
                    _ => anyhow::bail!("invalid Shadowsocks2022 relay IP"),
                },
            };
            // Go net.Port truncates direct protobuf uint32; preserve the wire
            // spelling separately while normal routing validates the endpoint.
            let destination = Destination {
                address,
                port: wire.port as u16,
            };
            hashes.insert(
                crate::protocol::ss2022_udp::identity_hash(&account.key),
                entries.len(),
            );
            entries.push(Entry {
                account,
                destination,
            });
        }
        Ok(Self {
            root,
            entries,
            hashes,
        })
    }
    fn entry(&self, hash: &[u8; 16]) -> Result<&Entry> {
        self.hashes
            .get(hash)
            .and_then(|index| self.entries.get(*index))
            .context("invalid Shadowsocks2022 relay identity")
    }
    pub async fn accept(&self, mut stream: BoxStream) -> Result<(BoxStream, Request)> {
        // Source sing buf.New uses one 32 KiB buffer. Preserve every
        // byte from that read, including opaque fixed/variable/body records.
        let mut prefix = vec![0; 32 * 1024];
        let count = stream
            .read(&mut prefix)
            .await
            .context("read Shadowsocks2022 relay prefix")?;
        let salt_length = self.root.kind.key_len();
        ensure!(
            count >= salt_length + 16,
            "short Shadowsocks2022 relay identity header"
        );
        prefix.truncate(count);
        let mut hash: [u8; 16] = prefix[salt_length..salt_length + 16].try_into().unwrap();
        codec::identity_crypt(&self.root.key, &prefix[..salt_length], &mut hash, false)?;
        let entry = self.entry(&hash)?;
        prefix.drain(salt_length..salt_length + 16);
        Ok((
            stream,
            Request {
                destination: entry.destination.clone(),
                user: entry.account.email.clone(),
                level: entry.account.level,
                initial_payload: prefix,
                attributes: Default::default(),
                reply: Reply::None,
            },
        ))
    }
    pub fn packet(&self, wire: &[u8]) -> Result<RelayPacket> {
        ensure!(
            wire.len() >= 32,
            "short Shadowsocks2022 relay packet identity"
        );
        let mut header: [u8; 16] = wire[..16].try_into().unwrap();
        let mut identity: [u8; 16] = wire[16..32].try_into().unwrap();
        crate::protocol::ss2022_udp::ecb_crypt(&self.root.key, &mut header, false)?;
        crate::protocol::ss2022_udp::ecb_crypt(&self.root.key, &mut identity, false)?;
        for (byte, mask) in identity.iter_mut().zip(header.iter()) {
            *byte ^= mask;
        }
        let entry = self.entry(&identity)?;
        let session_id = u64::from_be_bytes(header[..8].try_into().unwrap());
        crate::protocol::ss2022_udp::ecb_crypt(&entry.account.key, &mut header, true)?;
        let mut payload = header.to_vec();
        payload.extend_from_slice(&wire[32..]);
        Ok(RelayPacket {
            session_id,
            destination: entry.destination.clone(),
            user: entry.account.email.clone(),
            level: entry.account.level,
            payload,
        })
    }
}
pub struct RelayPacket {
    pub session_id: u64,
    pub destination: Destination,
    pub user: String,
    pub level: u32,
    pub payload: Vec<u8>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::sync::Arc;
    use tokio::io::AsyncWriteExt;
    fn relay() -> Arc<RelayService> {
        Arc::new(
            RelayService::new(
                CipherKind::Aes128Gcm,
                &STANDARD.encode([1; 16]),
                &[shadowsocks_2022::RelayDestination {
                    key: STANDARD.encode([2; 16]),
                    email: "Hop".into(),
                    level: -1,
                    address: Some(xray_proto::xray::common::net::IpOrDomain {
                        address: Some(ip_or_domain::Address::Domain("127.0.0.1".into())),
                    }),
                    port: 65537,
                }],
            )
            .unwrap(),
        )
    }
    #[tokio::test]
    async fn tcp_removes_exactly_one_identity_and_replays_first_read_opaque_bytes() {
        let relay = relay();
        let salt = [7; 16];
        let mut identity = crate::protocol::ss2022_udp::identity_hash(&[2; 16]);
        codec::identity_crypt(&[1; 16], &salt, &mut identity, true).unwrap();
        let mut wire = salt.to_vec();
        wire.extend_from_slice(&identity);
        wire.extend_from_slice(b"next identity and opaque encrypted bytes");
        let (mut client, server) = tokio::io::duplex(4096);
        client.write_all(&wire).await.unwrap();
        let (_, request) = relay.accept(Box::new(server)).await.unwrap();
        let mut expected = salt.to_vec();
        expected.extend_from_slice(b"next identity and opaque encrypted bytes");
        assert_eq!(request.initial_payload, expected);
        assert_eq!(request.destination.port, 1);
        assert_eq!(request.level, u32::MAX);
        assert_eq!(request.user, "Hop");
    }
    #[test]
    fn udp_strip_identity_rekey_header_and_preserve_replays_for_downstream() {
        use crate::protocol::ss2022_udp::{self, Method};
        let relay = relay();
        let target = Destination::new("127.0.0.1", 53).unwrap();
        let chain = [&[1u8; 16][..], &[2u8; 16][..], &[3u8; 16][..]];
        let packet = ss2022_udp::seal_request(
            Method::Aes128Gcm,
            &chain,
            99,
            7,
            1700000000,
            &[],
            &target,
            b"opaque",
        )
        .unwrap();
        let forwarded = relay.packet(&packet).unwrap();
        let expected = ss2022_udp::seal_request(
            Method::Aes128Gcm,
            &chain[1..],
            99,
            7,
            1700000000,
            &[],
            &target,
            b"opaque",
        )
        .unwrap();
        assert_eq!(forwarded.payload, expected);
        assert_eq!(forwarded.session_id, 99);
        assert_eq!(relay.packet(&packet).unwrap().payload, expected);
        assert!(relay.packet(&packet[..31]).is_err());
    }
    #[test]
    fn udp_reply_capabilities_bind_latest_identity_peer_and_expire() {
        use crate::protocol::{
            shadowsocks2022::udp::RelayServer,
            ss2022_udp::{self, Method},
        };
        let relay = relay();
        let mut server = RelayServer::new(relay.clone());
        let target = Destination::new("127.0.0.1", 53).unwrap();
        let chain = [&[1u8; 16][..], &[2u8; 16][..], &[3u8; 16][..]];
        let packet = ss2022_udp::seal_request(
            Method::Aes128Gcm,
            &chain,
            99,
            7,
            1700000000,
            &[],
            &target,
            b"opaque",
        )
        .unwrap();
        let now = std::time::Instant::now();
        let one = "127.0.0.1:1111".parse().unwrap();
        let two = "127.0.0.1:2222".parse().unwrap();
        let mut rng = rand::rngs::OsRng;
        let accepted = server
            .accept_from(one, &packet, 1700000000, now, &mut rng)
            .unwrap();
        assert_eq!(accepted.user, "Hop");
        assert_eq!(accepted.level, u32::MAX);
        let rebound = server
            .accept_from(two, &packet, 1700000000, now, &mut rng)
            .unwrap();
        assert_eq!(rebound.session.session_id(), accepted.session.session_id());
        let reply = server
            .encode_reply(
                &accepted.session,
                &target,
                b"opaque encrypted response",
                1700000000,
                now,
                &mut rng,
            )
            .unwrap();
        assert_eq!(reply.peer, two);
        assert_eq!(reply.wire, b"opaque encrypted response");
        let mut foreign = RelayServer::new(relay);
        foreign
            .accept_from(one, &packet, 1700000000, now, &mut rng)
            .unwrap();
        assert!(
            foreign
                .encode_reply(&accepted.session, &target, b"x", 1700000000, now, &mut rng)
                .is_err()
        );
        assert!(
            server
                .encode_reply(
                    &accepted.session,
                    &target,
                    b"x",
                    1700000000,
                    now + ss2022_udp::DEFAULT_UDP_TIMEOUT,
                    &mut rng
                )
                .is_err()
        );
    }
}
