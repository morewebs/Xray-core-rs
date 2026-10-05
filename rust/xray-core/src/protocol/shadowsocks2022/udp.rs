//! Account-backed, socket-free Shadowsocks 2022 AES UDP sessions and routing.
//!
//! Wire cryptography, address validation, replay windows, and session rotation
//! reuse [`crate::protocol::shadowsocks_udp`]. This module adds authenticated
//! return-address associations: a packet may rebind a session only after all
//! authentication, timestamp, address, and replay checks succeed. One `Server`
//! belongs to one listener/account; callers serialize access and supply clocks,
//! randomness, socket I/O, and remote-destination forwarding.
//!
//! Client identity chains use the existing multi-user AES codec. MultiServer
//! binds that codec to the live validator and authenticated return endpoints.

use super::{Account, CipherKind};
use crate::{
    address::Destination,
    protocol::shadowsocks_udp::{Client2022, Method2022, Server2022},
};
use rand::{CryptoRng, Rng, RngCore};
use std::{
    collections::HashMap,
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

pub use crate::protocol::shadowsocks_udp::{
    Cipher2022 as Cipher, DEFAULT_SESSION_TIMEOUT, Datagram, Direction, MAX_CLOCK_SKEW,
    MAX_PACKET_SIZE, Packet2022 as Packet,
};

pub const DEFAULT_SESSION_CAPACITY: usize = 4096;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Build the existing stateless UDP wire codec from a normalized TCP account.
/// Callers using this primitive directly must manage session IDs, counters, and
/// replay protection themselves; `Client` and `Server` manage those invariants.
pub fn cipher(account: &Account) -> io::Result<Cipher> {
    let method = match account.kind {
        CipherKind::Aes128Gcm => Method2022::Aes128Gcm,
        CipherKind::Aes256Gcm => Method2022::Aes256Gcm,
        // The single-key XChaCha layout (Go's chacha20poly1305.NewX on the
        // PSK; no encrypted header, no session subkeys).
        CipherKind::ChaCha20Poly1305 => Method2022::ChaCha20Poly1305,
    };
    Cipher::new(method, account.key.as_slice())
}

/// Encrypted UDP bytes and the socket endpoint to which the caller sends them.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RoutedDatagram {
    pub peer: SocketAddr,
    pub wire: Vec<u8>,
}

/// One local UDP client session bound to a configured server endpoint.
/// Packets from another endpoint are rejected before they can mutate replay or
/// remote-session state. Create a fresh client to change server endpoints.
pub struct Client {
    inner: ClientCodec,
    server: SocketAddr,
}
enum ClientCodec {
    Single(Box<Client2022>),
    Multi(Box<crate::protocol::ss2022_udp::UdpClient>),
}

impl Client {
    pub fn new<R: RngCore + CryptoRng + ?Sized>(
        account: &Account,
        server: SocketAddr,
        rng: &mut R,
    ) -> io::Result<Self> {
        Ok(Self {
            inner: if account.identity_keys.is_empty() {
                ClientCodec::Single(Box::new(Client2022::new(cipher(account)?, rng)))
            } else {
                use base64::{Engine, engine::general_purpose::STANDARD};
                let password = account
                    .identity_keys
                    .iter()
                    .map(|key| STANDARD.encode(key))
                    .chain(std::iter::once(STANDARD.encode(account.key.as_slice())))
                    .collect::<Vec<_>>()
                    .join(":");
                ClientCodec::Multi(Box::new(crate::protocol::ss2022_udp::UdpClient::new(
                    account.kind.name().parse()?,
                    &password,
                    rng,
                )?))
            },
            server,
        })
    }

    pub fn session_id(&self) -> u64 {
        match &self.inner {
            ClientCodec::Single(inner) => inner.session_id(),
            ClientCodec::Multi(inner) => inner.session_id(),
        }
    }

    pub fn server(&self) -> SocketAddr {
        self.server
    }

    pub fn encode_request<R: Rng + CryptoRng + ?Sized>(
        &mut self,
        destination: &Destination,
        payload: &[u8],
        unix_now: u64,
        rng: &mut R,
    ) -> io::Result<RoutedDatagram> {
        Ok(RoutedDatagram {
            peer: self.server,
            wire: match &mut self.inner {
                ClientCodec::Single(inner) => inner.encode(destination, payload, unix_now, rng)?,
                ClientCodec::Multi(inner) => inner.encode(destination, payload, unix_now, rng)?,
            },
        })
    }

    pub fn accept_from(
        &mut self,
        peer: SocketAddr,
        wire: &[u8],
        unix_now: u64,
    ) -> io::Result<Datagram> {
        if peer != self.server {
            return Err(invalid(
                "Shadowsocks2022 UDP reply is from another server endpoint",
            ));
        }
        match &mut self.inner {
            ClientCodec::Single(inner) => Ok(inner.decode(wire, unix_now)?.datagram),
            ClientCodec::Multi(inner) => inner.decode_reply(wire, unix_now),
        }
    }
}

#[derive(Debug)]
struct SessionIdentity {
    client_session_id: u64,
}

/// An opaque capability to reply to one admitted session in one `Server`.
/// Clones remain valid across authenticated NAT rebinding. Expiration invalidates
/// all outstanding clones, even if the same numeric session ID is admitted again.
#[derive(Clone, Debug)]
pub struct SessionToken {
    identity: Arc<SessionIdentity>,
}

impl SessionToken {
    /// Numeric IDs can be reused after expiry; outstanding capabilities retain
    /// their original identity so reply owners can reject that older generation.
    pub(crate) fn same_session(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.identity, &other.identity)
    }

    pub fn session_id(&self) -> u64 {
        self.identity.client_session_id
    }
}

/// Fully authenticated plaintext and the session needed to route replies.
/// `peer` records this packet's source; later replies resolve the session's most
/// recently authenticated source instead of retaining this possibly old address.
#[derive(Clone, Debug)]
pub struct AcceptedDatagram {
    pub session: SessionToken,
    pub peer: SocketAddr,
    pub datagram: Datagram,
    pub user: String,
    pub level: u32,
}

struct Association {
    identity: Arc<SessionIdentity>,
    peer: SocketAddr,
    last_seen: Instant,
}

/// A bounded account/listener-scoped table of authenticated UDP return routes.
/// Successful requests and replies refresh inactivity expiry, matching the
/// underlying `Server2022`. Invalid packets never rebind or refresh a route.
pub struct Server {
    user: String,
    level: u32,
    inner: Server2022,
    associations: HashMap<u64, Association>,
    timeout: Duration,
}

impl Server {
    pub fn new(account: &Account) -> io::Result<Self> {
        Self::with_limits(account, DEFAULT_SESSION_TIMEOUT, DEFAULT_SESSION_CAPACITY)
    }

    /// Timeout must be at least 61 seconds to retain replay history throughout
    /// the inclusive +/-30-second timestamp window. Capacity must be positive.
    pub fn with_limits(account: &Account, timeout: Duration, capacity: usize) -> io::Result<Self> {
        Ok(Self {
            user: account.email().into(),
            level: account.level(),
            inner: Server2022::with_limits(cipher(account)?, timeout, capacity)?,
            associations: HashMap::new(),
            timeout,
        })
    }

    /// Includes inactive sessions until `expire`, `accept_from`, or `encode_reply`.
    pub fn session_count(&self) -> usize {
        self.associations.len()
    }

    pub fn expire(&mut self, now: Instant) {
        self.inner.expire(now);
        self.associations.retain(|_, association| {
            now.checked_duration_since(association.last_seen)
                .is_none_or(|age| age < self.timeout)
        });
    }

    pub fn accept_from<R: RngCore + CryptoRng + ?Sized>(
        &mut self,
        peer: SocketAddr,
        wire: &[u8],
        unix_now: u64,
        now: Instant,
        rng: &mut R,
    ) -> io::Result<AcceptedDatagram> {
        self.expire(now);
        let packet = self.inner.accept(wire, unix_now, now, rng)?;
        // Commit the source endpoint only after the existing codec has accepted
        // every authenticated field and admitted this packet's replay counter.
        let association = self
            .associations
            .entry(packet.session_id)
            .or_insert_with(|| Association {
                identity: Arc::new(SessionIdentity {
                    client_session_id: packet.session_id,
                }),
                peer,
                last_seen: now,
            });
        association.peer = peer;
        association.last_seen = now;
        Ok(AcceptedDatagram {
            session: SessionToken {
                identity: Arc::clone(&association.identity),
            },
            peer,
            datagram: packet.datagram,
            user: self.user.clone(),
            level: self.level,
        })
    }

    /// Encode a reply whose address is the actual remote response origin.
    /// A token may cover multiple destinations in its session. Routing follows
    /// the latest authenticated peer; expired or other-server tokens fail closed.
    pub fn encode_reply<R: Rng + CryptoRng + ?Sized>(
        &mut self,
        session: &SessionToken,
        origin: &Destination,
        payload: &[u8],
        unix_now: u64,
        now: Instant,
        rng: &mut R,
    ) -> io::Result<RoutedDatagram> {
        self.expire(now);
        let association = self
            .associations
            .get_mut(&session.session_id())
            .filter(|association| Arc::ptr_eq(&association.identity, &session.identity))
            .ok_or_else(|| {
                invalid("unknown, expired, or foreign Shadowsocks2022 UDP reply token")
            })?;
        let wire =
            self.inner
                .encode_reply(session.session_id(), origin, payload, unix_now, now, rng)?;
        association.last_seen = now;
        Ok(RoutedDatagram {
            peer: association.peer,
            wire,
        })
    }
}

struct MultiAssociation {
    identity: Arc<SessionIdentity>,
    token: crate::protocol::ss2022_udp::SessionToken,
    peer: SocketAddr,
    user: xray_proto::xray::common::protocol::User,
    last_seen: Instant,
}
/// Multi-user packet crypto and API validator share one successful generation;
/// per-session reply keys and user metadata survive later user mutations.
pub struct MultiServer {
    users: Arc<super::MultiUserValidator>,
    inner: crate::protocol::ss2022_udp::UdpServer,
    generation: u64,
    associations: HashMap<u64, MultiAssociation>,
}
impl MultiServer {
    pub fn new(users: Arc<super::MultiUserValidator>) -> io::Result<Self> {
        let (generation, entries) = users.udp_snapshot();
        let mut codec = crate::protocol::ss2022_udp::MultiUdpCodec::new(
            users.root.kind.name().parse()?,
            &users.root.key,
        )?;
        codec.update_users(&entries)?;
        Ok(Self {
            users,
            inner: crate::protocol::ss2022_udp::UdpServer::new(codec),
            generation,
            associations: HashMap::new(),
        })
    }
    pub fn expire(&mut self, now: Instant) {
        self.inner.expire(now);
        self.associations.retain(|_, entry| {
            now.saturating_duration_since(entry.last_seen)
                < crate::protocol::ss2022_udp::DEFAULT_UDP_TIMEOUT
        });
    }
    pub fn accept_from<R: RngCore + CryptoRng + ?Sized>(
        &mut self,
        peer: SocketAddr,
        wire: &[u8],
        unix_now: u64,
        now: Instant,
        rng: &mut R,
    ) -> io::Result<AcceptedDatagram> {
        self.expire(now);
        if let Some((generation, entries)) = self.users.udp_snapshot_if_changed(self.generation) {
            self.inner.update_users(&entries)?;
            self.generation = generation;
        }
        let packet = self.inner.accept(wire, unix_now, now, rng)?;
        if !self.associations.contains_key(&packet.session_id) {
            let user = self.users.user_at(&packet.user).map_err(io::Error::other)?;
            self.associations.insert(
                packet.session_id,
                MultiAssociation {
                    identity: Arc::new(SessionIdentity {
                        client_session_id: packet.session_id,
                    }),
                    token: packet.session.clone(),
                    peer,
                    user,
                    last_seen: now,
                },
            );
        }
        let entry = self
            .associations
            .get_mut(&packet.session_id)
            .expect("inserted association");
        entry.peer = peer;
        entry.last_seen = now;
        Ok(AcceptedDatagram {
            session: SessionToken {
                identity: entry.identity.clone(),
            },
            peer,
            datagram: Datagram {
                destination: packet.destination,
                payload: packet.payload,
            },
            user: entry.user.email.clone(),
            level: entry.user.level,
        })
    }
    pub fn encode_reply<R: Rng + CryptoRng + ?Sized>(
        &mut self,
        session: &SessionToken,
        origin: &Destination,
        payload: &[u8],
        unix_now: u64,
        now: Instant,
        rng: &mut R,
    ) -> io::Result<RoutedDatagram> {
        self.expire(now);
        let entry = self
            .associations
            .get_mut(&session.session_id())
            .filter(|entry| Arc::ptr_eq(&entry.identity, &session.identity))
            .ok_or_else(|| {
                invalid("unknown, expired, or foreign Shadowsocks2022 multi reply token")
            })?;
        let wire = self
            .inner
            .encode_reply(&entry.token, origin, payload, unix_now, now, rng)?;
        entry.last_seen = now;
        Ok(RoutedDatagram {
            peer: entry.peer,
            wire,
        })
    }
}

#[cfg(test)]
mod tests;

struct RelayAssociation {
    identity: Arc<SessionIdentity>,
    peer: SocketAddr,
    user: String,
    level: u32,
    last_seen: Instant,
}
/// Relay packets retain their opaque end-to-end encryption. Only the EIH next
/// hop is selected here; no packet replay/window/body authentication is added.
pub struct RelayServer {
    relay: Arc<super::relay::RelayService>,
    associations: HashMap<u64, RelayAssociation>,
}
impl RelayServer {
    pub fn new(relay: Arc<super::relay::RelayService>) -> Self {
        Self {
            relay,
            associations: HashMap::new(),
        }
    }
    pub fn expire(&mut self, now: Instant) {
        self.associations.retain(|_, entry| {
            now.saturating_duration_since(entry.last_seen)
                < crate::protocol::ss2022_udp::DEFAULT_UDP_TIMEOUT
        });
    }
    pub fn accept_from<R: RngCore + CryptoRng + ?Sized>(
        &mut self,
        peer: SocketAddr,
        wire: &[u8],
        _unix_now: u64,
        now: Instant,
        _rng: &mut R,
    ) -> io::Result<AcceptedDatagram> {
        self.expire(now);
        let packet = self.relay.packet(wire).map_err(io::Error::other)?;
        if !self.associations.contains_key(&packet.session_id) {
            if self.associations.len() >= DEFAULT_SESSION_CAPACITY {
                return Err(invalid("Shadowsocks2022 relay session capacity exhausted"));
            }
            self.associations.insert(
                packet.session_id,
                RelayAssociation {
                    identity: Arc::new(SessionIdentity {
                        client_session_id: packet.session_id,
                    }),
                    peer,
                    user: packet.user,
                    level: packet.level,
                    last_seen: now,
                },
            );
        }
        let entry = self
            .associations
            .get_mut(&packet.session_id)
            .expect("inserted relay association");
        entry.peer = peer;
        entry.last_seen = now;
        Ok(AcceptedDatagram {
            session: SessionToken {
                identity: entry.identity.clone(),
            },
            peer,
            datagram: Datagram {
                destination: packet.destination,
                payload: packet.payload,
            },
            user: entry.user.clone(),
            level: entry.level,
        })
    }
    pub fn encode_reply<R: Rng + CryptoRng + ?Sized>(
        &mut self,
        session: &SessionToken,
        _origin: &Destination,
        payload: &[u8],
        _unix_now: u64,
        now: Instant,
        _rng: &mut R,
    ) -> io::Result<RoutedDatagram> {
        self.expire(now);
        let entry = self
            .associations
            .get_mut(&session.session_id())
            .filter(|entry| Arc::ptr_eq(&entry.identity, &session.identity))
            .ok_or_else(|| {
                invalid("unknown, expired, or foreign Shadowsocks2022 relay reply token")
            })?;
        entry.last_seen = now;
        Ok(RoutedDatagram {
            peer: entry.peer,
            wire: payload.to_vec(),
        })
    }
}
