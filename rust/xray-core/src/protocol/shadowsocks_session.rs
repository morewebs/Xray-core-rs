//! Destination headers and authenticated salt admission for legacy AEAD TCP.
mod drain;
mod users;
use super::{
    Reply, Request,
    shadowsocks::{AeadReader, AeadWriter, CipherKind, authenticates_prefix, password_to_key},
    shadowsocks_udp::{LegacyCipher, LegacyUdp},
};
use crate::{
    address::Destination,
    transport::{BoxStream, Joined},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{HashSet, VecDeque},
    fmt,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
pub use users::UserValidator;
use zeroize::Zeroizing;

#[derive(Default)]
struct ReplayCache {
    seen: HashSet<Vec<u8>>,
    order: VecDeque<(Instant, Vec<u8>)>,
}
#[derive(Clone)]
pub struct Account {
    pub kind: CipherKind,
    pub email: String,
    pub level: u32,
    key: Arc<Zeroizing<Vec<u8>>>,
    salts: Arc<Mutex<ReplayCache>>,
    udp: Arc<Mutex<LegacyUdp>>,
}
impl fmt::Debug for Account {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ShadowsocksAccount")
            .field("kind", &self.kind)
            .field("email", &self.email)
            .finish_non_exhaustive()
    }
}
impl Account {
    /// The derived AEAD key material and cipher kind (for the UDP codec).
    pub fn aead_material(&self) -> (CipherKind, zeroize::Zeroizing<Vec<u8>>) {
        (
            self.kind,
            zeroize::Zeroizing::new(self.key.as_slice().to_vec()),
        )
    }

    pub fn new(kind: CipherKind, password: &str, email: String) -> Result<Self> {
        ensure!(!password.is_empty(), "Shadowsocks password is required");
        Self::from_password(kind, password, email, 0)
    }
    /// Go's protobuf AsAccount accepts empty passwords and ignores IvCheck.
    pub(crate) fn from_wire(user: &crate::proto::xray::common::protocol::User) -> Result<Self> {
        let account = user
            .account
            .as_ref()
            .context("Account is missing")?
            .unpack::<crate::proto::xray::proxy::shadowsocks::Account>()?;
        let kind = match account.cipher_type {
            5 => CipherKind::Aes128Gcm,
            6 => CipherKind::Aes256Gcm,
            7 => CipherKind::ChaCha20Poly1305,
            8 => CipherKind::XChaCha20Poly1305,
            other => anyhow::bail!("unsupported Shadowsocks cipher {other}"),
        };
        Self::from_password(kind, &account.password, user.email.clone(), user.level)
    }
    fn from_password(kind: CipherKind, password: &str, email: String, level: u32) -> Result<Self> {
        let key = password_to_key(kind, password.as_bytes());
        let udp = LegacyUdp::new(LegacyCipher::from_key(kind, &key)?);
        Ok(Self {
            kind,
            email,
            level,
            key: Arc::new(key),
            salts: Arc::new(Mutex::new(ReplayCache::default())),
            udp: Arc::new(Mutex::new(udp)),
        })
    }
    pub fn with_level(mut self, level: u32) -> Self {
        self.level = level;
        self
    }
    pub fn decode_udp(&self, wire: &[u8]) -> std::io::Result<super::udp::Datagram> {
        self.udp
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .decode(wire, Instant::now())
    }
    pub fn encode_udp(&self, origin: &Destination, payload: &[u8]) -> std::io::Result<Vec<u8>> {
        self.udp.lock().unwrap_or_else(|p| p.into_inner()).encode(
            origin,
            payload,
            Instant::now(),
            &mut rand::rngs::OsRng,
        )
    }
    fn admit_salt(&self, salt: &[u8]) -> Result<()> {
        let mut cache = self
            .salts
            .lock()
            .map_err(|_| anyhow::anyhow!("Shadowsocks replay guard poisoned"))?;
        let now = Instant::now();
        while cache
            .order
            .front()
            .is_some_and(|(at, _)| now.duration_since(*at) >= Duration::from_secs(600))
        {
            let (_, expired) = cache.order.pop_front().unwrap();
            cache.seen.remove(&expired);
        }
        ensure!(!cache.seen.contains(salt), "replayed Shadowsocks salt");
        ensure!(
            cache.seen.len() < 65_536,
            "Shadowsocks replay guard capacity reached"
        );
        cache.seen.insert(salt.to_vec());
        cache.order.push_back((now, salt.to_vec()));
        Ok(())
    }
}

/// Match Go's bounded first-50-byte authentication and consult the live
/// ordered user list after those credential bytes have arrived.
pub async fn accept_users(
    mut stream: BoxStream,
    users: &UserValidator,
) -> Result<(BoxStream, Request)> {
    let mut drainer = users.failure_drainer();
    let mut prefix = vec![0; 50];
    let mut received = 0;
    while received < prefix.len() {
        match stream.read(&mut prefix[received..]).await {
            Ok(0) => {
                drainer.acknowledge(received);
                return Err(drainer
                    .reject(
                        &mut stream,
                        anyhow::anyhow!("failed to read 50 bytes: unexpected EOF"),
                    )
                    .await);
            }
            Ok(count) => received += count,
            Err(error) => {
                drainer.acknowledge(received);
                return Err(drainer
                    .reject(
                        &mut stream,
                        anyhow::Error::new(error).context("failed to read 50 bytes"),
                    )
                    .await);
            }
        }
    }
    let account = users
        .accounts()
        .into_iter()
        .find(|account| authenticates_prefix(account.kind, &account.key, &prefix));
    let Some(account) = account else {
        drainer.acknowledge(received);
        return Err(drainer
            .reject(
                &mut stream,
                anyhow::anyhow!("failed to match a Shadowsocks user"),
            )
            .await);
    };
    let (read, write) = tokio::io::split(stream);
    let reader = std::io::Cursor::new(prefix).chain(read);
    accept_with_drainer(
        Box::new(Joined {
            reader,
            writer: write,
        }),
        &account,
        drainer,
    )
    .await
}
pub async fn accept(stream: BoxStream, account: &Account) -> Result<(BoxStream, Request)> {
    let seed = drain::update_seed(0, &account.key);
    accept_with_drainer(stream, account, drain::FailureDrainer::new(seed)).await
}
async fn accept_with_drainer(
    stream: BoxStream,
    account: &Account,
    mut drainer: drain::FailureDrainer,
) -> Result<(BoxStream, Request)> {
    let (read, write) = tokio::io::split(stream);
    let mut reader = AeadReader::from_key(read, account.kind, &account.key)?;
    // Legacy Shadowsocks reserves the high bits of its address type byte.
    // Go masks them before its SOCKS address parser sees the header.
    let mut consumed = 0;
    let destination = {
        let mut counted = CountedReader {
            reader: &mut reader,
            consumed: &mut consumed,
        };
        async {
            let address_type = counted.read_u8().await? & 0x0f;
            Destination::read_socks(&mut std::io::Cursor::new([address_type]).chain(&mut counted))
                .await
        }
        .await
    };
    let destination = match destination {
        Ok(destination) => destination,
        Err(error) => {
            drainer.acknowledge(account.kind.salt_len() + consumed);
            return Err(drainer
                .reject(
                    &mut reader.into_inner(),
                    error.context("Shadowsocks destination header"),
                )
                .await);
        }
    };
    ensure!(
        destination.port != 0,
        "Shadowsocks destination port is zero"
    );
    if let Err(error) = account.admit_salt(
        reader
            .salt()
            .context("missing authenticated Shadowsocks salt")?,
    ) {
        // Preserve post-authentication admission: malformed bodies cannot
        // poison the shared salt guard. Its rejection follows the same
        // bounded lifecycle as Go's Validator.Get IV rejection branch.
        drainer.acknowledge(50);
        return Err(drainer.reject(&mut reader.into_inner(), error).await);
    }
    let writer = AeadWriter::from_key(write, account.kind, &account.key)?;
    account.admit_salt(writer.salt())?;
    let request = Request {
        level: account.level,
        destination,
        user: account.email.clone(),
        initial_payload: Vec::new(),
        attributes: Default::default(),
        reply: Reply::None,
    };
    Ok((Box::new(Joined { reader, writer }), request))
}

struct CountedReader<'a, R> {
    reader: &'a mut R,
    consumed: &'a mut usize,
}
impl<R: AsyncRead + Unpin> AsyncRead for CountedReader<'_, R> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let result = std::pin::Pin::new(&mut *this.reader).poll_read(cx, buf);
        *this.consumed += buf.filled().len() - before;
        result
    }
}
pub async fn connect(
    stream: BoxStream,
    account: &Account,
    target: &Destination,
) -> Result<BoxStream> {
    let (read, write) = tokio::io::split(stream);
    let reader = AeadReader::from_key(read, account.kind, &account.key)?;
    let mut writer = AeadWriter::from_key(write, account.kind, &account.key)?;
    account.admit_salt(writer.salt())?;
    target.write_socks(&mut writer).await?;
    writer.flush().await?;
    Ok(Box::new(Joined {
        reader: CheckedReader {
            reader,
            account: account.clone(),
            checked: false,
        },
        writer,
    }))
}
struct CheckedReader<R> {
    reader: AeadReader<R>,
    account: Account,
    checked: bool,
}
impl<R: AsyncRead + Unpin> AsyncRead for CheckedReader<R> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::{Poll, ready};
        let this = self.get_mut();
        if !this.checked && buf.remaining() != 0 {
            let mut byte = [0; 1];
            let mut first = tokio::io::ReadBuf::new(&mut byte);
            ready!(std::pin::Pin::new(&mut this.reader).poll_read(cx, &mut first))?;
            if first.filled().is_empty() {
                return Poll::Ready(Ok(()));
            }
            let salt = this
                .reader
                .salt()
                .ok_or_else(|| std::io::Error::other("missing Shadowsocks response salt"))?;
            this.account
                .admit_salt(salt)
                .map_err(std::io::Error::other)?;
            this.checked = true;
            buf.put_slice(first.filled());
            return Poll::Ready(Ok(()));
        }
        std::pin::Pin::new(&mut this.reader).poll_read(cx, buf)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn rejects_replayed_authenticated_request_before_routing() {
        let account = Account::new(CipherKind::Aes128Gcm, "password", String::new()).unwrap();
        let target = Destination::new("example.org", 443).unwrap();
        let mut encoded =
            AeadWriter::with_salt(Vec::new(), account.kind, &account.key, &[3; 16]).unwrap();
        target.write_socks(&mut encoded).await.unwrap();
        encoded.flush().await.unwrap();
        let wire = encoded.into_inner();
        for allowed in [true, false] {
            let (mut client, server) = tokio::io::duplex(1024);
            client.write_all(&wire).await.unwrap();
            client.shutdown().await.unwrap();
            assert_eq!(accept(Box::new(server), &account).await.is_ok(), allowed);
        }
    }
}
