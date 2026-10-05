//! Go's bounded legacy Shadowsocks rejection drainer, under caller deadlines.
#[path = "drain_rng.rs"]
mod rng;
use hmac::{Hmac, Mac};
use rand::{Rng, RngCore};
use sha2::Sha256;
use tokio::io::{AsyncRead, AsyncReadExt};

pub(super) fn update_seed(seed: u64, key: &[u8]) -> u64 {
    let mut hmac = Hmac::<Sha256>::new_from_slice(b"SSBSKDF").expect("HMAC accepts any key");
    hmac.update(key);
    let mut crc = !seed;
    for byte in hmac.finalize().into_bytes() {
        crc ^= u64::from(byte);
        for _ in 0..8 {
            crc = if crc & 1 == 1 {
                (crc >> 1) ^ 0xc96c5795d7870f42
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

pub(super) fn random_seed() -> u64 {
    rand::rngs::OsRng.next_u64()
}

pub(super) struct FailureDrainer {
    remaining: usize,
}
impl FailureDrainer {
    pub(super) fn new(seed: u64) -> Self {
        let (base, range) = rng::first_rolls(seed);
        let extra = if range == 1 {
            0
        } else {
            rand::rngs::OsRng.gen_range(0..range)
        };
        Self {
            remaining: 54 + base + extra,
        }
    }
    pub(super) fn acknowledge(&mut self, count: usize) {
        self.remaining = self.remaining.saturating_sub(count);
    }
    pub(super) async fn reject<R: AsyncRead + Unpin>(
        mut self,
        reader: &mut R,
        error: anyhow::Error,
    ) -> anyhow::Error {
        if self.remaining == 0 {
            return error;
        }
        let mut buffer = [0; 1024];
        while self.remaining > 0 {
            let length = self.remaining.min(buffer.len());
            match reader.read(&mut buffer[..length]).await {
                Ok(0) => return error.context("unable to drain connection: unexpected EOF"),
                Ok(count) => self.remaining -= count,
                Err(drain_error) => {
                    return error.context(format!("unable to drain connection: {drain_error}"));
                }
            }
        }
        error.context("drained connection")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_go_crc64_hmac_seed_and_bounds_match() {
        let key = crate::protocol::shadowsocks::password_to_key(
            crate::protocol::shadowsocks::CipherKind::Aes128Gcm,
            b"password",
        );
        let seed = update_seed(0, &key);
        assert_eq!(seed, 0x5410b6f29635f0a0);
        let key = crate::protocol::shadowsocks::password_to_key(
            crate::protocol::shadowsocks::CipherKind::Aes256Gcm,
            b"password",
        );
        assert_eq!(update_seed(seed, &key), 0x524bce17e615e9b4);
        for _ in 0..100 {
            let drainer = FailureDrainer::new(seed);
            assert!((54 + 1522..54 + 1522 + 61).contains(&drainer.remaining));
        }
    }
    #[tokio::test]
    async fn draining_acknowledges_bytes_and_consumes_only_remaining_budget() {
        let mut input = &[7u8; 200][..];
        let mut drainer = FailureDrainer { remaining: 100 };
        drainer.acknowledge(50);
        let error = drainer
            .reject(&mut input, anyhow::anyhow!("bad user"))
            .await;
        assert_eq!(input.len(), 150);
        assert_eq!(error.to_string(), "drained connection");
        let mut input = &[7u8; 10][..];
        let error = FailureDrainer { remaining: 11 }
            .reject(&mut input, anyhow::anyhow!("bad user"))
            .await;
        assert!(error.to_string().contains("unexpected EOF"));
    }
}
