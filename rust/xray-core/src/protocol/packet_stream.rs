//! Ordinary VLESS and VMess UDP bodies with persistent packet boundaries.
use anyhow::{Result, ensure};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::transport::BoxStream;

pub enum PacketStream {
    Vless { stream: BoxStream, input: Vec<u8> },
    Vmess(Box<super::vmess::stream::DatagramStream>),
}

impl PacketStream {
    pub fn vless(stream: BoxStream) -> Self {
        Self::Vless {
            stream,
            input: Vec::new(),
        }
    }

    /// This read may be cancelled and resumed. Every consumed byte remains on
    /// the owning packet stream, including an incomplete length prefix/body.
    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        match self {
            Self::Vmess(stream) => Ok(stream.recv().await?),
            Self::Vless { stream, input } => loop {
                let needed = if input.len() < 2 {
                    2
                } else {
                    2 + usize::from(u16::from_be_bytes([input[0], input[1]]))
                };
                if input.len() == needed {
                    let payload = input.split_off(2);
                    input.clear();
                    return Ok(Some(payload));
                }
                let mut block = [0; 8192];
                let available = (needed - input.len()).min(block.len());
                let count = stream.read(&mut block[..available]).await?;
                if count == 0 {
                    ensure!(input.is_empty(), "truncated VLESS UDP frame");
                    return Ok(None);
                }
                input.extend_from_slice(&block[..count]);
            },
        }
    }

    /// A cancelled write ends the entire connection; it must not be retried.
    pub async fn send(&mut self, payload: &[u8]) -> Result<()> {
        match self {
            Self::Vmess(stream) => Ok(stream.send(payload).await?),
            Self::Vless { stream, .. } => {
                super::udp::write_vless_frame(stream, payload).await?;
                stream.flush().await?;
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::{io::duplex, time::timeout};

    #[tokio::test]
    async fn cancelled_vless_packet_read_retains_partial_body_and_boundaries() {
        let (client, mut server) = duplex(64);
        let mut packets = PacketStream::vless(Box::new(client));
        server.write_all(&[0, 5, b'h', b'e']).await.unwrap();
        assert!(
            timeout(Duration::from_millis(10), packets.recv())
                .await
                .is_err()
        );
        server.write_all(b"llo\x00\x03bye").await.unwrap();
        assert_eq!(packets.recv().await.unwrap().unwrap(), b"hello");
        assert_eq!(packets.recv().await.unwrap().unwrap(), b"bye");
        server.shutdown().await.unwrap();
        assert!(packets.recv().await.unwrap().is_none());
    }
}
