//! Bounded plaintext XHTTP prior-knowledge HTTP/2 admission.
//! Go splithttp/hub.go enables HTTP1 and UnencryptedHTTP2 with a4s header
//! timeout. Secure admission continues to use the actual negotiated ALPN.
use crate::transport::BoxStream;
use std::{io, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
const PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const HEADER_TIMEOUT: Duration = Duration::from_secs(4);
const BAD_REQUEST: &[u8] = b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request";

pub(crate) async fn detect(stream: BoxStream) -> io::Result<(BoxStream, bool)> {
    detect_bounded(stream, HEADER_TIMEOUT).await
}
async fn detect_bounded(
    mut stream: BoxStream,
    deadline: Duration,
) -> io::Result<(BoxStream, bool)> {
    let mut consumed = Vec::with_capacity(PREFACE.len());
    let result = tokio::time::timeout(deadline, async {
        let mut scratch = [0; 24];
        while consumed.len() < PREFACE.len() {
            let maximum = PREFACE.len() - consumed.len();
            let count = stream.read(&mut scratch[..maximum]).await?;
            if count == 0 {
                break;
            }
            consumed.extend_from_slice(&scratch[..count]);
            if !PREFACE.starts_with(&consumed) {
                break;
            }
        }
        Ok::<_, io::Error>(consumed.as_slice() == PREFACE)
    })
    .await;
    match result {
        Ok(result) => Ok((crate::runtime::fallback::replay(stream, consumed), result?)),
        Err(_) => {
            // net/http interprets an incomplete matching prefix as an invalid
            // HTTP1 header and writes400 when ReadHeaderTimeout expires. An
            // idle connection without any header bytes is simply closed.
            if !consumed.is_empty() {
                let _ = tokio::time::timeout(Duration::from_secs(1), async {
                    stream.write_all(BAD_REQUEST).await?;
                    stream.shutdown().await
                })
                .await;
            }
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "XHTTP plaintext header/preface timed out",
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        pin::Pin,
        task::{Context, Poll},
    };
    use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
    struct ShortRead {
        stream: DuplexStream,
        maximum: usize,
    }
    impl AsyncRead for ShortRead {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            out: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let mut scratch = [0; 24];
            let maximum = self.maximum.min(out.remaining()).min(scratch.len());
            let mut read = ReadBuf::new(&mut scratch[..maximum]);
            match Pin::new(&mut self.stream).poll_read(cx, &mut read) {
                Poll::Ready(Ok(())) => {
                    out.put_slice(read.filled());
                    Poll::Ready(Ok(()))
                }
                other => other,
            }
        }
    }
    impl AsyncWrite for ShortRead {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bytes: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.stream).poll_write(cx, bytes)
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_flush(cx)
        }
        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.stream).poll_shutdown(cx)
        }
    }
    async fn roundtrip(wire: &[u8], maximum: usize) -> (bool, Vec<u8>) {
        let (mut client, stream) = tokio::io::duplex(1024);
        client.write_all(wire).await.unwrap();
        drop(client);
        let (mut replay, h2) = detect(Box::new(ShortRead { stream, maximum }))
            .await
            .unwrap();
        let mut actual = Vec::new();
        replay.read_to_end(&mut actual).await.unwrap();
        (h2, actual)
    }
    #[tokio::test]
    async fn every_short_read_h2_preface_replays_preface_and_following_frames() {
        let wire = [PREFACE.as_slice(), b"\0\0\0\x04\0\0\0\0\0"].concat();
        for maximum in 1..=24 {
            let (h2, actual) = roundtrip(&wire, maximum).await;
            assert!(h2);
            assert_eq!(actual, wire);
        }
    }
    #[tokio::test]
    async fn http1_mismatches_and_every_partial_eof_replay_exact_bytes() {
        for wire in [
            b"POST / HTTP/1.1\r\nHost: fixture\r\n\r\nbody".as_slice(),
            b"PRI / HTTP/1.1\r\n\r\n",
            b"GET / HTTP/1.1\r\n\r\n",
        ] {
            for maximum in [1, 7, 24] {
                let (h2, actual) = roundtrip(wire, maximum).await;
                assert!(!h2);
                assert_eq!(actual, wire);
            }
        }
        for length in 0..24 {
            let wire = &PREFACE[..length];
            let (h2, actual) = roundtrip(wire, 1).await;
            assert!(!h2);
            assert_eq!(actual, wire);
        }
    }
    #[tokio::test]
    async fn incomplete_matching_preface_times_out_with_source400_and_eof() {
        let (mut client, stream) = tokio::io::duplex(512);
        client.write_all(b"P").await.unwrap();
        let result = detect_bounded(Box::new(stream), Duration::from_millis(20)).await;
        assert!(matches!(result,Err(ref e) if e.kind()==io::ErrorKind::TimedOut));
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, BAD_REQUEST);
    }
    #[tokio::test]
    async fn cancelled_preface_has_no_worker_or_live_socket() {
        let (mut client, stream) = tokio::io::duplex(64);
        client.write_all(b"PRI").await.unwrap();
        let task = tokio::spawn(detect(Box::new(stream)));
        tokio::task::yield_now().await;
        task.abort();
        assert!(matches!(task.await, Err(error) if error.is_cancelled()));
        assert_eq!(
            client.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        let (h2, wire) = roundtrip(PREFACE, 1).await;
        assert!(h2);
        assert_eq!(wire.as_slice(), PREFACE);
    }
}
