//! Actual plaintext HTTP1/H2 stream-one admission into native and pinned Go CLIs.
use super::*;
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use xray_core::{
    address::{Address, Destination},
    protocol::vless,
    transport::{BoxStream, xhttp},
};

/// Force short writes across the initial24 bytes only, proving a server cannot
/// classify using a single TCP read. Application payloads retain normal writes.
struct FragmentPreface {
    stream: tokio::net::TcpStream,
    remaining: usize,
    maximum: usize,
    pending: bool,
}
impl AsyncRead for FragmentPreface {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, out)
    }
}
impl AsyncWrite for FragmentPreface {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.remaining > 0 && self.pending {
            self.pending = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let maximum = if self.remaining > 0 {
            bytes.len().min(self.remaining).min(self.maximum)
        } else {
            bytes.len()
        };
        let result = Pin::new(&mut self.stream).poll_write(cx, &bytes[..maximum]);
        if let Poll::Ready(Ok(count)) = result {
            self.remaining = self.remaining.saturating_sub(count);
            self.pending = self.remaining > 0;
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
fn plaintext_cli(engine: &'static str) {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED XHTTP plaintext {engine}: XRAY_GO_BINARY absent");
        return;
    };
    let go = PathBuf::from(go);
    let executable = if engine == "go" {
        go.as_path()
    } else {
        Path::new(env!("CARGO_BIN_EXE_xray"))
    };
    let mut fixture = Fixture::new().unwrap();
    let deadline = Instant::now() + CASE_TIMEOUT;
    let outcome = (|| -> io::Result<()> {
        let runtime = tokio::runtime::Runtime::new()?;
        let echo = Echo::start(deadline)?;
        let reserved = ports::acquire("xhttp plaintext server reservation", || {
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        })?;
        let server = reserved.local_addr()?;
        let settings = stream_settings("stream-one", true, None);
        let config = json!({"log":{"access":"none","loglevel":"debug"},"inbounds":[{"listen":"127.0.0.1","port":server.port(),"protocol":"vless","settings":{"decryption":"none","clients":[{"id":USER_ID}]},"streamSettings":settings}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo.address.port()}]}}]});
        drop(reserved);
        fixture.spawn(engine, executable, &config)?;
        fixture.wait_ready(server, deadline)?;
        runtime.block_on(async {
            tokio::time::timeout(remaining(deadline)?, async {
                let config = xhttp::Config::from_json(&settings["xhttpSettings"])?;
                let id = uuid::Uuid::parse_str(USER_ID).map_err(io::Error::other)?;
                let account = vless::Account {
                    id: *id.as_bytes(),
                    email: String::new(),
                    flow: String::new(),
                    level: 0,
                };
                let target = Destination {
                    address: Address::Ip(echo.address.ip()),
                    port: echo.address.port(),
                };
                // HTTP1 after H2 on the same listener proves consumed-byte replay
                // and dual admission, without changing TLS/ALPN behavior.
                for (h2, maximum) in [(true, 1), (true, 7), (false, 1)] {
                    let connector: xhttp::Connector = Arc::new(move || {
                        Box::pin(async move {
                            let stream = tokio::net::TcpStream::connect(server).await?;
                            stream.set_nodelay(true)?;
                            Ok(Box::new(FragmentPreface {
                                stream,
                                remaining: 24,
                                maximum,
                                pending: false,
                            }) as BoxStream)
                        })
                    });
                    let mut stream = if h2 {
                        xhttp::http2::connect(config.clone(), connector).await?
                    } else {
                        xhttp::connect(config.clone(), connector).await?
                    };
                    vless::write_request(&mut stream, &account, &target)
                        .await
                        .map_err(io::Error::other)?;
                    let mut stream = vless::VlessStream::new(stream);
                    for (size, seed) in [(17003usize, 19usize), (7901, 203)] {
                        let payload = (0..size)
                            .map(|i| i.wrapping_mul(73).wrapping_add(seed) as u8)
                            .collect::<Vec<_>>();
                        stream.write_all(&payload).await?;
                        stream.flush().await?;
                        let mut response = vec![0; size];
                        stream.read_exact(&mut response).await?;
                        if !payload
                            .iter()
                            .zip(response)
                            .all(|(sent, received)| sent ^ 0xa5 == received)
                        {
                            return Err(io::Error::other("plaintext HTTP1/H2 payload corruption"));
                        }
                    }
                    stream.shutdown().await?;
                    let mut byte = [0];
                    if stream.read(&mut byte).await? != 0 {
                        return Err(io::Error::other("plaintext XHTTP half-close EOF missing"));
                    }
                }
                let mut partial = tokio::net::TcpStream::connect(server).await?;
                partial.write_all(b"PRI").await?;
                let started = Instant::now();
                let mut response = Vec::new();
                tokio::time::timeout(Duration::from_secs(6), partial.read_to_end(&mut response))
                    .await.map_err(io::Error::other)??;
                if response != b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nConnection: close\r\n\r\n400 Bad Request"
                    || started.elapsed() < Duration::from_secs(3) {
                    return Err(io::Error::other("plaintext incomplete preface source400/4s deadline mismatch"));
                }
                Ok::<_, io::Error>(())
            })
            .await
            .map_err(io::Error::other)?
        })?;
        fixture.check_alive()?;
        drop(echo);
        Ok(())
    })();
    if let Err(error) = outcome {
        panic!("plaintext XHTTP {engine}: {error}{}", fixture.diagnostics());
    }
    eprintln!(
        "INTEROP PASSED XHTTP plaintext {engine}: fragmentedH2 stream-one plus HTTP1 replay,6duplex payloads,3half-closes and incomplete-header400/4s deadline"
    );
}
#[test]
fn native_h2c_client_to_go_cli_stream_one_and_http1_admission() {
    plaintext_cli("go");
}
#[test]
fn native_h2c_client_to_rust_cli_stream_one_and_http1_admission() {
    plaintext_cli("rust");
}
