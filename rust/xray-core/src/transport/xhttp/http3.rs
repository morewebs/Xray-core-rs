//! Native XHTTP over HTTP/3.
//!
//! Source: `transport/internet/splithttp/dialer.go` (`decideHTTPVersion` and the
//! `httpVersion == "3"` branch), `hub.go` (`isH3 = NextProtos == ["h3"]`, the
//! QUIC listener), `client.go` (the HTTP/3 transport is closed with the client)
//! and `infra/conf/transport_method.go` (there is no `httpVersion` JSON key at
//! this revision: only `["h3"]` ALPN selects HTTP/3).
//!
//! The outer transport owns the destination, socket and `quicParams`; this
//! module owns QUIC/TLS setup ([`connector`]) and HTTP/3 request semantics. One
//! QUIC connection is opened per XHTTP session and every request (the downlink
//! GET and all upload streams) is multiplexed on it, like Go's one
//! `http3.Transport` per XmuxClient.

use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use bytes::{Buf, Bytes};
use http::{Request, StatusCode};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader, DuplexStream, ReadBuf},
    task::JoinHandle,
};

use crate::transport::{finalmask::QuicParams, tls::TlsSettings};

use super::{
    Body, BoxStream, Config, Failure, Mode, TaskStream, WriteDone, acquire_xmux_client, body_bytes,
    invalid, read_head, relay, save_failure, unsupported, write_notified, xmux, xmux_manager,
};

/// Opens (or returns an existing) QUIC connection that negotiated ALPN `h3`.
pub type Connector = Arc<
    dyn Fn() -> Pin<Box<dyn Future<Output = io::Result<quinn::Connection>> + Send>> + Send + Sync,
>;

fn h3_error(error: impl std::fmt::Display) -> io::Error {
    invalid(format!("XHTTP HTTP/3: {error}"))
}

fn varint(value: u64) -> io::Result<quinn::VarInt> {
    quinn::VarInt::from_u64(value)
        .map_err(|_| invalid("XHTTP HTTP/3 QUIC window exceeds VarInt range"))
}

/// Build the QUIC connector from the outbound TLS settings and the compiled
/// `quicParams`, mirroring Go's `http3.Transport` QUIC config: ALPN is forced to
/// `["h3"]`, the receive windows/idle timeout/keepalive/stream limit come from
/// `quicParams`, and the congestion controller follows Go's
/// reno/bbr/force-brutal switch (force-brutal has no quinn controller).
pub fn connector(
    remote: String,
    server_name: String,
    tls: &TlsSettings,
    quic: &QuicParams,
) -> io::Result<Connector> {
    let mut config = (*tls
        .build_client_config()
        .map_err(|error| invalid(format!("XHTTP HTTP/3 TLS: {error}")))?)
    .clone();
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.enable_early_data = false;
    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(config).map_err(h3_error)?;
    let mut client = quinn::ClientConfig::new(Arc::new(crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.stream_receive_window(varint(quic.stream_receive_window)?);
    transport.receive_window(varint(quic.connection_receive_window)?);
    if !quic.max_idle_timeout.is_zero() {
        transport.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(quic.max_idle_timeout).map_err(h3_error)?,
        ));
    }
    if let Some(period) = quic.keep_alive_period {
        transport.keep_alive_interval(Some(period));
    }
    if quic.max_incoming_streams > 0 {
        transport.max_concurrent_bidi_streams(varint(quic.max_incoming_streams as u64)?);
        transport.max_concurrent_uni_streams(varint(quic.max_incoming_streams as u64)?);
    }
    if quic.disable_path_mtu_discovery {
        transport.mtu_discovery_config(None);
    }
    match quic.congestion.as_str() {
        "" | "bbr" => {
            if !matches!(quic.bbr_profile.as_str(), "" | "standard") {
                return Err(unsupported(format!(
                    "XHTTP HTTP/3 BBR profile {:?} is not implemented natively; use \"standard\"",
                    quic.bbr_profile
                )));
            }
            transport
                .congestion_controller_factory(Arc::new(quinn::congestion::BbrConfig::default()));
        }
        "reno" => {
            transport.congestion_controller_factory(Arc::new(
                quinn::congestion::NewRenoConfig::default(),
            ));
        }
        "force-brutal" => {
            return Err(unsupported(
                "XHTTP HTTP/3 congestion \"force-brutal\" is not implemented natively; use bbr or reno",
            ));
        }
        other => {
            return Err(unsupported(format!(
                "XHTTP HTTP/3 congestion {other:?} is not supported"
            )));
        }
    }
    client.transport_config(Arc::new(transport));
    Ok(Arc::new(move || {
        let remote = remote.clone();
        let server_name = server_name.clone();
        let client = client.clone();
        Box::pin(async move {
            let address = tokio::net::lookup_host(&remote)
                .await
                .map_err(h3_error)?
                .next()
                .ok_or_else(|| {
                    invalid(format!("XHTTP HTTP/3 destination {remote} did not resolve"))
                })?;
            let mut endpoint =
                quinn::Endpoint::client(std::net::SocketAddr::from(([0, 0, 0, 0], 0)))?;
            endpoint.set_default_client_config(client);
            let connection = endpoint
                .connect(address, &server_name)
                .map_err(h3_error)?
                .await
                .map_err(h3_error)?;
            // The endpoint must outlive the connection; keep it until the peer
            // closes or the tunnel is dropped.
            let closing = connection.clone();
            tokio::spawn(async move {
                let _ = closing.closed().await;
                drop(endpoint);
            });
            Ok(connection)
        })
    }))
}

/// One HTTP/3 client session: a single QUIC connection shared by the downlink
/// GET and every upload stream of this XHTTP connection.
struct Session {
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    connection: quinn::Connection,
    driver: JoinHandle<()>,
}

impl Session {
    async fn new(connector: &Connector) -> io::Result<Self> {
        let connection = connector().await?;
        let protocol = connection
            .handshake_data()
            .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
            .and_then(|data| data.protocol);
        if protocol.as_deref() != Some(b"h3") {
            return Err(unsupported(
                "XHTTP HTTP/3 requires the QUIC connection to negotiate ALPN \"h3\"",
            ));
        }
        let mut builder = h3::client::builder();
        builder.max_field_section_size(32 * 1024);
        let (mut driver, sender) = builder
            .build(h3_quinn::Connection::new(connection.clone()))
            .await
            .map_err(h3_error)?;
        let driver = tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });
        Ok(Self {
            sender,
            connection,
            driver,
        })
    }

    async fn request(
        &self,
        request: Request<()>,
    ) -> io::Result<h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>> {
        let mut sender = self.sender.clone();
        sender.send_request(request).await.map_err(h3_error)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
        self.connection.close(quinn::VarInt::from_u32(0), b"");
    }
}

/// Rebuild one of the facade's HTTP/1.1 request messages as an HTTP/3 request.
/// Connection-specific fields cannot appear on HTTP/3 and `:authority` comes
/// from the URI, so `host`/`connection`/`transfer-encoding` are dropped;
/// `content-length` is recomputed from the exact body we will send.
async fn wire_request(
    config: &Config,
    session_id: &str,
    sequence: Option<u64>,
    payload: &[u8],
    streaming: bool,
) -> io::Result<(Request<()>, Bytes)> {
    let wire = if streaming {
        config.stream_request(session_id)?
    } else {
        config.request(session_id, sequence, payload)?
    };
    let mut reader = BufReader::new(wire.as_slice());
    let head = read_head(&mut reader, true, config.max_header).await?;
    let body = if streaming {
        Vec::new()
    } else {
        let mut body = Body::from_head(&head, true)?;
        body_bytes(&mut reader, &mut body, 64 * 1024 * 1024).await?
    };
    let uri = format!("https://{}{}", config.host, head.target);
    let mut builder = Request::builder().method(head.method.as_str()).uri(uri);
    for (key, value) in &head.headers {
        if ["host", "connection", "transfer-encoding", "content-length"]
            .iter()
            .any(|skip| key.eq_ignore_ascii_case(skip))
        {
            continue;
        }
        builder = builder.header(key, value);
    }
    if !body.is_empty() {
        builder = builder.header("content-length", body.len());
    }
    let request = builder.body(()).map_err(h3_error)?;
    Ok((request, Bytes::from(body)))
}

/// Downlink response body as an [`AsyncRead`].
struct H3Body {
    stream: h3::client::RequestStream<h3_quinn::RecvStream, Bytes>,
    buffer: Bytes,
    finished: bool,
}

impl AsyncRead for H3Body {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        loop {
            if !this.buffer.is_empty() {
                let count = this.buffer.len().min(buf.remaining());
                buf.put_slice(&this.buffer[..count]);
                this.buffer.advance(count);
                return Poll::Ready(Ok(()));
            }
            if this.finished {
                return Poll::Ready(Ok(()));
            }
            match this.stream.poll_recv_data(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Ok(Some(mut data))) => {
                    let mut bytes = vec![0; data.remaining()];
                    data.copy_to_slice(&mut bytes);
                    this.buffer = Bytes::from(bytes);
                }
                Poll::Ready(Ok(None)) => {
                    this.finished = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(h3_error(error))),
            }
        }
    }
}

/// Open the GET that carries server-to-client data.
async fn open_downlink(session: &Session, config: &Config, session_id: &str) -> io::Result<H3Body> {
    let (request, _) = wire_request(config, session_id, None, &[], false).await?;
    let mut stream = session.request(request).await?;
    stream.finish().await.map_err(h3_error)?;
    let response = stream.recv_response().await.map_err(h3_error)?;
    if response.status() != StatusCode::OK {
        return Err(invalid(format!(
            "XHTTP HTTP/3 downlink returned HTTP {}",
            response.status()
        )));
    }
    let (_, recv) = stream.split();
    Ok(H3Body {
        stream: recv,
        buffer: Bytes::new(),
        finished: false,
    })
}

async fn copy_downlink(
    reader: &mut H3Body,
    writer: &mut tokio::io::WriteHalf<DuplexStream>,
) -> io::Result<()> {
    let mut buffer = [0; 16384];
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            return writer.shutdown().await;
        }
        writer.write_all(&buffer[..count]).await?;
    }
}

async fn upload_packet(
    session: &Session,
    config: &Config,
    session_id: &str,
    sequence: u64,
    payload: &[u8],
) -> io::Result<()> {
    let (request, body) = wire_request(config, session_id, Some(sequence), payload, false).await?;
    let mut stream = session.request(request).await?;
    if !body.is_empty() {
        stream.send_data(body).await.map_err(h3_error)?;
    }
    stream.finish().await.map_err(h3_error)?;
    let response = stream.recv_response().await.map_err(h3_error)?;
    if response.status() != StatusCode::OK {
        return Err(invalid(format!(
            "XHTTP HTTP/3 upload returned HTTP {}",
            response.status()
        )));
    }
    while stream.recv_data().await.map_err(h3_error)?.is_some() {}
    Ok(())
}

/// Packet-up: one POST stream per chunk, multiplexed on the session connection.
async fn upload_packets<R: AsyncRead + Unpin>(
    reader: &mut R,
    config: &Config,
    session_id: &str,
    session: &Session,
    manager: Arc<super::StdMutex<xmux::Manager>>,
    mut client: Arc<xmux::Client>,
) -> io::Result<()> {
    let mut sequence = 0u64;
    let mut buffer = vec![0; config.max_post.choose().min(65536)];
    let mut previous = None;
    loop {
        let count = reader.read(&mut buffer).await?;
        if count == 0 {
            return Ok(());
        }
        if let Some(previous) = previous {
            tokio::time::sleep_until(
                previous + Duration::from_millis(config.interval_ms.choose() as u64),
            )
            .await;
        }
        previous = Some(tokio::time::Instant::now());
        // Go dialer: rotate a fresh XmuxClient when the budget is exhausted or
        // the client passed UnreusableAt, decrementing first.
        if client.consume_request() <= 0 || client.expired(std::time::Instant::now()) {
            client = manager
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .get();
        }
        upload_packet(session, config, session_id, sequence, &buffer[..count]).await?;
        sequence = sequence
            .checked_add(1)
            .ok_or_else(|| invalid("XHTTP HTTP/3 upload sequence exhausted"))?;
    }
}

/// Stream-up: a streaming request body is the uplink, like Go's `OpenStream`.
async fn upload_stream<R: AsyncRead + Unpin>(
    reader: &mut R,
    session: &Session,
    config: &Config,
    session_id: &str,
    write_done: WriteDone,
) -> io::Result<()> {
    let (request, _) = wire_request(config, session_id, None, &[], true).await?;
    let stream = session.request(request).await?;
    let (mut send, mut recv) = stream.split();
    let upload = write_notified(
        async {
            let mut buffer = [0; 16384];
            loop {
                let count = reader.read(&mut buffer).await?;
                if count == 0 {
                    break;
                }
                send.send_data(Bytes::copy_from_slice(&buffer[..count]))
                    .await
                    .map_err(h3_error)?;
            }
            send.finish().await.map_err(h3_error)
        },
        write_done,
    );
    let response = async {
        let response = recv.recv_response().await.map_err(h3_error)?;
        if response.status() != StatusCode::OK {
            return Err(invalid(format!(
                "XHTTP HTTP/3 stream upload returned HTTP {}",
                response.status()
            )));
        }
        while recv.recv_data().await.map_err(h3_error)?.is_some() {}
        Ok(())
    };
    tokio::pin!(upload, response);
    tokio::select! {
        result = &mut upload => { result?; response.await },
        // An upload-only response is independent of the GET, exactly like the
        // HTTP/1.1 facade: a clean response must not fail the tunnel.
        result = &mut response => result,
    }
}

/// Connect a tunnel over HTTP/3. The connector must return a QUIC connection
/// that negotiated ALPN `h3`; all requests share it.
pub async fn connect(config: Config, connector: Connector) -> io::Result<BoxStream> {
    if config.host.is_empty() {
        return Err(invalid("XHTTP client needs an authority"));
    }
    if config.mode == Mode::StreamOne {
        return connect_stream_one(config, connector).await;
    }
    let session = Session::new(&connector).await?;
    let session_id = config.generate_session_id();
    // Go holds one XmuxClient for the download side and, with downloadSettings,
    // a second one for the upload side; this facade keeps that bookkeeping per
    // HTTP/3 session exactly like the HTTP/1.1 path.
    let down_config = config.download.as_deref().unwrap_or(&config);
    let down_manager = xmux_manager("h3-down", down_config);
    let (down_client, down_guard) = acquire_xmux_client(&down_manager);
    down_client.consume_request();
    let mut guards = vec![down_guard];
    let (upload_manager, upload_client) = if config.download.is_some() {
        let manager = xmux_manager("h3-up", &config);
        let (client, guard) = acquire_xmux_client(&manager);
        guards.push(guard);
        (manager, client)
    } else {
        (Arc::clone(&down_manager), Arc::clone(&down_client))
    };
    let mut downlink = open_downlink(&session, down_config, &session_id).await?;
    let stream_up = config.mode == Mode::StreamUp;
    if stream_up {
        upload_client.consume_request();
    }
    let (app, bridge) = tokio::io::duplex(65536);
    let (mut upstream, mut downstream) = tokio::io::split(bridge);
    let failure: Failure = Arc::new(super::StdMutex::new(None));
    let task_failure = Arc::clone(&failure);
    let (write_done, write_completed) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let _session = session;
        let down = copy_downlink(&mut downlink, &mut downstream);
        let up = async {
            if stream_up {
                upload_stream(&mut upstream, &_session, &config, &session_id, write_done).await
            } else {
                write_notified(
                    upload_packets(
                        &mut upstream,
                        &config,
                        &session_id,
                        &_session,
                        upload_manager,
                        upload_client,
                    ),
                    write_done,
                )
                .await
            }
        };
        save_failure(&task_failure, relay(up, down).await);
    });
    Ok(Box::new(TaskStream {
        inner: app,
        task,
        failure,
        write_done: Some(write_completed),
        write_result: None,
        _xmux: guards,
    }))
}

async fn connect_stream_one(config: Config, connector: Connector) -> io::Result<BoxStream> {
    let session = Session::new(&connector).await?;
    let manager = xmux_manager("h3-stream-one", &config);
    let (client, guard) = acquire_xmux_client(&manager);
    client.consume_request();
    let (request, _) = wire_request(&config, "", None, &[], true).await?;
    let stream = session.request(request).await?;
    let (mut send, mut recv) = stream.split();
    let (app, bridge) = tokio::io::duplex(65536);
    let (mut upstream, mut downstream) = tokio::io::split(bridge);
    let failure: Failure = Arc::new(super::StdMutex::new(None));
    let task_failure = Arc::clone(&failure);
    let (write_done, write_completed) = tokio::sync::oneshot::channel();
    // Do not wait for the response: some peers wait for body bytes first.
    let task = tokio::spawn(async move {
        let _session = session;
        let up = write_notified(
            async {
                let mut buffer = [0; 16384];
                loop {
                    let count = upstream.read(&mut buffer).await?;
                    if count == 0 {
                        break;
                    }
                    send.send_data(Bytes::copy_from_slice(&buffer[..count]))
                        .await
                        .map_err(h3_error)?;
                }
                send.finish().await.map_err(h3_error)
            },
            write_done,
        );
        let down = async {
            let response = recv.recv_response().await.map_err(h3_error)?;
            if response.status() != StatusCode::OK {
                return Err(invalid(format!(
                    "XHTTP HTTP/3 stream-one returned HTTP {}",
                    response.status()
                )));
            }
            let mut buffer = [0; 16384];
            loop {
                let Some(mut data) = recv.recv_data().await.map_err(h3_error)? else {
                    return downstream.shutdown().await;
                };
                while data.has_remaining() {
                    let count = data.chunk().len().min(buffer.len());
                    data.copy_to_slice(&mut buffer[..count]);
                    downstream.write_all(&buffer[..count]).await?;
                }
            }
        };
        save_failure(&task_failure, relay(up, down).await);
    });
    Ok(Box::new(TaskStream {
        inner: app,
        task,
        failure,
        write_done: Some(write_completed),
        write_result: None,
        _xmux: vec![guard],
    }))
}
