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
use tokio_rustls::rustls;

use crate::transport::{finalmask::QuicParams, tls::TlsSettings};

use super::{
    Body, BoxStream, Config, Failure, Mode, TaskStream, WriteDone, acquire_xmux_client, body_bytes,
    invalid, read_head, relay, save_failure, unsupported, write_notified, xmux, xmux_manager,
};

/// Opens (or returns an existing) QUIC connection that negotiated ALPN `h3`.
/// The second item is present when the connection was opened with 0-RTT data:
/// it resolves when the handshake completes and reports whether the peer
/// accepted the early data.
pub type Connector = Arc<
    dyn Fn() -> Pin<
            Box<
                dyn Future<Output = io::Result<(quinn::Connection, Option<quinn::ZeroRttAccepted>)>>
                    + Send,
            >,
        > + Send
        + Sync,
>;

fn h3_error(error: impl std::fmt::Display) -> io::Error {
    invalid(format!("XHTTP HTTP/3: {error}"))
}

fn varint(value: u64) -> io::Result<quinn::VarInt> {
    quinn::VarInt::from_u64(value)
        .map_err(|_| invalid("XHTTP HTTP/3 QUIC window exceeds VarInt range"))
}

/// QUIC transport tuning shared by the outbound connector and the inbound
/// listener, from the compiled `quicParams`.
fn quic_transport(quic: &QuicParams) -> io::Result<quinn::TransportConfig> {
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
    Ok(transport)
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
    // Go's h3 dialer uses quic-go `DialEarly`: a resumed connection may carry
    // 0-RTT data. rustls only offers early data when a session cache can hold
    // the tickets, so install one per connector (all sessions on one outbound
    // share it, like Go's one http3.Transport per XmuxClient).
    config.enable_early_data = true;
    config.resumption = rustls::client::Resumption::in_memory_sessions(256);

    let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(config).map_err(h3_error)?;
    let mut client = quinn::ClientConfig::new(Arc::new(crypto));
    let transport = quic_transport(quic)?;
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
            let connecting = endpoint.connect(address, &server_name).map_err(h3_error)?;
            let (connection, accepted) = match connecting.into_0rtt() {
                Ok((connection, accepted)) => (connection, Some(accepted)),
                Err(connecting) => (connecting.await.map_err(h3_error)?, None),
            };
            // The endpoint must outlive the connection; keep it until the peer
            // closes or the tunnel is dropped.
            let closing = connection.clone();
            tokio::spawn(async move {
                let _ = closing.closed().await;
                drop(endpoint);
            });
            Ok((connection, accepted))
        })
    }))
}

/// One HTTP/3 client session: a single QUIC connection shared by the downlink
/// GET and every upload stream of this XHTTP connection.
struct Session {
    sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    connection: Option<quinn::Connection>,
    driver: Option<JoinHandle<()>>,
    /// Resolves when a 0-RTT handshake completes; `Some` only for connections
    /// opened with early data (`Connecting::into_0rtt`).
    accepted: Option<quinn::ZeroRttAccepted>,
}

/// Whether an XHTTP/3 session carried QUIC 0-RTT data (Go's `DialEarly`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZeroRtt {
    /// No session was resumed; the first request went out at 1-RTT.
    NotAttempted,
    /// The peer accepted the early data.
    Accepted,
    /// The peer refused the early data; every early stream was reset and the
    /// request was replayed on the same QUIC connection at 1-RTT.
    Rejected,
}

impl Session {
    async fn new(connector: &Connector) -> io::Result<Self> {
        let (connection, accepted) = connector().await?;
        Self::build(connection, accepted).await
    }

    async fn build(
        connection: quinn::Connection,
        accepted: Option<quinn::ZeroRttAccepted>,
    ) -> io::Result<Self> {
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
            connection: Some(connection),
            driver: Some(driver),
            accepted,
        })
    }

    fn connection(&self) -> &quinn::Connection {
        self.connection.as_ref().expect("live HTTP/3 session")
    }

    fn check_alpn(&self) -> io::Result<()> {
        let protocol = self
            .connection()
            .handshake_data()
            .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
            .and_then(|data| data.protocol);
        if protocol.as_deref() != Some(b"h3") {
            return Err(unsupported(
                "XHTTP HTTP/3 requires the QUIC connection to negotiate ALPN \"h3\"",
            ));
        }
        Ok(())
    }

    fn take_accepted(&mut self) -> Option<quinn::ZeroRttAccepted> {
        self.accepted.take()
    }

    /// Drop the early h3 client (its streams were reset by a 0-RTT refusal)
    /// and rebuild it on the same QUIC connection, which is now at 1-RTT.
    async fn rebuild_in_place(&mut self) -> io::Result<()> {
        if let Some(driver) = self.driver.take() {
            driver.abort();
        }
        let connection = self.connection.take().expect("live HTTP/3 session");
        *self = Self::build(connection, None).await?;
        self.check_alpn()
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
        if let Some(driver) = self.driver.take() {
            driver.abort();
        }
        if let Some(connection) = self.connection.take() {
            connection.close(quinn::VarInt::from_u32(0), b"");
        }
    }
}

/// Wait out a possible 0-RTT handshake before the session's first request, for
/// modes whose first request carries application bytes (stream-one): nothing is
/// sent early, so a refusal costs no replay and only the h3 client is rebuilt.
async fn settle(mut session: Session) -> io::Result<(Session, ZeroRtt)> {
    let Some(accepted) = session.take_accepted() else {
        session.check_alpn()?;
        return Ok((session, ZeroRtt::NotAttempted));
    };
    if accepted.await {
        session.check_alpn()?;
        Ok((session, ZeroRtt::Accepted))
    } else {
        session.rebuild_in_place().await?;
        Ok((session, ZeroRtt::Rejected))
    }
}

/// Open the downlink GET in the 0-RTT epoch when the connection resumed. A
/// refused GET never reached the server (quinn resets every early stream), so
/// it is replayed at 1-RTT; the handler's GET is idempotent (`upsertSession`,
/// `hub.go`).
async fn open_initial_downlink(
    session: &mut Session,
    config: &Config,
    session_id: &str,
) -> io::Result<(H3Body, ZeroRtt)> {
    let Some(accepted) = session.take_accepted() else {
        session.check_alpn()?;
        return Ok((
            open_downlink(session, config, session_id).await?,
            ZeroRtt::NotAttempted,
        ));
    };
    // 0-RTT is only claimed when the handshake is still in flight after the h3
    // client was built: only then can the GET stream be created in the early
    // epoch. If the h3 builder waited for the handshake, nothing can be early.
    if session.connection().handshake_data().is_some() {
        session.check_alpn()?;
        return Ok((
            open_downlink(session, config, session_id).await?,
            ZeroRtt::NotAttempted,
        ));
    }
    enum Early {
        Handshake(bool),
        Response(io::Result<Box<H3Body>>),
    }
    let mut accepted = Box::pin(accepted);
    let mut early = Box::pin(open_downlink(session, config, session_id));
    let event = tokio::select! {
        result = &mut accepted => Early::Handshake(result),
        result = &mut early => Early::Response(result.map(Box::new)),
    };
    match event {
        Early::Handshake(true) => {
            session.check_alpn()?;
            return Ok((early.await?, ZeroRtt::Accepted));
        }
        Early::Handshake(false) => {
            drop(early);
            session.rebuild_in_place().await?;
            return Ok((
                open_downlink(session, config, session_id).await?,
                ZeroRtt::Rejected,
            ));
        }
        Early::Response(result) => {
            let accepted = accepted.await;
            if !accepted {
                return Err(invalid(
                    "XHTTP HTTP/3: the peer answered an early request after refusing 0-RTT",
                ));
            }
            session.check_alpn()?;
            Ok((*result?, ZeroRtt::Accepted))
        }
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
    Ok(connect_observed(config, connector).await?.0)
}

/// Like [`connect`], and reports whether the session actually used QUIC 0-RTT
/// (Go's `DialEarly`): `Accepted` only when the peer accepted early data that
/// this client wrote before the handshake completed.
pub async fn connect_observed(
    config: Config,
    connector: Connector,
) -> io::Result<(BoxStream, ZeroRtt)> {
    if config.host.is_empty() {
        return Err(invalid("XHTTP client needs an authority"));
    }
    if config.mode == Mode::StreamOne {
        return connect_stream_one(config, connector).await;
    }
    let mut session = Session::new(&connector).await?;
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
    let (mut downlink, zero_rtt) =
        open_initial_downlink(&mut session, down_config, &session_id).await?;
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
    Ok((
        Box::new(TaskStream {
            inner: app,
            task,
            failure,
            write_done: Some(write_completed),
            write_result: None,
            _xmux: guards,
        }),
        zero_rtt,
    ))
}

async fn connect_stream_one(
    config: Config,
    connector: Connector,
) -> io::Result<(BoxStream, ZeroRtt)> {
    // The stream-one request carries the tunnel body, so it is never written in
    // the 0-RTT epoch: wait the handshake out and only then open it. A refusal
    // therefore needs no replay of application bytes.
    let (session, zero_rtt) = settle(Session::new(&connector).await?).await?;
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
    Ok((
        Box::new(TaskStream {
            inner: app,
            task,
            failure,
            write_done: Some(write_completed),
            write_result: None,
            _xmux: vec![guard],
        }),
        zero_rtt,
    ))
}

/// Server-side HTTP/3 listener feeding the existing [`Server`] request handler.
pub struct Inbound {
    endpoint: quinn::Endpoint,
    incoming: tokio::sync::mpsc::Receiver<(BoxStream, std::net::SocketAddr, std::net::SocketAddr)>,
    local: std::net::SocketAddr,
    connections: Arc<std::sync::atomic::AtomicUsize>,
    alpn: Arc<std::sync::Mutex<Vec<String>>>,
}

impl Inbound {
    pub fn local_addr(&self) -> std::net::SocketAddr {
        self.local
    }

    pub fn connections(&self) -> usize {
        self.connections.load(std::sync::atomic::Ordering::SeqCst)
    }

    pub fn counters(
        &self,
    ) -> (
        Arc<std::sync::atomic::AtomicUsize>,
        Arc<std::sync::Mutex<Vec<String>>>,
    ) {
        (Arc::clone(&self.connections), Arc::clone(&self.alpn))
    }

    pub fn negotiated_alpn(&self) -> Vec<String> {
        self.alpn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    pub async fn accept(
        &mut self,
    ) -> io::Result<(BoxStream, std::net::SocketAddr, std::net::SocketAddr)> {
        self.incoming.recv().await.ok_or_else(|| {
            io::Error::new(io::ErrorKind::NotConnected, "XHTTP HTTP/3 listener closed")
        })
    }

    pub fn close(self) {
        self.endpoint.close(quinn::VarInt::from_u32(0), b"");
    }
}

/// Bind the inbound QUIC endpoint and dispatch every h3 request through the same
/// [`Server`] handler HTTP/1.1 uses, over an in-memory HTTP/1.1 duplex.
pub async fn serve_inbound(
    address: std::net::SocketAddr,
    tls: &TlsSettings,
    quic: &QuicParams,
) -> io::Result<Inbound> {
    let mut config = (*tls
        .build_server_config()
        .map_err(|error| invalid(format!("XHTTP HTTP/3 TLS: {error}")))?)
    .clone();
    config.alpn_protocols = vec![b"h3".to_vec()];
    // Go's hub uses quic-go `ListenEarly`, which accepts 0-RTT messages; the
    // rustls server only advertises early data when it may buffer it.
    config.max_early_data_size = u32::MAX;
    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(config).map_err(h3_error)?;
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server_config.transport_config(Arc::new(quic_transport(quic)?));
    let endpoint = quinn::Endpoint::server(server_config, address)?;
    let local = endpoint.local_addr()?;
    let (sink, incoming) = tokio::sync::mpsc::channel(64);
    let connections = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let alpn = Arc::new(std::sync::Mutex::new(Vec::new()));
    let accepting = endpoint.clone();
    let counter = Arc::clone(&connections);
    let protocols = Arc::clone(&alpn);
    let bound = local;
    tracing::debug!(local = %local, "listening QUIC for XHTTP/3");
    tokio::spawn(async move {
        while let Some(connecting) = accepting.accept().await {
            let Ok(connection) = connecting.await else {
                continue;
            };
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let negotiated = connection
                .handshake_data()
                .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                .and_then(|data| data.protocol)
                .map(|protocol| String::from_utf8_lossy(&protocol).into_owned())
                .unwrap_or_default();
            tracing::debug!(alpn = %negotiated, "XHTTP/3 inbound connection");
            protocols
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(negotiated);
            tokio::spawn(serve_connection(connection, sink.clone(), bound));
        }
    });
    Ok(Inbound {
        endpoint,
        incoming,
        local,
        connections,
        alpn,
    })
}

async fn serve_connection(
    connection: quinn::Connection,
    sink: tokio::sync::mpsc::Sender<(BoxStream, std::net::SocketAddr, std::net::SocketAddr)>,
    bound: std::net::SocketAddr,
) {
    let source = connection.remote_address();
    let Ok(mut http) =
        h3::server::Connection::<_, Bytes>::new(h3_quinn::Connection::new(connection.clone()))
            .await
    else {
        return;
    };
    while let Ok(Some(resolver)) = http.accept().await {
        let Ok((request, stream)) = resolver.resolve_request().await else {
            continue;
        };
        let sink = sink.clone();
        tokio::spawn(async move {
            let _ = bridge(request, stream, sink, source, bound).await;
        });
    }
}

type ServerStream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;

async fn bridge(
    request: Request<()>,
    stream: ServerStream,
    sink: tokio::sync::mpsc::Sender<(BoxStream, std::net::SocketAddr, std::net::SocketAddr)>,
    source: std::net::SocketAddr,
    bound: std::net::SocketAddr,
) -> io::Result<()> {
    let (ours, theirs) = tokio::io::duplex(65536);
    let (bridge_read, mut bridge_write) = tokio::io::split(ours);
    let method = request.method().as_str().to_owned();
    let target = request
        .uri()
        .path_and_query()
        .map(|path| path.as_str())
        .unwrap_or("/")
        .to_owned();
    let host = request
        .uri()
        .authority()
        .map(|authority| authority.as_str().to_owned())
        .unwrap_or_default();
    let content_length = request
        .headers()
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok());
    let mut head = format!("{method} {target} HTTP/1.1\r\n");
    if !host.is_empty() {
        head.push_str(&format!("Host: {host}\r\n"));
    }
    for (name, value) in request.headers() {
        let name = name.as_str();
        if [
            "host",
            "connection",
            "transfer-encoding",
            "content-length",
            "keep-alive",
            "upgrade",
        ]
        .iter()
        .any(|skip| name.eq_ignore_ascii_case(skip))
        {
            continue;
        }
        let Ok(value) = value.to_str() else {
            continue;
        };
        if value.contains(['\r', '\n']) {
            continue;
        }
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    let streaming_body = content_length.is_none() && !matches!(method.as_str(), "GET" | "OPTIONS");
    match content_length {
        Some(length) => head.push_str(&format!("Content-Length: {length}\r\n")),
        None if streaming_body => head.push_str("Transfer-Encoding: chunked\r\n"),
        None => {}
    }
    head.push_str("\r\n");
    bridge_write.write_all(head.as_bytes()).await?;
    if sink
        .send((Box::new(theirs) as BoxStream, source, bound))
        .await
        .is_err()
    {
        return Ok(());
    }
    let (mut send, mut recv) = stream.split();
    let body_writer = tokio::spawn(async move {
        match content_length {
            Some(mut remaining) => {
                while remaining > 0 {
                    let Ok(Some(mut data)) = recv.recv_data().await else {
                        break;
                    };
                    let count = data.remaining().min(remaining as usize);
                    let mut bytes = vec![0; count];
                    data.copy_to_slice(&mut bytes);
                    bridge_write.write_all(&bytes).await?;
                    remaining -= count as u64;
                }
            }
            None if streaming_body => {
                while let Ok(Some(mut data)) = recv.recv_data().await {
                    let count = data.remaining();
                    let mut bytes = vec![0; count];
                    data.copy_to_slice(&mut bytes);
                    bridge_write
                        .write_all(format!("{count:x}\r\n").as_bytes())
                        .await?;
                    bridge_write.write_all(&bytes).await?;
                    bridge_write.write_all(b"\r\n").await?;
                }
                bridge_write.write_all(b"0\r\n\r\n").await?;
            }
            None => {}
        }
        Ok::<_, io::Error>(())
    });
    let mut reader = BufReader::new(bridge_read);
    let response_head = read_head(&mut reader, false, 32 * 1024).await?;
    let status = http::StatusCode::from_u16(response_head.status)
        .map_err(|error| invalid(format!("XHTTP HTTP/3 response status: {error}")))?;
    let mut builder = http::Response::builder().status(status);
    for (name, value) in &response_head.headers {
        if ["connection", "transfer-encoding", "keep-alive"]
            .iter()
            .any(|skip| name.eq_ignore_ascii_case(skip))
        {
            continue;
        }
        builder = builder.header(name, value);
    }
    send.send_response(builder.body(()).map_err(h3_error)?)
        .await
        .map_err(h3_error)?;
    let mut body = Body::from_head(&response_head, false)?;
    let mut buffer = [0; 16384];
    loop {
        let count = body.read(&mut reader, &mut buffer).await?;
        if count == 0 {
            break;
        }
        send.send_data(Bytes::copy_from_slice(&buffer[..count]))
            .await
            .map_err(h3_error)?;
    }
    send.finish().await.map_err(h3_error)?;
    let _ = body_writer.await;
    Ok(())
}

#[cfg(test)]
mod zero_rtt_tests {
    use super::*;
    use crate::transport::{
        AcceptedTransport, InboundListener, InboundTransport, tls::TlsSettings,
    };
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn pem_lines(pem: &str) -> Vec<String> {
        pem.lines().map(str::to_owned).collect()
    }

    fn tls_pair(tag: &str) -> (TlsSettings, TlsSettings) {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let certificate = cert.pem();
        let key = signing_key.serialize_pem();
        let server: TlsSettings = serde_json::from_value(serde_json::json!({
            "alpn": ["h3"],
            // TLS 1.3 tickets carry the resumption secret; without them there
            // is no session to resume and therefore no 0-RTT.
            "enableSessionResumption": true,
            "certificates": [{"certificate": pem_lines(&certificate), "key": pem_lines(&key)}],
        }))
        .unwrap();
        let client: TlsSettings = serde_json::from_value(serde_json::json!({
            "serverName": "127.0.0.1",
            "disableSystemRoot": true,
            "enableSessionResumption": true,
            "alpn": ["h3"],
            "certificates": [{"certificate": pem_lines(&certificate), "usage": "verify"}],
        }))
        .unwrap();
        let _ = tag;
        (server, client)
    }

    struct Served {
        address: std::net::SocketAddr,
        task: tokio::task::JoinHandle<()>,
        connections: Arc<AtomicUsize>,
        alpn: Arc<std::sync::Mutex<Vec<String>>>,
    }

    async fn start(server_tls: TlsSettings, address: std::net::SocketAddr) -> Served {
        let transport = InboundTransport {
            tls_settings: Some(server_tls.clone()),
            xhttp: Some(crate::transport::xhttp::Server::new(
                Config::from_json(&serde_json::json!({
                    "mode": "packet-up",
                    "path": "/h3",
                    "scMaxEachPostBytes": 8192,
                    "scMinPostsIntervalMs": 1,
                }))
                .unwrap(),
            )),
            ..Default::default()
        };
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut listener = loop {
            match transport.bind(address).await {
                Ok(listener) => break listener,
                Err(error) => {
                    assert!(
                        tokio::time::Instant::now() < deadline,
                        "bind XHTTP/3 listener: {error}"
                    );
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        };
        let bound = listener.local_addr().unwrap();
        let (connections, alpn) = match &listener {
            InboundListener::H3(listener) => listener.counters(),
            _ => panic!("xhttp h3 inbound must bind a QUIC listener"),
        };
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _, _)) = listener.accept().await else {
                    break;
                };
                let transport = transport.clone();
                tokio::spawn(async move {
                    if let Ok(AcceptedTransport::Single(Some(mut tunnel), _)) =
                        transport.accept(stream).await
                    {
                        let mut buffer = [0; 8192];
                        loop {
                            match tunnel.read(&mut buffer).await {
                                Ok(0) | Err(_) => break,
                                Ok(count) => {
                                    if tunnel.write_all(&buffer[..count]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                });
            }
        });
        Served {
            address: bound,
            task,
            connections,
            alpn,
        }
    }

    fn client_config(port: u16, tls: TlsSettings) -> Config {
        Config::from_json(&serde_json::json!({
            "mode": "packet-up",
            "path": "/h3",
            "scMaxEachPostBytes": 8192,
            "scMinPostsIntervalMs": 1,
        }))
        .unwrap()
        .with_authority(format!("127.0.0.1:{port}"), true)
        .unwrap()
        .with_transport_settings(Some(tls), QuicParams::default())
    }

    async fn exchange(
        port: u16,
        connector: &Connector,
        client_tls: &TlsSettings,
        size: usize,
    ) -> ZeroRtt {
        let (tunnel, report) = connect_observed(
            client_config(port, client_tls.clone()),
            Arc::clone(connector),
        )
        .await
        .unwrap();
        let (mut reader, mut writer) = tokio::io::split(tunnel);
        let payload: Vec<u8> = (0..size).map(|n| (n % 251) as u8).collect();
        let expected = payload.clone();
        let sending = tokio::spawn(async move {
            writer.write_all(&payload).await.unwrap();
        });
        let mut output = vec![0; expected.len()];
        reader.read_exact(&mut output).await.unwrap();
        sending.await.unwrap();
        assert_eq!(output, expected, "0-RTT session payload mismatch");
        // Give rustls time to process the post-handshake NewSessionTicket while
        // the connection is still open; a ticket is what enables the next 0-RTT.
        tokio::time::sleep(Duration::from_millis(300)).await;
        report
    }

    /// Documents the concrete blocker for the accepted-early-data evidence: a
    /// bare quinn connection with the same compiled `TlsSettings` (server
    /// tickets enabled, client session cache installed, `enable_early_data`)
    /// does not obtain a resumable ticket from this quinn/rustls pair, so every
    /// attempt has to fall back to 1-RTT (`into_0rtt` returns `Err`). When this
    /// assertion starts failing, the resumption path finally exists and the
    /// accepted/refused branches of `open_initial_downlink` can be exercised.
    #[tokio::test]
    async fn raw_quinn_resumption_is_unavailable_in_this_harness() {
        let (server_tls, client_tls) = tls_pair("probe");
        let mut server = (*server_tls.build_server_config().unwrap()).clone();
        server.alpn_protocols = vec![b"h3".to_vec()];
        server.max_early_data_size = u32::MAX;
        let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(server).unwrap();
        let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));
        server_config.transport_config(Arc::new(quic_transport(&QuicParams::default()).unwrap()));
        let listener = quinn::Endpoint::server(server_config, ([127, 0, 0, 1], 0).into()).unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Some(connecting) = listener.accept().await {
                if let Ok(connection) = connecting.await {
                    tokio::spawn(async move {
                        let _ = connection.closed().await;
                    });
                }
            }
        });
        let mut cc = (*client_tls.build_client_config().unwrap()).clone();
        cc.alpn_protocols = vec![b"h3".to_vec()];
        cc.enable_early_data = true;
        cc.resumption = rustls::client::Resumption::in_memory_sessions(256);
        let crypto = quinn::crypto::rustls::QuicClientConfig::try_from(cc).unwrap();
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        client_config.transport_config(Arc::new(quic_transport(&QuicParams::default()).unwrap()));
        let mut early_attempts = 0;
        for attempt in 0..3 {
            let mut endpoint = quinn::Endpoint::client(([127, 0, 0, 1], 0).into()).unwrap();
            endpoint.set_default_client_config(client_config.clone());
            let connecting = endpoint.connect(addr, "127.0.0.1").unwrap();
            match connecting.into_0rtt() {
                Ok((connection, accepted)) => {
                    early_attempts += 1;
                    eprintln!(
                        "[probe] attempt {attempt} unexpectedly has 0-RTT, accepted={:?}",
                        accepted.await
                    );
                    connection.close(quinn::VarInt::from_u32(0), b"");
                }
                Err(connecting) => {
                    let connection = connecting.await.unwrap();
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    connection.close(quinn::VarInt::from_u32(0), b"");
                }
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
        assert_eq!(
            early_attempts, 0,
            "a resumable ticket became available; extend this test to exercise the accepted path"
        );
    }

    #[tokio::test]
    async fn zero_rtt_attempt_is_replay_safe_without_a_cached_ticket() {
        // 0-RTT is enabled on both ends: the server issues TLS 1.3 tickets
        // (`enableSessionResumption` + `max_early_data_size`), the client
        // installs a session cache and calls `Connecting::into_0rtt`. This
        // native harness does not yet receive a resumable ticket from the
        // quinn/rustls pair, so a fresh session must report NotAttempted and
        // still relay; no path claims Accepted without an accepted handshake.
        let (server_tls, client_tls) = tls_pair("zero-rtt");
        let probe = std::net::UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = probe.local_addr().unwrap();
        drop(probe);
        let first = start(server_tls, address).await;
        let port = first.address.port();
        let connector = connector(
            format!("127.0.0.1:{port}"),
            "127.0.0.1".into(),
            &client_tls,
            &QuicParams::default(),
        )
        .unwrap();
        assert_eq!(
            exchange(port, &connector, &client_tls, 5_000).await,
            ZeroRtt::NotAttempted,
            "without a cached ticket no early data may be claimed"
        );
        assert_eq!(
            exchange(port, &connector, &client_tls, 5_000).await,
            ZeroRtt::NotAttempted
        );
        assert_eq!(first.connections.load(Ordering::SeqCst), 2);
        let alpn = first.alpn.lock().unwrap().clone();
        assert!(
            alpn.iter().all(|protocol| protocol == "h3"),
            "server must negotiate ALPN h3: {alpn:?}"
        );
        first.task.abort();
        let _ = first.task.await;
    }
}
