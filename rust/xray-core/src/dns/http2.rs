//! Per-nameserver HTTP/2 connection ownership for Go-compatible DoH clients.
use super::wire::MAX_MESSAGE_SIZE;
use crate::transport::BoxStream;
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use http::{Method, Request, StatusCode, Uri, header};
use rand::{Rng, distributions::Alphanumeric};
use std::{
    collections::HashMap,
    future::Future,
    io::Read,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};
use std::{
    pin::Pin,
    task::{Context as TaskContext, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Mutex, watch},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

const DNS_MEDIA_TYPE: &str = "application/dns-message";
const SOURCE_IDLE: Duration = Duration::from_secs(300);
const SOURCE_READ_IDLE: Duration = Duration::from_secs(45);
const SOURCE_PING_TIMEOUT: Duration = Duration::from_secs(15);

type SessionSlot = Arc<Mutex<Option<Arc<Session>>>>;

pub(super) struct Pool {
    sessions: Arc<Mutex<HashMap<String, SessionSlot>>>,
    stop: CancellationToken,
    runtime: OnceLock<CancellationToken>,
}
impl Default for Pool {
    fn default() -> Self {
        Self {
            sessions: Default::default(),
            stop: CancellationToken::new(),
            runtime: OnceLock::new(),
        }
    }
}
impl Drop for Pool {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}
#[derive(Clone, Copy)]
struct Activity {
    active: usize,
    last_request: Instant,
    last_read: Instant,
}
struct Life {
    stop: CancellationToken,
    closed: AtomicBool,
    activity: watch::Sender<Activity>,
}
struct Session {
    sender: h2::client::SendRequest<Bytes>,
    life: Arc<Life>,
    requests: AtomicUsize,
}
impl Drop for Session {
    fn drop(&mut self) {
        self.life.stop.cancel();
    }
}
struct UseSession(Arc<Session>);
impl UseSession {
    fn new(session: Arc<Session>) -> Self {
        session.life.activity.send_modify(|activity| {
            activity.active += 1;
            activity.last_request = Instant::now();
        });
        Self(session)
    }
}
impl Drop for UseSession {
    fn drop(&mut self) {
        self.0.life.activity.send_modify(|activity| {
            activity.active -= 1;
            activity.last_request = Instant::now();
        });
    }
}
struct ReadActivity {
    stream: BoxStream,
    life: Arc<Life>,
    /// Counts reads that delivered peer bytes, so the pool can tell when the
    /// connection has consumed the peer's SETTINGS frame.
    reads: Arc<AtomicUsize>,
}
impl AsyncRead for ReadActivity {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.reads.fetch_add(1, Ordering::Release);
            self.life
                .activity
                .send_modify(|activity| activity.last_read = Instant::now());
        }
        result
    }
}
impl AsyncWrite for ReadActivity {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}
impl Pool {
    pub(super) fn attach_runtime(&self, stop: CancellationToken) {
        let _ = self.runtime.set(stop);
    }

    /// A repeatable factory is required for redirects or safe HTTP/2 retries.
    /// Each origin has independent pooled connection/setup ownership.
    pub(super) async fn exchange_with_factory<F, Fut>(
        &self,
        uri: &Uri,
        query: &[u8],
        mut connect: F,
    ) -> Result<Vec<u8>>
    where
        F: FnMut(Uri) -> Fut,
        Fut: Future<Output = Result<BoxStream>>,
    {
        exchange_redirects(self, uri, query, &mut connect).await
    }

    async fn session<F, Fut>(&self, uri: &Uri, connect: &mut F) -> Result<Arc<Session>>
    where
        F: FnMut(Uri) -> Fut,
        Fut: Future<Output = Result<BoxStream>>,
    {
        let key = origin(uri)?;
        let slot = {
            let mut slots = self.sessions.lock().await;
            slots.retain(|_, slot| {
                Arc::strong_count(slot) > 1
                    || match slot.try_lock() {
                        Ok(cached) => cached
                            .as_ref()
                            .is_some_and(|session| !session.life.closed.load(Ordering::Acquire)),
                        Err(_) => true,
                    }
            });
            slots.entry(key.clone()).or_default().clone()
        };
        let session = {
            let mut cached = slot.lock().await;
            if let Some(session) = cached
                .as_ref()
                .filter(|session| !session.life.closed.load(Ordering::Acquire))
            {
                session.clone()
            } else {
                let stream = connect(uri.clone()).await?;
                let now = Instant::now();
                let (activity, mut receiver) = watch::channel(Activity {
                    active: 0,
                    last_request: now,
                    last_read: now,
                });
                let life = Arc::new(Life {
                    stop: CancellationToken::new(),
                    closed: AtomicBool::new(false),
                    activity,
                });
                let reads = Arc::new(AtomicUsize::new(0));
                let (sender, mut connection) = h2::client::Builder::new()
                    .enable_push(false)
                    .max_header_list_size(16 * 1024)
                    .max_send_buffer_size(MAX_MESSAGE_SIZE)
                    .handshake::<_, Bytes>(ReadActivity {
                        stream,
                        life: life.clone(),
                        reads: Arc::clone(&reads),
                    })
                    .await
                    .context("DNS HTTP/2 handshake failed")?;
                // h2 finishes its handshake once the client preface is written
                // and acknowledges the peer's SETTINGS only from the connection
                // future, so a session published immediately can carry a
                // request onto the wire ahead of that acknowledgement. Go
                // acknowledges SETTINGS from its read loop (transport.go
                // handleSettings), before the round trip writes headers. The
                // order matters on the wire: a peer that closes right after
                // answering (e.g. with GOAWAY) resets a socket that still holds
                // the late acknowledgement, and a Windows reset discards the
                // GOAWAY that was already received. The peer's SETTINGS is the
                // first frame it sends (RFC 9113 3.4), so wait for the
                // connection to consume it before publishing.
                let mut ended = None;
                std::future::poll_fn(|cx| {
                    let before = reads.load(Ordering::Acquire);
                    match Pin::new(&mut connection).poll(cx) {
                        Poll::Ready(result) => {
                            ended = Some(result);
                            Poll::Ready(())
                        }
                        // Reading peer bytes makes the connection acknowledge
                        // the SETTINGS, and that poll flushes the codec before
                        // it returns.
                        Poll::Pending if reads.load(Ordering::Acquire) > before => Poll::Ready(()),
                        Poll::Pending => Poll::Pending,
                    }
                })
                .await;
                if let Some(result) = ended {
                    result.context("DNS HTTP/2 handshake failed")?;
                    bail!("DNS HTTP/2 peer closed before its SETTINGS frame");
                }
                let mut ping = connection
                    .ping_pong()
                    .expect("new h2 connection owns ping handle");
                let session = Arc::new(Session {
                    sender,
                    life: life.clone(),
                    requests: AtomicUsize::new(0),
                });
                let stop = self.stop.clone();
                let runtime = self.runtime.get().cloned().unwrap_or_default();
                let slots = Arc::downgrade(&self.sessions);
                let weak_slot = Arc::downgrade(&slot);
                tokio::spawn(async move {
                    let monitor = async {
                        loop {
                            let state = *receiver.borrow_and_update();
                            tokio::select! {
                                biased;
                                _ = life.stop.cancelled() => break,
                                _ = stop.cancelled() => break,
                                _ = runtime.cancelled() => break,
                                changed = receiver.changed() => if changed.is_err() { break; },
                                _ = tokio::time::sleep_until(state.last_request + SOURCE_IDLE), if state.active == 0 => break,
                            }
                        }
                    };
                    let keepalive = async {
                        loop {
                            let last = life.activity.borrow().last_read;
                            tokio::time::sleep_until(last + SOURCE_READ_IDLE).await;
                            if life.activity.borrow().last_read > last {
                                continue;
                            }
                            if !matches!(
                                tokio::time::timeout(
                                    SOURCE_PING_TIMEOUT,
                                    ping.ping(h2::Ping::opaque())
                                )
                                .await,
                                Ok(Ok(_))
                            ) {
                                break;
                            }
                        }
                    };
                    tokio::pin!(monitor, keepalive);
                    tokio::select! {
                        _ = &mut connection => (),
                        _ = &mut monitor => (),
                        _ = &mut keepalive => (),
                    }
                    life.closed.store(true, Ordering::Release);
                    // A stale driver's completion cannot erase a replacement
                    // connection published for this origin.
                    if let (Some(slots), Some(slot)) = (slots.upgrade(), weak_slot.upgrade()) {
                        let mut cached = slot.lock().await;
                        if cached
                            .as_ref()
                            .is_some_and(|session| Arc::ptr_eq(&session.life, &life))
                        {
                            cached.take();
                            let mut slots = slots.lock().await;
                            if slots
                                .get(&key)
                                .is_some_and(|current| Arc::ptr_eq(current, &slot))
                            {
                                slots.remove(&key);
                            }
                        }
                    }
                });
                *cached = Some(session.clone());
                session
            }
        };
        Ok(session)
    }
}

fn origin(uri: &Uri) -> Result<String> {
    ensure!(
        uri.scheme_str() == Some("https"),
        "DNS-over-HTTPS redirect requires HTTPS scheme"
    );
    Ok(format!(
        "{}:{}",
        uri.host()
            .context("DNS HTTPS URI host missing")?
            .to_ascii_lowercase(),
        uri.port_u16().unwrap_or(443)
    ))
}

async fn exchange_redirects<F, Fut>(
    pool: &Pool,
    original: &Uri,
    query: &[u8],
    connect: &mut F,
) -> Result<Vec<u8>>
where
    F: FnMut(Uri) -> Fut,
    Fut: Future<Output = Result<BoxStream>>,
{
    let mut uri = original.clone();
    let mut method = Method::POST;
    let mut body = Some(query);
    let mut referer = None;
    let initial_headers = crate::transport::headers::fetch_headers();
    // Go creates these initial headers once and copies them on every redirect
    // and replay; POST-to-GET drops body headers permanently.
    let padding_length =
        (rand::thread_rng().gen_range(100..1000) as f64 * 1.2493702770780857) as usize;
    let padding: String = rand::thread_rng()
        .sample_iter(Alphanumeric)
        .take(padding_length)
        .map(char::from)
        .collect();
    for redirect in 0..10 {
        let mut request = Request::builder()
            .method(method.clone())
            .uri(uri.clone())
            .header(header::ACCEPT, DNS_MEDIA_TYPE)
            .header(header::ACCEPT_ENCODING, "gzip")
            .header("x-padding", &padding);
        if body.is_some() {
            request = request.header(header::CONTENT_TYPE, DNS_MEDIA_TYPE);
        }
        if let Some(referer) = &referer {
            request = request.header(header::REFERER, referer);
        }
        if let Some(body) = body {
            request = request.header(header::CONTENT_LENGTH, body.len());
        }
        let mut request = request.body(())?;
        request.headers_mut().extend(initial_headers.clone());
        let (response, _used) = round_trip(pool, &uri, &request, body, connect).await?;
        let status = response.status();
        let location = response
            .headers()
            .get(header::LOCATION)
            .map(|value| value.to_str().map(str::to_owned))
            .transpose()?;
        if matches!(status.as_u16(), 301 | 302 | 303 | 307 | 308) {
            let Some(location) = location.filter(|location| !location.is_empty()) else {
                bail!("DNS-over-HTTPS returned HTTP {status}");
            };
            ensure!(redirect < 9, "DNS-over-HTTPS stopped after 10 redirects");
            discard_redirect(response).await;
            let from = reqwest::Url::parse(&uri.to_string())?;
            let mut next = from.join(&location)?;
            ensure!(
                next.scheme() == "https",
                "DNS-over-HTTPS redirect requires HTTPS scheme"
            );
            // URL fragments are client-side and never belong in an h2 target.
            next.set_fragment(None);
            let mut previous = from;
            previous.set_username("").ok();
            previous.set_password(None).ok();
            previous.set_fragment(None);
            referer = Some(previous.to_string());
            if matches!(status.as_u16(), 301..=303) {
                method = Method::GET;
                body = None;
            }
            uri = next.as_str().parse()?;
            continue;
        }
        ensure!(
            status == StatusCode::OK,
            "DNS-over-HTTPS returned HTTP {status}"
        );
        let payload = read_response(response).await?;
        ensure!(
            payload.len() >= 12,
            "DNS-over-HTTPS body shorter than DNS header"
        );
        return Ok(payload);
    }
    unreachable!("redirect limit handled before continuing")
}

/// x/net/http2 v0.59.0 retries only unusable connections, unprocessed GOAWAY
/// requests, and REFUSED_STREAM. DNS POST has Go GetBody-equivalent replay data.
async fn round_trip<F, Fut>(
    pool: &Pool,
    uri: &Uri,
    request: &Request<()>,
    body: Option<&[u8]>,
    connect: &mut F,
) -> Result<(http::Response<h2::RecvStream>, UseSession)>
where
    F: FnMut(Uri) -> Fut,
    Fut: Future<Output = Result<BoxStream>>,
{
    for retry in 0..=7 {
        let session = pool.session(uri, connect).await?;
        let used = UseSession::new(session.clone());
        let reused = session.requests.fetch_add(1, Ordering::Relaxed) != 0;
        let mut before_send = true;
        let result = async {
            let mut sender = session.sender.clone().ready().await?;
            let mut replay = Request::new(());
            *replay.method_mut() = request.method().clone();
            *replay.uri_mut() = request.uri().clone();
            *replay.headers_mut() = request.headers().clone();
            let (response, mut send) = sender.send_request(replay, body.is_none())?;
            before_send = false;
            if let Some(body) = body {
                send.send_data(Bytes::copy_from_slice(body), true)?;
            }
            response.await
        }
        .await;
        match result {
            Ok(response) => return Ok((response, used)),
            Err(error) => {
                drop(used);
                let unusable = before_send && reused && error.is_io();
                let refused = error.is_reset()
                    && error.is_remote()
                    && error.reason() == Some(h2::Reason::REFUSED_STREAM);
                let go_away = error.is_go_away()
                    && error.is_remote()
                    && (reused || error.reason() == Some(h2::Reason::NO_ERROR));
                if retry > 6 || !(unusable || refused || go_away) {
                    return Err(error).context("DNS HTTP/2 response headers failed");
                }
                if unusable || go_away {
                    session.life.closed.store(true, Ordering::Release);
                    if unusable {
                        session.life.stop.cancel();
                    }
                }
                // The source retries immediately once; later attempts use
                // its integer-second exponential backoff plus 10% jitter.
                if retry != 0 {
                    let base = (1u64 << (retry - 1)) as f64;
                    let seconds = (base + base * 0.1 * rand::thread_rng().r#gen::<f64>()) as u64;
                    tokio::time::sleep(Duration::from_secs(seconds)).await;
                }
            }
        }
    }
    unreachable!("last attempt returns its error")
}

/// net/http.Client slurps at most2KiB only for small/unknown redirect
/// bodies, ignores drain errors, then closes the previous response stream.
async fn discard_redirect(response: http::Response<h2::RecvStream>) {
    let length = response
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<usize>().ok());
    if length.is_some_and(|length| length > 2048) {
        return;
    }
    let mut body = response.into_body();
    let mut remaining: usize = 2048;
    while remaining != 0 {
        let Some(Ok(chunk)) = body.data().await else {
            break;
        };
        remaining = remaining.saturating_sub(chunk.len());
        let _ = body.flow_control().release_capacity(chunk.len());
    }
}

async fn read_response(response: http::Response<h2::RecvStream>) -> Result<Vec<u8>> {
    let compressed = response
        .headers()
        .get(header::CONTENT_ENCODING)
        .is_some_and(|value| value.as_bytes().eq_ignore_ascii_case(b"gzip"));
    let lengths: Vec<_> = response
        .headers()
        .get_all(header::CONTENT_LENGTH)
        .iter()
        .collect();
    ensure!(
        lengths.len() <= 1,
        "duplicate DNS-over-HTTPS Content-Length"
    );
    let expected = lengths
        .first()
        .map(|value| {
            value
                .to_str()?
                .parse::<usize>()
                .context("invalid DNS-over-HTTPS Content-Length")
        })
        .transpose()?;
    if let Some(expected) = expected {
        ensure!(
            expected <= MAX_MESSAGE_SIZE,
            "DNS-over-HTTPS body exceeds DNS wire bounds"
        );
    }
    let mut body = response.into_body();
    let mut output = Vec::with_capacity(expected.unwrap_or(512));
    while let Some(chunk) = body.data().await {
        let chunk = chunk.context("DNS-over-HTTPS response body failed")?;
        ensure!(
            chunk.len() <= MAX_MESSAGE_SIZE.saturating_sub(output.len()),
            "DNS-over-HTTPS body exceeds DNS wire limit"
        );
        output.extend_from_slice(&chunk);
        body.flow_control().release_capacity(chunk.len())?;
    }
    let _ = body.trailers().await?;
    if let Some(expected) = expected {
        ensure!(
            output.len() == expected,
            "DNS-over-HTTPS Content-Length mismatch"
        );
    }
    if compressed {
        let mut decompressed = Vec::new();
        flate2::read::MultiGzDecoder::new(output.as_slice())
            .take(MAX_MESSAGE_SIZE as u64 + 1)
            .read_to_end(&mut decompressed)
            .context("invalid DNS-over-HTTPS gzip body")?;
        ensure!(
            decompressed.len() <= MAX_MESSAGE_SIZE,
            "decompressed DNS-over-HTTPS body exceeds DNS wire limit"
        );
        output = decompressed;
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::sync::Mutex;
    use std::sync::atomic::AtomicUsize;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    /// The HTTP/2 client connection preface (RFC 7540 §3.5).
    const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
    const FRAME_SETTINGS: u8 = 0x4;
    const FRAME_HEADERS: u8 = 0x1;
    const FRAME_DATA: u8 = 0x0;
    const FRAME_GOAWAY: u8 = 0x7;
    const FLAG_END_STREAM: u8 = 0x1;
    const FLAG_ACK: u8 = 0x1;
    const FLAG_END_HEADERS: u8 = 0x4;

    /// `:status: 200` as the HPACK static-table index 8.
    const STATUS_OK: &[u8] = &[0x88];

    fn frame(kind: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
        let length = payload.len() as u32;
        let mut bytes = Vec::with_capacity(9 + payload.len());
        bytes.extend_from_slice(&length.to_be_bytes()[1..]);
        bytes.push(kind);
        bytes.push(flags);
        bytes.extend_from_slice(&(stream & 0x7fff_ffff).to_be_bytes());
        bytes.extend_from_slice(payload);
        bytes
    }

    /// The frame as the fixture's frame reader classifies it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Seen {
        Settings,
        SettingsAck,
        Headers,
        Data,
        GoAway,
        Other(u8),
    }

    async fn read_frame(stream: &mut TcpStream) -> Option<(u8, u8, u32, Vec<u8>)> {
        let mut header = [0_u8; 9];
        stream.read_exact(&mut header).await.ok()?;
        let length = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
        let mut payload = vec![0_u8; length];
        stream.read_exact(&mut payload).await.ok()?;
        Some((
            header[3],
            header[4],
            u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff,
            payload,
        ))
    }

    /// Everything the fixture observed, in order.
    #[derive(Default)]
    struct Fixture {
        connections: AtomicUsize,
        frames: Mutex<Vec<(usize, Seen)>>,
        requests: Mutex<Vec<(usize, Vec<u8>)>>,
    }

    impl Fixture {
        fn record(&self, connection: usize, seen: Seen) {
            self.frames.lock().unwrap().push((connection, seen));
        }

        fn seen(&self, connection: usize) -> Vec<Seen> {
            self.frames
                .lock()
                .unwrap()
                .iter()
                .filter(|(index, _)| *index == connection)
                .map(|(_, seen)| *seen)
                .collect()
        }
    }

    /// The interop fixture's `goaway` case: the first request is answered
    /// with `GOAWAY(last_stream_id = 0, NO_ERROR)` and the connection is
    /// closed immediately; later requests are answered on a new connection.
    async fn goaway_fixture(listener: TcpListener, fixture: Arc<Fixture>) {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let connection = fixture.connections.fetch_add(1, Ordering::SeqCst) + 1;
            let fixture = Arc::clone(&fixture);
            tokio::spawn(async move {
                let mut preface = [0_u8; PREFACE.len()];
                if stream.read_exact(&mut preface).await.is_err() || preface != PREFACE {
                    return;
                }
                if stream
                    .write_all(&frame(FRAME_SETTINGS, 0, 0, &[]))
                    .await
                    .is_err()
                {
                    return;
                }
                loop {
                    let Some((kind, flags, id, payload)) = read_frame(&mut stream).await else {
                        return;
                    };
                    match kind {
                        FRAME_SETTINGS => {
                            if flags & FLAG_ACK != 0 {
                                fixture.record(connection, Seen::SettingsAck);
                            } else {
                                fixture.record(connection, Seen::Settings);
                                let _ = stream
                                    .write_all(&frame(FRAME_SETTINGS, FLAG_ACK, 0, &[]))
                                    .await;
                            }
                        }
                        FRAME_HEADERS => fixture.record(connection, Seen::Headers),
                        FRAME_DATA => {
                            fixture.record(connection, Seen::Data);
                            if flags & FLAG_END_STREAM == 0 {
                                continue;
                            }
                            let number = {
                                let mut requests = fixture.requests.lock().unwrap();
                                requests.push((connection, payload));
                                requests.len()
                            };
                            if number == 1 {
                                fixture.record(connection, Seen::GoAway);
                                let _ = stream
                                    .write_all(&frame(
                                        FRAME_GOAWAY,
                                        0,
                                        0,
                                        &[0, 0, 0, 0, 0, 0, 0, 0],
                                    ))
                                    .await;
                                return;
                            }
                            let body = b"dns-answer-bytes";
                            let _ = stream
                                .write_all(&frame(FRAME_HEADERS, FLAG_END_HEADERS, id, STATUS_OK))
                                .await;
                            let _ = stream
                                .write_all(&frame(FRAME_DATA, FLAG_END_STREAM, id, body))
                                .await;
                        }
                        other => fixture.record(connection, Seen::Other(other)),
                    }
                }
            });
        }
    }

    /// A GOAWAY that names our request as unprocessed must retire the
    /// connection and replay the idempotent DNS request on a fresh one, like
    /// Go's `roundTripViaPool` + `handleGoAway` (transport.go). The fixture
    /// closes as soon as it answers, so the client's SETTINGS acknowledgement
    /// has to be on the wire before the request: a peer that closes on a
    /// socket holding the late ack resets the connection, and a Windows reset
    /// discards the GOAWAY that was already received.
    #[tokio::test]
    async fn goaway_on_an_unprocessed_dns_request_retires_and_retries_on_a_new_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let fixture = Arc::new(Fixture::default());
        let server = tokio::spawn(goaway_fixture(listener, Arc::clone(&fixture)));
        let query = b"the-same-dns-query-bytes".to_vec();
        let dialed = Arc::new(AtomicUsize::new(0));
        let pool = Pool::default();
        let uri: Uri = format!("https://resolver.parity.test:{port}/dns-query")
            .parse()
            .unwrap();
        let answer = tokio::time::timeout(Duration::from_secs(10), {
            let dialed = Arc::clone(&dialed);
            let query = query.clone();
            async move {
                pool.exchange_with_factory(&uri, &query, |_| {
                    let dialed = Arc::clone(&dialed);
                    async move {
                        let stream = TcpStream::connect(("127.0.0.1", port)).await?;
                        dialed.fetch_add(1, Ordering::SeqCst);
                        Ok(Box::new(stream) as BoxStream)
                    }
                })
                .await
            }
        })
        .await
        .expect("a GOAWAY retry must not hang")
        .expect("the retried query must be answered");
        assert_eq!(answer, b"dns-answer-bytes");
        server.abort();

        // The failed request was replayed unchanged on a second connection.
        assert_eq!(dialed.load(Ordering::SeqCst), 2);
        let requests = fixture.requests.lock().unwrap().clone();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].1, query);
        assert_eq!(requests[1].1, query);
        assert_ne!(requests[0].0, requests[1].0);
        // The fixture only ever answers with GOAWAY on the first connection.
        assert_eq!(fixture.seen(requests[0].0).last(), Some(&Seen::GoAway));
        assert_eq!(
            fixture
                .seen(requests[1].0)
                .iter()
                .take(4)
                .copied()
                .collect::<Vec<_>>(),
            [Seen::Settings, Seen::SettingsAck, Seen::Headers, Seen::Data]
        );
        // Both connections acknowledge the peer's SETTINGS before the request:
        // Go's read loop writes the ack as it handles SETTINGS, so a request
        // never reaches the peer ahead of it.
        for connection in [requests[0].0, requests[1].0] {
            let seen = fixture.seen(connection);
            let ack = seen.iter().position(|entry| *entry == Seen::SettingsAck);
            let headers = seen.iter().position(|entry| *entry == Seen::Headers);
            assert!(
                ack.is_some() && ack < headers,
                "connection {connection} sent the request before its SETTINGS ack: {seen:?}"
            );
        }
    }
}
