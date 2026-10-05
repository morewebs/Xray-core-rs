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
                let (sender, mut connection) = h2::client::Builder::new()
                    .enable_push(false)
                    .max_header_list_size(16 * 1024)
                    .max_send_buffer_size(MAX_MESSAGE_SIZE)
                    .handshake::<_, Bytes>(ReadActivity {
                        stream,
                        life: life.clone(),
                    })
                    .await
                    .context("DNS HTTP/2 handshake failed")?;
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
