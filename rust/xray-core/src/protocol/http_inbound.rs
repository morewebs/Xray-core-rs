//! Plain-HTTP forward-proxy driver: Go's per-request keep-alive loop.
//!
//! CONTRACT (measured against `proxy/http/server.go` at b032f4c6 and its
//! reference binary): an inbound connection whose first request is plain (not
//! `CONNECT`) is served by the loop at `ProcessWithFirstbyte`'s `Start:` label
//! (server.go L111-170), not by one dispatch per connection:
//!
//! 1. read one request (`protocol::http::handshake_with_keep_alive`);
//! 2. dispatch that request to its own destination and relay exactly its
//!    response — Go's `handlePlainHTTP` (L204-310) opens a fresh upstream link
//!    per request and closes the upstream write side once the request is done;
//! 3. rewrite the response for the client: `RemoveHopByHopHeaders`
//!    (common/protocol/http/headers.go L42-66) first, then, when the response
//!    carries a known `Content-Length`, `Connection: keep-alive`,
//!    `Keep-Alive: timeout=60` and `Proxy-Connection: keep-alive`; otherwise the
//!    response closes the client connection. Forward 1xx responses to the client
//!    verbatim before reading the final response (server.go L314-342). A response
//!    that cannot be read becomes a 503 with both close headers (L283-296);
//! 4. keep the client connection only when the request carried
//!    `Proxy-Connection: keep-alive` *and* step 3 produced a keep-alive response
//!    (`errWaitAnother`), then go to 1.
//!
//! Measured oracle on one client connection (two absolute-URI requests to two
//! different origins, reference Go binary): each origin received
//! `GET /path?q=1 HTTP/1.1\r\nHost: <authority>\r\nConnection: close\r\n…` and the
//! client received, for each request,
//! `HTTP/1.1 200 OK\r\nContent-Length: <n>\r\nConnection: keep-alive\r\nKeep-Alive: timeout=60\r\nProxy-Connection: keep-alive\r\n<remaining headers sorted>\r\n\r\n<body>`.
//!
//! The runtime supplies the one-request exchange as a callback
//! (`runtime::http_forward_exchange` wrapping the unchanged `dispatch_common`),
//! so this module names no dispatcher type. The exchange runs against one half
//! of a duplex pair and this loop frames the response from the other half.
//!
//! NARROWED: a request whose body bytes are still on the wire after the head
//! (a non-empty `Content-Length` beyond what the handshake already read, or
//! `Transfer-Encoding: chunked`) is served by the one-shot path — the whole
//! connection is handed to the exchange and the client connection closes with the
//! response. Go would loop instead. The keep-alive path covers every request
//! without a remaining body, which is what a proxy client sends for GET/HEAD.

use std::{future::Future, pin::Pin, task::Poll};

use anyhow::{Context, Result, bail, ensure};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::config::HttpSettings;
use crate::protocol::{self, Reply};
use crate::transport::BoxStream;

/// Request head bound, matching `protocol::http`'s 32 KiB limit.
const MAX_HEADER: usize = 32 * 1024;
/// Body relay buffer.
const COPY: usize = 16 * 1024;
/// Duplex capacity between this loop and one runtime exchange.
const DUPLEX: usize = 64 * 1024;
/// Go's 503 for a response it could not read (`server.go` L283-296).
pub(crate) const UNSERVICEABLE: &str = "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nProxy-Connection: close\r\nContent-Length: 0\r\n\r\n";

/// Serve the connection until Go would close it.
///
/// `first` is the request the inbound handshake already read together with the
/// client's keep-alive request; `exchange` performs exactly one dispatch and
/// relays its complete response onto the stream it is handed.
pub(crate) async fn serve<S, F, Fut>(
    mut stream: S,
    first: (protocol::Request, bool),
    settings: &HttpSettings,
    mut exchange: F,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: FnMut(BoxStream, protocol::Request) -> Fut,
    Fut: Future<Output = Result<()>>,
{
    let mut next = Some(first);
    loop {
        let (request, client_keep_alive) = match next.take() {
            Some(pair) => pair,
            None => match protocol::http::handshake_with_keep_alive(&mut stream, settings).await {
                Ok(pair) => pair,
                // Go's loop returns the read error: the client closed or sent
                // something that is not another request.
                Err(error) => {
                    tracing::debug!(%error, "plain HTTP keep-alive connection ended");
                    return Ok(());
                }
            },
        };
        if !matches!(request.reply, Reply::HttpForward) {
            bail!("only plain forward-proxy requests loop on one connection");
        }
        if request_body_remaining(&request)? {
            // NARROWED (see the module docs): a body still on the wire keeps the
            // one-shot behaviour.
            tracing::debug!("plain HTTP request body keeps the one-shot path");
            return exchange(Box::new(stream), request).await;
        }

        // Go's `readResponse` never reads a body for HEAD, whatever the head says.
        let head_request = request
            .attributes
            .get(":method")
            .is_some_and(|method| method.eq_ignore_ascii_case("HEAD"));
        let (mine, core) = tokio::io::duplex(DUPLEX);
        let (mut mine_read, mut mine_write) = tokio::io::split(mine);
        // `initial_payload` carries the head and every byte already read, so the
        // upstream request is complete and its write side can close now.
        mine_write.shutdown().await?;
        let outcome = {
            let exchange = exchange(Box::new(core), request);
            tokio::pin!(exchange);
            let relay = relay_response(&mut mine_read, &mut stream, head_request);
            tokio::pin!(relay);
            let mut exchange_done = false;
            loop {
                tokio::select! {
                    biased;
                    relayed = &mut relay => break relayed?,
                    result = &mut exchange, if !exchange_done => {
                        exchange_done = true;
                        // The upstream half is gone; whatever response bytes it
                        // produced are already in the duplex and the relay drains
                        // them (an empty response becomes Go's 503).
                        if let Err(error) = result {
                            tracing::debug!(%error, "plain HTTP upstream exchange ended early");
                        }
                    }
                }
            }
        };
        // The exchange future is dropped here, which tears down an upstream that
        // ignored `Connection: close`; the response has already been relayed.
        if !(client_keep_alive && outcome == Outcome::KeepAlive) {
            return Ok(());
        }
    }
}

/// Whether the request still has body bytes on the wire after its head.
fn request_body_remaining(request: &protocol::Request) -> Result<bool> {
    let payload = &request.initial_payload;
    let Some(end) = payload.windows(4).position(|window| window == b"\r\n\r\n") else {
        bail!("forwarded request head is missing its terminator");
    };
    let head =
        std::str::from_utf8(&payload[..end]).context("forwarded request head is not ASCII")?;
    let read_ahead = payload.len() - (end + 4);
    if head
        .lines()
        .any(|line| line.to_ascii_lowercase().starts_with("transfer-encoding:"))
    {
        // Chunk framing is never parsed here, so a chunked body always keeps the
        // one-shot path rather than being mistaken for the next request.
        return Ok(true);
    }
    let declared = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("content-length")
                .then(|| value.trim().parse::<u64>().ok())?
        })
        .unwrap_or(0);
    Ok(declared > read_ahead as u64)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Outcome {
    KeepAlive,
    Close,
}

#[derive(Clone, Copy, Debug)]
enum Framing {
    /// A known body length: Go keeps the client connection alive.
    Length(u64),
    /// Chunked: Go sets `ContentLength = -1` and closes.
    Chunked,
    /// No framing: the body runs to EOF and Go closes.
    UntilEof,
}

impl Framing {
    fn outcome(self) -> Outcome {
        match self {
            Self::Length(_) => Outcome::KeepAlive,
            Self::Chunked | Self::UntilEof => Outcome::Close,
        }
    }
}

/// Relay exactly one response, rewriting its headers the way Go does.
async fn relay_response<R, W>(from: &mut R, to: &mut W, head_request: bool) -> Result<Outcome>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut pending: Vec<u8> = Vec::new();
    loop {
        let (head, surplus) = match read_head(from, std::mem::take(&mut pending)).await {
            Ok(head) => head,
            Err(error) => {
                // Go's responseDone: an unreadable response becomes a 503.
                tracing::debug!(%error, "plain HTTP response unreadable");
                to.write_all(UNSERVICEABLE.as_bytes()).await?;
                to.flush().await?;
                return Ok(Outcome::Close);
            }
        };
        let Some(response) = Response::parse(&head)? else {
            to.write_all(UNSERVICEABLE.as_bytes()).await?;
            to.flush().await?;
            return Ok(Outcome::Close);
        };
        if (100..200).contains(&response.code) {
            // Go forwards 1xx verbatim and then reads the real response; any
            // bytes read past it belong to that next response.
            to.write_all(&head).await?;
            pending = surplus;
            continue;
        }
        let framing = response.framing()?;
        write_head(to, &response, framing).await?;
        // A HEAD response announces the body but the origin sends none.
        if !head_request {
            let mut body = Replayed {
                prefix: &surplus,
                inner: from,
            };
            relay_body(&mut body, to, framing).await?;
        }
        to.flush().await?;
        return Ok(if head_request {
            Framing::Length(0).outcome()
        } else {
            framing.outcome()
        });
    }
}

/// One parsed response head.
struct Response {
    version_minor: u8,
    code: u16,
    reason: String,
    /// Lower-cased name, canonical rendering name, value; in arrival order.
    headers: Vec<(String, String, String)>,
}

impl Response {
    fn parse(head: &[u8]) -> Result<Option<Self>> {
        let mut slots = [httparse::EMPTY_HEADER; 128];
        let mut response = httparse::Response::new(&mut slots);
        let parsed = response.parse(head)?;
        if parsed.is_partial() {
            bail!("plain HTTP response head is partial");
        }
        let Some(code) = response.code else {
            return Ok(None);
        };
        let headers = response
            .headers
            .iter()
            .map(|header| {
                (
                    header.name.to_ascii_lowercase(),
                    canonical_header_name(header.name),
                    String::from_utf8_lossy(header.value).trim().to_owned(),
                )
            })
            .collect();
        Ok(Some(Self {
            version_minor: match response.version {
                Some(0) => 0,
                _ => 1,
            },
            code,
            reason: response.reason.unwrap_or_default().to_owned(),
            headers,
        }))
    }

    fn framing(&self) -> Result<Framing> {
        // Go's `ReadResponse` fixes these statuses at length zero: they never
        // carry a body even without a Content-Length header.
        if matches!(self.code, 204 | 304) {
            return Ok(Framing::Length(0));
        }
        let chunked = self.headers.iter().any(|(name, _, value)| {
            name == "transfer-encoding" && value.to_ascii_lowercase().contains("chunked")
        });
        if chunked {
            return Ok(Framing::Chunked);
        }
        Ok(self
            .headers
            .iter()
            .find(|(name, _, _)| name == "content-length")
            .map(|(_, _, value)| {
                value
                    .parse::<u64>()
                    .map(Framing::Length)
                    .with_context(|| format!("invalid Content-Length {value}"))
            })
            .transpose()?
            .unwrap_or(Framing::UntilEof))
    }

    fn value(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(lower, _, _)| lower == name)
            .map(|(_, _, value)| value.as_str())
    }
}

/// Write the client-facing head: hop-by-hop stripped, then Go's keep-alive or
/// close headers, with the framing header first and the rest sorted by name.
async fn write_head<W: AsyncWrite + Unpin>(
    to: &mut W,
    response: &Response,
    framing: Framing,
) -> Result<()> {
    use std::fmt::Write as _;
    let mut head = format!(
        "HTTP/1.{} {:03} {}\r\n",
        response.version_minor, response.code, response.reason
    );
    match framing {
        Framing::Length(length) => {
            let _ = write!(head, "Content-Length: {length}\r\n");
        }
        Framing::Chunked => head.push_str("Transfer-Encoding: chunked\r\n"),
        Framing::UntilEof => {}
    }
    let stripped = hop_by_hop(response.value("connection"));
    // Go's `Header.Set` for the keep-alive trio replaces the origin's values, and
    // a close response drops the transport headers it just stripped.
    let overwritten: &[&str] = match framing {
        Framing::Length(_) => &["connection", "keep-alive", "proxy-connection"],
        Framing::Chunked | Framing::UntilEof => &["connection"],
    };
    let mut headers = response
        .headers
        .iter()
        .filter(|(lower, _, _)| !stripped.iter().any(|name| name == lower))
        .filter(|(lower, _, _)| !overwritten.contains(&lower.as_str()))
        .filter(|(lower, _, _)| lower != "content-length" && lower != "transfer-encoding")
        .cloned()
        .collect::<Vec<_>>();
    let mut added = match framing {
        Framing::Length(_) => vec![
            (
                "connection".to_owned(),
                "Connection".to_owned(),
                "keep-alive".to_owned(),
            ),
            (
                "keep-alive".to_owned(),
                "Keep-Alive".to_owned(),
                "timeout=60".to_owned(),
            ),
            (
                "proxy-connection".to_owned(),
                "Proxy-Connection".to_owned(),
                "keep-alive".to_owned(),
            ),
        ],
        Framing::Chunked | Framing::UntilEof => vec![(
            "connection".to_owned(),
            "Connection".to_owned(),
            "close".to_owned(),
        )],
    };
    headers.append(&mut added);
    // Go writes response headers through `Header.Write`, which sorts by name.
    headers.sort_by(|left, right| left.0.cmp(&right.0));
    for (_, name, value) in headers {
        let _ = write!(head, "{name}: {value}\r\n");
    }
    head.push_str("\r\n");
    to.write_all(head.as_bytes()).await?;
    Ok(())
}

/// Copy the response body according to its framing.
async fn relay_body<R, W>(from: &mut R, to: &mut W, framing: Framing) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    match framing {
        Framing::Length(length) => copy_exact(from, to, length).await,
        Framing::UntilEof => {
            let mut buffer = vec![0; COPY];
            loop {
                let count = from.read(&mut buffer).await?;
                if count == 0 {
                    return Ok(());
                }
                to.write_all(&buffer[..count]).await?;
            }
        }
        Framing::Chunked => relay_chunks(from, to).await,
    }
}

async fn copy_exact<R, W>(from: &mut R, to: &mut W, mut remaining: u64) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buffer = vec![0; COPY];
    while remaining > 0 {
        let want = remaining.min(buffer.len() as u64) as usize;
        let count = from.read(&mut buffer[..want]).await?;
        ensure!(
            count != 0,
            "plain HTTP body ended before its Content-Length"
        );
        to.write_all(&buffer[..count]).await?;
        remaining -= count as u64;
    }
    Ok(())
}

/// Relay chunk framing verbatim, including any trailer section.
async fn relay_chunks<R, W>(from: &mut R, to: &mut W) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    loop {
        let line = read_line(from).await?;
        let size_text = line.split(|byte| *byte == b';').next().unwrap_or(&line);
        let size = u64::from_str_radix(
            std::str::from_utf8(size_text)
                .context("chunk size is not ASCII")?
                .trim(),
            16,
        )
        .context("invalid chunk size")?;
        to.write_all(&line).await?;
        if size == 0 {
            // Trailer section up to the terminating empty line.
            loop {
                let trailer = read_line(from).await?;
                let empty = trailer == b"\r\n";
                to.write_all(&trailer).await?;
                if empty {
                    return Ok(());
                }
            }
        }
        copy_exact(from, to, size).await?;
        let terminator = read_line(from).await?;
        ensure!(
            terminator == b"\r\n",
            "chunk body is missing its terminator"
        );
        to.write_all(&terminator).await?;
    }
}

/// Read one line including its CRLF.
async fn read_line<R: AsyncRead + Unpin>(from: &mut R) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let mut byte = [0];
        let count = from.read(&mut byte).await?;
        ensure!(count != 0, "plain HTTP chunk framing ended early");
        line.push(byte[0]);
        if line.ends_with(b"\r\n") {
            return Ok(line);
        }
        ensure!(
            line.len() <= MAX_HEADER,
            "plain HTTP chunk header too large"
        );
    }
}

/// Read one response head including its terminating CRLFCRLF.
///
/// Returns the head and any bytes read past it: a response head and its body
/// routinely arrive in one read, and those body bytes must be relayed, not lost.
async fn read_head<R: AsyncRead + Unpin>(
    from: &mut R,
    pending: Vec<u8>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut head = pending;
    loop {
        if let Some(end) = head.windows(4).position(|window| window == b"\r\n\r\n") {
            let surplus = head.split_off(end + 4);
            return Ok((head, surplus));
        }
        ensure!(
            head.len() < MAX_HEADER,
            "plain HTTP response head exceeds {MAX_HEADER} bytes"
        );
        let mut chunk = [0; 2048];
        let want = chunk.len().min(MAX_HEADER - head.len());
        let count = from.read(&mut chunk[..want]).await?;
        if count == 0 {
            bail!("plain HTTP upstream closed before a complete response head");
        }
        head.extend_from_slice(&chunk[..count]);
    }
}

/// A reader that yields bytes already consumed from a previous read first.
struct Replayed<'a, R> {
    prefix: &'a [u8],
    inner: &'a mut R,
}

impl<R: AsyncRead + Unpin> AsyncRead for Replayed<'_, R> {
    fn poll_read(
        self: Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if !this.prefix.is_empty() {
            let take = this.prefix.len().min(buffer.remaining());
            buffer.put_slice(&this.prefix[..take]);
            this.prefix = &this.prefix[take..];
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut *this.inner).poll_read(context, buffer)
    }
}

/// Go's `RemoveHopByHopHeaders` plus the names the response's `Connection` lists.
fn hop_by_hop(connection: Option<&str>) -> Vec<String> {
    let mut names = [
        "proxy-connection",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "upgrade",
        "connection",
    ]
    .iter()
    .map(|name| (*name).to_owned())
    .collect::<Vec<_>>();
    if let Some(connection) = connection {
        names.extend(
            connection
                .split(',')
                .map(|name| name.trim().to_ascii_lowercase())
                .filter(|name| !name.is_empty()),
        );
    }
    names
}

/// Go canonicalizes header names as `Header.Write` does.
fn canonical_header_name(name: &str) -> String {
    name.split('-')
        .map(|part| {
            let mut chars = part.chars();
            chars.next().map_or_else(String::new, |first| {
                first.to_ascii_uppercase().to_string() + &chars.as_str().to_ascii_lowercase()
            })
        })
        .collect::<Vec<_>>()
        .join("-")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::duplex;

    /// One canned upstream answer per exchange call, plus the destinations the
    /// loop dispatched to.
    #[derive(Clone, Default)]
    struct Upstream {
        responses: Arc<Mutex<Vec<Vec<u8>>>>,
        destinations: Arc<Mutex<Vec<String>>>,
        calls: Arc<Mutex<u32>>,
    }

    impl Upstream {
        fn new(responses: &[&str]) -> Self {
            Self {
                responses: Arc::new(Mutex::new(
                    responses
                        .iter()
                        .map(|body| body.as_bytes().to_vec())
                        .collect(),
                )),
                ..Self::default()
            }
        }

        async fn answer(&self, mut core: BoxStream, request: protocol::Request) -> Result<()> {
            *self.calls.lock().unwrap() += 1;
            self.destinations
                .lock()
                .unwrap()
                .push(request.destination.to_string());
            // One canned answer per exchange; an answer may itself contain several
            // heads (a 1xx followed by the final response).
            let response = self
                .responses
                .lock()
                .unwrap()
                .pop()
                .context("no canned upstream response left")?;
            core.write_all(&response).await?;
            core.shutdown().await?;
            Ok(())
        }
    }

    fn settings() -> HttpSettings {
        HttpSettings::default()
    }

    /// Parse the first request exactly as the runtime's handshake does.
    async fn first_request(raw: &str, settings: &HttpSettings) -> (protocol::Request, bool) {
        let (mut client, mut server) = duplex(8 * 1024);
        client.write_all(raw.as_bytes()).await.unwrap();
        protocol::http::handshake_with_keep_alive(&mut server, settings)
            .await
            .expect("first request parses")
    }

    fn request(target: &str, extra: &str) -> String {
        format!("GET http://{target}/path?q=1 HTTP/1.1\r\nHost: {target}\r\n{extra}\r\n")
    }

    /// Drive one served connection to completion, failing on a loop error.
    async fn drive<F, D>(serving: F, driving: D)
    where
        F: std::future::Future<Output = Result<()>>,
        D: std::future::Future<Output = ()>,
    {
        let (served, ()) = tokio::join!(serving, driving);
        served.expect("plain HTTP loop failed");
    }

    /// The headline contract: two requests with different targets on ONE live
    /// connection reach their own destinations, each with its own framed reply.
    #[tokio::test]
    async fn one_connection_serves_two_destinations_like_go() {
        let first_body = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Origin: first\r\n\
                          Proxy-Connection: keep-alive\r\nKeep-Alive: timeout=5\r\n\r\nfirst";
        let second_body = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nX-Origin: second\r\n\r\nsecond";
        let upstream = Upstream::new(&[second_body, first_body]);
        let settings = settings();
        let first = first_request(
            &request("127.0.0.1:18080", "Proxy-Connection: keep-alive\r\n"),
            &settings,
        )
        .await;
        let (mut client, server) = duplex(64 * 1024);
        let exchange = upstream.clone();
        let serving = async move {
            serve(server, first, &settings, move |core, request| {
                let exchange = exchange.clone();
                Box::pin(async move { exchange.answer(core, request).await })
            })
            .await
        };
        let driving = async move {
            // The second request is pipelined: the loop must read it only after
            // the first response is framed and relayed.
            client
                .write_all(
                    request("127.0.0.1:18081", "Proxy-Connection: keep-alive\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let expected_first = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\
                                  Connection: keep-alive\r\nKeep-Alive: timeout=60\r\n\
                                  Proxy-Connection: keep-alive\r\nX-Origin: first\r\n\r\nfirst";
            let mut reply = vec![0; expected_first.len()];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(String::from_utf8(reply).unwrap(), expected_first);
            let expected_second = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\
                                   Connection: keep-alive\r\nKeep-Alive: timeout=60\r\n\
                                   Proxy-Connection: keep-alive\r\nX-Origin: second\r\n\r\nsecond";
            let mut reply = vec![0; expected_second.len()];
            client.read_exact(&mut reply).await.unwrap();
            assert_eq!(String::from_utf8(reply).unwrap(), expected_second);
            // No third request is sent: the loop keeps waiting, so close the
            // client side and let it finish.
            client.shutdown().await.unwrap();
        };
        drive(serving, driving).await;
        assert_eq!(
            upstream.destinations.lock().unwrap().clone(),
            vec!["127.0.0.1:18080".to_owned(), "127.0.0.1:18081".to_owned()]
        );
        assert_eq!(*upstream.calls.lock().unwrap(), 2);
    }

    /// A response with no framing cannot be followed by another request: Go sets
    /// `ContentLength = -1`, closes, and emits `Connection: close`.
    #[tokio::test]
    async fn unknown_length_response_closes_the_connection() {
        let upstream = Upstream::new(&["HTTP/1.1 200 OK\r\nX-Origin: stream\r\n\r\nbody"]);
        let settings = settings();
        let first = first_request(
            &request("127.0.0.1:18082", "Proxy-Connection: keep-alive\r\n"),
            &settings,
        )
        .await;
        let (mut client, server) = duplex(64 * 1024);
        let exchange = upstream.clone();
        let serving = async move {
            serve(server, first, &settings, move |core, request| {
                let exchange = exchange.clone();
                Box::pin(async move { exchange.answer(core, request).await })
            })
            .await
        };
        let driving = async move {
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(
                String::from_utf8(reply).unwrap(),
                "HTTP/1.1 200 OK\r\nConnection: close\r\nX-Origin: stream\r\n\r\nbody"
            );
        };
        drive(serving, driving).await;
        assert_eq!(*upstream.calls.lock().unwrap(), 1);
    }

    /// Go answers 503 with both close headers when the response cannot be read.
    #[tokio::test]
    async fn unreadable_response_answers_go_503() {
        let settings = settings();
        let first = first_request(
            &request("127.0.0.1:18083", "Proxy-Connection: keep-alive\r\n"),
            &settings,
        )
        .await;
        let (mut client, server) = duplex(64 * 1024);
        let serving = async move {
            serve(server, first, &settings, |mut core, _request| {
                Box::pin(async move {
                    core.shutdown().await?;
                    Ok(())
                })
            })
            .await
        };
        let driving = async move {
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert_eq!(String::from_utf8(reply).unwrap(), UNSERVICEABLE);
        };
        drive(serving, driving).await;
    }

    /// 1xx responses reach the client verbatim before the final response.
    #[tokio::test]
    async fn interim_responses_are_forwarded_verbatim() {
        let upstream = Upstream::new(&["HTTP/1.1 103 Early Hints\r\nLink: </style.css>\r\n\r\n\
             HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"]);
        let settings = settings();
        let first = first_request(
            &request("127.0.0.1:18084", "Proxy-Connection: keep-alive\r\n"),
            &settings,
        )
        .await;
        let (mut client, server) = duplex(64 * 1024);
        let exchange = upstream.clone();
        let serving = async move {
            serve(server, first, &settings, move |core, request| {
                let exchange = exchange.clone();
                Box::pin(async move { exchange.answer(core, request).await })
            })
            .await
        };
        let driving = async move {
            // Both canned answers belong to the same exchange: the 103 arrives
            // first, then the final 200.
            let expected = "HTTP/1.1 103 Early Hints\r\nLink: </style.css>\r\n\r\n\
                 HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\
                 Connection: keep-alive\r\nKeep-Alive: timeout=60\r\n\
                 Proxy-Connection: keep-alive\r\n\r\nok";
            let mut reply = vec![0; expected.len()];
            client.read_exact(&mut reply).await.unwrap();
            client.shutdown().await.unwrap();
            assert_eq!(
                String::from_utf8(reply).unwrap(),
                "HTTP/1.1 103 Early Hints\r\nLink: </style.css>\r\n\r\n\
                 HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\
                 Connection: keep-alive\r\nKeep-Alive: timeout=60\r\n\
                 Proxy-Connection: keep-alive\r\n\r\nok"
            );
        };
        drive(serving, driving).await;
    }

    /// A client that never asked for keep-alive gets exactly one response.
    #[tokio::test]
    async fn client_without_keep_alive_gets_one_response() {
        let upstream = Upstream::new(&["HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"]);
        let settings = settings();
        let first = first_request(&request("127.0.0.1:18085", ""), &settings).await;
        let (mut client, server) = duplex(64 * 1024);
        let exchange = upstream.clone();
        let serving = async move {
            serve(server, first, &settings, move |core, request| {
                let exchange = exchange.clone();
                Box::pin(async move { exchange.answer(core, request).await })
            })
            .await
        };
        let driving = async move {
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert!(
                String::from_utf8(reply)
                    .unwrap()
                    .starts_with("HTTP/1.1 200 OK")
            );
        };
        drive(serving, driving).await;
        assert_eq!(*upstream.calls.lock().unwrap(), 1);
    }

    /// A request with a body still on the wire uses the one-shot path: the
    /// exchange receives the whole connection and no second request is read.
    #[tokio::test]
    async fn body_request_keeps_the_one_shot_path() {
        let settings = settings();
        let first = first_request(
            &request(
                "127.0.0.1:18086",
                "Content-Length: 4\r\nProxy-Connection: keep-alive\r\n",
            )
            .as_str()
            .replace("\r\n\r\n", "\r\n\r\nbo"),
            &settings,
        )
        .await;
        assert!(
            request_body_remaining(&first.0).unwrap(),
            "two of four body bytes are still on the wire"
        );
        let (mut client, server) = duplex(64 * 1024);
        let calls = Arc::new(Mutex::new(0_u32));
        let counter = calls.clone();
        let serving = async move {
            serve(server, first, &settings, move |mut core, _request| {
                *counter.lock().unwrap() += 1;
                Box::pin(async move {
                    core.shutdown().await?;
                    Ok(())
                })
            })
            .await
        };
        let driving = async move {
            if client.write_all(b"dy").await.is_err() {
                // The one-shot exchange may already have closed the connection.
            }
            // The one-shot path hands the connection to the exchange and closes.
            let mut reply = Vec::new();
            client.read_to_end(&mut reply).await.unwrap();
            assert!(reply.is_empty(), "the fake one-shot exchange wrote nothing");
        };
        drive(serving, driving).await;
        assert_eq!(*calls.lock().unwrap(), 1);
    }
}
