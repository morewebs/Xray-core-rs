//! Plain-HTTP forward-proxy driver: Go's per-request keep-alive loop.
//!
//! CONTRACT (measured against `proxy/http/server.go` at b032f4c6 and its
//! reference binary): an inbound connection whose first request is plain (not
//! `CONNECT`) is served by the loop at `ProcessWithFirstbyte`'s `Start:` label
//! (server.go L111-170), not by one dispatch per connection:
//!
//! 1. read one request (`protocol::http::handshake`);
//! 2. dispatch that request to its own destination and relay exactly its
//!    response — Go's `handlePlainHTTP` (L204-310) opens a fresh upstream link
//!    per request, writes the request with `Connection: close`, and closes the
//!    upstream write side once the request is complete;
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
//! different origins, reference Go binary):
//! `origin 0 received: GET /path?q=1 HTTP/1.1\r\nHost: <authority>\r\nConnection: close\r\n...`
//! and the client received, for each request,
//! `HTTP/1.1 200 OK\r\nContent-Length: <n>\r\nConnection: keep-alive\r\nKeep-Alive: timeout=60\r\nProxy-Connection: keep-alive\r\n<remaining headers sorted>\r\n\r\n<body>`
//! with both origins reached. The native build today sends the same upstream
//! request bytes but relays the origin's response verbatim (leaking its
//! `Proxy-Connection`/`Keep-Alive`) and closes after the first response.
//!
//! WHAT IS MISSING (design for the next round; three additive seams):
//!
//! * `protocol/http.rs` must also expose the client's keep-alive request
//!   (`Proxy-Connection: keep-alive`): add
//!   `pub(crate) async fn handshake_with_keep_alive(stream, settings) -> Result<(Request, bool)>`
//!   by moving the current `handshake` body into an inner function that returns
//!   that flag too; `handshake` stays a thin wrapper so the CONNECT path is
//!   untouched.
//! * `runtime.rs` needs one `pub(crate)` helper, called once per request:
//!   `pub(crate) async fn http_forward_exchange(stream: BoxStream, source: SocketAddr, bound: SocketAddr, inbound: &Inbound, tag: &str, dispatcher: &Arc<Dispatcher>, cancel: &CancellationToken, request: protocol::Request, sniff: Option<Arc<sniffing::SniffingRequest>>) -> Result<()>`
//!   whose body is exactly `dispatch_common(stream, source, bound, inbound, tag,
//!   dispatcher, cancel, request, None, sniff).await` — nothing inside
//!   `dispatch_common` changes. The loop hands it one half of a
//!   `tokio::io::duplex`, so the response bytes are readable and frameable here;
//!   the duplex costs one extra buffer copy per direction.
//! * the routing seam in `handle_stream`, before `dispatch_request`:
//!   `if matches!(inbound, Inbound::Http(_)) && matches!(request.reply, Reply::HttpForward) { return http_inbound::serve(...).await; }`
//!
//! Request bodies: the head and any bytes read ahead are already inside
//! `Request::initial_payload`, so a request whose remaining
//! `Content-Length`/chunk framing is empty needs nothing here. A request that
//! still has body bytes must be pumped into the duplex half before the exchange
//! is polled; until that is implemented such a request keeps today's one-shot
//! behaviour (dispatch once, relay until EOF) instead of looping.
//!
//! This module deliberately contains no code yet: it is the unreferenced stub
//! this batch reserved for the HTTP inbound ("agent-owned implementation file"),
//! and it must stay compiling while the loop is unlanded.
