use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::{Reply, Request};
use crate::{address::Destination, config::HttpSettings};

const MAX_HEADER: usize = 32 * 1024;

pub async fn handshake<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    settings: &HttpSettings,
) -> Result<Request> {
    Ok(handshake_with_keep_alive(stream, settings).await?.0)
}

/// Go `proxy/http/server.go` L159 records whether the client asked to keep the
/// connection (`Proxy-Connection: keep-alive`); the plain-HTTP loop uses it to
/// decide whether a second request may be read from the same connection.
pub async fn handshake_with_keep_alive<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    settings: &HttpSettings,
) -> Result<(Request, bool)> {
    let mut bytes = Vec::new();
    let head_len = loop {
        if let Some(index) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
            break index + 4;
        }
        if bytes.len() >= MAX_HEADER {
            stream.write_all(b"HTTP/1.1 431 Request Header Fields Too Large\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await?;
            bail!("HTTP proxy headers exceed 32 KiB");
        }
        let mut chunk = [0; 2048];
        let room = (MAX_HEADER - bytes.len()).min(chunk.len());
        let count = stream.read(&mut chunk[..room]).await?;
        ensure!(count != 0, "truncated HTTP proxy request");
        bytes.extend_from_slice(&chunk[..count]);
    };
    let mut headers = [httparse::EMPTY_HEADER; 128];
    let mut request = httparse::Request::new(&mut headers);
    ensure!(
        request.parse(&bytes[..head_len])?.is_complete(),
        "incomplete HTTP proxy request"
    );
    let method = request.method.context("missing HTTP method")?;
    let target = request.path.context("missing HTTP target")?;
    let mut user = String::new();
    if !settings.accounts.is_empty() {
        let auth = request
            .headers
            .iter()
            .find(|h| h.name.eq_ignore_ascii_case("Proxy-Authorization"));
        let decoded = auth
            .and_then(|h| std::str::from_utf8(h.value).ok())
            .and_then(|v| v.split_once(' '))
            .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("Basic"))
            .and_then(|(_, token)| STANDARD.decode(token.trim()).ok());
        let credentials = decoded.as_deref().and_then(|v| {
            v.iter()
                .position(|b| *b == b':')
                .map(|i| (&v[..i], &v[i + 1..]))
        });
        let account = credentials.and_then(|(name, password)| {
            settings
                .accounts
                .iter()
                .rev()
                .find(|account| account.user.as_bytes() == name)
                .filter(|account| bool::from(account.pass.as_bytes().ct_eq(password)))
        });
        match account {
            Some(account) => user = account.user.clone(),
            None => {
                stream.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n").await?;
                bail!("HTTP proxy authentication failed");
            }
        }
    }
    if method == "CONNECT" {
        return Ok((
            Request {
                level: settings.user_level,
                destination: Destination::parse_authority(target, Some(443))?,
                user,
                initial_payload: bytes[head_len..].to_vec(),
                attributes: Default::default(),
                reply: Reply::HttpConnect,
            },
            false,
        ));
    }
    // Go's forward path (proxy/http/server.go handlePlainHTTP): a non-proxy
    // request is only a forward-proxy request when the target is an absolute
    // URL. Without `allowTransparent` Go answers 400 and closes; with it, the
    // origin-form target is forwarded to the `Host` authority instead.
    let host_header = request
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("host"))
        .map(|header| String::from_utf8_lossy(header.value).trim().to_owned())
        .filter(|value| !value.is_empty());
    let target = match absolute_target(target)? {
        Some(absolute) => absolute,
        None => {
            if !settings.allow_transparent {
                // Byte-identical to Go's `http.Response.Write` for this case,
                // including its Content-Length-last header order.
                stream
                    .write_all(
                        b"HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\
                          Proxy-Connection: close\r\nContent-Length: 0\r\n\r\n",
                    )
                    .await?;
                bail!("HTTP forward requests require an absolute URL");
            }
            let Some(host) = host_header.clone() else {
                bail!("transparent HTTP request has neither an absolute URL nor a Host");
            };
            // Origin form: the request target is already path+query and the
            // upstream Host header keeps what the client sent.
            let (request_target, attribute_path) = origin_form(target)?;
            PlainTarget {
                host: host.clone(),
                destination: Destination::parse_authority(&host, Some(80))?,
                request_target,
                attribute_path,
            }
        }
    };
    // Go applies RemoveHopByHopHeaders before both the content attributes and the
    // upstream write, so a transport header can neither be routed on nor leak on.
    let connection = request
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("connection"))
        .map(|header| String::from_utf8_lossy(header.value))
        .unwrap_or_default();
    let stripped = hop_by_hop((!connection.is_empty()).then_some(&*connection));
    // Go's PlainHTTP mode seeds Content before dispatch and removes transport
    // headers; content sniffing must preserve this original attribute set.
    let mut attributes = crate::router::Attributes::new();
    attributes.insert(":method".into(), method.to_uppercase());
    attributes.insert(":path".into(), target.attribute_path.clone());
    for header in request.headers.iter() {
        let key = header.name.to_ascii_lowercase();
        if key == "host" || stripped.iter().any(|name| key.eq_ignore_ascii_case(name)) {
            continue;
        }
        attributes
            .entry(key)
            .or_insert_with(|| String::from_utf8_lossy(header.value).into_owned());
    }
    if attributes.get("user-agent").is_none_or(String::is_empty) {
        attributes.insert("user-agent".into(), String::new());
    }
    let mut output = format!(
        "{method} {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n",
        target.request_target, target.host
    )
    .into_bytes();
    let mut has_length = false;
    let mut has_transfer_encoding = false;
    for header in request.headers.iter() {
        if header.name.eq_ignore_ascii_case("content-length") {
            ensure!(!has_length, "duplicate Content-Length");
            has_length = true;
        }
        if header.name.eq_ignore_ascii_case("transfer-encoding") {
            has_transfer_encoding = true;
        }
        let key = header.name.to_ascii_lowercase();
        if key == "host" || stripped.iter().any(|name| key.eq_ignore_ascii_case(name)) {
            continue;
        }
        output.extend_from_slice(header.name.as_bytes());
        output.extend_from_slice(b": ");
        output.extend_from_slice(header.value);
        output.extend_from_slice(b"\r\n");
    }
    ensure!(
        !(has_length && has_transfer_encoding),
        "ambiguous HTTP message framing"
    );
    output.extend_from_slice(b"\r\n");
    output.extend_from_slice(&bytes[head_len..]);
    // Go's plain path keeps the connection only when the client asked for it and
    // the response framing allows another request (server.go L159-167).
    let keep_alive = request
        .headers
        .iter()
        .find(|header| header.name.eq_ignore_ascii_case("proxy-connection"))
        .is_some_and(|header| {
            String::from_utf8_lossy(header.value)
                .trim()
                .eq_ignore_ascii_case("keep-alive")
        });
    Ok((
        Request {
            level: settings.user_level,
            destination: target.destination,
            user,
            initial_payload: output,
            attributes,
            reply: Reply::HttpForward,
        },
        keep_alive,
    ))
}

/// One forward-proxy request after Go's `handlePlainHTTP` derives it.
struct PlainTarget {
    /// Authority written as the upstream `Host` value (Go uses `request.URL.Host`).
    host: String,
    destination: Destination,
    /// Escaped origin-form request target: path and query exactly as sent.
    request_target: String,
    /// Percent-decoded path only, for the `:path` content attribute.
    attribute_path: String,
}

/// Go's `common/protocol/http/headers.go RemoveHopByHopHeaders` plus the
/// headers named by that request's own `Connection` value.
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

/// Split an absolute-form request target into its authority and origin form.
///
/// Go accepts any scheme and defaults the port to 80, except that an `https`
/// URL defaults to 443 even though the request itself stays plaintext.
fn absolute_target(target: &str) -> Result<Option<PlainTarget>> {
    let Some(scheme_end) = target.find("://") else {
        return Ok(None);
    };
    let scheme = &target[..scheme_end];
    ensure!(
        !scheme.is_empty()
            && scheme
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')),
        "malformed absolute URL scheme"
    );
    let rest = &target[scheme_end + 3..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    ensure!(!authority.is_empty(), "absolute URL has no authority");
    ensure!(
        !rest[authority_end..].contains('#'),
        "HTTP request targets cannot contain fragments"
    );
    let default_port = if scheme.eq_ignore_ascii_case("https") {
        443
    } else {
        80
    };
    let path = &rest[authority_end..];
    let (request_target, attribute_path) = origin_form(path)?;
    Ok(Some(PlainTarget {
        host: authority.to_owned(),
        destination: Destination::parse_authority(authority, Some(default_port))?,
        request_target,
        attribute_path,
    }))
}

/// Normalize a path+query into Go's origin form and its decoded path attribute.
fn origin_form(path: &str) -> Result<(String, String)> {
    let path = if path.is_empty() {
        "/".to_owned()
    } else if path.starts_with('?') {
        format!("/{path}")
    } else {
        path.to_owned()
    };
    let attribute_path = decoded_path(path.split('?').next().unwrap_or("/"))?;
    Ok((path, attribute_path))
}

fn decoded_path(path: &str) -> Result<String> {
    let mut output = Vec::with_capacity(path.len());
    let mut bytes = path.as_bytes().iter().copied();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let first = bytes.next().context("invalid URL escape")?;
            let second = bytes.next().context("invalid URL escape")?;
            let hex = [first, second];
            output.push(
                u8::from_str_radix(std::str::from_utf8(&hex).context("invalid URL escape")?, 16)
                    .context("invalid URL escape")?,
            );
        } else {
            output.push(byte);
        }
    }
    Ok(String::from_utf8_lossy(&output).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Account;

    fn settings(accounts: Vec<Account>, allow_transparent: bool) -> HttpSettings {
        HttpSettings {
            accounts,
            users: None,
            allow_transparent,
            user_level: 0,
        }
    }

    /// Drive one inbound handshake over a duplex and return the parsed request
    /// plus every byte the inbound wrote back to the client.
    async fn exchange(request: &str, settings: &HttpSettings) -> (Result<Request>, Vec<u8>) {
        let (mut client, mut server) = tokio::io::duplex(16 * 1024);
        client.write_all(request.as_bytes()).await.unwrap();
        let result = handshake(&mut server, settings).await;
        drop(server);
        let mut written = Vec::new();
        client.read_to_end(&mut written).await.unwrap();
        (result, written)
    }

    fn upstream(request: &Request) -> String {
        String::from_utf8(request.initial_payload.clone()).expect("upstream bytes are ASCII")
    }

    /// Go `proxy/http/server.go` L205-221: an origin-form target is not a proxy
    /// request, and without `allowTransparent` Go answers 400 and closes.
    #[tokio::test]
    async fn origin_form_without_transparent_matches_go_bad_request() {
        let (result, written) = exchange(
            "GET /relative HTTP/1.1\r\nHost: example.test\r\n\r\n",
            &settings(Vec::new(), false),
        )
        .await;
        assert!(result.err().is_some(), "origin form must be rejected");
        assert_eq!(
            String::from_utf8(written).unwrap(),
            "HTTP/1.1 400 Bad Request\r\nConnection: close\r\n\
             Proxy-Connection: close\r\nContent-Length: 0\r\n\r\n"
        );
    }

    /// With `allowTransparent` Go forwards origin form to the `Host` authority.
    #[tokio::test]
    async fn transparent_origin_form_forwards_to_the_host_authority() {
        let (result, written) = exchange(
            "GET /relative?q=1 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\n\r\n",
            &settings(Vec::new(), true),
        )
        .await;
        let request = result.expect("transparent request is forwarded");
        assert!(matches!(request.reply, Reply::HttpForward));
        assert_eq!(request.destination.port, 8080);
        assert_eq!(
            request.attributes.get(":path").map(String::as_str),
            Some("/relative")
        );
        assert!(upstream(&request).starts_with(
            "GET /relative?q=1 HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nConnection: close\r\n"
        ));
        assert!(written.is_empty(), "forward replies are relayed upstream");
    }

    /// Go `handlePlainHTTP` defaults the port to 443 when the URL scheme is https.
    #[tokio::test]
    async fn absolute_https_url_defaults_to_port_443() {
        let (result, _) = exchange(
            "GET https://example.test/a%20b?q=1 HTTP/1.1\r\nHost: ignored.example\r\n\r\n",
            &settings(Vec::new(), false),
        )
        .await;
        let request = result.expect("absolute URL is forwarded");
        assert_eq!(request.destination.port, 443);
        assert_eq!(
            request.attributes.get(":path").map(String::as_str),
            Some("/a b")
        );
        assert!(
            upstream(&request).starts_with(
                "GET /a%20b?q=1 HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n"
            )
        );
    }

    /// The URL authority wins over the client's `Host`, exactly as Go rewrites
    /// `request.Host = request.URL.Host` before writing the request.
    #[tokio::test]
    async fn url_authority_wins_over_the_host_header() {
        let (result, _) = exchange(
            "GET http://127.0.0.1:4321/x HTTP/1.1\r\nHost: ignored.example\r\n\r\n",
            &settings(Vec::new(), false),
        )
        .await;
        let request = result.expect("absolute URL is forwarded");
        assert_eq!(request.destination.port, 4321);
        let upstream = upstream(&request);
        assert!(
            upstream
                .starts_with("GET /x HTTP/1.1\r\nHost: 127.0.0.1:4321\r\nConnection: close\r\n")
        );
        assert!(!upstream.contains("ignored.example"), "{upstream}");
    }

    /// `common/protocol/http/headers.go RemoveHopByHopHeaders` plus the headers
    /// the request's own `Connection` value names.
    #[tokio::test]
    async fn hop_by_hop_headers_reach_neither_upstream_nor_router() {
        let (result, _) = exchange(
            "GET http://127.0.0.1:9/x HTTP/1.1\r\nHost: ignored\r\n\
             Proxy-Connection: keep-alive\r\nProxy-Authorization: Basic dTpw\r\n\
             TE: trailers\r\nTrailers: X-Trace\r\nUpgrade: h2c\r\n\
             Connection: X-Secret\r\nX-Secret: leaked\r\nX-Keep: kept\r\n\r\n",
            &settings(Vec::new(), false),
        )
        .await;
        let request = result.expect("absolute URL is forwarded");
        let upstream = upstream(&request);
        for leaked in [
            "Proxy-Connection",
            "Proxy-Authorization",
            "TE:",
            "Trailers",
            "Upgrade",
            "X-Secret",
        ] {
            assert!(
                !upstream.contains(leaked),
                "{leaked} leaked upstream: {upstream}"
            );
        }
        assert!(upstream.contains("X-Keep: kept"), "{upstream}");
        assert!(upstream.contains("Connection: close"), "{upstream}");
        assert!(!request.attributes.contains_key("x-secret"));
        assert!(!request.attributes.contains_key("proxy-authorization"));
        assert!(!request.attributes.contains_key("connection"));
        assert_eq!(
            request.attributes.get("x-keep").map(String::as_str),
            Some("kept")
        );
    }

    /// Go writes this 407 verbatim: no `Connection`, no `Content-Length`.
    #[tokio::test]
    async fn missing_credentials_answer_go_407_bytes() {
        let (result, written) = exchange(
            "CONNECT 127.0.0.1:1 HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n",
            &settings(
                vec![Account {
                    user: "u".into(),
                    pass: "p".into(),
                }],
                false,
            ),
        )
        .await;
        assert!(result.err().is_some(), "authentication must fail");
        assert_eq!(
            String::from_utf8(written).unwrap(),
            "HTTP/1.1 407 Proxy Authentication Required\r\n\
             Proxy-Authenticate: Basic realm=\"proxy\"\r\n\r\n"
        );
    }

    /// A CONNECT target without a port uses Go's 443 default, and bytes read
    /// past the head stay buffered for the tunnel.
    #[tokio::test]
    async fn authenticated_connect_defaults_to_443_and_keeps_buffered_bytes() {
        let (result, written) = exchange(
            "CONNECT example.test HTTP/1.1\r\nHost: example.test\r\n\
             Proxy-Authorization: Basic dTpw\r\n\r\nbuffered",
            &settings(
                vec![Account {
                    user: "u".into(),
                    pass: "p".into(),
                }],
                false,
            ),
        )
        .await;
        let request = result.expect("authenticated CONNECT");
        assert!(matches!(request.reply, Reply::HttpConnect));
        assert_eq!(request.destination.port, 443);
        assert_eq!(request.initial_payload, b"buffered");
        assert!(written.is_empty(), "the runtime writes the CONNECT reply");
    }

    /// Chromium's HTTP smuggling defence: conflicting framing is refused.
    #[tokio::test]
    async fn duplicate_content_length_is_rejected() {
        let (result, _) = exchange(
            "GET http://127.0.0.1:9/x HTTP/1.1\r\nHost: x\r\n\
             Content-Length: 1\r\nContent-Length: 2\r\n\r\n",
            &settings(Vec::new(), false),
        )
        .await;
        let error = result.err().expect("duplicate framing is rejected");
        assert!(
            error.to_string().contains("duplicate Content-Length"),
            "{error}"
        );
    }

    /// Transparent mode still needs an authority; there is nothing to dial.
    #[tokio::test]
    async fn transparent_origin_form_without_host_is_rejected() {
        let (result, _) = exchange("GET /x HTTP/1.1\r\n\r\n", &settings(Vec::new(), true)).await;
        assert!(result.err().is_some(), "no authority to forward to");
    }
}
