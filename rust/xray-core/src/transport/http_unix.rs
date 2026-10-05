//! The source HTTP client over its custom Unix DialContext.
//! One budget covers connect, TLS, headers, redirects and the entire body.
use crate::transport::{
    BoxStream,
    tls::{TlsClient, TlsSettings},
    unix_listener::{SOCKADDR_UNIX_PATH_LEN, unix_dial_with_timeout},
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::Url;
use std::{collections::BTreeMap, io::Read, time::Duration};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};

const MAX_HEADERS: usize = 10 * 1024 * 1024; // net/http.DefaultMaxHeaderBytes*10.

/// utils.ResolveSocketPath: @@ becomes one@ plus NUL padding to sun_path.
fn resolve_socket(socket: &str) -> Result<String> {
    if cfg!(any(target_os = "linux", target_os = "android")) && socket.starts_with("@@") {
        let mut padded = vec![0; SOCKADDR_UNIX_PATH_LEN];
        let source = &socket.as_bytes()[1..];
        let count = source.len().min(padded.len());
        padded[..count].copy_from_slice(&source[..count]);
        // The source can truncate an overlong UTF8 name mid-codepoint. Go's
        // string preserves those bytes; such names need a byte-path dial API.
        String::from_utf8(padded).context(
            "overlong padded Unix address truncates UTF8 and requires a byte-address dial API",
        )
    } else {
        Ok(socket.to_owned())
    }
}

pub async fn fetch(socket: &str, url: &str, budget: Duration) -> Result<Vec<u8>> {
    tokio::time::timeout(budget, fetch_inner(socket, url))
        .await
        .context("Unix HTTP configuration fetch exceeded its30-second budget")?
}

async fn fetch_inner(socket: &str, url: &str) -> Result<Vec<u8>> {
    let socket = resolve_socket(socket)?;
    let mut url = Url::parse(url).context("invalid HTTP Unix configuration URL")?;
    let mut referer = None;
    for redirects in 0..10 {
        ensure!(
            matches!(url.scheme(), "http" | "https"),
            "unsupported HTTP configuration URL scheme"
        );
        let mut stream = unix_dial_with_timeout(&socket, Duration::from_secs(30))
            .await
            .with_context(|| format!("failed to dial to {socket}"))?;
        if url.scheme() == "https" {
            stream = TlsClient::new(&TlsSettings {
                alpn: vec!["http/1.1".into()],
                ..Default::default()
            })?
            .connect(stream, url.host_str().context("missing HTTPS host")?)
            .await?;
        }
        let mut head = request(&url)?;
        if let Some(value) = &referer {
            head.truncate(head.len() - 2);
            head.push_str(&format!("Referer: {value}\r\n\r\n"));
        }
        stream.write_all(head.as_bytes()).await?;
        stream.flush().await?;
        let mut reader = BufReader::new(stream);
        let (status, headers) = read_headers(&mut reader).await?;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = headers.get("location") {
                ensure!(redirects < 9, "stopped after10 redirects");
                let next = url
                    .join(location)
                    .context("invalid HTTP configuration redirect")?;
                referer = redirect_referer(&url, &next);
                url = next;
                continue;
            }
        }
        ensure!(status == 200, "unexpected HTTP status code: {status}");
        let body = read_body(&mut reader, &headers).await?;
        if headers.get("content-encoding").is_some_and(|v| v == "gzip") {
            let mut decoded = Vec::new();
            flate2::read::MultiGzDecoder::new(body.as_slice())
                .read_to_end(&mut decoded)
                .context("failed to decode gzip HTTP configuration response")?;
            return Ok(decoded);
        }
        return Ok(body);
    }
    bail!("stopped after10 redirects")
}

fn request(url: &Url) -> Result<String> {
    let host = url.host_str().context("missing HTTP configuration host")?;
    let mut authority = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if let Some(port) = url.port() {
        authority.push_str(&format!(":{port}"));
    }
    let mut path = url.path().to_owned();
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    let mut request = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nUser-Agent: Go-http-client/1.1\r\nAccept-Encoding: gzip\r\nConnection: close\r\n"
    );
    if !url.username().is_empty() || url.password().is_some() {
        let mut credentials = percent_decode(url.username())?;
        credentials.push(b':');
        credentials.extend(percent_decode(url.password().unwrap_or_default())?);
        request.push_str(&format!(
            "Authorization: Basic {}\r\n",
            STANDARD.encode(credentials)
        ));
    }
    request.push_str("\r\n");
    Ok(request)
}
fn percent_decode(value: &str) -> Result<Vec<u8>> {
    let mut result = Vec::new();
    let mut index = 0;
    let bytes = value.as_bytes();
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let text = value
                .get(index + 1..index + 3)
                .context("invalid URL user-info escape")?;
            result.push(u8::from_str_radix(text, 16).context("invalid URL user-info escape")?);
            index += 3;
        } else {
            result.push(bytes[index]);
            index += 1;
        }
    }
    Ok(result)
}

async fn read_headers(
    reader: &mut BufReader<BoxStream>,
) -> Result<(u16, BTreeMap<String, String>)> {
    loop {
        let mut wire = Vec::new();
        loop {
            let mut line = Vec::new();
            line_bounded(reader, &mut line, MAX_HEADERS - wire.len()).await?;
            ensure!(
                wire.len() + line.len() <= MAX_HEADERS,
                "HTTP configuration response headers too large"
            );
            let complete = line == b"\r\n" || line == b"\n";
            wire.extend(line);
            if complete {
                break;
            }
        }
        let slots = wire.iter().filter(|b| **b == b'\n').count();
        let mut headers = vec![httparse::EMPTY_HEADER; slots];
        let mut parsed = httparse::Response::new(&mut headers);
        ensure!(
            parsed.parse(&wire)? == httparse::Status::Complete(wire.len()),
            "malformed HTTP configuration response"
        );
        let status = parsed.code.context("missing HTTP status")?;
        let mut fields: BTreeMap<String, String> = BTreeMap::new();
        for header in parsed.headers.iter() {
            let name = header.name.to_ascii_lowercase();
            if !matches!(
                name.as_str(),
                "location"
                    | "content-length"
                    | "transfer-encoding"
                    | "content-encoding"
                    | "connection"
            ) {
                continue;
            }
            let value = std::str::from_utf8(header.value)
                .context("non-UTF8 HTTP configuration header")?
                .trim()
                .to_owned();
            if let Some(previous) = fields.get_mut(&name) {
                if name == "content-length" {
                    ensure!(*previous == value, "conflicting HTTP Content-Length");
                } else if name == "transfer-encoding" {
                    bail!("multiple HTTP Transfer-Encoding fields");
                }
            } else {
                fields.insert(name, value);
            }
        }
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        return Ok((status, fields));
    }
}
async fn read_body(
    reader: &mut BufReader<BoxStream>,
    headers: &BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    if let Some(transfer) = headers.get("transfer-encoding") {
        ensure!(
            transfer.eq_ignore_ascii_case("chunked"),
            "unsupported HTTP Transfer-Encoding"
        );
        loop {
            let mut line = Vec::new();
            line_bounded(reader, &mut line, 4096).await?;
            let size = std::str::from_utf8(&line)?
                .split(';')
                .next()
                .unwrap_or_default()
                .trim();
            let size = u64::from_str_radix(size, 16).context("invalid HTTP chunk size")?;
            ensure!(size <= i64::MAX as u64, "invalid HTTP chunk size");
            if size == 0 {
                let mut trailer_bytes = 0;
                loop {
                    let mut trailer = Vec::new();
                    line_bounded(reader, &mut trailer, MAX_HEADERS - trailer_bytes).await?;
                    trailer_bytes += trailer.len();
                    ensure!(trailer_bytes <= MAX_HEADERS, "HTTP trailers too large");
                    if trailer == b"\r\n" || trailer == b"\n" {
                        return Ok(body);
                    }
                }
            }
            // Grow only for bytes actually received, like Go's ReadAll. A huge
            // advertised chunk must not allocate its length before delivery.
            let previous = body.len();
            (&mut *reader).take(size).read_to_end(&mut body).await?;
            ensure!(
                (body.len() - previous) as u64 == size,
                "incomplete HTTP chunk"
            );
            let mut crlf = [0; 2];
            reader.read_exact(&mut crlf).await?;
            ensure!(crlf == *b"\r\n", "invalid HTTP chunk terminator");
        }
    }
    if let Some(length) = headers.get("content-length") {
        let length = length
            .parse::<u64>()
            .context("invalid HTTP Content-Length")?;
        ensure!(length <= i64::MAX as u64, "invalid HTTP Content-Length");
        let mut limited = reader.take(length);
        limited.read_to_end(&mut body).await?;
        ensure!(
            body.len() as u64 == length,
            "incomplete HTTP configuration body"
        );
    } else {
        reader.read_to_end(&mut body).await?;
    }
    Ok(body)
}

async fn line_bounded(
    reader: &mut BufReader<BoxStream>,
    line: &mut Vec<u8>,
    maximum: usize,
) -> Result<()> {
    loop {
        let available = reader.fill_buf().await?;
        ensure!(!available.is_empty(), "incomplete HTTP configuration line");
        let count = available
            .iter()
            .position(|b| *b == b'\n')
            .map_or(available.len(), |n| n + 1);
        ensure!(
            line.len() + count <= maximum,
            "HTTP configuration line too large"
        );
        let complete = available[count - 1] == b'\n';
        line.extend_from_slice(&available[..count]);
        reader.consume(count);
        if complete {
            return Ok(());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    async fn decode(wire: &[u8]) -> Result<Vec<u8>> {
        let (mut server, client) = tokio::io::duplex(wire.len() + 1);
        server.write_all(wire).await?;
        drop(server);
        let mut reader = BufReader::new(Box::new(client) as BoxStream);
        let (status, headers) = read_headers(&mut reader).await?;
        ensure!(status == 200, "unexpected HTTP status code: {status}");
        read_body(&mut reader, &headers).await
    }
    #[tokio::test]
    async fn framed_bodies_finish_without_connection_eof_and_strip_chunk_trailers() {
        let (mut server, client) = tokio::io::duplex(512);
        server
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbody")
            .await
            .unwrap();
        let mut reader = BufReader::new(Box::new(client) as BoxStream);
        let (_, headers) = read_headers(&mut reader).await.unwrap();
        let body =
            tokio::time::timeout(Duration::from_millis(100), read_body(&mut reader, &headers))
                .await
                .unwrap()
                .unwrap();
        assert_eq!(body, b"body");
        assert_eq!(decode(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2;fixture=yes\r\nbo\r\n2\r\ndy\r\n0\r\nX-Trailer: ignored\r\n\r\n").await.unwrap(),b"body");
    }
    #[tokio::test]
    async fn malformed_or_truncated_http_framing_is_rejected() {
        for wire in [
            b"HTTP/1.1 503 No\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nbod",
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 3\r\n\r\nbody",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nbody\r\n",
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\ng\r\n",
            b"garbage\r\n\r\n",
        ] {
            assert!(
                decode(wire).await.is_err(),
                "{:?}",
                String::from_utf8_lossy(wire)
            );
        }
    }
    #[test]
    fn url_request_escapes_auth_preserves_query_and_excludes_fragment() {
        let request =
            request(&Url::parse("http://u%3Aa:p%40ss@localhost/a%20b?q=1#ignored").unwrap())
                .unwrap();
        assert!(request.starts_with("GET /a%20b?q=1 HTTP/1.1\r\nHost: localhost\r\n"));
        assert!(request.contains("Authorization: Basic dTphOnBAc3M=\r\n"));
        assert!(!request.contains("ignored"));
    }
    #[test]
    fn resolved_socket_bytes_match_source_platform_policy() {
        assert_eq!(
            resolve_socket("/tmp/plain.sock").unwrap(),
            "/tmp/plain.sock"
        );
        assert_eq!(resolve_socket("@one").unwrap(), "@one");
        if cfg!(any(target_os = "linux", target_os = "android")) {
            let padded = resolve_socket("@@padded").unwrap();
            assert_eq!(padded.len(), 108);
            assert_eq!(&padded.as_bytes()[..7], b"@padded");
            assert!(padded.as_bytes()[7..].iter().all(|b| *b == 0));
        } else {
            assert_eq!(resolve_socket("@@padded").unwrap(), "@@padded");
        }
    }
    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn unix_fetch_deadline_drops_its_waiting_connection() {
        use crate::transport::unix_listener::{UnixListenAddress, UnixListener};
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let directory =
            std::env::temp_dir().join(format!("xray-rp-{}-{unique}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let socket = directory.join("p.sock");
        let path = socket.to_str().unwrap().to_owned();
        let mut listener = UnixListener::bind(&UnixListenAddress::parse(&path).unwrap())
            .await
            .unwrap();
        let worker = tokio::spawn(async move {
            fetch(&path, "http://localhost/stall.json", Duration::from_secs(1)).await
        });
        let (stream, _, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut reader = BufReader::new(stream);
        loop {
            let mut line = Vec::new();
            line_bounded(&mut reader, &mut line, 8192).await.unwrap();
            if line == b"\r\n" {
                break;
            }
        }
        // The endpoint deliberately never returns response headers.
        assert!(
            worker
                .await
                .unwrap()
                .unwrap_err()
                .to_string()
                .contains("budget")
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), reader.read_u8())
                .await
                .unwrap()
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        drop(reader);
        drop(listener);
        assert!(!socket.exists());
        std::fs::remove_dir(directory).unwrap();
    }
}

/// Shared Unix HTTP transport. Each response is fully drained before its
/// connection becomes idle. The source custom Transport has two idle
/// connections per host and no idle lifetime; active requests own their socket.
pub(crate) struct Client {
    socket: String,
    idle: std::sync::Mutex<BTreeMap<String, Vec<BufReader<BoxStream>>>>,
}
impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnixHttpClient")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}
impl Client {
    pub(crate) fn new(socket: &str) -> Result<Self> {
        Ok(Self {
            socket: resolve_socket(socket)?,
            idle: Default::default(),
        })
    }
    pub(crate) fn close_idle(&self) {
        self.idle.lock().unwrap_or_else(|p| p.into_inner()).clear();
    }
    pub(crate) async fn send(
        &self,
        url: &Url,
        method: &str,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> Result<(u16, BTreeMap<String, String>)> {
        let key = format!(
            "{}://{}:{}",
            url.scheme(),
            url.host_str().unwrap_or_default(),
            url.port_or_known_default().unwrap_or_default()
        );
        let cached = {
            self.idle
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .get_mut(&key)
                .and_then(Vec::pop)
        };
        let mut reader = if let Some(reader) = cached {
            reader
        } else {
            let mut stream = unix_dial_with_timeout(&self.socket, Duration::from_secs(5)).await?;
            if url.scheme() == "https" {
                stream = TlsClient::new(&TlsSettings {
                    alpn: vec!["http/1.1".into()],
                    ..Default::default()
                })?
                .connect(stream, url.host_str().context("missing HTTPS host")?)
                .await?;
            }
            BufReader::new(stream)
        };
        let host = url.host_str().context("missing HTTP host")?;
        let authority = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]")
        } else {
            host.into()
        };
        let authority = if let Some(port) = url.port() {
            format!("{authority}:{port}")
        } else {
            authority
        };
        let path = format!(
            "{}{}",
            url.path(),
            url.query().map_or(String::new(), |q| format!("?{q}"))
        );
        let mut request = format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\n");
        let mut fields = headers.clone();
        fields
            .entry("user-agent".into())
            .or_insert_with(|| "Go-http-client/1.1".into());
        fields
            .entry("accept-encoding".into())
            .or_insert_with(|| "gzip".into());
        if !fields.contains_key("authorization")
            && (!url.username().is_empty() || url.password().is_some())
        {
            let mut auth = percent_decode(url.username())?;
            auth.push(b':');
            auth.extend(percent_decode(url.password().unwrap_or_default())?);
            fields.insert(
                "authorization".into(),
                format!("Basic {}", STANDARD.encode(auth)),
            );
        }
        for (name, value) in &fields {
            let _ = http::header::HeaderName::from_bytes(name.as_bytes())?;
            let _ = http::header::HeaderValue::from_str(value)?;
            if !matches!(
                name.as_str(),
                "host" | "content-length" | "transfer-encoding"
            ) {
                request.push_str(&format!("{name}: {value}\r\n"));
            }
        }
        if method == "POST" || !body.is_empty() {
            request.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        request.push_str("\r\n");
        reader.get_mut().write_all(request.as_bytes()).await?;
        reader.get_mut().write_all(body).await?;
        reader.get_mut().flush().await?;
        let (status, response) = read_headers(&mut reader).await?;
        let no_body =
            method == "HEAD" || (100..200).contains(&status) || matches!(status, 204 | 304);
        if !no_body {
            drain_body(&mut reader, &response).await?;
        }
        let framed = no_body
            || response.contains_key("content-length")
            || response.contains_key("transfer-encoding");
        if framed
            && !response
                .get("connection")
                .is_some_and(|v| v.eq_ignore_ascii_case("close"))
            && !fields
                .get("connection")
                .is_some_and(|v| v.eq_ignore_ascii_case("close"))
        {
            let mut idle = self.idle.lock().unwrap_or_else(|p| p.into_inner());
            let pool = idle.entry(key).or_default();
            if pool.len() < 2 {
                pool.push(reader);
            }
        }
        Ok((status, response))
    }
}
async fn drain_body(
    reader: &mut BufReader<BoxStream>,
    headers: &BTreeMap<String, String>,
) -> Result<()> {
    if let Some(transfer) = headers.get("transfer-encoding") {
        ensure!(
            transfer.eq_ignore_ascii_case("chunked"),
            "unsupported HTTP Transfer-Encoding"
        );
        loop {
            let mut line = Vec::new();
            line_bounded(reader, &mut line, 4096).await?;
            let size = u64::from_str_radix(
                std::str::from_utf8(&line)?
                    .split(';')
                    .next()
                    .unwrap_or_default()
                    .trim(),
                16,
            )?;
            ensure!(size <= i64::MAX as u64, "invalid HTTP chunk size");
            if size == 0 {
                let mut count = 0;
                loop {
                    let mut line = Vec::new();
                    line_bounded(reader, &mut line, MAX_HEADERS - count).await?;
                    count += line.len();
                    if line == b"\r\n" || line == b"\n" {
                        return Ok(());
                    }
                }
            }
            let copied =
                tokio::io::copy(&mut (&mut *reader).take(size), &mut tokio::io::sink()).await?;
            ensure!(copied == size, "incomplete HTTP chunk");
            let mut crlf = [0; 2];
            reader.read_exact(&mut crlf).await?;
            ensure!(crlf == *b"\r\n", "invalid HTTP chunk terminator");
        }
    }
    if let Some(length) = headers.get("content-length") {
        let length = length.parse::<u64>()?;
        ensure!(length <= i64::MAX as u64, "invalid HTTP Content-Length");
        let count = tokio::io::copy(&mut reader.take(length), &mut tokio::io::sink()).await?;
        ensure!(count == length, "incomplete HTTP body");
    } else {
        tokio::io::copy(reader, &mut tokio::io::sink()).await?;
    }
    Ok(())
}
fn redirect_referer(previous: &Url, next: &Url) -> Option<String> {
    if previous.scheme() == "https" && next.scheme() == "http" {
        return None;
    }
    let mut clean = previous.clone();
    clean.set_password(None).ok()?;
    clean.set_username("").ok()?;
    Some(clean.to_string())
}
/// Exact utils.SplitHTTPUnixURL, including platform filepath.IsAbs and
/// first-colon selection. No deprecated http+unix alias exists for webhooks.
pub(crate) fn split_url(raw: &str) -> (String, Option<String>) {
    if std::path::Path::new(raw).is_absolute() || raw.starts_with('@') {
        if let Some((socket, path)) = raw.split_once(":/") {
            (format!("http://localhost/{path}"), Some(socket.into()))
        } else {
            ("http://localhost/".into(), Some(raw.into()))
        }
    } else {
        (raw.into(), None)
    }
}
