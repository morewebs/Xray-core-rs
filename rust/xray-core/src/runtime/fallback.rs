//! Source-compatible VLESS/Trojan fallback plans and direct relays.
mod services;
use crate::{features::policy::SessionPolicy, transport::BoxStream};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug)]
pub(crate) struct SecurityMetadata {
    pub server_name: String,
    pub alpn: Vec<u8>,
    pub addresses_known: bool,
    pub local_address: Option<String>,
}
impl Default for SecurityMetadata {
    fn default() -> Self {
        Self {
            server_name: String::new(),
            alpn: Vec::new(),
            addresses_known: true,
            local_address: None,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub(crate) struct Fallback {
    pub name: String,
    pub alpn: String,
    pub path: String,
    #[serde(rename = "type")]
    pub network: String,
    pub dest: String,
    pub xver: u64,
}
#[derive(Deserialize, Default)]
#[serde(default)]
struct JsonFallback {
    name: Option<String>,
    alpn: Option<String>,
    path: Option<String>,
    #[serde(rename = "type")]
    network: Option<String>,
    dest: Value,
    xver: Option<u64>,
}

/// Source JSON Build infers the network and numeric localhost destination;
/// direct protobuf constructors already carry the final fields unchanged.
pub(crate) fn build_json(values: &[Value]) -> Result<Vec<Fallback>> {
    values
        .iter()
        .map(|value| {
            let raw: JsonFallback =
                serde_json::from_value(value.clone()).context("fallback settings")?;
            let path = raw.path.unwrap_or_default();
            let xver = raw.xver.unwrap_or_default();
            ensure!(
                path.is_empty() || path.starts_with('/'),
                "fallback path must be empty or start with '/' "
            );
            ensure!(xver <= 2, "fallback xver only accepts 0, 1, 2");
            let mut fallback = Fallback {
                name: raw.name.unwrap_or_default(),
                alpn: raw.alpn.unwrap_or_default(),
                path,
                network: raw.network.unwrap_or_default(),
                dest: match raw.dest {
                    Value::String(value) => value,
                    Value::Number(number) => number
                        .as_u64()
                        .and_then(|value| u16::try_from(value).ok())
                        .map(|value| value.to_string())
                        .unwrap_or_default(),
                    _ => String::new(),
                },
                xver,
            };
            if fallback.network.is_empty() && !fallback.dest.is_empty() {
                if fallback.dest == "serve-ws-none" {
                    fallback.network = "serve".into();
                } else if std::path::Path::new(&fallback.dest).is_absolute()
                    || fallback.dest.starts_with('@')
                {
                    fallback.network = "unix".into();
                    if cfg!(any(target_os = "linux", target_os = "android"))
                        && fallback.dest.starts_with("@@")
                    {
                        let mut padded =
                            vec![0; crate::transport::unix_listener::SOCKADDR_UNIX_PATH_LEN];
                        let raw = &fallback.dest.as_bytes()[1..];
                        let length = raw.len().min(padded.len());
                        padded[..length].copy_from_slice(&raw[..length]);
                        fallback.dest = String::from_utf8(padded)
                            .context("abstract fallback padding split a UTF-8 code point")?;
                    }
                } else {
                    if fallback.dest.parse::<i64>().is_ok() {
                        fallback.dest = format!("localhost:{}", fallback.dest);
                    }
                    if split_host_port_shape(&fallback.dest) {
                        fallback.network = "tcp".into();
                    }
                }
            }
            ensure!(
                !fallback.network.is_empty(),
                "fallback requires a valid dest"
            );
            Ok(fallback)
        })
        .collect()
}

// net.SplitHostPort validates address punctuation, leaving service-name/port
// resolution to Dial. It also accepts an empty host or port at Build time.
fn split_host_port_shape(value: &str) -> bool {
    split_host_port(value).is_some()
}
fn split_host_port(value: &str) -> Option<(&str, &str)> {
    if let Some(rest) = value.strip_prefix('[') {
        let (host, port) = rest.split_once("]:")?;
        (!host.contains(['[', ']']) && !port.contains([':', '[', ']'])).then_some((host, port))
    } else {
        if value.matches(':').count() != 1 || value.contains(['[', ']']) {
            return None;
        }
        value.split_once(':')
    }
}

#[derive(Clone, Debug)]
pub struct FallbackPlan {
    table: BTreeMap<String, BTreeMap<String, BTreeMap<String, Fallback>>>,
}
impl FallbackPlan {
    pub(crate) fn compile(values: &[Value], wire: bool) -> Result<Option<Arc<Self>>> {
        let fallbacks = if wire {
            values
                .iter()
                .cloned()
                .map(serde_json::from_value)
                .collect::<std::result::Result<Vec<Fallback>, _>>()?
        } else {
            build_json(values)?
        };
        if fallbacks.is_empty() {
            return Ok(None);
        }
        let mut table = BTreeMap::<String, BTreeMap<String, BTreeMap<String, Fallback>>>::new();
        for fallback in fallbacks {
            ensure!(
                matches!(
                    fallback.network.as_str(),
                    "tcp" | "tcp4" | "tcp6" | "unix" | "serve" | ""
                ),
                "fallback network {:?} is not integrated",
                fallback.network
            );
            table
                .entry(fallback.name.clone())
                .or_default()
                .entry(fallback.alpn.clone())
                .or_default()
                .insert(fallback.path.clone(), fallback);
        }
        if let Some(default) = table.get("").cloned() {
            for (name, alpns) in &mut table {
                if !name.is_empty() {
                    for alpn in default.keys() {
                        alpns.entry(alpn.clone()).or_default();
                    }
                }
            }
        }
        for alpns in table.values_mut() {
            if let Some(default) = alpns.get("").cloned() {
                for (alpn, paths) in alpns {
                    if !alpn.is_empty() {
                        for (path, fallback) in &default {
                            paths
                                .entry(path.clone())
                                .or_insert_with(|| fallback.clone());
                        }
                    }
                }
            }
        }
        if let Some(default) = table.get("").cloned() {
            for (name, alpns) in &mut table {
                if !name.is_empty() {
                    for (alpn, paths) in &default {
                        let named = alpns.entry(alpn.clone()).or_default();
                        for (path, fallback) in paths {
                            named
                                .entry(path.clone())
                                .or_insert_with(|| fallback.clone());
                        }
                    }
                }
            }
        }
        Ok(Some(Arc::new(Self { table })))
    }
    pub(crate) fn select(&self, metadata: &SecurityMetadata, first: &[u8]) -> Result<&Fallback> {
        let mut name = crate::unicode::lower(&metadata.server_name);
        let mut alpn = crate::unicode::lower(&String::from_utf8_lossy(&metadata.alpn));
        if (self.table.len() > 1 || !self.table.contains_key(""))
            && !name.is_empty()
            && !self.table.contains_key(&name)
        {
            name = self
                .table
                .keys()
                .filter(|key| !key.is_empty() && name.contains(key.as_str()))
                .max_by_key(|key| key.len())
                .cloned()
                .unwrap_or_default();
        }
        if !self.table.contains_key(&name) {
            name.clear();
        }
        let alpns = self
            .table
            .get(&name)
            .context("failed to find the default name config")?;
        if !alpns.contains_key(&alpn) {
            alpn.clear();
        }
        let paths = alpns
            .get(&alpn)
            .context("failed to find the default ALPN config")?;
        let path = if paths.len() > 1 || !paths.contains_key("") {
            http_path(first)
        } else {
            String::new()
        };
        paths
            .get(&path)
            .or_else(|| paths.get(""))
            .context("failed to find the default path config")
    }
}

fn http_path(first: &[u8]) -> String {
    if first.len() < 18 || first[4] == b'*' {
        return String::new();
    }
    for start in 4..=8 {
        if first[start] == b'/' && first[start - 1] == b' ' {
            for end in start + 1..first.len().min(64) {
                match first[end] {
                    b'\r' | b'\n' => break,
                    b'?' | b' ' => return String::from_utf8_lossy(&first[start..end]).into_owned(),
                    _ => {}
                }
            }
            break;
        }
    }
    String::new()
}

/// Preserve the source's single initial read (up to2048 bytes). No read_exact
/// fills a short packet: short first buffers are eligible for fallback.
pub(crate) async fn first_read(stream: &mut BoxStream) -> Result<Vec<u8>> {
    let mut bytes = vec![0; 2048];
    let count = stream.read(&mut bytes).await?;
    ensure!(count != 0, "fallback initial read EOF");
    bytes.truncate(count);
    Ok(bytes)
}
pub(crate) fn is_vless_auth(first: &[u8], mut lookup: impl FnMut([u8; 16]) -> bool) -> bool {
    first.len() >= 18 && first[0] == 0 && lookup(first[1..17].try_into().expect("UUID length"))
}
pub(crate) fn is_trojan_auth(first: &[u8], mut lookup: impl FnMut([u8; 56]) -> bool) -> bool {
    first.len() >= 58 && lookup(first[..56].try_into().expect("Trojan hash length"))
}
pub(crate) fn replay(stream: BoxStream, first: Vec<u8>) -> BoxStream {
    Box::new(PrefixStream {
        stream,
        first,
        position: 0,
    })
}
struct PrefixStream {
    stream: BoxStream,
    first: Vec<u8>,
    position: usize,
}
impl AsyncRead for PrefixStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.position < self.first.len() {
            let count = buffer.remaining().min(self.first.len() - self.position);
            buffer.put_slice(&self.first[self.position..self.position + count]);
            self.position += count;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.stream).poll_read(cx, buffer)
    }
}
impl AsyncWrite for PrefixStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, bytes)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
fn proxy_header(
    version: u64,
    source: SocketAddr,
    bound: SocketAddr,
    addresses_known: bool,
) -> Vec<u8> {
    proxy_header_with_local(version, source, bound, addresses_known, None)
}
fn proxy_header_with_local(
    version: u64,
    source: SocketAddr,
    bound: SocketAddr,
    addresses_known: bool,
    local_address: Option<&str>,
) -> Vec<u8> {
    let canonical = |ip| match ip {
        std::net::IpAddr::V6(ip) => ip
            .to_ipv4_mapped()
            .map(std::net::IpAddr::V4)
            .unwrap_or(std::net::IpAddr::V6(ip)),
        ip => ip,
    };
    let source = SocketAddr::new(canonical(source.ip()), source.port());
    let bound = SocketAddr::new(canonical(bound.ip()), bound.port());
    let local_host = bound.ip().to_string();
    let local_port = bound.port().to_string();
    let local = match local_address {
        Some(address) => split_host_port(address),
        None if addresses_known => Some((local_host.as_str(), local_port.as_str())),
        None => None,
    };
    let Some((local_host, local_port)) = local else {
        return match version {
            1 => b"PROXY UNKNOWN\r\n".to_vec(),
            2 => b"\r\n\r\n\0\r\nQUIT\n\x20\0\0\0".to_vec(),
            _ => Vec::new(),
        };
    };
    match version {
        1 => format!(
            "PROXY TCP{} {} {} {} {}\r\n",
            if source.is_ipv4() { 4 } else { 6 },
            source.ip(),
            local_host,
            source.port(),
            local_port
        )
        .into_bytes(),
        2 => {
            let mut bytes = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
            let local_ip = local_host.parse::<std::net::IpAddr>().ok().map(canonical);
            match source.ip() {
                std::net::IpAddr::V4(source) => {
                    bytes.extend_from_slice(&[0x21, 0x11, 0, 12]);
                    bytes.extend_from_slice(&source.octets());
                    if let Some(std::net::IpAddr::V4(local)) = local_ip {
                        bytes.extend_from_slice(&local.octets());
                    }
                }
                std::net::IpAddr::V6(source) => {
                    bytes.extend_from_slice(&[0x21, 0x21, 0, 36]);
                    bytes.extend_from_slice(&source.octets());
                    if let Some(local) = local_ip {
                        let local = match local {
                            std::net::IpAddr::V4(ip) => ip.to_ipv6_mapped(),
                            std::net::IpAddr::V6(ip) => ip,
                        };
                        bytes.extend_from_slice(&local.octets());
                    }
                }
            }
            bytes.extend_from_slice(&source.port().to_be_bytes());
            // ParseUint's ignored error yields zero for malformed text and the
            // saturated maximum on overflow. A Windows Unix drive prefix can
            // pass SplitHostPort despite producing a nonnumeric pathname port.
            let port =
                if local_port.is_empty() || !local_port.bytes().all(|byte| byte.is_ascii_digit()) {
                    0
                } else {
                    local_port.parse::<u16>().unwrap_or(u16::MAX)
                };
            bytes.extend_from_slice(&port.to_be_bytes());
            bytes
        }
        _ => Vec::new(),
    }
}

async fn dial(fallback: &Fallback, deadline: Duration) -> Result<BoxStream> {
    match fallback.network.as_str() {
        "unix" => {
            crate::transport::unix_listener::unix_dial_with_timeout(&fallback.dest, deadline).await
        }
        "tcp" | "tcp4" | "tcp6" => {
            let (host, service) = split_host_port(&fallback.dest)
                .context("fallback address must have host:port punctuation")?;
            let port = services::lookup(&fallback.network, service)?;
            let mut addresses = if host.is_empty() {
                let ip = if fallback.network == "tcp6" {
                    std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                } else {
                    std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
                };
                vec![SocketAddr::new(ip, port)]
            } else {
                tokio::net::lookup_host((host, port))
                    .await?
                    .collect::<Vec<_>>()
            };
            addresses.retain(|address| match fallback.network.as_str() {
                "tcp4" => address.is_ipv4(),
                "tcp6" => address.is_ipv6(),
                _ => true,
            });
            // These source platforms replace wildcard dial targets with loopback.
            if cfg!(any(windows, target_os = "aix", target_os = "openbsd")) {
                for address in &mut addresses {
                    if address.ip().is_unspecified() {
                        address.set_ip(if address.is_ipv4() {
                            std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
                        } else {
                            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
                        });
                    }
                }
            }
            ensure!(
                !addresses.is_empty(),
                "fallback address family has no resolved endpoint"
            );
            Ok(Box::new(
                tokio::net::TcpStream::connect(addresses.as_slice()).await?,
            ))
        }
        "serve" => bail!("unknown network serve"),
        other => bail!("unsupported fallback network {other:?}"),
    }
}
#[allow(clippy::too_many_arguments)]
pub(crate) async fn relay(
    stream: BoxStream,
    first: Vec<u8>,
    fallback: &Fallback,
    source: SocketAddr,
    bound: SocketAddr,
    metadata: &SecurityMetadata,
    policy: &SessionPolicy,
    cancel: &CancellationToken,
) -> Result<()> {
    let started = tokio::time::Instant::now();
    let connected = async {
        let mut last = None;
        for attempt in 0..5 {
            match dial(fallback, policy.timeouts.connection_idle).await {
                Ok(stream) => return Ok(stream),
                Err(error) => last = Some(error),
            };
            tokio::time::sleep(Duration::from_millis(attempt * 100)).await;
        }
        Err(last
            .expect("five dial attempts")
            .context("all fallback retry attempts failed"))
    };
    let prepared = async {
        let mut upstream = connected.await?;
        upstream
            .write_all(&proxy_header_with_local(
                fallback.xver,
                source,
                bound,
                metadata.addresses_known,
                metadata.local_address.as_deref(),
            ))
            .await?;
        Ok::<BoxStream, anyhow::Error>(upstream)
    };
    let mut upstream = tokio::select! {
        _ = cancel.cancelled() => return Ok(()),
        result = tokio::time::timeout(policy.timeouts.connection_idle, prepared) => result.context("fallback connect/header idle timeout")??,
    };
    let mut stream = replay(stream, first);
    crate::features::session::relay_with_idle_since(
        &mut stream,
        &mut upstream,
        policy,
        None,
        &[],
        cancel,
        started,
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn json_builder_and_raw_wire_keep_their_distinct_fallback_contracts() {
        let json = build_json(&[serde_json::json!({"dest":80,"name":null,"xver":null,"unused":"source ignores unknown fields"})]).unwrap();
        assert_eq!(json[0].network, "tcp");
        assert_eq!(json[0].dest, "localhost:80");
        assert_eq!(json[0].xver, 0);
        let plan =
            FallbackPlan::compile(&[serde_json::json!({"dest":"80","type":"","xver":9})], true)
                .unwrap()
                .unwrap();
        let raw = plan
            .select(&SecurityMetadata::default(), b"GET / HTTP/1.1\r\n\r\n")
            .unwrap();
        assert_eq!(raw.network, "");
        assert_eq!(raw.dest, "80");
        assert_eq!(raw.xver, 9);
        assert!(build_json(&[serde_json::json!({"dest":80,"xver":9})]).is_err());
        assert!(build_json(&[serde_json::json!({"dest":80,"path":"relative"})]).is_err());
        let serve = FallbackPlan::compile(&[serde_json::json!({"dest":"serve-ws-none"})], false)
            .unwrap()
            .unwrap();
        assert_eq!(
            serve
                .select(&SecurityMetadata::default(), b"GET / HTTP/1.1\r\n\r\n")
                .unwrap()
                .network,
            "serve"
        );
    }
    #[test]
    fn proxy_headers_match_go_tcp_v6_mapped_and_unknown_address_shapes() {
        let source = "127.0.0.1:1234".parse().unwrap();
        let bound = "127.0.0.1:4321".parse().unwrap();
        assert_eq!(
            proxy_header(1, source, bound, true),
            b"PROXY TCP4 127.0.0.1 127.0.0.1 1234 4321\r\n"
        );
        let binary = proxy_header(2, source, bound, true);
        assert_eq!(&binary[..16], b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c");
        assert_eq!(binary.len(), 28);
        assert_eq!(&binary[24..], [4, 210, 16, 225]);
        let mapped = "[::ffff:127.0.0.1]:1234".parse().unwrap();
        assert_eq!(proxy_header(2, mapped, bound, true), binary);
        let source = "[::1]:1234".parse().unwrap();
        let bound = "[::1]:4321".parse().unwrap();
        let binary = proxy_header(2, source, bound, true);
        assert_eq!(binary.len(), 52);
        assert_eq!(&binary[12..16], [0x21, 0x21, 0, 36]);
        assert_eq!(proxy_header(1, source, bound, false), b"PROXY UNKNOWN\r\n");
        assert_eq!(
            proxy_header(2, source, bound, false),
            b"\r\n\r\n\0\r\nQUIT\n\x20\0\0\0"
        );
        assert!(proxy_header(9, source, bound, true).is_empty());
    }
    #[test]
    fn selectors_inherit_defaults_and_choose_longest_sni_http_path() {
        let plan = FallbackPlan::compile(
            &[
                serde_json::json!({"dest":80}),
                serde_json::json!({"alpn":"h2","dest":81}),
                serde_json::json!({"name":"example","dest":82}),
                serde_json::json!({"name":"sub.example","alpn":"http/1.1","path":"/api","dest":83}),
            ],
            false,
        )
        .unwrap()
        .unwrap();
        let meta = SecurityMetadata {
            server_name: "FOO.SUB.EXAMPLE.test".into(),
            alpn: b"http/1.1".to_vec(),
            ..Default::default()
        };
        assert_eq!(
            plan.select(&meta, b"GET /api?x=1 HTTP/1.1\r\n")
                .unwrap()
                .dest,
            "localhost:83"
        );
        // Source inheritance runs ALPN defaults before name defaults. An ALPN
        // that exists only under this name does not inherit the later-added
        // unnamed path; it requires its own default or a global matching ALPN.
        assert!(plan.select(&meta, b"GET /missing HTTP/1.1\r\n").is_err());
        let with_global_alpn = FallbackPlan::compile(
            &[
                serde_json::json!({"dest":80}),
                serde_json::json!({"alpn":"http/1.1","dest":84}),
                serde_json::json!({"name":"sub.example","alpn":"http/1.1","path":"/api","dest":83}),
            ],
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            with_global_alpn
                .select(&meta, b"GET /missing HTTP/1.1\r\n")
                .unwrap()
                .dest,
            "localhost:84"
        );
        let meta = SecurityMetadata {
            server_name: "other.test".into(),
            alpn: b"h2".to_vec(),
            ..Default::default()
        };
        assert_eq!(
            plan.select(&meta, b"PRI * HTTP/2.0\r\n\r\n").unwrap().dest,
            "localhost:81"
        );
    }
    #[test]
    fn windows_unix_local_address_reproduces_source_split_host_port_bytes() {
        let masked = "0.0.0.0:0".parse().unwrap();
        let path = r"C:\fixture\a.sock";
        assert_eq!(
            proxy_header_with_local(1, masked, masked, false, Some(path)),
            b"PROXY TCP4 0.0.0.0 C 0 \\fixture\\a.sock\r\n"
        );
        let binary = proxy_header_with_local(2, masked, masked, false, Some(path));
        assert_eq!(
            binary,
            b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\0\0\0\0\0\0\0\0"
        );
        assert_eq!(
            proxy_header_with_local(1, masked, masked, false, Some("/tmp/a.sock")),
            b"PROXY UNKNOWN\r\n"
        );
    }
    #[test]
    fn known_auth_boundary_never_falls_back_on_later_bad_header() {
        let mut vless = vec![0; 18];
        vless[17] = 255;
        assert!(is_vless_auth(&vless, |_| true));
        assert!(!is_vless_auth(&vless[..17], |_| true));
        assert!(!is_vless_auth(&vless, |_| false));
        let mut trojan = vec![b'a'; 58];
        trojan[56] = 0;
        assert!(is_trojan_auth(&trojan, |_| true));
        assert!(!is_trojan_auth(&trojan[..57], |_| true));
    }
    #[tokio::test]
    async fn first_buffer_replay_preserves_following_payload_and_cancellation() {
        let (client, mut peer) = tokio::io::duplex(64);
        let mut client: BoxStream = Box::new(client);
        peer.write_all(b"first").await.unwrap();
        let first = first_read(&mut client).await.unwrap();
        assert_eq!(first, b"first");
        let mut replay = replay(client, first);
        let mut bytes = [0; 5];
        replay.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"first");
        assert!(
            tokio::time::timeout(Duration::from_millis(10), replay.read_u8())
                .await
                .is_err()
        );
        peer.write_all(b"next").await.unwrap();
        let mut bytes = [0; 4];
        replay.read_exact(&mut bytes).await.unwrap();
        assert_eq!(&bytes, b"next");
    }
}
