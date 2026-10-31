//! DNS-over-QUIC (RFC 9250): the native `quic+local` nameserver of Go's
//! `app/dns/nameserver_quic.go`.
//!
//! One QUIC connection is reused for successive queries, like Go's
//! `QUICNameServer.getConnection`, and every query opens its own bidirectional
//! stream. Messages are framed with RFC 9250's two-byte length prefix (the same
//! framing as DoT) and carry DNS message ID zero on the wire, per RFC 9250
//! 4.2.1 and Go's `newReqID`. The caller's ID is restored on the reply so the
//! shared response validation applies unchanged.
//!
//! Go dials with the ALPN list `http/1.1`, `h2`, `doq` and an 8 second
//! handshake idle timeout, then relies on quic-go's default 30 second idle
//! timeout for the cached connection. A failed dial is retried once, as in
//! `getConnection`.

use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use tokio::{io::AsyncWriteExt, sync::Mutex};
use tokio_util::sync::CancellationToken;

use super::{
    DnsError, read_tcp_message, wire,
    wire::{Message, Question},
    write_tcp_message,
};
use crate::transport::tls::TlsSettings;

/// Go's `NextProtoDQ`: the ALPN token that marks DNS-over-QUIC.
pub const DOQ_ALPN: &str = "doq";
/// Go's `handshakeTimeout`.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(8);
/// quic-go's default `MaxIdleTimeout`, which Go leaves unset.
const IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const DEFAULT_PORT: u16 = 853;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DoqEndpoint {
    host: String,
    port: u16,
}

impl DoqEndpoint {
    /// Parses the `quic+local` nameserver URL. Go accepts only the `+local`
    /// spelling (a bare `quic` scheme falls through to classic UDP DNS), takes
    /// the port from the URL or defaults to 853, and ignores any path or query.
    pub fn parse(value: &str) -> Result<Self> {
        let uri: http::Uri = value.parse().context("invalid DNS-over-QUIC URL")?;
        ensure!(
            uri.scheme_str()
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("quic+local")),
            "DNS-over-QUIC requires the quic+local scheme"
        );
        ensure!(
            value.find('#').is_none(),
            "DNS-over-QUIC URL fragments are not supported"
        );
        let host = uri
            .host()
            .context("DNS-over-QUIC URL requires a host")?
            .to_owned();
        let host = host
            .strip_prefix('[')
            .and_then(|host| host.strip_suffix(']'))
            .unwrap_or(&host)
            .to_owned();
        ensure!(
            !host.is_empty() && !host.contains('%'),
            "invalid DNS-over-QUIC host; scoped IP addresses are unsupported"
        );
        // Authority::port_u16 returns None for both a missing and an invalid
        // port; distinguish them so a typo cannot silently select 853.
        let port = match uri
            .authority()
            .and_then(|authority| authority.as_str().rsplit_once(':'))
        {
            Some((_, port)) => port
                .parse::<u16>()
                .with_context(|| format!("invalid DNS-over-QUIC port {port:?}"))?,
            None => DEFAULT_PORT,
        };
        ensure!(port != 0, "DNS-over-QUIC endpoint port must be nonzero");
        // Validate the destination's verification identity without DNS lookup.
        tokio_rustls::rustls::pki_types::ServerName::try_from(host.clone())
            .context("invalid DNS-over-QUIC verification name")?;
        Ok(Self { host, port })
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }
}

/// The `quic+local` nameserver settings. `bootstrap` is the native `#ip`
/// extension shared with the DoH/DoT nameservers: it pins dial addresses
/// without changing the TLS verification name.
#[derive(Debug, Clone)]
pub struct DoqConfig {
    pub endpoint: DoqEndpoint,
    pub bootstrap: Vec<IpAddr>,
    pub tls: TlsSettings,
    /// One budget covers dial, QUIC/TLS handshake, stream exchange and reply.
    pub timeout: Duration,
    pub client_ip: Option<IpAddr>,
}

impl DoqConfig {
    pub fn new(endpoint: DoqEndpoint) -> Self {
        Self {
            endpoint,
            bootstrap: Vec::new(),
            tls: TlsSettings::default(),
            timeout: DEFAULT_TIMEOUT,
            client_ip: None,
        }
    }
}

/// A clonable per-nameserver DoQ transport. The QUIC connection and its UDP
/// socket are opened on first use and reused for every later query, like Go's
/// cached `connection` field.
#[derive(Clone)]
pub struct DoqClient {
    config: DoqConfig,
    client_config: quinn::ClientConfig,
    server_name: String,
    transport: Arc<Mutex<Option<quinn::Endpoint>>>,
    connection: Arc<Mutex<Option<quinn::Connection>>>,
}

impl DoqClient {
    pub fn new(mut config: DoqConfig) -> Result<Self> {
        ensure!(
            !config.timeout.is_zero(),
            "DNS-over-QUIC timeout must be nonzero"
        );
        // Go's `WithNextProto("http/1.1", http2.NextProtoTLS, NextProtoDQ)`.
        config.tls.alpn = vec!["http/1.1".to_owned(), "h2".to_owned(), DOQ_ALPN.to_owned()];
        let server_name = if config.tls.server_name.is_empty() {
            config.endpoint.host().to_owned()
        } else {
            config.tls.server_name.clone()
        };
        let server_name = server_name
            .strip_prefix('[')
            .and_then(|name| name.strip_suffix(']'))
            .unwrap_or(&server_name)
            .to_owned();
        // Validate the destination's verification identity without DNS lookup;
        // quinn parses this name again for the TLS handshake.
        tokio_rustls::rustls::pki_types::ServerName::try_from(server_name.clone())
            .context("invalid DNS-over-QUIC verification name")?;
        let crypto =
            quinn::crypto::rustls::QuicClientConfig::try_from(config.tls.build_client_config()?)
                .context("DNS-over-QUIC TLS configuration is not QUIC-compatible")?;
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            IDLE_TIMEOUT
                .try_into()
                .expect("DNS-over-QUIC idle timeout fits"),
        ));
        transport.keep_alive_interval(None);
        let mut client_config = quinn::ClientConfig::new(Arc::new(crypto));
        client_config.transport_config(Arc::new(transport));
        Ok(Self {
            config,
            client_config,
            server_name,
            transport: Arc::new(Mutex::new(None)),
            connection: Arc::new(Mutex::new(None)),
        })
    }

    pub fn endpoint(&self) -> &DoqEndpoint {
        &self.config.endpoint
    }

    /// The admitted dial candidates: explicit bootstrap addresses, or a numeric
    /// endpoint host. A named endpoint never falls back to the system resolver
    /// here, matching the DoH/DoT bootstrap rule.
    pub fn dial_candidates(&self) -> std::result::Result<Vec<SocketAddr>, DnsError> {
        let port = self.config.endpoint.port();
        if !self.config.bootstrap.is_empty() {
            return Ok(self
                .config
                .bootstrap
                .iter()
                .map(|ip| SocketAddr::new(*ip, port))
                .collect());
        }
        match self.config.endpoint.host().parse::<IpAddr>() {
            Ok(ip) => Ok(vec![SocketAddr::new(ip, port)]),
            Err(_) => Err(DnsError::Unsupported(format!(
                "DNS-over-QUIC hostname {:?} requires explicit bootstrap addresses or a runtime dialer",
                self.config.endpoint.host()
            ))),
        }
    }

    pub fn generated_query(&self, id: u16, question: &Question) -> Result<Vec<u8>> {
        Ok(wire::encode_query(id, question, self.config.client_ip)?)
    }

    pub async fn query(&self, question: &Question, cancel: &CancellationToken) -> Result<Message> {
        let query = self.generated_query(0, question)?;
        wire::decode(&self.exchange(&query, cancel).await?).map_err(Into::into)
    }

    /// Exchanges one single-question DNS message. The wire ID is forced to zero
    /// (RFC 9250 4.2.1, Go's `newReqID`) and the caller's ID is restored on the
    /// reply.
    pub async fn exchange(&self, query: &[u8], cancel: &CancellationToken) -> Result<Vec<u8>> {
        let request = wire::decode(query)?;
        ensure!(
            !request.header.is_response() && request.questions.len() == 1,
            "DNS-over-QUIC requires a standard single-question query"
        );
        let original_id = request.header.id;
        let mut wire_query = query.to_vec();
        wire_query[..2].copy_from_slice(&0_u16.to_be_bytes());
        let operation = async {
            let connection = self.connection().await?;
            let (mut send, mut recv) = connection
                .open_bi()
                .await
                .context("DNS-over-QUIC stream open failed")?;
            write_tcp_message(&mut send, &wire_query)
                .await
                .context("DNS-over-QUIC query write failed")?;
            // Go's stream `Close` after the write half-closes the QUIC stream.
            send.shutdown()
                .await
                .context("DNS-over-QUIC stream close failed")?;
            let response = read_tcp_message(&mut recv)
                .await
                .context("DNS-over-QUIC response read failed")?
                .ok_or_else(|| anyhow::anyhow!("DNS-over-QUIC peer closed before a response"))?;
            let _ = recv.stop(quinn::VarInt::from_u32(0));
            let mut response = response;
            response[..2].copy_from_slice(&original_id.to_be_bytes());
            Ok(response)
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(DnsError::Io(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "DNS-over-QUIC query cancelled",
            ))
            .into()),
            result = tokio::time::timeout(self.config.timeout, operation) => {
                result.map_err(|_| DnsError::Timeout)?
            }
        }
    }

    /// Go's `getConnection`: reuse the cached connection while it is active,
    /// retry a failed dial once, and cache the result.
    async fn connection(&self) -> Result<quinn::Connection> {
        let mut cached = self.connection.lock().await;
        if let Some(connection) = cached.as_ref()
            && connection.close_reason().is_none()
        {
            return Ok(connection.clone());
        }
        let connection = match self.open_connection().await {
            Ok(connection) => connection,
            // Go retries once because quic-go dials occasionally fail.
            Err(_) => self
                .open_connection()
                .await
                .context("DNS-over-QUIC connection failed")?,
        };
        *cached = Some(connection.clone());
        Ok(connection)
    }

    async fn open_connection(&self) -> Result<quinn::Connection> {
        let candidates = self.dial_candidates()?;
        let remote = *candidates
            .first()
            .context("DNS-over-QUIC has no dial candidate")?;
        let mut transport = self.transport.lock().await;
        if transport.is_none() {
            let bind = if remote.is_ipv6() {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            } else {
                SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
            };
            *transport = Some(
                quinn::Endpoint::client(bind).context("DNS-over-QUIC socket creation failed")?,
            );
        }
        let endpoint = transport
            .as_ref()
            .expect("DNS-over-QUIC endpoint initialized")
            .clone();
        let connecting = endpoint
            .connect_with(self.client_config.clone(), remote, &self.server_name)
            .context("DNS-over-QUIC dial failed")?;
        tokio::time::timeout(HANDSHAKE_TIMEOUT, connecting)
            .await
            .map_err(|_| anyhow::anyhow!("DNS-over-QUIC handshake timed out"))?
            .context("DNS-over-QUIC handshake failed")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_go_quic_local_spellings() {
        let endpoint = DoqEndpoint::parse("quic+local://resolver.example:8853/").unwrap();
        assert_eq!(endpoint.host(), "resolver.example");
        assert_eq!(endpoint.port(), 8853);
        // Go defaults the port to 853 whatever the path says.
        let endpoint = DoqEndpoint::parse("quic+local://resolver.example").unwrap();
        assert_eq!(endpoint.port(), 853);
        let endpoint = DoqEndpoint::parse("QUIC+LOCAL://[2001:db8::1]:8853/").unwrap();
        assert_eq!(endpoint.host(), "2001:db8::1");
        assert_eq!(endpoint.port(), 8853);
        // A bare `quic` scheme is not the DoQ nameserver in Go.
        assert!(DoqEndpoint::parse("quic://resolver.example:8853/").is_err());
        assert!(DoqEndpoint::parse("quic+local://").is_err());
        assert!(DoqEndpoint::parse("quic+local://resolver.example:notaport/").is_err());
        assert!(DoqEndpoint::parse("quic+local://resolver.example:0/").is_err());
        assert!(DoqEndpoint::parse("quic+local://resolver.example:70000/").is_err());
        assert!(DoqEndpoint::parse("quic+local://resolver.example:853/#1.1.1.1").is_err());
    }

    #[test]
    fn named_endpoints_need_an_explicit_bootstrap() {
        let client = DoqClient::new(DoqConfig::new(
            DoqEndpoint::parse("quic+local://resolver.example:853/").unwrap(),
        ))
        .unwrap();
        let error = client.dial_candidates().unwrap_err();
        assert!(
            error.to_string().contains("explicit bootstrap addresses"),
            "{error}"
        );
        let mut config =
            DoqConfig::new(DoqEndpoint::parse("quic+local://resolver.example:853/").unwrap());
        config.bootstrap = vec![IpAddr::from([127, 0, 0, 1])];
        let client = DoqClient::new(config).unwrap();
        assert_eq!(
            client.dial_candidates().unwrap(),
            vec![SocketAddr::from(([127, 0, 0, 1], 853))]
        );
        let numeric = DoqClient::new(DoqConfig::new(
            DoqEndpoint::parse("quic+local://127.0.0.1:8853/").unwrap(),
        ))
        .unwrap();
        assert_eq!(
            numeric.dial_candidates().unwrap(),
            vec![SocketAddr::from(([127, 0, 0, 1], 8853))]
        );
    }

    #[test]
    fn offers_go_alpn_and_rejects_an_empty_timeout() {
        let mut config =
            DoqConfig::new(DoqEndpoint::parse("quic+local://127.0.0.1:8853/").unwrap());
        config.timeout = Duration::ZERO;
        assert!(DoqClient::new(config).is_err());
        let client = DoqClient::new(DoqConfig::new(
            DoqEndpoint::parse("quic+local://127.0.0.1:8853/").unwrap(),
        ))
        .unwrap();
        let tls = client.config.tls.alpn.clone();
        assert_eq!(tls, ["http/1.1", "h2", "doq"]);
    }
}
