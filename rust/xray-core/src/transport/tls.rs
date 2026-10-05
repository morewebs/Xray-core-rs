//! Native TLS byte-stream transport. REALITY is a separate protocol.
//!
//! Configuration follows `infra/conf/transport_security.go`. Options requiring
//! unsupported handshake behavior fail during configuration, before any dial.
use std::{
    collections::HashMap,
    ffi::OsString,
    fmt, fs,
    io::{BufReader, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Deserializer};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio_rustls::{
    TlsAcceptor, TlsConnector,
    rustls::{
        self, ClientConfig, RootCertStore, ServerConfig, SignatureScheme, SupportedCipherSuite,
        SupportedProtocolVersion,
        client::{
            ResolvesClientCert, Resumption, WebPkiServerVerifier,
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        },
        crypto::{CryptoProvider, ring},
        pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime},
        server::{ClientHello, ParsedCertificate, ResolvesServerCert},
        sign::CertifiedKey,
    },
};

use super::BoxStream;

#[path = "tls_roots.rs"]
mod roots;
#[cfg(feature = "interop-trust")]
pub use roots::fixture;

const CERTIFICATE_RELOAD_INTERVAL: Duration = Duration::from_secs(3600);
const ISSUED_CERTIFICATE_LIFETIME: i64 = 3600;
const MAX_ISSUED_CERTIFICATES: usize = 1024;

/// Xray's TLS settings. Unknown JSON fields are errors to prevent silent loss
/// of security settings. Recognized, unsupported options are rejected by validate.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct TlsSettings {
    pub allow_insecure: bool,
    pub certificates: Vec<TlsCertificate>,
    pub server_name: String,
    #[serde(deserialize_with = "string_list")]
    pub alpn: Vec<String>,
    pub enable_session_resumption: bool,
    pub disable_system_root: bool,
    pub min_version: String,
    pub max_version: String,
    pub cipher_suites: String,
    pub fingerprint: String,
    pub reject_unknown_sni: bool,
    #[serde(deserialize_with = "string_list")]
    pub curve_preferences: Vec<String>,
    pub master_key_log: String,
    pub pinned_peer_cert_sha256: String,
    pub verify_peer_cert_by_name: String,
    pub ech_server_keys: String,
    pub ech_config_list: String,
    pub ech_sockopt: Option<serde_json::Value>,
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct TlsCertificate {
    pub certificate_file: String,
    pub certificate: Vec<String>,
    pub key_file: String,
    pub key: Vec<String>,
    pub usage: String,
    pub ocsp_stapling: u64,
    pub one_time_loading: bool,
    pub build_chain: bool,
}

// A configuration's debug output must never expose PEM private keys.
impl fmt::Debug for TlsCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsCertificate")
            .field("certificate_file", &self.certificate_file)
            .field("key_file", &self.key_file)
            .field("usage", &self.usage)
            .field("one_time_loading", &self.one_time_loading)
            .finish_non_exhaustive()
    }
}

fn string_list<'de, D: Deserializer<'de>>(de: D) -> std::result::Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringList {
        List(Vec<String>),
        String(String),
        Null,
    }
    Ok(match StringList::deserialize(de)? {
        StringList::List(list) => list,
        StringList::String(value) => value.split(',').map(str::to_owned).collect(),
        StringList::Null => Vec::new(),
    })
}

impl TlsSettings {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.allow_insecure,
            "TLS allowInsecure has been removed; configure a trusted certificate instead"
        );
        ensure!(
            self.fingerprint.is_empty(),
            "TLS fingerprint impersonation is not implemented in the native Rust TLS transport"
        );
        self.pins()?;
        self.verification_names()?;
        ensure!(
            self.ech_server_keys.is_empty()
                && self.ech_config_list.is_empty()
                && self.ech_sockopt.is_none(),
            "TLS ECH is not implemented"
        );
        ensure!(
            !self.server_name.eq_ignore_ascii_case("frommitm"),
            "TLS serverName fromMitm requires MITM support, which is not implemented"
        );
        if !self.server_name.is_empty() {
            self.server_name("")?;
        }
        self.protocol_versions()?;
        self.provider()?;
        let mut alpn_size = 0usize;
        for value in &self.alpn {
            ensure!(
                !value.eq_ignore_ascii_case("frommitm"),
                "TLS ALPN fromMitm is not implemented"
            );
            ensure!(
                !value.is_empty() && value.len() <= 255,
                "TLS ALPN identifiers must contain 1 to 255 bytes"
            );
            alpn_size += 1 + value.len();
        }
        ensure!(
            alpn_size <= u16::MAX as usize,
            "TLS ALPN list exceeds the protocol limit"
        );
        for cert in &self.certificates {
            cert.validate()?;
        }
        Ok(())
    }

    /// The configured name overrides the destination host. IP destinations are
    /// validated as IP SANs and, as required by TLS, are not sent as DNS SNI.
    pub fn server_name(&self, destination_host: &str) -> Result<ServerName<'static>> {
        let name = if self.server_name.is_empty() {
            destination_host
        } else {
            &self.server_name
        };
        let name = name
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(name);
        ServerName::try_from(name.to_owned()).context("invalid TLS serverName or destination host")
    }

    fn protocol_versions(&self) -> Result<Vec<&'static SupportedProtocolVersion>> {
        fn version(value: &str, default: u8) -> Result<u8> {
            match value {
                "" => Ok(default),
                "1.2" => Ok(12),
                "1.3" => Ok(13),
                "1.0" | "1.1" => bail!("TLS versions below 1.2 are not supported by rustls"),
                _ => bail!("unknown TLS version {value:?}; expected 1.2 or 1.3"),
            }
        }
        let min = version(&self.min_version, 12)?;
        let max = version(&self.max_version, 13)?;
        ensure!(min <= max, "TLS minVersion exceeds maxVersion");
        Ok([&rustls::version::TLS13, &rustls::version::TLS12]
            .into_iter()
            .filter(|v| match v.version {
                rustls::ProtocolVersion::TLSv1_3 => max >= 13,
                _ => min <= 12,
            })
            .collect())
    }

    fn provider(&self) -> Result<Arc<CryptoProvider>> {
        let mut provider = ring::default_provider();
        if !self.curve_preferences.is_empty() {
            provider.kx_groups.clear();
            for name in &self.curve_preferences {
                let group = match name.to_ascii_lowercase().as_str() {
                    "x25519" => ring::kx_group::X25519,
                    "curvep256" => ring::kx_group::SECP256R1,
                    "curvep384" => ring::kx_group::SECP384R1,
                    _ => bail!(
                        "TLS curvePreferences group {name:?} is not supported by the ring provider"
                    ),
                };
                ensure!(
                    !provider
                        .kx_groups
                        .iter()
                        .any(|old| old.name() == group.name()),
                    "duplicate TLS curvePreferences group {name:?}"
                );
                provider.kx_groups.push(group);
            }
        }
        if !self.cipher_suites.is_empty() {
            let available = provider.cipher_suites.clone();
            // Like Go's CipherSuites field, this option controls TLS 1.2 only.
            provider
                .cipher_suites
                .retain(|suite| matches!(suite, SupportedCipherSuite::Tls13(_)));
            for name in self.cipher_suites.split(':').map(str::trim) {
                let suite = available
                    .iter()
                    .find(|suite| {
                        matches!(suite, SupportedCipherSuite::Tls12(_))
                            && format!("{:?}", suite.suite()) == name
                    })
                    .with_context(|| {
                        format!("TLS cipherSuites entry {name:?} is not a supported TLS 1.2 cipher")
                    })?;
                ensure!(
                    !provider
                        .cipher_suites
                        .iter()
                        .any(|old| old.suite() == suite.suite()),
                    "duplicate TLS cipherSuites entry {name:?}"
                );
                provider.cipher_suites.push(*suite);
            }
        }
        Ok(Arc::new(provider))
    }

    fn alpn_protocols(&self) -> Vec<Vec<u8>> {
        if self.alpn.is_empty() {
            vec![b"h2".to_vec(), b"http/1.1".to_vec()]
        } else {
            self.alpn
                .iter()
                .map(|value| value.as_bytes().to_vec())
                .collect()
        }
    }

    /// Loads the cached Go-compatible system root selection. Every configured
    /// certificate is a root-pool candidate irrespective of identity usage.
    /// Windows uses only its system pool unless disableSystemRoot is true.
    pub fn root_store(&self) -> Result<RootCertStore> {
        let mut roots = if self.disable_system_root {
            RootCertStore::empty()
        } else {
            roots::system_roots()?
        };
        if self.disable_system_root || !cfg!(windows) {
            for cert in &self.certificates {
                let pem = read_pem(&cert.certificate_file, &cert.certificate, "certificate")?;
                ensure!(
                    roots::append_pem(&mut roots, &pem) > 0,
                    "TLS configured root PEM contains no valid certificates"
                );
            }
        }
        ensure!(
            !roots.is_empty(),
            "TLS trust store is empty; configure certificates or enable system roots"
        );
        Ok(roots)
    }

    pub fn build_client_config(&self) -> Result<Arc<ClientConfig>> {
        self.validate()?;
        ensure!(
            !self.reject_unknown_sni,
            "TLS rejectUnknownSni applies only to inbound TLS"
        );
        ensure!(
            !self.certificates.iter().any(TlsCertificate::is_issue),
            "TLS certificate usage issue applies only to inbound TLS"
        );
        let provider = self.provider()?;
        let pins = self.pins()?;
        let names = self.verification_names()?;
        let verifier = PeerCertificateVerifier {
            roots: if pins.is_empty() {
                Some(Arc::new(self.root_store()?))
            } else {
                None
            },
            provider: provider.clone(),
            pins,
            names,
        };
        let builder = ClientConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&self.protocol_versions()?)
            .context("invalid TLS client protocol/cipher configuration")?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier));
        let mut config = if self.certificates.iter().any(|cert| !cert.is_verify()) {
            builder.with_client_cert_resolver(Arc::new(CertificateResolver::new(self, provider)?))
        } else {
            builder.with_no_client_auth()
        };
        config.alpn_protocols = self.alpn_protocols();
        config.key_log = self.key_log()?;
        config.resumption = if self.enable_session_resumption {
            Resumption::in_memory_sessions(256)
        } else {
            Resumption::disabled()
        };
        Ok(Arc::new(config))
    }

    pub fn build_server_config(&self) -> Result<Arc<ServerConfig>> {
        self.validate()?;
        let provider = self.provider()?;
        let resolver = Arc::new(CertificateResolver::new(self, provider.clone())?);
        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&self.protocol_versions()?)
            .context("invalid TLS server protocol/cipher configuration")?
            .with_no_client_auth()
            .with_cert_resolver(resolver);
        config.alpn_protocols = self.alpn_protocols();
        config.key_log = self.key_log()?;
        if self.enable_session_resumption {
            config.session_storage = rustls::server::ServerSessionMemoryCache::new(256);
            config.ticketer =
                ring::Ticketer::new().context("failed to initialize TLS session ticket keys")?;
        } else {
            config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
            config.send_tls13_tickets = 0;
        }
        Ok(Arc::new(config))
    }

    fn pins(&self) -> Result<Vec<[u8; 32]>> {
        self.pinned_peer_cert_sha256
            .split(',')
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(|value| {
                let value = value.replace(':', "");
                ensure!(
                    value.len() == 64,
                    "TLS pinnedPeerCertSha256 must contain 32-byte SHA256 hashes"
                );
                let mut pin = [0u8; 32];
                for (index, byte) in pin.iter_mut().enumerate() {
                    // Index bytes instead of UTF-8 strings so malformed non-ASCII
                    // input fails validation without panicking.
                    let digits = &value.as_bytes()[index * 2..index * 2 + 2];
                    let digit = |byte: u8| match byte {
                        b'0'..=b'9' => Some(byte - b'0'),
                        b'a'..=b'f' => Some(byte - b'a' + 10),
                        b'A'..=b'F' => Some(byte - b'A' + 10),
                        _ => None,
                    };
                    *byte = (digit(digits[0]).context("invalid TLS pinnedPeerCertSha256 hex")?
                        << 4)
                        | digit(digits[1]).context("invalid TLS pinnedPeerCertSha256 hex")?;
                }
                Ok(pin)
            })
            .collect()
    }

    fn verification_names(&self) -> Result<Vec<ServerName<'static>>> {
        self.verify_peer_cert_by_name
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .map(|name| {
                ServerName::try_from(name.to_owned())
                    .context("invalid TLS verifyPeerCertByName name")
            })
            .collect()
    }

    fn key_log(&self) -> Result<Arc<dyn rustls::KeyLog>> {
        if self.master_key_log.is_empty() || self.master_key_log == "none" {
            return Ok(Arc::new(rustls::NoKeyLog));
        }
        let mut options = fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&self.master_key_log).with_context(|| {
            format!(
                "failed to open TLS masterKeyLog file {:?}",
                self.master_key_log
            )
        })?;
        Ok(Arc::new(MasterKeyLog(Mutex::new(file))))
    }
}

#[derive(Debug)]
struct MasterKeyLog(Mutex<fs::File>);

impl rustls::KeyLog for MasterKeyLog {
    fn log(&self, label: &str, client_random: &[u8], secret: &[u8]) {
        let mut line = format!("{label} ");
        for byte in client_random {
            use std::fmt::Write as _;
            let _ = write!(line, "{byte:02x}");
        }
        line.push(' ');
        for byte in secret {
            use std::fmt::Write as _;
            let _ = write!(line, "{byte:02x}");
        }
        line.push('\n');
        let mut file = self
            .0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Err(error) = file.write_all(line.as_bytes()) {
            tracing::warn!(%error, "TLS master key log write failed");
        }
    }
}

/// Pins intentionally follow Go's behavior: a leaf pin authenticates the exact
/// certificate independently of roots and names. A CA pin still requires a
/// valid signed chain, validity period, and one matching verification name.
/// Every mode verifies the TLS handshake signature with the leaf public key.
#[derive(Debug)]
struct PeerCertificateVerifier {
    roots: Option<Arc<RootCertStore>>,
    provider: Arc<CryptoProvider>,
    pins: Vec<[u8; 32]>,
    names: Vec<ServerName<'static>>,
}

impl PeerCertificateVerifier {
    fn matches_pin(&self, certificate: &CertificateDer<'_>) -> bool {
        let hash = Sha256::digest(certificate.as_ref());
        self.pins
            .iter()
            .any(|pin| bool::from(hash.as_slice().ct_eq(pin)))
    }
}

impl ServerCertVerifier for PeerCertificateVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let fail = |message: &str| rustls::Error::General(message.into());
        let roots = if self.pins.is_empty() {
            self.roots
                .clone()
                .ok_or_else(|| fail("TLS trust store is missing"))?
        } else {
            if self.matches_pin(end_entity) {
                // Parse even a directly pinned certificate before accepting it.
                ParsedCertificate::try_from(end_entity)?;
                return Ok(ServerCertVerified::assertion());
            }
            let ca = intermediates
                .iter()
                .find(|cert| {
                    self.matches_pin(cert)
                        && x509_parser::parse_x509_certificate(cert.as_ref())
                            .map(|(_, parsed)| parsed.is_ca())
                            .unwrap_or(false)
                })
                .ok_or_else(|| {
                    fail("TLS peer cert is unrecognized against pinnedPeerCertSha256")
                })?;
            let (_, parsed) = x509_parser::parse_x509_certificate(ca.as_ref())
                .map_err(|_| fail("TLS pinned CA is malformed"))?;
            if let Some(usage) = parsed
                .key_usage()
                .map_err(|_| fail("TLS pinned CA has malformed key usage"))?
                && !usage.value.key_cert_sign()
            {
                return Err(fail("TLS pinned CA lacks certificate-signing key usage"));
            }
            if let Some(constraints) = parsed
                .basic_constraints()
                .map_err(|_| fail("TLS pinned CA has malformed basic constraints"))?
                && let Some(limit) = constraints.value.path_len_constraint
            {
                // Trust-anchor construction discards path-length constraints.
                // Conservatively count supplied non-self-issued intermediate
                // CAs so pinning cannot bypass a CA's issuing-depth restriction.
                let depth = intermediates
                    .iter()
                    .filter(|cert| *cert != ca)
                    .filter(|cert| {
                        x509_parser::parse_x509_certificate(cert.as_ref())
                            .map(|(_, parsed)| {
                                parsed.is_ca() && parsed.subject() != parsed.issuer()
                            })
                            .unwrap_or(false)
                    })
                    .count();
                if depth > limit as usize {
                    return Err(fail("TLS pinned CA path-length constraint exceeded"));
                }
            }
            let current =
                i64::try_from(now.as_secs()).map_err(|_| fail("invalid TLS verification time"))?;
            if current < parsed.validity().not_before.timestamp()
                || current > parsed.validity().not_after.timestamp()
            {
                return Err(fail("TLS pinned CA is outside its validity period"));
            }
            let mut roots = RootCertStore::empty();
            roots.add(ca.clone().into_owned())?;
            Arc::new(roots)
        };
        let verifier = WebPkiServerVerifier::builder_with_provider(roots, self.provider.clone())
            .build()
            .map_err(|error| fail(&format!("invalid TLS verifier: {error}")))?;
        if self.names.is_empty() {
            verifier.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
        } else {
            let mut error = fail("TLS peer cert matches no verifyPeerCertByName name");
            for name in &self.names {
                match verifier.verify_server_cert(
                    end_entity,
                    intermediates,
                    name,
                    ocsp_response,
                    now,
                ) {
                    Ok(verified) => return Ok(verified),
                    Err(reason) => error = reason,
                }
            }
            Err(error)
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl TlsCertificate {
    fn is_verify(&self) -> bool {
        self.usage.eq_ignore_ascii_case("verify")
    }

    fn is_issue(&self) -> bool {
        self.usage.eq_ignore_ascii_case("issue")
    }

    fn validate(&self) -> Result<()> {
        ensure!(
            matches!(
                self.usage.to_ascii_lowercase().as_str(),
                "" | "encipherment" | "verify" | "issue"
            ),
            "TLS certificate usage {:?} is not supported",
            self.usage
        );
        ensure!(
            self.ocsp_stapling == 0,
            "TLS certificate ocspStapling is not implemented"
        );
        ensure!(
            !self.certificate_file.is_empty() || !self.certificate.is_empty(),
            "TLS certificate requires certificateFile or certificate"
        );
        ensure!(
            self.certificate_file.is_empty() || self.certificate.is_empty(),
            "TLS certificateFile and certificate cannot both be set"
        );
        ensure!(
            self.key_file.is_empty() || self.key.is_empty(),
            "TLS keyFile and key cannot both be set"
        );
        if self.is_verify() {
            ensure!(
                self.key_file.is_empty() && self.key.is_empty(),
                "TLS verification certificates must not include a private key"
            );
        } else {
            ensure!(
                !self.key_file.is_empty() || !self.key.is_empty(),
                "TLS encipherment certificate requires keyFile or key"
            );
        }
        Ok(())
    }

    fn certificates(&self) -> Result<Vec<CertificateDer<'static>>> {
        let pem = read_pem(&self.certificate_file, &self.certificate, "certificate")?;
        let certs = rustls_pemfile::certs(&mut BufReader::new(pem.as_slice()))
            .collect::<std::io::Result<Vec<_>>>()
            .context("failed to parse TLS certificate PEM")?;
        ensure!(
            !certs.is_empty(),
            "TLS certificate PEM contains no certificates"
        );
        Ok(certs)
    }

    fn private_key(&self) -> Result<PrivateKeyDer<'static>> {
        let pem = read_pem(&self.key_file, &self.key, "private key")?;
        let mut reader = BufReader::new(pem.as_slice());
        let key = rustls_pemfile::private_key(&mut reader)
            .context("failed to parse TLS private key PEM")?
            .context("TLS key PEM contains no supported unencrypted private key")?;
        ensure!(
            rustls_pemfile::private_key(&mut reader)?.is_none(),
            "TLS key PEM contains more than one private key"
        );
        Ok(key)
    }

    fn certified_key(&self, provider: &CryptoProvider) -> Result<Arc<CertifiedKey>> {
        let certs = self.certificates()?;
        ParsedCertificate::try_from(&certs[0]).context("invalid TLS leaf certificate")?;
        let key = CertifiedKey::from_der(certs, self.private_key()?, provider)
            .context("invalid TLS certificate/private-key pair")?;
        key.keys_match()
            .context("TLS certificate and private key do not match")?;
        Ok(Arc::new(key))
    }

    fn reloadable(&self) -> bool {
        !self.one_time_loading && (!self.certificate_file.is_empty() || !self.key_file.is_empty())
    }
}

fn read_pem(path: &str, inline: &[String], kind: &str) -> Result<Vec<u8>> {
    if path.is_empty() {
        Ok(inline.join("\n").into_bytes())
    } else {
        fs::read(certificate_path(path))
            .with_context(|| format!("failed to read TLS {kind} file {path:?}"))
    }
}

/// Match Go's filesystem.ReadCert/GetCertLocation: absolute paths bypass the
/// certificate directory; relative paths use the dotted environment name,
/// then its uppercase alias, then the executable directory. A present empty
/// environment value overrides the alias and deliberately selects the CWD.
pub(crate) fn certificate_path(path: &str) -> PathBuf {
    let executable = std::env::current_exe().ok();
    certificate_path_with(
        Path::new(path),
        |name| std::env::var_os(name),
        executable.as_deref().and_then(Path::parent),
    )
}

fn certificate_path_with(
    path: &Path,
    mut environment: impl FnMut(&str) -> Option<OsString>,
    executable_directory: Option<&Path>,
) -> PathBuf {
    if path.is_absolute() {
        return path.to_path_buf();
    }
    let base = environment("xray.location.cert")
        .or_else(|| environment("XRAY_LOCATION_CERT"))
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            executable_directory
                .unwrap_or_else(|| Path::new(""))
                .to_path_buf()
        });
    base.join(path)
}

#[derive(Debug)]
struct CertificateResolver {
    sources: Vec<TlsCertificate>,
    issuer_sources: Vec<TlsCertificate>,
    provider: Arc<CryptoProvider>,
    state: Mutex<CertificateState>,
    reject_unknown_sni: bool,
}

#[derive(Debug)]
struct CertificateState {
    keys: Vec<Arc<CertifiedKey>>,
    authorities: Vec<IssuingAuthority>,
    issued: HashMap<String, IssuedCertificate>,
    last_reload: Instant,
}

#[derive(Debug)]
struct IssuingAuthority {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    chain: Vec<CertificateDer<'static>>,
    not_before: i64,
    not_after: i64,
    build_chain: bool,
}

#[derive(Debug)]
struct IssuedCertificate {
    key: Arc<CertifiedKey>,
    expires: i64,
}

impl IssuingAuthority {
    fn new(source: &TlsCertificate, provider: &CryptoProvider) -> Result<Self> {
        let chain = source.certificates()?;
        let private_key = source.private_key()?;
        let key = CertifiedKey::from_der(chain.clone(), private_key.clone_key(), provider)
            .context("invalid TLS issuing certificate/private-key pair")?;
        key.keys_match()
            .context("TLS issuing certificate and private key do not match")?;
        let (_, parsed) = x509_parser::parse_x509_certificate(chain[0].as_ref())
            .map_err(|_| anyhow::anyhow!("invalid TLS issuing CA certificate"))?;
        ensure!(parsed.is_ca(), "TLS usage issue requires a CA certificate");
        if let Some(usage) = parsed
            .key_usage()
            .context("invalid TLS issuing CA key usage")?
        {
            ensure!(
                usage.value.key_cert_sign(),
                "TLS issuing CA lacks certificate-signing key usage"
            );
        }
        let not_before = parsed.validity().not_before.timestamp();
        let not_after = parsed.validity().not_after.timestamp();
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        ensure!(
            not_before <= now && now < not_after,
            "TLS issuing CA is outside its validity period"
        );
        let signing_key = rcgen::KeyPair::try_from(&private_key)
            .context("unsupported TLS issuing CA private key")?;
        let issuer = rcgen::Issuer::from_ca_cert_der(&chain[0], signing_key)
            .context("failed to parse TLS issuing CA")?;
        Ok(Self {
            issuer,
            chain,
            not_before,
            not_after,
            build_chain: source.build_chain,
        })
    }

    fn issue(&self, name: &str, provider: &CryptoProvider, now: i64) -> Result<IssuedCertificate> {
        ensure!(
            self.not_before <= now && now + 120 < self.not_after,
            "TLS issuing CA is expired or too close to expiry"
        );
        let expires = (now + ISSUED_CERTIFICATE_LIFETIME).min(self.not_after);
        let mut params = rcgen::CertificateParams::new(vec![name.to_owned()])?;
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        params.not_before =
            time::OffsetDateTime::from_unix_timestamp((now - 3600).max(self.not_before))?;
        params.not_after = time::OffsetDateTime::from_unix_timestamp(expires)?;
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        let signing_key = rcgen::KeyPair::generate()?;
        let cert = params.signed_by(&signing_key, &self.issuer)?;
        let mut chain = vec![cert.der().clone()];
        if self.build_chain {
            chain.extend(self.chain.iter().cloned());
        }
        let private_key = PrivateKeyDer::try_from(signing_key.serialize_der())
            .map_err(|error| anyhow::anyhow!(error))?;
        let key = CertifiedKey::from_der(chain, private_key, provider)?;
        Ok(IssuedCertificate {
            key: Arc::new(key),
            expires,
        })
    }
}

impl CertificateResolver {
    fn new(settings: &TlsSettings, provider: Arc<CryptoProvider>) -> Result<Self> {
        let sources: Vec<_> = settings
            .certificates
            .iter()
            .filter(|cert| !cert.is_verify() && !cert.is_issue())
            .cloned()
            .collect();
        let issuer_sources: Vec<_> = settings
            .certificates
            .iter()
            .filter(|cert| cert.is_issue())
            .cloned()
            .collect();
        ensure!(
            !sources.is_empty() || !issuer_sources.is_empty(),
            "TLS server requires an encipherment certificate or issuing CA and private key"
        );
        let keys = sources
            .iter()
            .map(|cert| cert.certified_key(&provider))
            .collect::<Result<Vec<_>>>()?;
        let authorities = issuer_sources
            .iter()
            .map(|cert| IssuingAuthority::new(cert, &provider))
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            sources,
            issuer_sources,
            provider,
            state: Mutex::new(CertificateState {
                keys,
                authorities,
                issued: HashMap::new(),
                last_reload: Instant::now(),
            }),
            reject_unknown_sni: settings.reject_unknown_sni,
        })
    }

    fn keys(&self) -> Vec<Arc<CertifiedKey>> {
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if state.last_reload.elapsed() >= CERTIFICATE_RELOAD_INTERVAL {
            for (index, source) in self
                .sources
                .iter()
                .enumerate()
                .filter(|(_, source)| source.reloadable())
            {
                match source.certified_key(&self.provider) {
                    Ok(key) => state.keys[index] = key,
                    Err(error) => {
                        tracing::warn!(%error, "TLS certificate reload failed; retaining the last valid certificate")
                    }
                }
            }
            for (index, source) in self
                .issuer_sources
                .iter()
                .enumerate()
                .filter(|(_, source)| source.reloadable())
            {
                match IssuingAuthority::new(source, &self.provider) {
                    Ok(authority) => {
                        if state.authorities[index].chain != authority.chain {
                            state.issued.clear();
                        }
                        state.authorities[index] = authority;
                    }
                    Err(error) => {
                        tracing::warn!(%error, "TLS issuing CA reload failed; retaining last valid authority")
                    }
                }
            }
            state.last_reload = Instant::now();
        }
        state.keys.clone()
    }

    fn for_name(
        &self,
        name: Option<&str>,
        schemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        let keys = self.keys();
        let suitable = |key: &&Arc<CertifiedKey>| key.key.choose_scheme(schemes).is_some();
        if let Some(name) = name.and_then(|name| ServerName::try_from(name.to_owned()).ok())
            && let Some(key) = keys.iter().filter(suitable).find(|key| {
                ParsedCertificate::try_from(&key.cert[0])
                    .and_then(|cert| rustls::client::verify_server_name(&cert, &name))
                    .is_ok()
            })
        {
            return Some(key.clone());
        }
        if !self.issuer_sources.is_empty() {
            return self.issue_for_name(name?, schemes);
        }
        if self.reject_unknown_sni {
            None
        } else {
            keys.iter().find(suitable).cloned()
        }
    }

    fn issue_for_name(&self, name: &str, schemes: &[SignatureScheme]) -> Option<Arc<CertifiedKey>> {
        // SNI must be a DNS hostname. Empty or malformed SNI must never mint a
        // certificate, and case variants must share the same cache entry.
        let name = match ServerName::try_from(name.to_owned()).ok()? {
            ServerName::DnsName(name) => name.as_ref().to_ascii_lowercase(),
            _ => return None,
        };
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut state = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(issued) = state.issued.get(&name)
            && issued.expires > now + 120
        {
            return issued
                .key
                .key
                .choose_scheme(schemes)
                .map(|_| issued.key.clone());
        }
        for authority in &state.authorities {
            match authority.issue(&name, &self.provider, now) {
                Ok(issued) if issued.key.key.choose_scheme(schemes).is_some() => {
                    let key = issued.key.clone();
                    state.issued.retain(|_, cert| cert.expires > now + 120);
                    if state.issued.len() >= MAX_ISSUED_CERTIFICATES
                        && let Some(evicted) = state.issued.keys().next().cloned()
                    {
                        state.issued.remove(&evicted);
                    }
                    state.issued.insert(name, issued);
                    return Some(key);
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, "TLS certificate issuance failed"),
            }
        }
        None
    }
}

impl ResolvesServerCert for CertificateResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.for_name(hello.server_name(), hello.signature_schemes())
    }
}

impl ResolvesClientCert for CertificateResolver {
    fn resolve(
        &self,
        root_hint_subjects: &[&[u8]],
        sigschemes: &[SignatureScheme],
    ) -> Option<Arc<CertifiedKey>> {
        self.keys().into_iter().find(|key| {
            key.key.choose_scheme(sigschemes).is_some()
                && (root_hint_subjects.is_empty()
                    || key.cert.iter().any(|cert| {
                        x509_parser::parse_x509_certificate(cert.as_ref())
                            .map(|(_, parsed)| {
                                root_hint_subjects.contains(&parsed.issuer().as_raw())
                            })
                            .unwrap_or(false)
                    }))
        })
    }

    fn has_certs(&self) -> bool {
        !self.sources.is_empty()
    }
}

#[derive(Clone)]
pub struct TlsClient {
    connector: TlsConnector,
    settings: TlsSettings,
}

impl TlsClient {
    pub fn new(settings: &TlsSettings) -> Result<Self> {
        Ok(Self {
            connector: TlsConnector::from(settings.build_client_config()?),
            settings: settings.clone(),
        })
    }

    pub(crate) fn xhttp_version(&self) -> &'static str {
        if self.settings.alpn.len() != 1 {
            "2"
        } else {
            match self.settings.alpn[0].as_str() {
                "http/1.1" => "1.1",
                "h3" => "3",
                _ => "2",
            }
        }
    }

    pub async fn connect(&self, stream: BoxStream, destination_host: &str) -> Result<BoxStream> {
        self.connect_checked(stream, destination_host, None).await
    }

    /// Require the peer to negotiate the selected application protocol. An
    /// omitted ALPN response is rejected as well as a different protocol.
    pub async fn connect_with_alpn(
        &self,
        stream: BoxStream,
        destination_host: &str,
        required_alpn: &[u8],
    ) -> Result<BoxStream> {
        self.connect_checked(stream, destination_host, Some(required_alpn))
            .await
    }

    async fn connect_checked(
        &self,
        stream: BoxStream,
        destination_host: &str,
        required_alpn: Option<&[u8]>,
    ) -> Result<BoxStream> {
        let name = self.settings.server_name(destination_host)?;
        let stream = self
            .connector
            .connect(name, stream)
            .await
            .context("TLS client handshake failed")?;
        if let Some(required) = required_alpn {
            ensure!(
                stream.get_ref().1.alpn_protocol() == Some(required),
                "TLS peer did not negotiate required ALPN {:?}",
                String::from_utf8_lossy(required)
            );
        }
        Ok(Box::new(stream))
    }
}

#[derive(Clone)]
pub struct TlsServer {
    acceptor: TlsAcceptor,
}

impl TlsServer {
    pub fn new(settings: &TlsSettings) -> Result<Self> {
        Ok(Self {
            acceptor: TlsAcceptor::from(settings.build_server_config()?),
        })
    }

    pub async fn accept(&self, stream: BoxStream) -> Result<BoxStream> {
        self.accept_with_metadata(stream, None)
            .await
            .map(|(stream, _)| stream)
    }

    /// Like accept, requiring an actual negotiated ALPN before returning bytes.
    pub async fn accept_with_alpn(
        &self,
        stream: BoxStream,
        required_alpn: &[u8],
    ) -> Result<BoxStream> {
        self.accept_with_metadata(stream, Some(required_alpn))
            .await
            .map(|(stream, _)| stream)
    }

    pub(crate) async fn accept_with_metadata(
        &self,
        stream: BoxStream,
        required_alpn: Option<&[u8]>,
    ) -> Result<(BoxStream, crate::runtime::fallback::SecurityMetadata)> {
        let stream = self
            .acceptor
            .accept(stream)
            .await
            .context("TLS server handshake failed")?;
        if let Some(required) = required_alpn {
            ensure!(
                stream.get_ref().1.alpn_protocol() == Some(required),
                "TLS client did not negotiate required ALPN {:?}",
                String::from_utf8_lossy(required)
            );
        }
        let metadata = crate::runtime::fallback::SecurityMetadata {
            server_name: stream
                .get_ref()
                .1
                .server_name()
                .unwrap_or_default()
                .to_owned(),
            alpn: stream
                .get_ref()
                .1
                .alpn_protocol()
                .unwrap_or_default()
                .to_vec(),
            ..Default::default()
        };
        Ok((Box::new(stream), metadata))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn configured_root_usage_is_independent_of_identity_usage_and_verifies_a_chain() {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca = params.self_signed(&key).unwrap();
        let issuer = rcgen::Issuer::new(params, key);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["root-usage.example".into()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        for usage in ["verify", "encipherment", "issue", ""] {
            let settings = TlsSettings {
                disable_system_root: true,
                certificates: vec![TlsCertificate {
                    usage: usage.into(),
                    certificate: ca.pem().lines().map(str::to_owned).collect(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            let roots = settings.root_store().unwrap();
            assert_eq!(roots.len(), 1, "usage={usage}");
            let verifier = WebPkiServerVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::new(ring::default_provider()),
            )
            .build()
            .unwrap();
            verifier
                .verify_server_cert(
                    leaf.der(),
                    &[],
                    &ServerName::try_from("root-usage.example").unwrap(),
                    &[],
                    UnixTime::now(),
                )
                .unwrap();
            assert!(
                verifier
                    .verify_server_cert(
                        leaf.der(),
                        &[],
                        &ServerName::try_from("wrong.example").unwrap(),
                        &[],
                        UnixTime::now()
                    )
                    .is_err()
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_system_root_pool_ignores_configured_additions_before_file_loading() {
        let settings = TlsSettings {
            certificates: vec![TlsCertificate {
                certificate_file: "nonexistent-root-for-windows-source-regression.pem".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        assert_eq!(
            settings.root_store().unwrap().len(),
            TlsSettings::default().root_store().unwrap().len()
        );
        assert!(
            TlsSettings {
                disable_system_root: true,
                ..settings
            }
            .root_store()
            .is_err()
        );
    }

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn relative_certificate_paths_follow_environment_precedence_and_executable_fallback() {
        let file = Path::new("identity.pem");
        let executable_directory = std::env::temp_dir().join("xray-executable");
        let primary = std::env::temp_dir().join("primary-certificates");
        let alternate = std::env::temp_dir().join("alternate-certificates");
        for (dotted, alias, expected) in [
            (
                Some(primary.as_os_str().to_owned()),
                Some(alternate.as_os_str().to_owned()),
                primary.join(file),
            ),
            (
                None,
                Some(alternate.as_os_str().to_owned()),
                alternate.join(file),
            ),
            (
                Some(OsString::new()),
                Some(alternate.as_os_str().to_owned()),
                file.to_path_buf(),
            ),
            (None, None, executable_directory.join(file)),
        ] {
            let actual = certificate_path_with(
                file,
                |name| match name {
                    "xray.location.cert" => dotted.clone(),
                    "XRAY_LOCATION_CERT" => alias.clone(),
                    _ => panic!("unexpected environment name"),
                },
                Some(&executable_directory),
            );
            assert_eq!(actual, expected);
        }
        assert_eq!(certificate_path_with(file, |_| None, None), file);
    }

    #[test]
    fn absolute_certificate_paths_bypass_environment_and_base_directory() {
        let absolute = std::env::temp_dir().join("absolute-identity.pem");
        assert!(absolute.is_absolute());
        assert_eq!(
            certificate_path_with(
                &absolute,
                |_| panic!("absolute certificate paths must bypass environment lookup"),
                Some(Path::new("ignored"))
            ),
            absolute
        );
    }

    fn pair(name: &str) -> (TlsSettings, TlsSettings) {
        let signing_key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        let cert = params.self_signed(&signing_key).unwrap();
        let cert = cert.pem().lines().map(str::to_owned).collect::<Vec<_>>();
        let server = TlsSettings {
            certificates: vec![TlsCertificate {
                certificate: cert.clone(),
                key: signing_key
                    .serialize_pem()
                    .lines()
                    .map(str::to_owned)
                    .collect(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let client = TlsSettings {
            server_name: name.to_owned(),
            disable_system_root: true,
            certificates: vec![TlsCertificate {
                certificate: cert,
                usage: "verify".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        (server, client)
    }

    #[tokio::test]
    async fn tls12_and_tls13_exchange_bytes_and_negotiate_alpn() {
        for version in ["1.2", "1.3"] {
            let (mut server_settings, mut client_settings) = pair("localhost");
            server_settings.min_version = version.into();
            server_settings.max_version = version.into();
            server_settings.alpn = vec!["test/1".into(), "h2".into()];
            client_settings.alpn = vec!["test/1".into()];
            let server = TlsAcceptor::from(server_settings.build_server_config().unwrap());
            let client = TlsConnector::from(client_settings.build_client_config().unwrap());
            let (client_io, server_io) = tokio::io::duplex(64 * 1024);
            let handshake = async {
                tokio::join!(
                    server.accept(server_io),
                    client.connect(client_settings.server_name("").unwrap(), client_io)
                )
            };
            let (server, client) = tokio::time::timeout(Duration::from_secs(5), handshake)
                .await
                .unwrap();
            let mut server = server.unwrap();
            let mut client = client.unwrap();
            assert_eq!(
                client.get_ref().1.alpn_protocol(),
                Some(b"test/1".as_slice())
            );
            assert_eq!(
                client.get_ref().1.protocol_version(),
                Some(if version == "1.2" {
                    rustls::ProtocolVersion::TLSv1_2
                } else {
                    rustls::ProtocolVersion::TLSv1_3
                })
            );
            client.write_all(b"native TLS request").await.unwrap();
            client.flush().await.unwrap();
            let mut request = [0; 18];
            server.read_exact(&mut request).await.unwrap();
            assert_eq!(&request, b"native TLS request");
            server.write_all(b"response").await.unwrap();
            server.flush().await.unwrap();
            let mut response = [0; 8];
            client.read_exact(&mut response).await.unwrap();
            assert_eq!(&response, b"response");
        }
    }

    #[tokio::test]
    async fn wrappers_compose_over_box_streams() {
        let (server, client) = pair("localhost");
        let server = TlsServer::new(&server).unwrap();
        let client = TlsClient::new(&client).unwrap();
        let (client_io, server_io) = tokio::io::duplex(65536);
        let (server, client) = tokio::join!(
            server.accept(Box::new(server_io)),
            client.connect(Box::new(client_io), "127.0.0.1")
        );
        assert!(server.is_ok());
        assert!(client.is_ok());
    }

    async fn rejected(server: TlsSettings, client: TlsSettings) {
        let acceptor = TlsAcceptor::from(server.build_server_config().unwrap());
        let connector = TlsConnector::from(client.build_client_config().unwrap());
        let (client_io, server_io) = tokio::io::duplex(65536);
        let handshake = async {
            tokio::join!(
                acceptor.accept(server_io),
                connector.connect(client.server_name("").unwrap(), client_io)
            )
        };
        let (server, client) = tokio::time::timeout(Duration::from_secs(5), handshake)
            .await
            .unwrap();
        assert!(client.is_err());
        drop(server);
    }

    async fn accepted(server: TlsSettings, client: TlsSettings) {
        let acceptor = TlsAcceptor::from(server.build_server_config().unwrap());
        let connector = TlsConnector::from(client.build_client_config().unwrap());
        let (client_io, server_io) = tokio::io::duplex(65536);
        let handshake = async {
            tokio::join!(
                acceptor.accept(server_io),
                connector.connect(client.server_name("").unwrap(), client_io)
            )
        };
        let (server, client) = tokio::time::timeout(Duration::from_secs(5), handshake)
            .await
            .unwrap();
        assert!(client.is_ok(), "{client:?}");
        assert!(server.is_ok(), "{server:?}");
    }

    fn pin(certificate: &CertificateDer<'_>) -> String {
        Sha256::digest(certificate.as_ref())
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    #[tokio::test]
    async fn leaf_pins_authenticate_exact_cert_without_system_roots_or_names() {
        for version in ["1.2", "1.3"] {
            let (mut server, mut client) = pair("localhost");
            server.min_version = version.into();
            server.max_version = version.into();
            client.certificates.clear();
            client.server_name = "different.example".into();
            client.verify_peer_cert_by_name = "also.different.example".into();
            let correct = pin(&server.certificates[0].certificates().unwrap()[0]);
            let openssl = correct
                .as_bytes()
                .chunks(2)
                .map(|pair| std::str::from_utf8(pair).unwrap())
                .collect::<Vec<_>>()
                .join(":");
            client.pinned_peer_cert_sha256 = format!(" {}, {openssl}, ", "00".repeat(32));
            accepted(server.clone(), client.clone()).await;
            client.pinned_peer_cert_sha256 = "00".repeat(32);
            rejected(server, client).await;
        }
    }

    #[tokio::test]
    async fn configured_verification_names_override_sni_and_require_trusted_chain() {
        let (server, mut client) = pair("localhost");
        client.server_name = "front.example".into();
        client.verify_peer_cert_by_name = " wrong.example, localhost, ".into();
        accepted(server.clone(), client.clone()).await;
        client.verify_peer_cert_by_name = "wrong.example, another.example".into();
        rejected(server.clone(), client.clone()).await;
        let (_, untrusted_client) = pair("localhost");
        client.certificates = untrusted_client.certificates;
        client.verify_peer_cert_by_name = "localhost".into();
        rejected(server, client).await;
    }

    fn ca_pair(expired_ca: bool) -> (TlsSettings, TlsSettings) {
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        if expired_ca {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        }
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca = params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(params, ca_key);
        let leaf_key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec!["localhost".into()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        let server = TlsSettings {
            certificates: vec![TlsCertificate {
                certificate: format!("{}\n{}", leaf.pem(), ca.pem())
                    .lines()
                    .map(str::to_owned)
                    .collect(),
                key: leaf_key
                    .serialize_pem()
                    .lines()
                    .map(str::to_owned)
                    .collect(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let client = TlsSettings {
            pinned_peer_cert_sha256: pin(ca.der()),
            disable_system_root: true,
            server_name: "localhost".into(),
            ..Default::default()
        };
        (server, client)
    }

    #[tokio::test]
    async fn ca_pins_verify_names_chain_signatures_and_validity() {
        let (server, mut client) = ca_pair(false);
        accepted(server.clone(), client.clone()).await;
        client.server_name = "wrong.example".into();
        rejected(server.clone(), client.clone()).await;
        client.verify_peer_cert_by_name = "localhost".into();
        accepted(server.clone(), client.clone()).await;
        // A legitimate pinned CA appended to a leaf it never signed is not trusted.
        let (mut forged, _) = pair("localhost");
        let mut chain = server.certificates[0].certificates().unwrap();
        let ca = chain.pop().unwrap();
        forged.certificates[0]
            .certificate
            .extend(server.certificates[0].certificate.clone());
        assert_eq!(pin(&ca), client.pinned_peer_cert_sha256);
        rejected(forged, client).await;
        let (server, client) = ca_pair(true);
        rejected(server, client).await;
    }

    #[tokio::test]
    async fn ca_pins_preserve_signing_usage_and_path_length_constraints() {
        for (limit, signing_usage, should_accept) in
            [(1, true, true), (0, true, false), (1, false, false)]
        {
            let mut root_params = rcgen::CertificateParams::default();
            root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(limit));
            root_params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "Pinned root CA");
            root_params.key_usages = vec![if signing_usage {
                rcgen::KeyUsagePurpose::KeyCertSign
            } else {
                rcgen::KeyUsagePurpose::DigitalSignature
            }];
            let root_key = rcgen::KeyPair::generate().unwrap();
            let root = root_params.self_signed(&root_key).unwrap();
            let root_issuer = rcgen::Issuer::new(root_params, root_key);
            let mut intermediate_params = rcgen::CertificateParams::default();
            intermediate_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            intermediate_params
                .distinguished_name
                .push(rcgen::DnType::CommonName, "Intermediate CA");
            intermediate_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
            let intermediate_key = rcgen::KeyPair::generate().unwrap();
            let intermediate = intermediate_params
                .signed_by(&intermediate_key, &root_issuer)
                .unwrap();
            let intermediate_issuer = rcgen::Issuer::new(intermediate_params, intermediate_key);
            let leaf_key = rcgen::KeyPair::generate().unwrap();
            let leaf = rcgen::CertificateParams::new(vec!["localhost".into()])
                .unwrap()
                .signed_by(&leaf_key, &intermediate_issuer)
                .unwrap();
            let server = TlsSettings {
                certificates: vec![TlsCertificate {
                    certificate: format!("{}\n{}\n{}", leaf.pem(), intermediate.pem(), root.pem())
                        .lines()
                        .map(str::to_owned)
                        .collect(),
                    key: leaf_key
                        .serialize_pem()
                        .lines()
                        .map(str::to_owned)
                        .collect(),
                    ..Default::default()
                }],
                ..Default::default()
            };
            let client = TlsSettings {
                server_name: "localhost".into(),
                pinned_peer_cert_sha256: pin(root.der()),
                disable_system_root: true,
                ..Default::default()
            };
            if should_accept {
                accepted(server, client).await;
            } else {
                rejected(server, client).await;
            }
        }
    }

    #[tokio::test]
    async fn master_key_log_appends_nss_records_for_client_and_server() {
        let path = std::env::temp_dir().join(format!(
            "xray-keylog-{}-{}.txt",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::write(&path, "existing record\n").unwrap();
        for version in ["1.2", "1.3"] {
            let (mut server, mut client) = pair("localhost");
            server.min_version = version.into();
            server.max_version = version.into();
            server.master_key_log = path.to_string_lossy().into_owned();
            client.master_key_log = server.master_key_log.clone();
            accepted(server, client).await;
        }
        let log = fs::read_to_string(&path).unwrap();
        fs::remove_file(path).unwrap();
        assert!(log.starts_with("existing record\n"));
        assert!(log.contains("CLIENT_RANDOM "));
        assert!(log.contains("CLIENT_TRAFFIC_SECRET_0 "));
        for line in log.lines().skip(1) {
            let fields: Vec<_> = line.split(' ').collect();
            assert_eq!(fields.len(), 3);
            assert_eq!(fields[1].len(), 64);
            assert!(fields[1].bytes().all(|byte| byte.is_ascii_hexdigit()));
            assert!(fields[2].bytes().all(|byte| byte.is_ascii_hexdigit()));
        }
    }

    fn issuing_pair(build_chain: bool, expired: bool) -> (TlsSettings, TlsSettings) {
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Xray issuing CA");
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        if expired {
            params.not_before = rcgen::date_time_ymd(2000, 1, 1);
            params.not_after = rcgen::date_time_ymd(2001, 1, 1);
        }
        let signing_key = rcgen::KeyPair::generate().unwrap();
        let ca = params.self_signed(&signing_key).unwrap();
        let certificate = ca.pem().lines().map(str::to_owned).collect::<Vec<_>>();
        let server = TlsSettings {
            certificates: vec![TlsCertificate {
                certificate: certificate.clone(),
                key: signing_key
                    .serialize_pem()
                    .lines()
                    .map(str::to_owned)
                    .collect(),
                usage: "issue".into(),
                build_chain,
                ..Default::default()
            }],
            ..Default::default()
        };
        let client = TlsSettings {
            server_name: "issued.example".into(),
            certificates: vec![TlsCertificate {
                certificate,
                usage: "verify".into(),
                ..Default::default()
            }],
            disable_system_root: true,
            ..Default::default()
        };
        (server, client)
    }

    #[tokio::test]
    async fn issuing_authority_signs_sni_certificates_with_optional_chain() {
        for build_chain in [false, true] {
            let (server, client) = issuing_pair(build_chain, false);
            let resolver = CertificateResolver::new(&server, server.provider().unwrap()).unwrap();
            let schemes = [SignatureScheme::ECDSA_NISTP256_SHA256];
            let issued = resolver.for_name(Some("issued.example"), &schemes).unwrap();
            assert_eq!(issued.cert.len(), if build_chain { 2 } else { 1 });
            accepted(server.clone(), client.clone()).await;
            let mut pinned_client = client;
            pinned_client.pinned_peer_cert_sha256 =
                pin(&server.certificates[0].certificates().unwrap()[0]);
            pinned_client.certificates.clear();
            if build_chain {
                accepted(server, pinned_client).await;
            } else {
                // The CA pin requires the server to actually supply that CA.
                rejected(server, pinned_client).await;
            }
        }
    }

    #[test]
    fn issuing_authority_caches_and_renews_before_expiry() {
        let (settings, _) = issuing_pair(true, false);
        let resolver = CertificateResolver::new(&settings, settings.provider().unwrap()).unwrap();
        let schemes = [SignatureScheme::ECDSA_NISTP256_SHA256];
        let first = resolver.for_name(Some("issued.example"), &schemes).unwrap();
        let same = resolver.for_name(Some("ISSUED.EXAMPLE"), &schemes).unwrap();
        assert!(Arc::ptr_eq(&first, &same));
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        resolver
            .state
            .lock()
            .unwrap()
            .issued
            .get_mut("issued.example")
            .unwrap()
            .expires = now + 120;
        let renewed = resolver.for_name(Some("issued.example"), &schemes).unwrap();
        assert_ne!(first.cert[0], renewed.cert[0]);
        let other = resolver.for_name(Some("other.example"), &schemes).unwrap();
        assert_ne!(renewed.cert[0], other.cert[0]);
        assert!(resolver.for_name(None, &schemes).is_none());
        assert!(resolver.for_name(Some(""), &schemes).is_none());
        assert!(resolver.for_name(Some("invalid host"), &schemes).is_none());
        assert!(resolver.for_name(Some("127.0.0.1"), &schemes).is_none());
        assert!(!format!("{resolver:?}").contains("PRIVATE KEY"));
    }

    #[test]
    fn rejects_invalid_issuing_authorities_and_outbound_issuers() {
        let (mut not_ca, _) = pair("localhost");
        not_ca.certificates[0].usage = "issue".into();
        assert!(not_ca.build_server_config().is_err());
        let (expired, _) = issuing_pair(true, true);
        assert!(expired.build_server_config().is_err());
        let (mut authority, _) = issuing_pair(true, false);
        assert!(authority.build_client_config().is_err());
        let (other, _) = issuing_pair(true, false);
        authority.certificates[0].key = other.certificates[0].key.clone();
        assert!(authority.build_server_config().is_err());
    }

    #[tokio::test]
    async fn rejects_untrusted_certificate_and_wrong_name() {
        let (server, mut client) = pair("localhost");
        client.server_name = "wrong.example".into();
        rejected(server, client).await;
        let (server, _) = pair("localhost");
        let (_, client) = pair("localhost");
        rejected(server, client).await;
    }

    #[tokio::test]
    async fn rejects_disjoint_alpn_and_tls_versions() {
        let (mut server, mut client) = pair("localhost");
        server.alpn = vec!["h2".into()];
        client.alpn = vec!["http/1.1".into()];
        rejected(server, client).await;
        let (mut server, mut client) = pair("localhost");
        server.min_version = "1.3".into();
        client.max_version = "1.2".into();
        rejected(server, client).await;
    }

    #[test]
    fn selects_certificates_by_sni_and_rejects_unknown_names() {
        let (mut server, _) = pair("first.example");
        let (other, _) = pair("second.example");
        server.certificates.extend(other.certificates);
        server.reject_unknown_sni = true;
        let resolver = CertificateResolver::new(&server, server.provider().unwrap()).unwrap();
        let schemes = [SignatureScheme::ECDSA_NISTP256_SHA256];
        let first = resolver.for_name(Some("first.example"), &schemes).unwrap();
        let second = resolver.for_name(Some("second.example"), &schemes).unwrap();
        assert_ne!(first.cert, second.cert);
        assert!(
            resolver
                .for_name(Some("unknown.example"), &schemes)
                .is_none()
        );
        assert!(resolver.for_name(None, &schemes).is_none());
    }

    #[test]
    fn rejects_invalid_or_unsupported_security_settings() {
        for json in [
            r#"{"allowInsecure":true}"#,
            r#"{"fingerprint":"chrome"}"#,
            r#"{"minVersion":"1.0"}"#,
            r#"{"minVersion":"1.3","maxVersion":"1.2"}"#,
            r#"{"pinnedPeerCertSha256":"00"}"#,
            r#"{"verifyPeerCertByName":"invalid name"}"#,
            r#"{"echConfigList":"AA=="}"#,
            r#"{"curvePreferences":["X25519MLKEM768"]}"#,
            r#"{"alpn":[""]}"#,
        ] {
            let settings: TlsSettings = serde_json::from_str(json).unwrap();
            assert!(settings.validate().is_err(), "unexpectedly accepted {json}");
        }
        assert!(serde_json::from_str::<TlsSettings>(r#"{"allowInsecureTypo":true}"#).is_err());
        let settings: TlsSettings =
            serde_json::from_str(r#"{"alpn":"h2,http/1.1","curvePreferences":"X25519,CurveP256"}"#)
                .unwrap();
        settings.validate().unwrap();
        assert_eq!(settings.alpn, ["h2", "http/1.1"]);
        assert!(
            TlsSettings {
                disable_system_root: true,
                ..Default::default()
            }
            .build_client_config()
            .is_err()
        );
    }

    #[test]
    fn rejects_mismatched_private_keys_and_redacts_keys_from_debug() {
        let (mut server, _) = pair("localhost");
        let (other, _) = pair("localhost");
        server.certificates[0].key = other.certificates[0].key.clone();
        assert!(server.build_server_config().is_err());
        assert!(!format!("{server:?}").contains("PRIVATE KEY"));
    }

    #[test]
    fn destination_names_and_ip_addresses() {
        let settings = TlsSettings::default();
        assert!(matches!(
            settings.server_name("example.org").unwrap(),
            ServerName::DnsName(_)
        ));
        assert!(matches!(
            settings.server_name("127.0.0.1").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(matches!(
            settings.server_name("[::1]").unwrap(),
            ServerName::IpAddress(_)
        ));
        assert!(settings.server_name("example.org:443").is_err());
    }

    #[tokio::test]
    async fn client_certificate_authenticates_to_a_requiring_server() {
        let (server_settings, mut client_settings) = pair("localhost");
        let (identity, _) = pair("client.example");
        let (other_identity, _) = pair("untrusted-client.example");
        let expected = identity.certificates[0].certificates().unwrap()[0].clone();
        let mut client_roots = RootCertStore::empty();
        client_roots
            .add(identity.certificates[0].certificates().unwrap()[0].clone())
            .unwrap();
        // The untrusted identity comes first. The server's issuer hint must
        // select the second identity rather than send the first suitable key.
        client_settings
            .certificates
            .extend(other_identity.certificates);
        client_settings.certificates.extend(identity.certificates);
        let provider = server_settings.provider().unwrap();
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(client_roots),
            provider.clone(),
        )
        .build()
        .unwrap();
        let mut config = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_cert_resolver(Arc::new(
                CertificateResolver::new(&server_settings, provider).unwrap(),
            ));
        config.alpn_protocols = server_settings.alpn_protocols();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let connector = TlsConnector::from(client_settings.build_client_config().unwrap());
        let (client_io, server_io) = tokio::io::duplex(65536);
        let handshake = async {
            tokio::join!(
                acceptor.accept(server_io),
                connector.connect(client_settings.server_name("").unwrap(), client_io)
            )
        };
        let (server, client) = tokio::time::timeout(Duration::from_secs(5), handshake)
            .await
            .unwrap();
        assert!(client.is_ok());
        let server = server.unwrap();
        assert_eq!(server.get_ref().1.peer_certificates().unwrap().len(), 1);
        assert_eq!(server.get_ref().1.peer_certificates().unwrap()[0], expected);
    }

    #[test]
    fn file_certificates_reload_atomically_and_keep_the_last_valid_pair() {
        struct Files {
            directory: std::path::PathBuf,
            certificate: std::path::PathBuf,
            key: std::path::PathBuf,
        }
        impl Drop for Files {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.certificate);
                let _ = fs::remove_file(&self.key);
                let _ = fs::remove_dir(&self.directory);
            }
        }
        let directory = std::env::temp_dir().join(format!(
            "xray-rust-tls-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&directory).unwrap();
        let files = Files {
            certificate: directory.join("cert.pem"),
            key: directory.join("key.pem"),
            directory,
        };
        let (original, _) = pair("localhost");
        fs::write(
            &files.certificate,
            original.certificates[0].certificate.join("\n"),
        )
        .unwrap();
        fs::write(&files.key, original.certificates[0].key.join("\n")).unwrap();
        let settings = TlsSettings {
            certificates: vec![TlsCertificate {
                certificate_file: files.certificate.to_string_lossy().into_owned(),
                key_file: files.key.to_string_lossy().into_owned(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let resolver = CertificateResolver::new(&settings, settings.provider().unwrap()).unwrap();
        let initial = resolver.keys()[0].clone();
        let (replacement, _) = pair("localhost");
        fs::write(
            &files.certificate,
            replacement.certificates[0].certificate.join("\n"),
        )
        .unwrap();
        resolver.state.lock().unwrap().last_reload = Instant::now() - CERTIFICATE_RELOAD_INTERVAL;
        // A certificate and key replaced in separate filesystem operations must
        // never expose an invalid intermediate pair to the next handshake.
        assert_eq!(resolver.keys()[0].cert, initial.cert);
        fs::write(&files.key, replacement.certificates[0].key.join("\n")).unwrap();
        resolver.state.lock().unwrap().last_reload = Instant::now() - CERTIFICATE_RELOAD_INTERVAL;
        assert_ne!(resolver.keys()[0].cert, initial.cert);

        let mut one_time_settings = settings;
        one_time_settings.certificates[0].one_time_loading = true;
        let one_time =
            CertificateResolver::new(&one_time_settings, one_time_settings.provider().unwrap())
                .unwrap();
        let loaded_once = one_time.keys()[0].clone();
        fs::write(
            &files.certificate,
            original.certificates[0].certificate.join("\n"),
        )
        .unwrap();
        fs::write(&files.key, original.certificates[0].key.join("\n")).unwrap();
        one_time.state.lock().unwrap().last_reload = Instant::now() - CERTIFICATE_RELOAD_INTERVAL;
        assert_eq!(one_time.keys()[0].cert, loaded_once.cert);
    }
}
