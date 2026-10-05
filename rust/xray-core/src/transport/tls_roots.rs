//! Root selection derived from Go crypto/x509/root_{unix,linux,bsd,solaris,aix}.go.
//! Native certificate snapshots are cached. No process environment is mutated.
//! Go source copyright 2015 The Go Authors; BSD license retained at
//! rust/notes/licenses/go-x509-roots-LICENSE.txt. Native platform enumeration
//! retains the rustls-native-certs0.8.4 upstream licenses and implementation.
#[cfg(all(unix, any(test, not(any(target_os = "macos", target_os = "ios")))))]
use std::ffi::OsString;
use std::sync::OnceLock;
#[cfg(any(test, all(unix, not(any(target_os = "macos", target_os = "ios")))))]
use std::{ffi::OsStr, fs, io, path::PathBuf};

use anyhow::{Result, anyhow};
use base64::{Engine, engine::general_purpose::STANDARD};
use tokio_rustls::rustls::{RootCertStore, pki_types::CertificateDer};

static SYSTEM_ROOTS: OnceLock<std::result::Result<RootCertStore, String>> = OnceLock::new();

/// An explicit fixture root injection. This API does not exist in default builds.
#[cfg(feature = "interop-trust")]
pub mod fixture {
    use super::*;
    static ROOTS: OnceLock<RootCertStore> = OnceLock::new();

    /// Install an immutable, fixture-owned fallback pool before starting clients.
    /// Replaces system roots only; disableSystemRoot still selects configured roots.
    pub fn install_pem(pem: &[u8]) -> Result<()> {
        let mut roots = RootCertStore::empty();
        append_pem(&mut roots, pem);
        anyhow::ensure!(
            !roots.is_empty(),
            "fixture CA contains no valid certificates"
        );
        ROOTS
            .set(roots)
            .map_err(|_| anyhow!("fixture roots already installed"))
    }

    pub(super) fn roots() -> Option<RootCertStore> {
        ROOTS.get().cloned()
    }
}

pub(super) fn system_roots() -> Result<RootCertStore> {
    #[cfg(feature = "interop-trust")]
    if let Some(roots) = fixture::roots() {
        return Ok(roots);
    }
    SYSTEM_ROOTS
        .get_or_init(|| load_system_roots().map_err(|e| e.to_string()))
        .clone()
        .map_err(|e| anyhow!(e))
}

fn load_system_roots() -> Result<RootCertStore> {
    #[cfg(all(unix, not(any(target_os = "macos", target_os = "ios"))))]
    {
        let (files, dirs) = unix_defaults();
        let paths = UnixPaths::select(
            files,
            dirs,
            std::env::var_os("SSL_CERT_FILE").as_deref(),
            std::env::var_os("SSL_CERT_DIR").as_deref(),
        );
        load_unix(&paths)
    }
    #[cfg(any(windows, target_os = "macos", target_os = "ios"))]
    {
        // Go ignores SSL_CERT_FILE/DIR on these platforms. This environment-free
        // safe platform loader is a narrow additive hook in the licensed vendor.
        let native = rustls_native_certs::load_native_certs_without_env();
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(native.certs);
        if roots.is_empty() && !native.errors.is_empty() {
            return Err(anyhow!(
                "could not load native TLS roots: {:?}",
                native.errors
            ));
        }
        Ok(roots)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Ok(roots)
    }
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "ios"))))]
fn unix_defaults() -> (&'static [&'static str], &'static [&'static str]) {
    #[cfg(target_os = "android")]
    {
        (
            LINUX_FILES,
            &[
                "/etc/ssl/certs",
                "/etc/pki/tls/certs",
                "/system/etc/security/cacerts",
                "/data/misc/keychain/certs-added",
            ],
        )
    }
    #[cfg(target_os = "linux")]
    {
        (LINUX_FILES, &["/etc/ssl/certs", "/etc/pki/tls/certs"])
    }
    #[cfg(any(
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        (
            &[
                "/usr/local/etc/ssl/cert.pem",
                "/etc/ssl/cert.pem",
                "/usr/local/share/certs/ca-root-nss.crt",
                "/etc/openssl/certs/ca-certificates.crt",
            ],
            &[
                "/etc/ssl/certs",
                "/usr/local/share/certs",
                "/etc/openssl/certs",
            ],
        )
    }
    #[cfg(any(target_os = "solaris", target_os = "illumos"))]
    {
        (
            &[
                "/etc/certs/ca-certificates.crt",
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/ssl/cacert.pem",
            ],
            &["/etc/certs/CA"],
        )
    }
    #[cfg(target_os = "aix")]
    {
        (&["/var/ssl/certs/ca-bundle.crt"], &["/var/ssl/certs"])
    }
    #[cfg(not(any(
        target_os = "android",
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "solaris",
        target_os = "illumos",
        target_os = "aix"
    )))]
    {
        (&[], &[])
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
const LINUX_FILES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

#[cfg(any(test, all(unix, not(any(target_os = "macos", target_os = "ios")))))]
#[derive(Debug, PartialEq, Eq)]
struct UnixPaths {
    files: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
}

#[cfg(any(test, all(unix, not(any(target_os = "macos", target_os = "ios")))))]
impl UnixPaths {
    fn select(files: &[&str], dirs: &[&str], file: Option<&OsStr>, dir: Option<&OsStr>) -> Self {
        let files = match file.filter(|s| !s.is_empty()) {
            Some(file) => vec![PathBuf::from(file)],
            None => files.iter().map(PathBuf::from).collect(),
        };
        let dirs = match dir.filter(|s| !s.is_empty()) {
            // Go uses ':', including empty components; do not use split_paths,
            // whose Windows delimiter and quoting semantics are different.
            Some(dir) => split_colons(dir),
            None => dirs.iter().map(PathBuf::from).collect(),
        };
        Self { files, dirs }
    }
}

#[cfg(any(test, all(unix, not(any(target_os = "macos", target_os = "ios")))))]
fn split_colons(value: &OsStr) -> Vec<PathBuf> {
    // The separator is ASCII; encoded bytes remain valid at each separator.
    // Unix OsStringExt preserves paths which aren't UTF-8.
    #[cfg(unix)]
    {
        use std::os::unix::ffi::{OsStrExt, OsStringExt};
        value
            .as_bytes()
            .split(|b| *b == b':')
            .map(|b| PathBuf::from(OsString::from_vec(b.to_vec())))
            .collect()
    }
    #[cfg(not(unix))]
    {
        value
            .to_string_lossy()
            .split(':')
            .map(PathBuf::from)
            .collect()
    }
}

#[cfg(any(test, all(unix, not(any(target_os = "macos", target_os = "ios")))))]
fn load_unix(paths: &UnixPaths) -> Result<RootCertStore> {
    let mut roots = RootCertStore::empty();
    let mut first_error = None;
    let mut remember = |error: io::Error| {
        if error.kind() != io::ErrorKind::NotFound && first_error.is_none() {
            first_error = Some(error);
        }
    };
    for file in &paths.files {
        match fs::read(file) {
            Ok(pem) => {
                append_pem(&mut roots, &pem);
                break;
            }
            Err(error) => remember(error),
        }
    }
    for dir in &paths.dirs {
        let entries =
            match fs::read_dir(dir).and_then(|entries| entries.collect::<io::Result<Vec<_>>>()) {
                Ok(mut entries) => {
                    entries.sort_by_key(|e| e.file_name());
                    entries
                }
                Err(error) => {
                    remember(error);
                    continue;
                }
            };
        for entry in entries {
            if entry.file_type().is_ok_and(|t| t.is_symlink())
                && fs::read_link(entry.path())
                    .is_ok_and(|target| !target.as_os_str().to_string_lossy().contains('/'))
            {
                continue;
            }
            if let Ok(pem) = fs::read(entry.path()) {
                append_pem(&mut roots, &pem);
            }
        }
    }
    if roots.is_empty()
        && let Some(error) = first_error
    {
        return Err(error.into());
    }
    Ok(roots)
}

/// Go AppendCertsFromPEM ignores malformed blocks and PEM headers. Parse each
/// candidate independently so an invalid block cannot hide a later valid root.
pub(super) fn append_pem(roots: &mut RootCertStore, pem: &[u8]) -> usize {
    let text = String::from_utf8_lossy(pem);
    let mut certificates = Vec::new();
    let mut candidate: Option<String> = None;
    for line in text.split('\n') {
        let line = line.trim_end_matches([' ', '\t', '\r']);
        if line.starts_with("-----BEGIN ") {
            candidate = (line == "-----BEGIN CERTIFICATE-----").then(String::new);
        } else if line.starts_with("-----END ") {
            let Some(body) = candidate.take() else {
                continue;
            };
            if line != "-----END CERTIFICATE-----" || body.contains(':') {
                continue;
            }
            let encoded = body
                .bytes()
                .filter(|b| !matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
                .collect::<Vec<_>>();
            let Ok(der) = STANDARD.decode(encoded) else {
                continue;
            };
            if x509_parser::parse_x509_certificate(&der).is_ok_and(|(rest, _)| rest.is_empty()) {
                certificates.push(CertificateDer::from(der));
            }
        } else if let Some(body) = &mut candidate {
            body.push_str(line);
            body.push('\n');
        }
    }
    roots.add_parsable_certificates(certificates).0
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!("xray-roots-{}", uuid::Uuid::new_v4()));
            fs::create_dir(&path).unwrap();
            Self(path)
        }
        fn paths(&self, files: &[&str], dirs: &[&str]) -> UnixPaths {
            UnixPaths {
                files: files.iter().map(|p| self.0.join(p)).collect(),
                dirs: dirs.iter().map(|p| self.0.join(p)).collect(),
            }
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn ca() -> String {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.self_signed(&key).unwrap().pem()
    }

    #[test]
    fn independently_selects_each_nonempty_unix_override() {
        let defaults = UnixPaths::select(&["default-file"], &["default-dir"], None, None);
        assert_eq!(
            UnixPaths::select(
                &["default-file"],
                &["default-dir"],
                Some(OsStr::new("")),
                Some(OsStr::new(""))
            ),
            defaults
        );
        assert_eq!(
            UnixPaths::select(
                &["default-file"],
                &["default-dir"],
                Some(OsStr::new("file")),
                None
            ),
            UnixPaths {
                files: vec!["file".into()],
                dirs: defaults.dirs.clone()
            }
        );
        assert_eq!(
            UnixPaths::select(
                &["default-file"],
                &["default-dir"],
                None,
                Some(OsStr::new("one::two"))
            ),
            UnixPaths {
                files: defaults.files,
                dirs: vec!["one".into(), "".into(), "two".into()]
            }
        );
    }

    #[test]
    fn first_readable_empty_file_stops_file_search_but_keeps_directories() {
        let dir = Directory::new();
        fs::write(dir.0.join("empty"), "not a certificate").unwrap();
        fs::write(dir.0.join("later"), ca()).unwrap();
        assert!(
            load_unix(&dir.paths(&["missing", "empty", "later"], &[]))
                .unwrap()
                .is_empty()
        );
        fs::create_dir(dir.0.join("roots")).unwrap();
        fs::write(dir.0.join("roots/ca"), ca()).unwrap();
        assert_eq!(
            load_unix(&dir.paths(&["empty", "later"], &["roots"]))
                .unwrap()
                .len(),
            1
        );
    }

    #[test]
    fn file_override_retains_default_directory_trust_for_real_chain_verification() {
        use std::sync::Arc;
        use tokio_rustls::rustls::{
            client::{WebPkiServerVerifier, danger::ServerCertVerifier},
            crypto::ring,
            pki_types::{ServerName, UnixTime},
        };
        let dir = Directory::new();
        fs::create_dir(dir.0.join("roots")).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let root = params.self_signed(&key).unwrap();
        let issuer = rcgen::Issuer::new(params, key);
        let leaf = rcgen::CertificateParams::new(vec!["selected-roots.example".into()])
            .unwrap()
            .signed_by(&rcgen::KeyPair::generate().unwrap(), &issuer)
            .unwrap();
        fs::write(dir.0.join("roots/ca"), root.pem()).unwrap();
        fs::write(dir.0.join("override"), ca()).unwrap();
        let defaults_dir = dir.0.join("roots").to_string_lossy().into_owned();
        let override_file = dir.0.join("override");
        let paths = UnixPaths::select(&[], &[&defaults_dir], Some(override_file.as_os_str()), None);
        let roots = load_unix(&paths).unwrap();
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
                &ServerName::try_from("selected-roots.example").unwrap(),
                &[],
                UnixTime::now(),
            )
            .unwrap();
        let isolated = load_unix(&UnixPaths {
            files: paths.files,
            dirs: vec![],
        })
        .unwrap();
        let verifier = WebPkiServerVerifier::builder_with_provider(
            Arc::new(isolated),
            Arc::new(ring::default_provider()),
        )
        .build()
        .unwrap();
        assert!(
            verifier
                .verify_server_cert(
                    leaf.der(),
                    &[],
                    &ServerName::try_from("selected-roots.example").unwrap(),
                    &[],
                    UnixTime::now()
                )
                .is_err()
        );
    }

    #[test]
    fn malformed_blocks_and_headers_do_not_hide_later_valid_certificates() {
        let mut roots = RootCertStore::empty();
        let pem = format!(
            "-----BEGIN CERTIFICATE-----\n%%%\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nHeader: ignored\nAAAA\n-----END CERTIFICATE-----\n{}",
            ca()
        );
        assert_eq!(append_pem(&mut roots, pem.as_bytes()), 1);
        assert_eq!(roots.len(), 1);
    }

    #[test]
    fn missing_paths_are_empty_success_other_errors_need_an_admitted_root() {
        let dir = Directory::new();
        assert!(
            load_unix(&dir.paths(&["missing"], &["missing-dir"]))
                .unwrap()
                .is_empty()
        );
        fs::write(dir.0.join("not-a-dir"), "").unwrap();
        assert!(load_unix(&dir.paths(&[], &["not-a-dir"])).is_err());
        fs::write(dir.0.join("ca"), ca()).unwrap();
        assert_eq!(
            load_unix(&dir.paths(&["ca"], &["not-a-dir"]))
                .unwrap()
                .len(),
            1
        );
    }

    #[cfg(unix)]
    #[test]
    fn same_directory_symlink_omitted_other_directory_symlink_admitted() {
        use std::os::unix::fs::symlink;
        let dir = Directory::new();
        fs::create_dir(dir.0.join("roots")).unwrap();
        fs::write(dir.0.join("ca"), ca()).unwrap();
        symlink("not-present", dir.0.join("roots/same-dir")).unwrap();
        symlink("../ca", dir.0.join("roots/elsewhere")).unwrap();
        assert_eq!(load_unix(&dir.paths(&[], &["roots"])).unwrap().len(), 1);
    }
}
