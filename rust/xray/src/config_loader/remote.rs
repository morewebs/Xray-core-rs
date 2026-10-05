//! Remote configuration sources, from `main/confloader/external/external.go`.
//!
//! `http(s)://` URLs fetch over the network with a 30-second budget and the
//! system root store; Unix-socket endpoints (`/path/to/socket.sock:/api`,
//! `@abstract:/api`, `@@padded:/api`, and the deprecated `http+unix://`
//! form) issue the same HTTP GET through the socket. Both require a 200
//! response; anything else is an error, exactly like Go's
//! `FetchHTTPContent`.

mod http_unix;
use std::{
    path::Path,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};

use super::Format;

/// Whether `arg` names a remote (HTTP or Unix-socket) source rather than a
/// local file. Mirrors Go's `isRemoteSource`, including socket detection
/// for absolute paths without `:/`.
pub fn is_remote_source(arg: &str) -> bool {
    if arg.is_empty() {
        return false;
    }
    if arg.starts_with("http://") || arg.starts_with("https://") {
        return true;
    }
    if arg.starts_with("http+unix://") {
        return true;
    }
    if arg.starts_with('@') {
        return true;
    }
    if !arg.starts_with('/') {
        return false;
    }
    if arg.contains(":/") {
        return true;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        return std::fs::metadata(arg).is_ok_and(|metadata| metadata.file_type().is_socket());
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Fetch one configuration source's bytes (Go's `ConfigLoader` remote half).
pub fn fetch(source: &str) -> Result<Vec<u8>> {
    if let Some(canonical) = canonical_http_unix(source) {
        return fetch_http_content(&canonical);
    }
    fetch_http_content(source)
}

/// The deprecated `http+unix:///path.sock/api` form becomes the canonical
/// `/path.sock:/api` (Go inserts `:` after the `.sock` extension).
fn canonical_http_unix(target: &str) -> Option<String> {
    let raw = target.strip_prefix("http+unix://")?;
    if let Some(index) = raw.find(".sock/") {
        return Some(format!("{}:{}", &raw[..index + 5], &raw[index + 5..]));
    }
    Some(raw.to_owned())
}

/// Split `socket[:/path]` into the HTTP request path and the socket target;
/// `http(s)://` targets have no socket part.
fn split_socket(target: &str) -> (String, Option<String>) {
    if !Path::new(target).is_absolute() && !target.starts_with('@') {
        return (target.to_owned(), None);
    }
    match target.split_once(":/") {
        Some((socket, path)) => (format!("http://localhost/{path}"), Some(socket.to_owned())),
        None => ("http://localhost/".to_owned(), Some(target.to_owned())),
    }
}

/// Go's `FetchHTTPContent`: one GET with a 30-second budget, 200 required.
pub fn fetch_http_content(target: &str) -> Result<Vec<u8>> {
    let (url, socket_path) = split_socket(target);
    if let Some(socket) = socket_path {
        return fetch_http_unix(&socket, &url);
    }
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut url = reqwest::Url::parse(&url).context("invalid HTTP configuration URL")?;
    let plain = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(30))
        .redirect(reqwest::redirect::Policy::none())
        .user_agent("Go-http-client/1.1")
        .build()
        .context("build the HTTP configuration client")?;
    let mut secure: Option<reqwest::blocking::Client> = None;
    let mut referer = None;
    for hop in 0..10 {
        if url.scheme() == "https" && secure.is_none() {
            let tls = xray_core::transport::tls::TlsSettings::default().build_client_config()?;
            secure = Some(
                reqwest::blocking::Client::builder()
                    .timeout(Duration::from_secs(30))
                    .redirect(reqwest::redirect::Policy::none())
                    .user_agent("Go-http-client/1.1")
                    .use_preconfigured_tls((*tls).clone())
                    .build()
                    .context("build the native-root HTTPS configuration client")?,
            );
        }
        let client = if url.scheme() == "https" {
            secure.as_ref().unwrap()
        } else {
            &plain
        };
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .context("HTTP configuration fetch exceeded its30-second budget")?;
        let mut request = client.get(url.clone()).timeout(remaining);
        if hop == 0 {
            request = request.header("Connection", "close");
        }
        if let Some(value) = &referer {
            request = request.header("Referer", value);
        }
        // Each hop is built from its own URL. Go's initial request has no
        // explicit headers to copy, so an absolute redirect without user-info
        // drops URL-generated Authorization even on the same host.
        let response = request
            .send()
            .with_context(|| format!("failed to dial to {target}"))?;
        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some(location) = response.headers().get("location") {
                let location = location
                    .to_str()
                    .context("invalid HTTP redirect location")?;
                if !location.is_empty() {
                    anyhow::ensure!(hop < 9, "stopped after10 redirects");
                    let next = url
                        .join(location)
                        .context("invalid HTTP configuration redirect")?;
                    referer = redirect_referer(&url, &next);
                    url = next;
                    continue;
                }
            }
        }
        anyhow::ensure!(status == 200, "unexpected HTTP status code: {status}");
        let content = response
            .bytes()
            .with_context(|| format!("failed to read the HTTP response from {target}"))?;
        return Ok(content.to_vec());
    }
    bail!("stopped after10 redirects")
}

fn redirect_referer(previous: &reqwest::Url, next: &reqwest::Url) -> Option<String> {
    if previous.scheme() == "https" && next.scheme() == "http" {
        return None;
    }
    let mut clean = previous.clone();
    clean.set_password(None).ok()?;
    clean.set_username("").ok()?;
    Some(clean.to_string())
}

/// Source HTTP-over-Unix uses an ordinary HTTP1 transport with a custom dialer.
fn fetch_http_unix(socket: &str, url: &str) -> Result<Vec<u8>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(http_unix::fetch(socket, url, Duration::from_secs(30)))
}

/// Source core.GetFormat examines the final dot of the whole argument.
/// Unknown/missing extensions fail before any source is opened.
pub fn infer_format(source: &str) -> Result<Format> {
    source
        .rsplit_once('.')
        .and_then(|(_, extension)| Format::by_name(extension))
        .with_context(|| format!("cannot infer configuration format for {source}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_sources_are_classified_like_go() {
        assert!(is_remote_source("http://example.com/config.json"));
        assert!(is_remote_source("https://example.com/config.json"));
        assert!(is_remote_source("http+unix:///run/x.sock/api"));
        assert!(is_remote_source("@abstract:/api"));
        assert!(is_remote_source("/run/x.sock:/api"));
        assert!(!is_remote_source("config.json"));
        assert!(!is_remote_source("stdin:"));
        assert!(!is_remote_source(""));
    }

    #[test]
    fn the_deprecated_http_unix_form_is_canonicalized_like_go() {
        assert_eq!(
            canonical_http_unix("http+unix:///run/x.sock/api"),
            Some("/run/x.sock:/api".to_owned())
        );
        assert_eq!(
            canonical_http_unix("http+unix:///run/x.sock"),
            Some("/run/x.sock".to_owned())
        );
        assert_eq!(canonical_http_unix("https://example.com"), None);
    }

    #[test]
    fn socket_targets_split_into_url_and_socket() {
        let socket = if cfg!(windows) {
            r"C:\fixtures\api.sock"
        } else {
            "/run/x.sock"
        };
        assert_eq!(
            split_socket(&format!("{socket}:/api")),
            ("http://localhost/api".to_owned(), Some(socket.to_owned()))
        );
        assert_eq!(
            split_socket(socket),
            ("http://localhost/".to_owned(), Some(socket.to_owned()))
        );
        assert_eq!(
            split_socket("https://example.com/c.json"),
            ("https://example.com/c.json".to_owned(), None)
        );
        assert_eq!(
            split_socket("relative.sock:/api"),
            ("relative.sock:/api".to_owned(), None)
        );
    }

    #[test]
    fn formats_infer_from_the_url_extension() {
        assert!(matches!(infer_format("https://x/c.yaml"), Ok(Format::Yaml)));
        assert!(matches!(infer_format("https://x/c.json"), Ok(Format::Json)));
        assert!(infer_format("https://x/api").is_err());
        assert!(infer_format("https://x/config.json?x=1").is_err());
        assert!(infer_format("https://x/config.json#fragment").is_err());
        assert!(matches!(
            infer_format("https://x/path?format=.yaml"),
            Ok(Format::Yaml)
        ));
    }
}
