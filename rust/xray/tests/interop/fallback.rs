//! Real process fallback selection; independent backends inspect PROXY bytes.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct Backend {
    address: SocketAddr,
    accepted: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}
struct UnixBackend {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}
impl UnixBackend {
    fn start(path: PathBuf, deadline: Instant) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let thread = thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(async {
                let address = xray_core::transport::unix_listener::UnixListenAddress::parse(
                    path.to_str().unwrap(),
                )
                .unwrap();
                let mut listener =
                    match xray_core::transport::unix_listener::UnixListener::bind(&address).await {
                        Ok(listener) => listener,
                        Err(error) => {
                            let _ = ready_tx.send(Err(io::Error::other(error)));
                            return;
                        }
                    };
                let _ = ready_tx.send(Ok(()));
                while !thread_stop.load(Ordering::Relaxed) && Instant::now() < deadline {
                    let accepted =
                        tokio::time::timeout(Duration::from_millis(25), listener.accept()).await;
                    if let Ok(Ok((mut stream, _, _))) = accepted {
                        let result =
                            tokio::time::timeout(remaining(deadline).unwrap_or_default(), async {
                                let mut request = Vec::new();
                                while !request.ends_with(b"\r\n\r\n") {
                                    if request.len() > 4096 {
                                        return Err(io::Error::other(
                                            "Unix fallback request too large",
                                        ));
                                    }
                                    request.push(stream.read_u8().await?);
                                }
                                if !request.starts_with(b"GET /unix ") {
                                    return Err(io::Error::other(
                                        "Unix fallback first buffer changed",
                                    ));
                                }
                                stream.write_all(b"unix-backend").await?;
                                stream.shutdown().await?;
                                Ok::<_, io::Error>(())
                            })
                            .await;
                        if !matches!(result, Ok(Ok(()))) {
                            eprintln!("Unix fallback backend: {result:?}");
                        }
                    }
                }
                let _ = listener.close();
            });
        });
        ready_rx
            .recv_timeout(remaining(deadline)?)
            .map_err(io::Error::other)??;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}
impl Drop for UnixBackend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
impl Backend {
    fn start(
        label: &'static str,
        xver: u64,
        proxy_address: SocketAddr,
        deadline: Instant,
    ) -> io::Result<Self> {
        Self::with_prefix(label, xver, proxy_address, deadline, None)
    }
    fn with_prefix(
        label: &'static str,
        xver: u64,
        proxy_address: SocketAddr,
        deadline: Instant,
        expected_prefix: Option<Vec<u8>>,
    ) -> io::Result<Self> {
        let listener = ports::acquire("fallback backend listener", || {
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        })?;
        Self::from_listener(
            listener,
            label,
            xver,
            proxy_address,
            deadline,
            expected_prefix,
        )
    }
    fn from_listener(
        listener: TcpListener,
        label: &'static str,
        xver: u64,
        proxy_address: SocketAddr,
        deadline: Instant,
        expected_prefix: Option<Vec<u8>>,
    ) -> io::Result<Self> {
        let address = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let accepted = Arc::new(AtomicU64::new(0));
        let stop = Arc::new(AtomicBool::new(false));
        let signals = (accepted.clone(), stop.clone());
        let thread = thread::spawn(move || {
            while Instant::now() < deadline && !signals.1.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        signals.0.fetch_add(1, Ordering::Relaxed);
                        let result = (|| -> io::Result<()> {
                            stream.set_nonblocking(false)?;
                            if let Some(expected) = &expected_prefix {
                                let mut prefix = vec![0; expected.len()];
                                read_exact(&mut stream, &mut prefix, deadline)?;
                                if &prefix != expected {
                                    return Err(io::Error::other(format!(
                                        "Unix PROXY prefix mismatch {prefix:?}, expected {expected:?}"
                                    )));
                                }
                            } else if xver == 1 {
                                let mut header = Vec::new();
                                while !header.ends_with(b"\r\n") {
                                    if header.len() > 256 {
                                        return Err(io::Error::other("PROXY v1 too long"));
                                    }
                                    let mut byte = [0];
                                    read_exact(&mut stream, &mut byte, deadline)?;
                                    header.extend(byte);
                                }
                                let value = String::from_utf8(header).map_err(io::Error::other)?;
                                let parts = value.split_whitespace().collect::<Vec<_>>();
                                if parts.len() != 6
                                    || parts[0] != "PROXY"
                                    || parts[1] != "TCP4"
                                    || parts[2] != "127.0.0.1"
                                    || parts[3] != "127.0.0.1"
                                    || parts[5] != proxy_address.port().to_string()
                                    || parts[4].parse::<u16>().is_err()
                                {
                                    return Err(io::Error::other(format!(
                                        "incorrect PROXY v1 {value:?}"
                                    )));
                                }
                            } else if xver == 2 {
                                let mut header = [0; 28];
                                read_exact(&mut stream, &mut header, deadline)?;
                                if &header[..16] != b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c"
                                    || header[16..20] != [127, 0, 0, 1]
                                    || header[20..24] != [127, 0, 0, 1]
                                    || u16::from_be_bytes(header[26..28].try_into().unwrap())
                                        != proxy_address.port()
                                {
                                    return Err(io::Error::other(format!(
                                        "incorrect PROXY v2 {header:?}"
                                    )));
                                }
                            }
                            let mut request = Vec::new();
                            while !request.ends_with(b"\r\n\r\n") {
                                if request.len() > 4096 {
                                    return Err(io::Error::other("fallback request too long"));
                                }
                                let mut byte = [0];
                                read_exact(&mut stream, &mut byte, deadline)?;
                                request.extend(byte);
                            }
                            write_all(&mut stream, label.as_bytes(), deadline)?;
                            stream.shutdown(std::net::Shutdown::Write)?;
                            Ok(())
                        })();
                        if let Err(error) = result {
                            eprintln!("fallback backend {label}: {error}");
                        }
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2))
                    }
                    Err(_) => break,
                }
            }
        });
        Ok(Self {
            address,
            accepted,
            stop,
            thread: Some(thread),
        })
    }
}
impl Drop for Backend {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn compare(case: Case, tls: bool) {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED fallback {case:?}: XRAY_GO_BINARY absent");
        return;
    };
    let go = PathBuf::from(go);
    let mut fixture = Fixture::new().unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    let outcome = (|| -> io::Result<()> {
        let runtime = tokio::runtime::Runtime::new()?;
        let echo = Echo::start(deadline)?;
        for (engine, binary) in [
            ("go", go.as_path()),
            ("rust", Path::new(env!("CARGO_BIN_EXE_xray"))),
        ] {
            let reserved = ports::acquire("fallback server reservation", || {
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            })?;
            let server = reserved.local_addr()?;
            let default = Backend::start("default", 0, server, deadline)?;
            let proxy1 = Backend::start("proxy1", 1, server, deadline)?;
            let proxy2 = Backend::start("proxy2", 2, server, deadline)?;
            let named = Backend::start("named", 0, server, deadline)?;
            let selected = Backend::start("selected", 0, server, deadline)?;
            let alpn = Backend::start("alpn", 0, server, deadline)?;
            let (mut config, _) = configs(case, server, server);
            config["outbounds"][0]["settings"]["finalRules"] = json!([{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo.address.port()}]);
            config["inbounds"][0]["settings"]["fallbacks"] = json!([
                {"dest":default.address.port()},
                {"path":"/proxy1","dest":proxy1.address.to_string(),"xver":1},
                {"path":"/proxy2","dest":proxy2.address.to_string(),"xver":2},
                {"name":"xray.test","dest":named.address.to_string()},
                {"name":"interop.xray.test","alpn":"http/1.1","path":"/selected","dest":selected.address.to_string()},
                {"alpn":"h2","dest":alpn.address.to_string()}
            ]);
            if tls {
                config["inbounds"][0]["streamSettings"] =
                    stream_settings(Case::VlessTls("1.3"), true);
                config["inbounds"][0]["streamSettings"]["tlsSettings"]["alpn"] =
                    json!(["http/1.1", "h2"]);
            }
            drop(reserved);
            fixture.spawn(engine, binary, &config)?;
            fixture.wait_ready(server, deadline)?;
            let requests: Vec<(&str, &str, &str, &str)> = if tls {
                vec![
                    (
                        "interop.xray.test",
                        "http/1.1",
                        "/selected?query=1",
                        "selected",
                    ),
                    ("foo.xray.test", "http/1.1", "/missing", "named"),
                    ("unmatched.example", "h2", "/missing", "alpn"),
                    ("unmatched.example", "http/1.1", "/proxy1", "proxy1"),
                    ("unmatched.example", "http/1.1", "/proxy2", "proxy2"),
                ]
            } else {
                vec![
                    ("", "", "/missing", "default"),
                    ("", "", "/proxy1?x=1", "proxy1"),
                    ("", "", "/proxy2", "proxy2"),
                ]
            };
            for (sni, negotiated, path, expected) in requests {
                runtime.block_on(async {
                    tokio::time::timeout(remaining(deadline)?, async {
                        let mut stream: xray_core::transport::BoxStream =
                            Box::new(tokio::net::TcpStream::connect(server).await?);
                        if tls {
                            let mut settings =
                                stream_settings(Case::VlessTls("1.3"), false)["tlsSettings"]
                                    .clone();
                            settings["serverName"] = json!(sni);
                            settings["verifyPeerCertByName"] = json!("interop.xray.test");
                            settings["alpn"] = json!([negotiated]);
                            let settings: xray_core::transport::tls::TlsSettings =
                                serde_json::from_value(settings)?;
                            stream = xray_core::transport::tls::TlsClient::new(&settings)
                                .map_err(io::Error::other)?
                                .connect(stream, sni)
                                .await
                                .map_err(io::Error::other)?;
                        }
                        let request = format!("GET {path} HTTP/1.1\r\nHost: fallback.test\r\n\r\n");
                        stream.write_all(request.as_bytes()).await?;
                        let mut answer = vec![0; expected.len()];
                        stream.read_exact(&mut answer).await?;
                        if answer != expected.as_bytes() {
                            return Err(io::Error::other(format!(
                                "{engine} fallback {path} expected {expected}, got {answer:?}"
                            )));
                        }
                        // Verify the prefix and backend side half-close reach the client.
                        if stream.read_u8().await.is_ok() {
                            return Err(io::Error::other("fallback backend EOF lost"));
                        }
                        Ok::<_, io::Error>(())
                    })
                    .await
                    .map_err(io::Error::other)?
                })?;
            }
            runtime.block_on(async {
                tokio::time::timeout(remaining(deadline)?, async {
                    let mut stream: xray_core::transport::BoxStream =
                        Box::new(tokio::net::TcpStream::connect(server).await?);
                    if tls {
                        let settings: xray_core::transport::tls::TlsSettings =
                            serde_json::from_value(
                                stream_settings(Case::VlessTls("1.3"), false)["tlsSettings"]
                                    .clone(),
                            )?;
                        stream = xray_core::transport::tls::TlsClient::new(&settings)
                            .map_err(io::Error::other)?
                            .connect(stream, "interop.xray.test")
                            .await
                            .map_err(io::Error::other)?;
                    }
                    let destination =
                        xray_core::address::Destination::new("127.0.0.1", echo.address.port())
                            .map_err(io::Error::other)?;
                    if matches!(case, Case::Vless) {
                        let account = xray_core::protocol::vless::Account {
                            id: uuid::Uuid::parse_str(USER_ID).unwrap().into_bytes(),
                            email: String::new(),
                            flow: String::new(),
                            level: 0,
                        };
                        xray_core::protocol::vless::write_request(
                            &mut stream,
                            &account,
                            &destination,
                        )
                        .await
                        .map_err(io::Error::other)?;
                        stream = Box::new(xray_core::protocol::vless::VlessStream::new(stream));
                    } else {
                        xray_core::protocol::trojan::write_request(
                            &mut stream,
                            &xray_core::protocol::trojan::Account::new(PASSWORD, ""),
                            &destination,
                        )
                        .await
                        .map_err(io::Error::other)?;
                    }
                    for payload in [
                        b"known user still routes normally".as_slice(),
                        b"second authenticated payload".as_slice(),
                    ] {
                        stream.write_all(payload).await?;
                        let mut reply = vec![0; payload.len()];
                        stream.read_exact(&mut reply).await?;
                        if !payload
                            .iter()
                            .zip(reply)
                            .all(|(sent, received)| sent ^ 0xa5 == received)
                        {
                            return Err(io::Error::other(
                                "authenticated user was diverted to fallback",
                            ));
                        }
                    }
                    stream.shutdown().await?;
                    Ok::<_, io::Error>(())
                })
                .await
                .map_err(io::Error::other)?
            })?;
            let before = [&default, &proxy1, &proxy2, &named, &selected, &alpn]
                .iter()
                .map(|b| b.accepted.load(Ordering::Relaxed))
                .sum::<u64>();
            // Once a known user is recognized, malformed address/command bytes
            // must close the session instead of reaching any fallback backend.
            runtime.block_on(async {
                let mut stream: xray_core::transport::BoxStream =
                    Box::new(tokio::net::TcpStream::connect(server).await?);
                if tls {
                    let settings: xray_core::transport::tls::TlsSettings = serde_json::from_value(
                        stream_settings(Case::VlessTls("1.3"), false)["tlsSettings"].clone(),
                    )?;
                    stream = xray_core::transport::tls::TlsClient::new(&settings)
                        .map_err(io::Error::other)?
                        .connect(stream, "interop.xray.test")
                        .await
                        .map_err(io::Error::other)?;
                }
                let malformed = if matches!(case, Case::Vless) {
                    let mut bytes = vec![0];
                    bytes.extend(uuid::Uuid::parse_str(USER_ID).unwrap().as_bytes());
                    bytes.extend([0, 255, 0, 80, 255]);
                    bytes
                } else {
                    use sha2::Sha224;
                    let mut bytes =
                        format!("{:x}", Sha224::digest(PASSWORD.as_bytes())).into_bytes();
                    bytes.extend(b"\r\n\xff\xff");
                    bytes
                };
                stream.write_all(&malformed).await?;
                stream.shutdown().await?;
                let mut data = [0; 1];
                match tokio::time::timeout(remaining(deadline)?, stream.read(&mut data)).await {
                    Ok(Ok(0)) | Ok(Err(_)) => Ok(()),
                    other => Err(io::Error::other(format!(
                        "known user malformed header did not close: {other:?}"
                    ))),
                }
            })?;
            let after = [&default, &proxy1, &proxy2, &named, &selected, &alpn]
                .iter()
                .map(|b| b.accepted.load(Ordering::Relaxed))
                .sum::<u64>();
            if before != after {
                return Err(io::Error::other(
                    "recognized invalid user header reached fallback",
                ));
            }
        }
        Ok(())
    })();
    if let Err(error) = outcome {
        panic!(
            "fallback {case:?} TLS={tls}: {error}{}",
            fixture.diagnostics()
        );
    }
    eprintln!("INTEROP PASSED: fallback {case:?} TLS={tls} both native engines");
}

fn compare_unix(case: Case) {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED Unix fallback {case:?}: XRAY_GO_BINARY absent");
        return;
    };
    let go = PathBuf::from(go);
    let mut fixture = Fixture::new().unwrap();
    let deadline = Instant::now() + CASE_TIMEOUT;
    let outcome = (|| -> io::Result<()> {
        let runtime = tokio::runtime::Runtime::new()?;
        for (engine, binary) in [
            ("go", go.as_path()),
            ("rust", Path::new(env!("CARGO_BIN_EXE_xray"))),
        ] {
            let path = fixture.root.join(format!("{engine}.sock"));
            let _backend = UnixBackend::start(path.clone(), deadline)?;
            let reserved = ports::acquire("Unix fallback server reservation", || {
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            })?;
            let server = reserved.local_addr()?;
            let (mut config, _) = configs(case, server, server);
            config["inbounds"][0]["settings"]["fallbacks"] =
                json!([{"dest":path.to_str().unwrap()}]);
            drop(reserved);
            fixture.spawn(engine, binary, &config)?;
            fixture.wait_ready(server, deadline)?;
            for _ in 0..2 {
                runtime.block_on(async {
                    tokio::time::timeout(remaining(deadline)?, async {
                        let mut stream = tokio::net::TcpStream::connect(server).await?;
                        stream
                            .write_all(b"GET /unix HTTP/1.1\r\nHost: fallback.test\r\n\r\n")
                            .await?;
                        let mut response = [0; 12];
                        stream.read_exact(&mut response).await?;
                        if &response != b"unix-backend" {
                            return Err(io::Error::other("Unix fallback backend response changed"));
                        }
                        Ok::<_, io::Error>(())
                    })
                    .await
                    .map_err(io::Error::other)?
                })?;
            }
        }
        Ok(())
    })();
    if let Err(error) = outcome {
        panic!("Unix fallback {case:?}: {error}{}", fixture.diagnostics());
    }
    eprintln!("INTEROP PASSED: Unix fallback {case:?} both native engines");
}

#[test]
fn vless_fallback_default_path_proxy_and_auth_boundary_match_go() {
    compare(Case::Vless, false);
}
#[test]
fn trojan_fallback_default_path_proxy_and_auth_boundary_match_go() {
    compare(Case::Trojan, false);
}
#[test]
fn vless_fallback_tls_sni_alpn_and_path_match_go() {
    compare(Case::Vless, true);
}
#[test]
fn trojan_fallback_tls_sni_alpn_and_path_match_go() {
    compare(Case::Trojan, true);
}
#[test]
fn vless_fallback_filesystem_unix_destination_matches_go() {
    compare_unix(Case::Vless);
}
#[test]
fn trojan_fallback_filesystem_unix_destination_matches_go() {
    compare_unix(Case::Trojan);
}

#[test]
fn fallback_unix_inbound_proxy_header_shapes_match_go() {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED Unix inbound PROXY fallback: XRAY_GO_BINARY absent");
        return;
    };
    let go = PathBuf::from(go);
    let mut fixture = Fixture::new().unwrap();
    let deadline = Instant::now() + Duration::from_secs(40);
    let outcome = (|| -> io::Result<()> {
        let runtime = tokio::runtime::Runtime::new()?;
        for (engine, binary) in [
            ("go", go.as_path()),
            ("rust", Path::new(env!("CARGO_BIN_EXE_xray"))),
        ] {
            for (family, case) in [("v", Case::Vless), ("t", Case::Trojan)] {
                for xver in [1, 2] {
                    let label = format!("{engine}{family}{xver}");
                    let path = fixture.root.join(format!("{label}.sock"));
                    let path_text = path.to_str().unwrap();
                    let expected = if cfg!(windows) {
                        let (host, port) = path_text.split_once(':').unwrap();
                        if xver == 1 {
                            format!("PROXY TCP4 0.0.0.0 {host} 0 {port}\r\n").into_bytes()
                        } else {
                            b"\r\n\r\n\0\r\nQUIT\n\x21\x11\0\x0c\0\0\0\0\0\0\0\0".to_vec()
                        }
                    } else if xver == 1 {
                        b"PROXY UNKNOWN\r\n".to_vec()
                    } else {
                        b"\r\n\r\n\0\r\nQUIT\n\x20\0\0\0".to_vec()
                    };
                    let backend = Backend::with_prefix(
                        "unix-proxy",
                        0,
                        SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
                        deadline,
                        Some(expected),
                    )?;
                    let (mut config, _) = configs(case, backend.address, backend.address);
                    config["inbounds"][0]["listen"] = json!(path_text);
                    config["inbounds"][0]
                        .as_object_mut()
                        .unwrap()
                        .remove("port");
                    config["inbounds"][0]["settings"]["fallbacks"] =
                        json!([{"dest":backend.address.to_string(),"xver":xver}]);
                    fixture.spawn(&label, binary, &config)?;
                    runtime.block_on(async {
                        tokio::time::timeout(remaining(deadline)?, async {
                            let mut stream = loop {
                                fixture.check_alive()?;
                                remaining(deadline)?;
                                match xray_core::transport::unix_listener::unix_dial(path_text)
                                    .await
                                {
                                    Ok(stream) => break stream,
                                    Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
                                }
                            };
                            stream
                                .write_all(b"GET / HTTP/1.1\r\nHost: fixture.test\r\n\r\n")
                                .await?;
                            let mut response = [0; 10];
                            stream.read_exact(&mut response).await?;
                            if &response != b"unix-proxy" {
                                return Err(io::Error::other(
                                    "Unix inbound PROXY backend response changed",
                                ));
                            }
                            Ok::<_, io::Error>(())
                        })
                        .await
                        .map_err(io::Error::other)?
                    })?;
                }
            }
        }
        Ok(())
    })();
    if let Err(error) = outcome {
        panic!(
            "Unix inbound PROXY fallback: {error}{}",
            fixture.diagnostics()
        );
    }
    eprintln!(
        "INTEROP PASSED: Unix inbound fallback PROXY exact source address shapes, both proxy families/versions/native engines"
    );
}

// The pinned builder recognizes this alias, but its standard net.Dialer has no
// "serve" network. Preserve acceptance and failed sessions rather than creating
// an HTTP/WebSocket service which the source does not implement.
fn compare_serve_alias(case: Case) {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED serve alias {case:?}: XRAY_GO_BINARY absent");
        return;
    };
    let go = PathBuf::from(go);
    let mut fixture = Fixture::new().unwrap();
    let deadline = Instant::now() + CASE_TIMEOUT;
    let outcome = (|| -> io::Result<()> {
        for (engine, binary) in [
            ("go", go.as_path()),
            ("rust", Path::new(env!("CARGO_BIN_EXE_xray"))),
        ] {
            let reserved = ports::acquire("serve alias server reservation", || {
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            })?;
            let server = reserved.local_addr()?;
            let (mut config, _) = configs(case, server, server);
            config["log"] = json!({"loglevel":"debug"});
            config["inbounds"][0]["settings"]["fallbacks"] = json!([{"dest":"serve-ws-none"}]);
            drop(reserved);
            fixture.spawn(engine, binary, &config)?;
            fixture.wait_ready(server, deadline)?;
            for request in [b"GET / HTTP/1.1\r\nHost: fallback.test\r\n\r\n".as_slice(), b"GET / HTTP/1.1\r\nHost: fallback.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: Zml4dHVyZS1vbmx5LTEyMw==\r\n\r\n".as_slice()] {
                let mut stream = TcpStream::connect_timeout(&server, remaining(deadline)?)?;
                stream.set_read_timeout(Some(remaining(deadline)?))?;
                stream.write_all(request)?;
                let mut byte = [0];
                match stream.read(&mut byte) {
                    Ok(0) => (),
                    Err(e) if matches!(e.kind(), io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted) => (),
                    other => return Err(io::Error::other(format!("serve alias returned response or did not close: {other:?}"))),
                }
                fixture.check_alive()?;
            }
            let log = fs::read_to_string(fixture.root.join(format!("{engine}.log")))?;
            if !log.contains("unknown network serve") {
                return Err(io::Error::other(format!(
                    "{engine} omitted source unknown-network failure: {log}"
                )));
            }
        }
        Ok(())
    })();
    if let Err(error) = outcome {
        panic!("serve alias {case:?}: {error}{}", fixture.diagnostics());
    }
    eprintln!(
        "INTEROP PASSED: serve-ws-none {case:?} acceptance and failed HTTP/WS sessions in both engines"
    );
}
#[test]
fn vless_serve_alias_admission_and_unknown_network_match_go() {
    compare_serve_alias(Case::Vless);
}
#[test]
fn trojan_serve_alias_admission_and_unknown_network_match_go() {
    compare_serve_alias(Case::Trojan);
}

fn compare_service_ports(case: Case) {
    // Both proxy families need the actual conventional HTTP service port.
    // Serialize these owned fixtures when the workspace test harness runs in
    // parallel; an independently occupied port remains an explicit failure.
    static SERVICE_PORT: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _service_port = SERVICE_PORT.lock().unwrap_or_else(|p| p.into_inner());
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED service ports {case:?}: XRAY_GO_BINARY absent");
        return;
    };
    let go = PathBuf::from(go);
    let mut fixture = Fixture::new().unwrap();
    let deadline = Instant::now() + CASE_TIMEOUT;
    let outcome = (|| -> io::Result<()> {
        // Exercise an actual stock service without changing OS service files.
        // A conflicting local HTTP listener is an explicit fixture failure.
        let backend_listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 80))?;
        let backend = Backend::from_listener(
            backend_listener,
            "service-port-proof",
            0,
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            deadline,
            None,
        )?;
        for (engine, binary) in [
            ("go", go.as_path()),
            ("rust", Path::new(env!("CARGO_BIN_EXE_xray"))),
        ] {
            let reserved = ports::acquire("service port server reservation", || {
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            })?;
            let server = reserved.local_addr()?;
            let (mut config, _) = configs(case, server, server);
            config["inbounds"][0]["settings"]["fallbacks"] = json!([
                {"path":"/service","dest":"127.0.0.1:HtTp"},
                {"path":"/signed","dest":"127.0.0.1:+80"},
                {"path":"/numeric","dest":"127.0.0.1:00080"},
                {"path":"/empty","dest":":http"},
                {"path":"/unspecified","dest":"0.0.0.0:http","type":"tcp4"}
            ]);
            drop(reserved);
            fixture.spawn(engine, binary, &config)?;
            fixture.wait_ready(server, deadline)?;
            for path in ["service", "signed", "numeric", "empty", "unspecified"] {
                let mut stream = TcpStream::connect_timeout(&server, remaining(deadline)?)?;
                write_all(
                    &mut stream,
                    format!("GET /{path} HTTP/1.1\r\nHost: fallback.test\r\n\r\n").as_bytes(),
                    deadline,
                )?;
                let mut response = [0; 18];
                read_exact(&mut stream, &mut response, deadline)?;
                if &response != b"service-port-proof" {
                    return Err(io::Error::other("service fallback response changed"));
                }
                stream.set_read_timeout(Some(remaining(deadline)?))?;
                let mut byte = [0];
                if stream.read(&mut byte)? != 0 {
                    return Err(io::Error::other("service backend half-close lost"));
                }
            }
        }
        if backend.accepted.load(Ordering::Relaxed) != 10 {
            return Err(io::Error::other(
                "expected ten actual fallback backend sessions",
            ));
        }
        Ok(())
    })();
    if let Err(error) = outcome {
        panic!("service ports {case:?}: {error}{}", fixture.diagnostics());
    }
    eprintln!(
        "INTEROP PASSED: service/numeric/empty/wildcard fallback ports {case:?} both engines"
    );
}
#[test]
fn vless_fallback_service_and_numeric_port_forms_match_go() {
    compare_service_ports(Case::Vless);
}
#[test]
fn trojan_fallback_service_and_numeric_port_forms_match_go() {
    compare_service_ports(Case::Trojan);
}
