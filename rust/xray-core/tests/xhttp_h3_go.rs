//! Actual XHTTP-over-HTTP/3 interoperability against the pinned Go reference.
//!
//! Go serves `network: "xhttp"` over QUIC when `tlsSettings.alpn` is exactly
//! `["h3"]` (`transport/internet/splithttp/hub.go`: `isH3 = NextProtos == ["h3"]`,
//! `listening QUIC for XHTTP/3`). The Rust library HTTP/3 client must negotiate
//! ALPN `h3`, reuse one QUIC connection for the downlink GET and every upload
//! stream, and carry a real VLESS session to a loopback echo target.
//!
//! Set XRAY_GO_BINARY to the reference executable; an absent variable prints
//! SKIPPED and is not interoperability evidence.

use std::{
    env, fs,
    net::Ipv4Addr,
    path::PathBuf,
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xray_core::{
    address::Destination,
    protocol::vless,
    transport::{finalmask::QuicParams, tls::TlsSettings, xhttp},
};

const USER_ID: [u8; 16] = [
    0x3f, 0x28, 0xf0, 0x3e, 0x2e, 0x0d, 0x4d, 0xc9, 0xa4, 0x2e, 0x1e, 0xa2, 0xf6, 0xd2, 0xd4, 0xee,
];

struct Fixture {
    root: PathBuf,
    child: Option<Child>,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = env::temp_dir().join(format!("xhttp-h3-{tag}-{}-{nanos}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        Self { root, child: None }
    }

    fn log(&self) -> String {
        fs::read_to_string(self.root.join("go.log")).unwrap_or_default()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn pem_lines(pem: &str) -> Vec<String> {
    pem.lines().map(str::to_owned).collect()
}

fn account() -> vless::Account {
    vless::Account {
        id: USER_ID,
        email: "xhttp-h3@xray.test".into(),
        flow: String::new(),
        level: 0,
    }
}

/// Loopback echo target that transforms every byte with `^ 0xa5`, so payload
/// survival proves the real relay rather than a local loopback shortcut.
fn spawn_echo() -> std::net::SocketAddr {
    let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0; 8192];
                loop {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(count) => {
                            for byte in &mut buffer[..count] {
                                *byte ^= 0xa5;
                            }
                            if stream.write_all(&buffer[..count]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    address
}

struct GoServer {
    fixture: Fixture,
    port: u16,
    tls: TlsSettings,
    echo: std::net::SocketAddr,
    count: Arc<AtomicUsize>,
    alpn: Arc<std::sync::Mutex<Vec<String>>>,
    connector: xhttp::http3::Connector,
}

impl GoServer {
    async fn start(tag: &str, mode: &str) -> Self {
        let go = PathBuf::from(env::var_os("XRAY_GO_BINARY").expect("checked by the test"));
        assert!(
            go.is_file(),
            "XRAY_GO_BINARY must be a file: {}",
            go.display()
        );
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
        let certificate = cert.pem();
        let key = signing_key.serialize_pem();
        let echo = spawn_echo();
        let mut fixture = Fixture::new(tag);
        let port = {
            let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            socket.local_addr().unwrap().port()
        };
        let config_path = fixture.root.join("go.json");
        fs::write(
            &config_path,
            serde_json::to_vec(&json!({
                "log": {"loglevel": "debug"},
                "inbounds": [{
                    "listen": "127.0.0.1",
                    "port": port,
                    "protocol": "vless",
                    "settings": {"decryption": "none", "clients": [{"id": "3f28f03e-2e0d-4dc9-a42e-1ea2f6d2d4ee"}]},
                    "streamSettings": {
                        "network": "xhttp",
                        "security": "tls",
                        "tlsSettings": {
                            "alpn": ["h3"],
                            "certificates": [{"certificate": pem_lines(&certificate), "key": pem_lines(&key)}]
                        },
                        "xhttpSettings": {"path": "/h3", "mode": mode, "scMaxEachPostBytes": 8192, "scMinPostsIntervalMs": 1}
                    }
                }],
                "outbounds": [{
                    "protocol": "freedom",
                    "settings": {"finalRules": [{
                        "action": "allow", "network": "tcp",
                        "ip": ["127.0.0.1/32"], "port": echo.port()
                    }]}
                }]
            }))
            .unwrap(),
        )
        .unwrap();
        let log = fs::File::create(fixture.root.join("go.log")).unwrap();
        let child = Command::new(&go)
            .args(["run", "-c"])
            .arg(&config_path)
            .stdin(Stdio::null())
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap();
        fixture.child = Some(child);
        let tls: TlsSettings = serde_json::from_value(json!({
            "serverName": "127.0.0.1",
            "disableSystemRoot": true,
            "alpn": ["h3"],
            "certificates": [{"certificate": pem_lines(&certificate), "usage": "verify"}],
        }))
        .unwrap();
        let inner = xhttp::http3::connector(
            format!("127.0.0.1:{port}"),
            "127.0.0.1".into(),
            &tls,
            &QuicParams::default(),
        )
        .unwrap();
        let count = Arc::new(AtomicUsize::new(0));
        let alpn = Arc::new(std::sync::Mutex::new(Vec::new()));
        let counted_inner = Arc::clone(&inner);
        let counted_count = Arc::clone(&count);
        let counted_alpn = Arc::clone(&alpn);
        let connector: xhttp::http3::Connector = Arc::new(move || {
            let inner = Arc::clone(&counted_inner);
            let count = Arc::clone(&counted_count);
            let alpn = Arc::clone(&counted_alpn);
            Box::pin(async move {
                let (connection, accepted) = inner().await?;
                let negotiated = connection
                    .handshake_data()
                    .and_then(|data| data.downcast::<quinn::crypto::rustls::HandshakeData>().ok())
                    .and_then(|data| data.protocol)
                    .map(|protocol| String::from_utf8_lossy(&protocol).into_owned())
                    .unwrap_or_default();
                alpn.lock().unwrap().push(negotiated);
                count.fetch_add(1, Ordering::SeqCst);
                Ok((connection, accepted))
            })
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match connector().await {
                Ok(connection) => {
                    drop(connection);
                    break;
                }
                Err(error) => {
                    assert!(
                        Instant::now() < deadline,
                        "Go XHTTP/3 listener never answered: {error}\n{}",
                        fixture.log()
                    );
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }
        // The readiness probe is one connection; sessions under test add one each.
        count.store(0, Ordering::SeqCst);
        alpn.lock().unwrap().clear();
        Self {
            fixture,
            port,
            tls,
            echo,
            count,
            alpn,
            connector,
        }
    }

    fn client(&self, mode: &str) -> xhttp::Config {
        xhttp::Config::from_json(&json!({
            "mode": mode,
            "path": "/h3",
            "scMaxEachPostBytes": 8192,
            "scMinPostsIntervalMs": 1,
        }))
        .unwrap()
        .with_authority(format!("127.0.0.1:{}", self.port), true)
        .unwrap()
        .with_transport_settings(Some(self.tls.clone()), QuicParams::default())
    }

    async fn exchange(&self, mode: &str, size: usize) -> std::io::Result<()> {
        let tunnel = xhttp::http3::connect(self.client(mode), Arc::clone(&self.connector)).await?;
        let (mut reader, mut writer) = tokio::io::split(tunnel);
        vless::write_request(&mut writer, &account(), &Destination::from(self.echo))
            .await
            .map_err(std::io::Error::other)?;
        let payload: Vec<u8> = (0..size).map(|n| (n % 251) as u8).collect();
        let expected: Vec<u8> = payload.iter().map(|byte| byte ^ 0xa5).collect();
        let sending = tokio::spawn(async move {
            writer.write_all(&payload).await?;
            writer.flush().await?;
            Ok::<_, std::io::Error>(writer)
        });
        vless::read_response(&mut reader)
            .await
            .map_err(std::io::Error::other)?;
        let mut output = vec![0; expected.len()];
        reader.read_exact(&mut output).await?;
        let _writer = sending.await.unwrap()?;
        if output != expected {
            return Err(std::io::Error::other(
                "HTTP/3 relay did not deliver the transformed payload",
            ));
        }
        Ok(())
    }
}

#[tokio::test]
async fn go_reference_xhttp_over_http3_packet_up_relays_on_one_quic_connection() {
    if env::var_os("XRAY_GO_BINARY").is_none() {
        eprintln!("SKIPPED XHTTP/3 interoperability: XRAY_GO_BINARY is absent");
        return;
    }
    tokio::time::timeout(Duration::from_secs(40), async {
        let server = GoServer::start("packet", "packet-up").await;
        if let Err(error) = server.exchange("packet-up", 120_000).await {
            panic!(
                "packet-up h3 relay failed: {error}\n{}",
                server.fixture.log()
            );
        }
        assert_eq!(
            server.count.load(Ordering::SeqCst),
            1,
            "one session must use exactly one QUIC connection (downlink GET + all POSTs)"
        );
        let alpn = server.alpn.lock().unwrap().clone();
        assert!(
            alpn.iter().all(|protocol| protocol == "h3"),
            "every connection must negotiate ALPN h3, saw {alpn:?}"
        );
        assert!(
            server.fixture.log().contains("listening QUIC for XHTTP/3"),
            "the Go reference must actually serve XHTTP/3"
        );
        // A second session opens exactly one more QUIC connection.
        let before = server.count.load(Ordering::SeqCst);
        if let Err(error) = server.exchange("packet-up", 20_000).await {
            panic!(
                "second h3 session failed: {error}\n{}",
                server.fixture.log()
            );
        }
        assert_eq!(
            server.count.load(Ordering::SeqCst),
            before + 1,
            "each session must open exactly one new QUIC connection"
        );
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn go_reference_xhttp_over_http3_stream_one_relays_full_duplex() {
    if env::var_os("XRAY_GO_BINARY").is_none() {
        eprintln!("SKIPPED XHTTP/3 interoperability: XRAY_GO_BINARY is absent");
        return;
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        let server = GoServer::start("stream-one", "stream-one").await;
        if let Err(error) = server.exchange("stream-one", 60_000).await {
            panic!(
                "stream-one h3 relay failed: {error}\n{}",
                server.fixture.log()
            );
        }
        assert_eq!(server.count.load(Ordering::SeqCst), 1);
        assert!(server.alpn.lock().unwrap().iter().all(|alpn| alpn == "h3"));
    })
    .await
    .unwrap();
}
