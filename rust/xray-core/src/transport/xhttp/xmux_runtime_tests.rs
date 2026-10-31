//! Real two-endpoint proofs for the `xmux` policy and `downloadSettings`.
//!
//! A loopback tap sits between the client and a native [`Server`]. It records
//! every HTTP request (method, path and Host), the number of TCP connections it
//! accepted, and the peak number of concurrently open requests. The policy's
//! own ledger (clients = connection identities, `running` = streams per
//! connection) is read from the same global manager the client uses, so both
//! sides of the cap are counted rather than merely accepted in configuration.

use super::*;
use serde_json::json;
use std::{
    net::SocketAddr,
    sync::atomic::{AtomicI32, AtomicUsize, Ordering},
};

#[derive(Default)]
struct TapLedger {
    requests: StdMutex<Vec<(String, String, String)>>,
    connections: AtomicUsize,
    open: AtomicI32,
    peak: AtomicI32,
}

impl TapLedger {
    fn paths(&self) -> Vec<String> {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .map(|(_, path, host)| format!("{path} host={host}"))
            .collect()
    }

    fn count(&self, method: &str, path_prefix: &str, host: &str) -> usize {
        self.requests
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .iter()
            .filter(|(request_method, path, request_host)| {
                request_method == method && path.starts_with(path_prefix) && request_host == host
            })
            .count()
    }
}

fn spawn_server(config: Config) -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let listener = tokio::net::TcpListener::from_std(listener).unwrap();
    let server = Server::new(config);
    tokio::spawn(async move {
        loop {
            let Ok((socket, _)) = listener.accept().await else {
                return;
            };
            let server = server.clone();
            tokio::spawn(async move {
                if let Ok(Some(mut tunnel)) = server.accept(Box::new(socket)).await {
                    let mut buffer = [0; 8192];
                    while let Ok(count) = tunnel.read(&mut buffer).await {
                        if count == 0 {
                            break;
                        }
                        if tunnel.write_all(&buffer[..count]).await.is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });
    address
}

/// Loopback HTTP/1.1 tap: forwards every connection to the backend and records
/// the request line, the Host header and the concurrency it observed.
struct Tap;

impl Tap {
    async fn start(backend: SocketAddr) -> (SocketAddr, Arc<TapLedger>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let ledger = Arc::new(TapLedger::default());
        let recording = Arc::clone(&ledger);
        tokio::spawn(async move {
            loop {
                let Ok((client, _)) = listener.accept().await else {
                    return;
                };
                recording.connections.fetch_add(1, Ordering::SeqCst);
                let ledger = Arc::clone(&recording);
                tokio::spawn(async move {
                    let _ = forward(client, ledger, backend).await;
                });
            }
        });
        (address, ledger)
    }
}

async fn forward(
    mut client: tokio::net::TcpStream,
    ledger: Arc<TapLedger>,
    backend: SocketAddr,
) -> io::Result<()> {
    let mut head = Vec::new();
    let mut byte = [0; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if client.read(&mut byte).await? == 0 {
            return Ok(());
        }
        head.push(byte[0]);
        if head.len() > 16 * 1024 {
            return Err(invalid("tap request head exceeded 16 KiB"));
        }
    }
    let text = String::from_utf8_lossy(&head);
    let mut fields = text.split_whitespace();
    let method = fields.next().unwrap_or_default().to_owned();
    let target = fields.next().unwrap_or_default();
    let path = target.split('?').next().unwrap_or_default().to_owned();
    let host = text
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("host")
                .then(|| value.trim().to_owned())
        })
        .unwrap_or_default();
    let open = ledger.open.fetch_add(1, Ordering::SeqCst) + 1;
    ledger.peak.fetch_max(open, Ordering::SeqCst);
    ledger
        .requests
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push((method, path, host));
    let mut server = tokio::net::TcpStream::connect(backend).await?;
    server.write_all(&head).await?;
    let copied = tokio::io::copy_bidirectional(&mut client, &mut server).await;
    ledger.open.fetch_sub(1, Ordering::SeqCst);
    copied.map(|_| ())
}

/// A packet-up server configuration: no Host (accept any), all other XHTTP
/// settings at their Go defaults so the client and server agree.
fn server_config(path: &str) -> Config {
    Config::from_json(&json!({
        "mode": "packet-up",
        "path": path,
        "scMaxEachPostBytes": 8192,
        "scMinPostsIntervalMs": 1,
    }))
    .unwrap()
}

/// The client variant of [`server_config`] with the outbound authority set.
fn client_config(path: &str, extra: serde_json::Value) -> Config {
    let mut settings = json!({
        "mode": "packet-up",
        "path": path,
        "scMaxEachPostBytes": 8192,
        "scMinPostsIntervalMs": 1,
    });
    for (key, value) in extra.as_object().unwrap() {
        settings[key] = value.clone();
    }
    Config::from_json(&settings)
        .unwrap()
        .with_authority("tap.example.test", false)
        .unwrap()
}

fn tap_connector(address: SocketAddr) -> Connector {
    Arc::new(move || {
        Box::pin(async move {
            Ok(Box::new(tokio::net::TcpStream::connect(address).await?) as BoxStream)
        })
    })
}

#[tokio::test]
async fn download_settings_open_their_own_downlink_client() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let backend = spawn_server(server_config("/up"));
        let (address, ledger) = Tap::start(backend).await;
        // Go's downloadSettings usually names another logical endpoint; here it
        // is the same backend reached with the download client's own Host and
        // request settings, which is what the tap can distinguish.
        let config = client_config(
            "/up",
            json!({"downloadSettings": {
                "network": "xhttp",
                "xhttpSettings": {"mode":"packet-up", "path":"/up", "host":"down.example.test"},
            }}),
        );
        let tunnel = connect(config, tap_connector(address)).await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(tunnel);
        let payload: Vec<u8> = (0..20_000).map(|n| (n % 251) as u8).collect();
        let expected = payload.clone();
        let sending = tokio::spawn(async move {
            writer.write_all(&payload).await.unwrap();
        });
        let mut output = vec![0; expected.len()];
        reader.read_exact(&mut output).await.unwrap();
        sending.await.unwrap();
        assert_eq!(output, expected);
        assert!(
            ledger.count("GET", "/up/", "down.example.test") >= 1,
            "the downlink GET must use the downloadSettings client: {:?}",
            ledger.paths()
        );
        assert!(
            ledger.count("GET", "/up/", "tap.example.test") == 0,
            "the outbound client must not open the downlink: {:?}",
            ledger.paths()
        );
        assert!(
            ledger.count("POST", "/up/", "tap.example.test") >= 1,
            "uploads must keep the outbound client: {:?}",
            ledger.paths()
        );
        assert!(
            ledger.peak.load(Ordering::SeqCst) >= 2,
            "the separate downlink and an upload must be open at the same time"
        );
        assert!(ledger.connections.load(Ordering::SeqCst) >= 2);
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn max_concurrency_caps_streams_per_client_and_is_observable_on_the_tap() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let backend = spawn_server(server_config("/mux"));
        let (address, ledger) = Tap::start(backend).await;
        let config = client_config("/mux", json!({"xmux": {"maxConcurrency": "2-2"}}));
        let manager = xmux_manager("down", &config);

        let (release, released) = tokio::sync::watch::channel(false);
        let mut sessions = Vec::new();
        for _ in 0..4 {
            let config = config.clone();
            let connector = tap_connector(address);
            let mut released = released.clone();
            sessions.push(tokio::spawn(async move {
                let tunnel = connect(config, connector).await.unwrap();
                let (mut reader, mut writer) = tokio::io::split(tunnel);
                let payload: Vec<u8> = (0..4096).map(|n| (n % 251) as u8).collect();
                let expected = payload.clone();
                let sending = tokio::spawn(async move {
                    writer.write_all(&payload).await.unwrap();
                    writer
                });
                let mut output = vec![0; expected.len()];
                reader.read_exact(&mut output).await.unwrap();
                assert_eq!(output, expected);
                let writer = sending.await.unwrap();
                while !*released.borrow() {
                    released.changed().await.unwrap();
                }
                drop(reader);
                drop(writer);
            }));
        }

        // Wait until all four connections hold a running slot.
        let until = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let running = manager
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .running();
            if running.iter().sum::<i32>() == 4 {
                break;
            }
            assert!(
                std::time::Instant::now() < until,
                "connections never acquired running slots: {running:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        {
            let manager = manager
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            assert_eq!(
                manager.client_count(),
                2,
                "four connections with maxConcurrency 2 use two clients"
            );
            assert_eq!(manager.running(), vec![2, 2]);
            assert_eq!(manager.connections_created(), 2);
        }
        assert!(
            ledger.peak.load(Ordering::SeqCst) >= 2,
            "the tap must see real concurrent streams"
        );
        assert!(ledger.connections.load(Ordering::SeqCst) >= 4);

        release.send(true).unwrap();
        for session in sessions {
            session.await.unwrap();
        }
        let until = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let running: i32 = manager
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .running()
                .iter()
                .sum();
            if running == 0 {
                break;
            }
            assert!(
                std::time::Instant::now() < until,
                "dropping the tunnels must release the running slots, left {running}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
}

#[tokio::test]
async fn request_budget_rotates_clients_on_the_wire() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let backend = spawn_server(server_config("/rotate"));
        let (address, ledger) = Tap::start(backend).await;
        let config = client_config(
            "/rotate",
            json!({"xmux": {"hMaxRequestTimes": "1-1", "maxConnections": "8-8"}}),
        );
        let manager = xmux_manager("down", &config);
        let tunnel = connect(config, tap_connector(address)).await.unwrap();
        let (mut reader, mut writer) = tokio::io::split(tunnel);
        let payload: Vec<u8> = (0..40_000).map(|n| (n % 251) as u8).collect();
        let expected = payload.clone();
        let sending = tokio::spawn(async move {
            writer.write_all(&payload).await.unwrap();
        });
        let mut output = vec![0; expected.len()];
        reader.read_exact(&mut output).await.unwrap();
        sending.await.unwrap();
        assert_eq!(output, expected);
        let posts = ledger.count("POST", "/rotate/", "tap.example.test");
        assert!(posts >= 4, "expected several uploads, saw {posts}");
        let created = manager
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .connections_created();
        assert!(
            created >= posts,
            "a one-request budget must rotate a fresh client per upload: created={created} posts={posts}"
        );
    })
    .await
    .unwrap();
}
