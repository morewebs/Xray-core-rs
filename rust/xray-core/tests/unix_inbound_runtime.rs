//! Filesystem Unix listeners through native configuration and owned runtime I/O.
use std::{path::PathBuf, time::Duration};

use serde_json::json;
use tokio::time::timeout;
use xray_core::{Config, Server};

const ENVELOPE: Duration = Duration::from_secs(10);

struct OwnedDirectory(PathBuf);
impl OwnedDirectory {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!("xu-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        Self(directory)
    }
    fn socket(&self) -> PathBuf {
        self.0.join("a.sock")
    }
}
impl Drop for OwnedDirectory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(listen: &str, protocol: &str, settings: serde_json::Value) -> Config {
    Config::from_json(&json!({
        "inbounds":[{"listen":listen,"port":0,"tag":"unix-in","protocol":protocol,"settings":settings}],
        "outbounds":[{"tag":"direct","protocol":"freedom","settings":{}}]
    }).to_string()).unwrap()
}

#[tokio::test]
#[cfg(any(unix, windows))]
async fn filesystem_unix_runtime_forwards_bytes_and_cleans_its_endpoint() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    timeout(ENVELOPE, async {
        let directory = OwnedDirectory::new();
        let path = directory.socket();
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        let echo_task = tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut bytes = [0; 256];
            loop {
                let count = stream.read(&mut bytes).await.unwrap();
                if count == 0 {
                    break;
                }
                for byte in &mut bytes[..count] {
                    *byte ^= 0xa5;
                }
                stream.write_all(&bytes[..count]).await.unwrap();
            }
            stream.shutdown().await.unwrap();
        });
        let config = config(
            path.to_str().unwrap(),
            "dokodemo-door",
            json!({"address":"127.0.0.1","port":echo_port,"network":"tcp"}),
        );
        config.validate().unwrap();
        let server = Server::start(config).await.unwrap();
        assert!(path.exists(), "successful bind owns a socket endpoint");
        let mut client = xray_core::transport::unix_listener::unix_dial(path.to_str().unwrap())
            .await
            .unwrap();
        for payload in [
            b"native Unix first exchange".as_slice(),
            b"native Unix second exchange".as_slice(),
        ] {
            client.write_all(payload).await.unwrap();
            let mut response = vec![0; payload.len()];
            client.read_exact(&mut response).await.unwrap();
            assert!(
                payload
                    .iter()
                    .zip(response)
                    .all(|(sent, received)| sent ^ 0xa5 == received)
            );
        }
        client.shutdown().await.unwrap();
        assert_eq!(
            client.read_u8().await.unwrap_err().kind(),
            std::io::ErrorKind::UnexpectedEof
        );
        echo_task.await.unwrap();
        drop(client);
        server.shutdown().await.unwrap();
        assert!(
            !path.exists(),
            "listener shutdown removes its owned endpoint"
        );
    })
    .await
    .expect("native Unix runtime I/O timed out");
}

#[test]
fn unix_validation_accepts_source_advertised_stream_proxies_and_names_other_families() {
    let directory = OwnedDirectory::new();
    let path = directory.socket();
    let path = path.to_str().unwrap();
    for (protocol, settings) in [
        ("http", json!({})),
        (
            "vless",
            json!({"decryption":"none","clients":[{"id":"3f28f03e-2e0d-4dc9-a42e-1ea2f6d2d4ee"}]}),
        ),
        (
            "vmess",
            json!({"clients":[{"id":"3f28f03e-2e0d-4dc9-a42e-1ea2f6d2d4ee"}]}),
        ),
        ("trojan", json!({"clients":[{"password":"fixture-only"}]})),
    ] {
        config(path, protocol, settings)
            .validate()
            .unwrap_or_else(|error| panic!("source-advertised Unix {protocol}: {error:#}"));
    }
    for (protocol, settings) in [
        ("socks", json!({"auth":"noauth"})),
        ("mixed", json!({"auth":"noauth"})),
        (
            "shadowsocks",
            json!({"method":"aes-128-gcm","password":"fixture-only"}),
        ),
    ] {
        let error = config(path, protocol, settings).validate().unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains(protocol)
                && message.contains("does not advertise a Unix socket worker"),
            "source-unadvertised family must be named: {message}"
        );
    }
}

#[tokio::test]
#[cfg(not(any(unix, windows)))]
async fn unix_runtime_names_the_unavailable_platform() {
    let directory = OwnedDirectory::new();
    let path = directory.socket();
    let error = Server::start(config(
        path.to_str().unwrap(),
        "dokodemo-door",
        json!({"address":"127.0.0.1","port":9,"network":"tcp"}),
    ))
    .await
    .err()
    .unwrap();
    assert!(format!("{error:#}").contains("Unix build"));
}
