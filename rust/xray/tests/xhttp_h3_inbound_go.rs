//! Actual inbound XHTTP/3 interoperability: the pinned Go reference dials the
//! native inbound over QUIC (ALPN `h3`) through its real XHTTP/3 outbound, and
//! payloads relay to a loopback echo through the native server's existing
//! request handler.
//!
//! Set XRAY_GO_BINARY to the reference executable; an absent variable prints
//! SKIPPED and is not interoperability evidence.

use std::{
    env, fs,
    io::{Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

use serde_json::json;

const USER_ID: &str = "3f28f03e-2e0d-4dc9-a42e-1ea2f6d2d4ee";

struct Fixture {
    root: PathBuf,
    children: Vec<Child>,
}

impl Fixture {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = env::temp_dir().join(format!(
            "xhttp-h3-inbound-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        Self {
            root,
            children: Vec::new(),
        }
    }

    fn log(&self, name: &str) -> String {
        fs::read_to_string(self.root.join(name)).unwrap_or_default()
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        for child in &mut self.children {
            let _ = child.kill();
            let _ = child.wait();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn pem_lines(pem: &str) -> Vec<String> {
    pem.lines().map(str::to_owned).collect()
}

fn echo() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            std::thread::spawn(move || {
                let mut buffer = [0; 8192];
                loop {
                    match stream.read(&mut buffer) {
                        Ok(0) | Err(_) => return,
                        Ok(count) => {
                            for byte in &mut buffer[..count] {
                                *byte ^= 0xa5;
                            }
                            if stream.write_all(&buffer[..count]).is_err() {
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

fn spawn(fixture: &mut Fixture, label: &str, binary: &std::path::Path, config: &serde_json::Value) {
    let path = fixture.root.join(format!("{label}.json"));
    fs::write(&path, serde_json::to_vec_pretty(config).unwrap()).unwrap();
    let log = fs::File::create(fixture.root.join(format!("{label}.log"))).unwrap();
    let child = Command::new(binary)
        .args(["run", "-c"])
        .arg(&path)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone().unwrap()))
        .stderr(Stdio::from(log))
        .spawn()
        .unwrap();
    fixture.children.push(child);
}

fn reserve_udp() -> u16 {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    socket.local_addr().unwrap().port()
}

fn reserve_tcp() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.local_addr().unwrap().port()
}

fn socks_exchange(
    socks: SocketAddr,
    target: SocketAddr,
    payload: &[u8],
) -> std::io::Result<Vec<u8>> {
    let mut stream = TcpStream::connect_timeout(&socks, Duration::from_millis(500))?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.write_all(&[5, 1, 0])?;
    let mut greeting = [0; 2];
    stream.read_exact(&mut greeting)?;
    if greeting != [5, 0] {
        return Err(std::io::Error::other("SOCKS greeting rejected"));
    }
    let mut request = vec![5, 1, 0, 1];
    request.extend_from_slice(&match target.ip() {
        std::net::IpAddr::V4(ip) => ip.octets(),
        std::net::IpAddr::V6(_) => return Err(std::io::Error::other("echo must be IPv4")),
    });
    request.extend_from_slice(&target.port().to_be_bytes());
    stream.write_all(&request)?;
    let mut reply = [0; 10];
    stream.read_exact(&mut reply)?;
    if reply[..4] != [5, 0, 0, 1] {
        return Err(std::io::Error::other("SOCKS CONNECT rejected"));
    }
    stream.write_all(payload)?;
    let mut output = vec![0; payload.len()];
    stream.read_exact(&mut output)?;
    Ok(output)
}

fn run(mode: &str) {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED inbound XHTTP/3 interoperability: XRAY_GO_BINARY is absent");
        return;
    };
    let go = PathBuf::from(go);
    assert!(
        go.is_file(),
        "XRAY_GO_BINARY must be a file: {}",
        go.display()
    );
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let certificate = cert.pem();
    let key = signing_key.serialize_pem();
    let echo = echo();
    let server_port = reserve_udp();
    let socks_port = reserve_tcp();
    let mut fixture = Fixture::new(mode);
    let stream_settings = json!({
        "network": "xhttp",
        "security": "tls",
        "tlsSettings": {
            "alpn": ["h3"],
            "certificates": [{"certificate": pem_lines(&certificate), "key": pem_lines(&key)}]
        },
        "xhttpSettings": {
            "path": "/h3",
            "mode": mode,
            "scMaxEachPostBytes": 8192,
            "scMinPostsIntervalMs": 1,
        }
    });
    let server = json!({
        "log": {"loglevel": "debug"},
        "inbounds": [{
            "listen": "127.0.0.1",
            "port": server_port,
            "protocol": "vless",
            "settings": {"decryption": "none", "clients": [{"id": USER_ID}]},
            "streamSettings": stream_settings
        }],
        "outbounds": [{
            "protocol": "freedom",
            "settings": {"finalRules": [{
                "action": "allow", "network": "tcp",
                "ip": ["127.0.0.1/32"], "port": echo.port()
            }]}
        }]
    });
    spawn(
        &mut fixture,
        "server",
        Path::new(env!("CARGO_BIN_EXE_xray")),
        &server,
    );
    let mut client_stream = json!({
        "network": "xhttp",
        "security": "tls",
        "tlsSettings": {
            "serverName": "127.0.0.1",
            "disableSystemRoot": true,
            "alpn": ["h3"],
            "certificates": [{"certificate": pem_lines(&certificate), "usage": "verify"}]
        },
        "xhttpSettings": {
            "path": "/h3",
            "mode": mode,
            "scMaxEachPostBytes": 8192,
            "scMinPostsIntervalMs": 1,
        }
    });
    // The Go client needs a destination; the XHTTP `host` fallback uses it.
    client_stream["xhttpSettings"]["host"] = json!(format!("127.0.0.1:{server_port}"));
    let client = json!({
        "log": {"loglevel": "debug"},
        "inbounds": [{"listen": "127.0.0.1", "port": socks_port, "protocol": "socks",
            "settings": {"auth": "noauth", "udp": false}}],
        "outbounds": [{
            "protocol": "vless",
            "settings": {"vnext": [{"address": "127.0.0.1", "port": server_port,
                "users": [{"id": USER_ID, "encryption": "none"}]}]},
            "streamSettings": client_stream
        }]
    });
    spawn(&mut fixture, "go-client", go.as_path(), &client);
    let socks = SocketAddr::from((Ipv4Addr::LOCALHOST, socks_port));
    let payload: Vec<u8> = (0..30_000).map(|n| (n % 251) as u8).collect();
    let expected: Vec<u8> = payload.iter().map(|byte| byte ^ 0xa5).collect();
    let deadline = Instant::now() + Duration::from_secs(15);
    let output = loop {
        match socks_exchange(socks, echo, &payload) {
            Ok(output) => break output,
            Err(error) => {
                assert!(
                    Instant::now() < deadline,
                    "inbound h3 {mode} relay failed: {error}\nserver:\n{}\ngo client:\n{}",
                    fixture.log("server.log"),
                    fixture.log("go-client.log")
                );
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    };
    assert_eq!(output, expected, "inbound h3 {mode} payload mismatch");
    let server_log = fixture.log("server.log");
    assert!(
        server_log.contains("listening QUIC for XHTTP/3"),
        "native server must bind an h3 listener: {server_log}"
    );
    let connections = server_log
        .lines()
        .filter(|line| line.contains("XHTTP/3 inbound connection"))
        .count();
    assert_eq!(
        connections, 1,
        "one Go XHTTP/3 session must open exactly one QUIC connection:\n{server_log}"
    );
    assert!(
        server_log
            .lines()
            .filter(|line| line.contains("XHTTP/3 inbound connection"))
            .all(|line| line.contains("alpn=h3")),
        "every inbound connection must negotiate ALPN h3:\n{server_log}"
    );
    eprintln!("INTEROP PASSED inbound XHTTP/3 {mode}: Go client -> native h3 inbound");
}

#[test]
fn go_reference_client_relays_through_native_h3_packet_up_inbound() {
    run("packet-up");
}

#[test]
fn go_reference_client_relays_through_native_h3_stream_one_inbound() {
    run("stream-one");
}
