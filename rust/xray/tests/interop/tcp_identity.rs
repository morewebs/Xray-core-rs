//! Direct protobuf HTTP configurations can deliberately select an identity codec.
use super::*;
use prost::Message;
use xray_proto::xray::{self as p, common::serial::TypedMessage};

fn identity_stream() -> p::transport::internet::StreamConfig {
    p::transport::internet::StreamConfig {
        protocol_name: "tcp".into(),
        transport_settings: vec![p::transport::internet::TransportConfig {
            protocol_name: "tcp".into(),
            settings: Some(TypedMessage::pack(&p::transport::internet::tcp::Config {
                header_settings: Some(TypedMessage::pack(
                    &p::transport::internet::headers::http::Config {
                        request: None,
                        response: None,
                    },
                )),
                ..Default::default()
            })),
        }],
        ..Default::default()
    }
}

fn spawn(
    fixture: &mut Fixture,
    label: &str,
    binary: &Path,
    config: &Value,
    server: bool,
) -> io::Result<()> {
    let native: xray_core::Config =
        serde_json::from_value(config.clone()).map_err(io::Error::other)?;
    let mut wire =
        xray_core::config::protobuf_encode::to_core_config(&native).map_err(io::Error::other)?;
    if server {
        let mut receiver: p::app::proxyman::ReceiverConfig = wire.inbound[0]
            .receiver_settings
            .as_ref()
            .unwrap()
            .unpack()
            .map_err(io::Error::other)?;
        receiver.stream_settings = Some(identity_stream());
        wire.inbound[0].receiver_settings = Some(TypedMessage::pack(&receiver));
    } else {
        let mut sender: p::app::proxyman::SenderConfig = wire.outbound[0]
            .sender_settings
            .as_ref()
            .unwrap()
            .unpack()
            .map_err(io::Error::other)?;
        sender.stream_settings = Some(identity_stream());
        wire.outbound[0].sender_settings = Some(TypedMessage::pack(&sender));
    }
    let path = fixture.root.join(format!("{label}.pb"));
    fs::write(&path, wire.encode_to_vec())?;
    let log = fs::File::create(fixture.root.join(format!("{label}.log")))?;
    let child = Command::new(binary)
        .args(["run", "-format", "protobuf", "-c"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::from(log.try_clone()?))
        .stderr(Stdio::from(log))
        .spawn()?;
    fixture.children.push((label.into(), child));
    Ok(())
}

fn compare(direction: Direction) {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED TCP protobuf HTTP identity: XRAY_GO_BINARY absent");
        return;
    };
    let go = PathBuf::from(go);
    assert!(go.is_file());
    let rust = Path::new(env!("CARGO_BIN_EXE_xray"));
    let (client_binary, server_binary) = match direction {
        Direction::RustToGo => (rust, go.as_path()),
        Direction::GoToRust => (go.as_path(), rust),
    };
    let mut fixture = Fixture::new().unwrap();
    let deadline = Instant::now() + CASE_TIMEOUT;
    let outcome = (|| -> io::Result<()> {
        let echo = Echo::start(deadline)?;
        let server_port = ports::acquire("TCP identity server reservation", || {
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        })?;
        let client_port = ports::acquire("TCP identity client reservation", || {
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        })?;
        let server_address = server_port.local_addr()?;
        let client_address = client_port.local_addr()?;
        let (mut server, client) = configs(Case::Socks(false), server_address, client_address);
        server["outbounds"][0]["settings"]["finalRules"] = json!([{
            "action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo.address.port()
        }]);
        drop(server_port);
        spawn(&mut fixture, "server", server_binary, &server, true)?;
        fixture.wait_ready(server_address, deadline)?;
        drop(client_port);
        spawn(&mut fixture, "client", client_binary, &client, false)?;
        fixture.wait_ready(client_address, deadline)?;
        let mut stream = socks_connect(client_address, echo.address, deadline)?;
        for payload in [
            b"raw-http-identity-first".as_slice(),
            b"raw-http-identity-second".as_slice(),
        ] {
            write_all(&mut stream, payload, deadline)?;
            let mut response = vec![0; payload.len()];
            read_exact(&mut stream, &mut response, deadline)?;
            if !payload
                .iter()
                .zip(response)
                .all(|(sent, received)| sent ^ 0xa5 == received)
            {
                return Err(io::Error::other("raw HTTP identity changed the payload"));
            }
        }
        fixture.check_alive()?;
        Ok(())
    })();
    if let Err(error) = outcome {
        panic!(
            "TCP protobuf HTTP identity {direction:?}: {error}{}",
            fixture.diagnostics()
        );
    }
    eprintln!("INTEROP PASSED TCP protobuf HTTP identity {direction:?}: two transformed exchanges");
}

#[test]
fn rust_to_go_raw_http_both_absent_is_identity() {
    compare(Direction::RustToGo);
}
#[test]
fn go_to_rust_raw_http_both_absent_is_identity() {
    compare(Direction::GoToRust);
}
