use super::*;

fn run_fake_dns(override_protocol: &str, metadata_only: bool, enabled: bool, expected: bool) {
    run_fake_dns_with_wire(override_protocol, metadata_only, enabled, expected, false);
}

fn run_fake_dns_with_wire(
    override_protocol: &str,
    metadata_only: bool,
    enabled: bool,
    expected: bool,
    raw_protobuf: bool,
) {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED FakeDNS interoperability: XRAY_GO_BINARY is absent");
        return;
    };
    let go = PathBuf::from(go);
    assert!(go.is_file());
    let rust = Path::new(env!("CARGO_BIN_EXE_xray"));
    for (label, binary) in [("rust", rust), ("go", go.as_path())] {
        let deadline = Instant::now() + CASE_TIMEOUT;
        let mut fixture = Fixture::new().unwrap();
        let outcome = (|| -> io::Result<()> {
            let echo = Echo::start(deadline)?;
            let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
            let address = port.local_addr()?;
            let config = json!({
                "log":{"loglevel":"debug"},
                "fakeDns":{"ipPool":"198.18.0.0/15","poolSize":32},
                "inbounds":[{"listen":"127.0.0.1","port":address.port(),"protocol":"socks", "tag":"sniff-in",
                    "settings":{"auth":"noauth"},
                    "sniffing":{"enabled":enabled,"destOverride":[override_protocol],"metadataOnly":metadata_only,"routeOnly":true}}],
                "outbounds":[{"tag":"drop","protocol":"blackhole"},{"tag":"direct","protocol":"freedom"}],
                // The fake-pool rule makes "the target was preserved" observable
                // without depending on the host: a preserved fake address is
                // dropped, while an overridden (sniffed) destination is not.
                "routing":{"rules":[
                    {"type":"field","ip":["198.18.0.0/15"],"outboundTag":"drop"},
                    {"type":"field","protocol":["http"],"outboundTag":"direct"}
                ]}
            });
            drop(port);
            if raw_protobuf {
                use prost::Message;
                use xray_proto::xray::{
                    app::proxyman::ReceiverConfig, common::serial::TypedMessage,
                };
                let native =
                    xray_core::Config::from_json(&config.to_string()).map_err(io::Error::other)?;
                let mut wire = xray_core::config::protobuf_encode::to_core_config(&native)
                    .map_err(io::Error::other)?;
                let receiver = wire.inbound[0].receiver_settings.as_ref().unwrap();
                let mut receiver: ReceiverConfig = receiver.unpack().map_err(io::Error::other)?;
                receiver
                    .sniffing_settings
                    .as_mut()
                    .unwrap()
                    .destination_override = vec![override_protocol.to_owned()];
                wire.inbound[0].receiver_settings = Some(TypedMessage::pack(&receiver));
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
                fixture.children.push((label.to_owned(), child));
            } else {
                fixture.spawn(label, binary, &config)?;
            }
            fixture.wait_ready(address, deadline)?;
            let mut stream = TcpStream::connect_timeout(&address, remaining(deadline)?)?;
            write_all(&mut stream, &[5, 1, 0], deadline)?;
            let mut method = [0; 2];
            read_exact(&mut stream, &mut method, deadline)?;
            if method != [5, 0] {
                return Err(io::Error::other("SOCKS negotiation rejected"));
            }
            let mut request = vec![5, 1, 0, 1, 198, 18, 0, 10];
            request.extend_from_slice(&echo.address.port().to_be_bytes());
            // Pipeline the first payload: sniffing may delay the CONNECT reply.
            let payload = b"GET /fake-miss HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
            request.extend_from_slice(payload);
            write_all(&mut stream, &request, deadline)?;
            let mut reply = [0; 4];
            read_exact(&mut stream, &mut reply, deadline)?;
            if reply[..3] != [5, 0, 0] {
                return Err(io::Error::other(format!("SOCKS reply {reply:?}")));
            }
            let size = match reply[3] {
                1 => 4,
                4 => 16,
                3 => {
                    let mut size = [0];
                    read_exact(&mut stream, &mut size, deadline)?;
                    usize::from(size[0])
                }
                other => return Err(io::Error::other(format!("unknown SOCKS address {other}"))),
            };
            read_exact(&mut stream, &mut vec![0; size + 2], deadline)?;
            stream.set_read_timeout(Some(Duration::from_millis(600)))?;
            let mut received = vec![0; payload.len()];
            let result = stream.read_exact(&mut received);
            if expected {
                result?;
                if !payload
                    .iter()
                    .zip(&received)
                    .all(|(sent, got)| sent ^ 0xa5 == *got)
                {
                    return Err(io::Error::other("sniff replay corruption"));
                }
            } else if result.is_ok() {
                return Err(io::Error::other(
                    "disabled/metadata-only sniff unexpectedly recovered fake target",
                ));
            }
            fixture.check_alive()?;
            Ok(())
        })();
        if let Err(error) = outcome {
            panic!(
                "FakeDNS {label} {override_protocol} metadataOnly={metadata_only} enabled={enabled}: {error}{}",
                fixture.diagnostics()
            );
        }
    }
    eprintln!(
        "INTEROP PASSED FakeDNS {override_protocol} metadataOnly={metadata_only} enabled={enabled} rawProtobuf={raw_protobuf}: Rust and pinned Go agree on recovery={expected}"
    );
}

#[test]
fn fakedns_missed_lease_forces_route_only_target_replacement() {
    run_fake_dns("fakedns", false, true, true);
}
#[test]
fn fakedns_metadata_only_miss_preserves_target() {
    run_fake_dns("fakedns", true, true, false);
}
#[test]
fn fakedns_composite_alias_recovers_missed_lease_like_go() {
    run_fake_dns("fakedns+others", false, true, true);
}
#[test]
fn fakedns_raw_protobuf_composite_preserves_missed_lease_target_like_go() {
    run_fake_dns_with_wire("fakedns+others", false, true, false, true);
}
#[test]
fn fakedns_disabled_preserves_target() {
    run_fake_dns("fakedns", false, false, false);
}
