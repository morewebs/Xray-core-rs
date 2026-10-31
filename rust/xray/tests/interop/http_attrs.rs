use super::*;

#[test]
fn http_sniff_attributes_select_outbound_in_rust_and_go() {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED HTTP attrs interoperability: XRAY_GO_BINARY absent");
        return;
    };
    let go = PathBuf::from(go);
    assert!(go.is_file());
    for (label, binary) in [
        ("rust", Path::new(env!("CARGO_BIN_EXE_xray"))),
        ("go", go.as_path()),
    ] {
        let deadline = Instant::now() + CASE_TIMEOUT;
        let mut fixture = Fixture::new().unwrap();
        let outcome = (|| -> io::Result<()> {
            let echo = Echo::start(deadline)?;
            let reservation = ports::acquire("HTTP attrs reservation", || {
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            })?;
            let address = reservation.local_addr()?;
            let config = json!({"inbounds":[{"listen":"127.0.0.1","port":address.port(),"protocol":"socks","settings":{"auth":"noauth"},"sniffing":{"enabled":true,"destOverride":[]}}],"outbounds":[{"tag":"drop","protocol":"blackhole"},{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[{"type":"field","protocol":["http"],"attrs":{"X-TEST":"^Last$",":method":"^GET$",":path":"^/route\\?q=1$","user-agent":"CaseSensitive"},"outboundTag":"direct"}]}});
            drop(reservation);
            fixture.spawn(label, binary, &config)?;
            fixture.wait_ready(address, deadline)?;
            let mut stream = TcpStream::connect_timeout(&address, remaining(deadline)?)?;
            write_all(&mut stream, &[5, 1, 0], deadline)?;
            let mut method = [0; 2];
            read_exact(&mut stream, &mut method, deadline)?;
            if method != [5, 0] {
                return Err(io::Error::other("SOCKS negotiation rejected"));
            }
            let payload=b"GET /route?q=1 HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Test: First\r\nX-Test: Last\r\nUser-Agent: CaseSensitive/1\r\n\r\n";
            let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
            request.extend_from_slice(&echo.address.port().to_be_bytes());
            request.extend_from_slice(payload);
            write_all(&mut stream, &request, deadline)?;
            let mut reply = [0; 4];
            read_exact(&mut stream, &mut reply, deadline)?;
            if reply[..3] != [5, 0, 0] {
                return Err(io::Error::other(format!("SOCKS CONNECT {reply:?}")));
            }
            let size = match reply[3] {
                1 => 4,
                4 => 16,
                _ => return Err(io::Error::other("unsupported reply address")),
            };
            read_exact(&mut stream, &mut vec![0; size + 2], deadline)?;
            let mut response = vec![0; payload.len()];
            read_exact(&mut stream, &mut response, deadline)?;
            if !payload
                .iter()
                .zip(&response)
                .all(|(sent, got)| sent ^ 0xa5 == *got)
            {
                return Err(io::Error::other("attribute routed payload corruption"));
            }
            fixture.check_alive()?;
            Ok(())
        })();
        if let Err(error) = outcome {
            panic!("HTTP attrs {label}: {error}{}", fixture.diagnostics());
        }
    }
    eprintln!(
        "INTEROP PASSED HTTP sniff attrs: Rust and Go route only matching method/path/duplicate-header/value regex to transformed echo"
    );
}

#[test]
fn plain_http_attributes_preserve_original_url_and_headers_in_rust_and_go() {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED PlainHTTP attrs interoperability: XRAY_GO_BINARY absent");
        return;
    };
    let go = PathBuf::from(go);
    assert!(go.is_file());
    for (label, binary) in [
        ("rust", Path::new(env!("CARGO_BIN_EXE_xray"))),
        ("go", go.as_path()),
    ] {
        let deadline = Instant::now() + CASE_TIMEOUT;
        let mut fixture = Fixture::new().unwrap();
        let outcome = (|| -> io::Result<()> {
            let upstream = ports::acquire("plain HTTP upstream reservation", || {
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            })?;
            upstream.set_nonblocking(true)?;
            let target = upstream.local_addr()?;
            let reservation = ports::acquire("plain HTTP proxy reservation", || {
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            })?;
            let address = reservation.local_addr()?;
            let config = json!({"inbounds":[{"listen":"127.0.0.1","port":address.port(),"protocol":"http","sniffing":{"enabled":true,"destOverride":["http"]}}],"outbounds":[{"tag":"drop","protocol":"blackhole"},{"tag":"direct","protocol":"freedom"}],"routing":{"rules":[{"type":"field","protocol":["http"],"attrs":{"X-TEST":"^First$",":method":"^GET$",":path":"^/a b$","user-agent":"^$"},"outboundTag":"direct"}]}});
            drop(reservation);
            fixture.spawn(label, binary, &config)?;
            fixture.wait_ready(address, deadline)?;
            let mut stream = TcpStream::connect_timeout(&address, remaining(deadline)?)?;
            let request = format!(
                "GET http://{target}/a%20b?q=1 HTTP/1.1\r\nHost: ignored.example\r\nX-Test: First\r\nX-Test: Last\r\n\r\n"
            );
            write_all(&mut stream, request.as_bytes(), deadline)?;
            let (mut peer, _) = loop {
                match upstream.accept() {
                    Ok(peer) => break peer,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                        fixture.check_alive()?;
                        thread::sleep(remaining(deadline)?.min(Duration::from_millis(10)));
                    }
                    Err(error) => return Err(error),
                }
            };
            peer.set_nonblocking(false)?;
            let mut bytes = Vec::new();
            while !bytes.windows(4).any(|w| w == b"\r\n\r\n") {
                let mut byte = [0];
                read_exact(&mut peer, &mut byte, deadline)?;
                bytes.push(byte[0]);
                if bytes.len() > 32768 {
                    return Err(io::Error::other("forward headers exceeded bound"));
                }
            }
            if !bytes.starts_with(b"GET /a%20b?q=1 HTTP/1.1\r\n") {
                return Err(io::Error::other(
                    "proxy did not preserve encoded origin path",
                ));
            }
            let body = b"owned-http-target";
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            write_all(&mut peer, response.as_bytes(), deadline)?;
            write_all(&mut peer, body, deadline)?;
            drop(peer);
            stream.set_read_timeout(Some(remaining(deadline)?))?;
            let mut response = Vec::new();
            stream.read_to_end(&mut response)?;
            if !response.starts_with(b"HTTP/1.1 200") || !response.ends_with(body) {
                return Err(io::Error::other(format!(
                    "unexpected HTTP response {}",
                    String::from_utf8_lossy(&response)
                )));
            }
            fixture.check_alive()?;
            Ok(())
        })();
        if let Err(error) = outcome {
            panic!("PlainHTTP attrs {label}: {error}{}", fixture.diagnostics());
        }
    }
    eprintln!(
        "INTEROP PASSED PlainHTTP attrs: Rust and Go preserve decoded original path, first duplicate and empty user-agent before content sniffing"
    );
}
