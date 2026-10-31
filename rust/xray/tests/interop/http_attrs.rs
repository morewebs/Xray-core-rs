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

/// A head an origin received and the reply bytes the client received.
type Seen = (Vec<u8>, Vec<u8>);

/// One-shot HTTP origin: answer the first request with a fixed body and report
/// the head it received. Mirrors what the reference origins do in other cases.
fn http_origin(
    label: &'static str,
    body: &'static str,
) -> io::Result<(SocketAddr, std::sync::mpsc::Receiver<Vec<u8>>)> {
    let listener = ports::acquire("plain HTTP origin", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })?;
    listener.set_nonblocking(true)?;
    let address = listener.local_addr()?;
    let (sender, receiver) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut peer = loop {
            match listener.accept() {
                Ok((peer, _)) => break peer,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return,
            }
        };
        let _ = peer.set_nonblocking(false);
        let mut head = Vec::new();
        let mut byte = [0];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            match peer.read(&mut byte) {
                Ok(1) => head.push(byte[0]),
                _ => {
                    let _ = sender.send(head);
                    return;
                }
            }
            if head.len() > 32 * 1024 {
                let _ = sender.send(head);
                return;
            }
        }
        let _ = sender.send(head);
        // A hop-by-hop header here proves the proxy strips it from the reply.
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Origin: {label}\r\n\
             Proxy-Connection: keep-alive\r\nConnection: keep-alive\r\n\r\n{body}",
            body.len()
        );
        let _ = peer.write_all(response.as_bytes());
        let _ = peer.flush();
    });
    Ok((address, receiver))
}

/// Go's `handlePlainHTTP` loop: two absolute-URI requests with different targets
/// on ONE live connection reach their own origins, and each reply is framed the
/// way Go frames it. Both binaries must produce identical client bytes.
#[test]
fn plain_http_keepalive_serves_two_destinations_on_one_connection() {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED plain HTTP keepalive interoperability: XRAY_GO_BINARY absent");
        return;
    };
    let go = PathBuf::from(go);
    assert!(go.is_file());
    let bodies = ("first-origin-body", "second-origin-payload");
    let mut replies = Vec::new();
    let mut heads = Vec::new();
    for (label, binary) in [
        ("rust", Path::new(env!("CARGO_BIN_EXE_xray"))),
        ("go", go.as_path()),
    ] {
        let deadline = Instant::now() + CASE_TIMEOUT;
        let mut fixture = Fixture::new().unwrap();
        let outcome = (|| -> io::Result<(Seen, Seen)> {
            let (first, first_head) = http_origin("first", bodies.0)?;
            let (second, second_head) = http_origin("second", bodies.1)?;
            let reservation = ports::acquire("plain HTTP keepalive proxy", || {
                TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            })?;
            let address = reservation.local_addr()?;
            drop(reservation);
            let config = json!({
                "inbounds": [{"listen": "127.0.0.1", "port": address.port(),
                              "protocol": "http", "settings": {}}],
                "outbounds": [{"protocol": "freedom", "settings": {}}]
            });
            fixture.spawn(label, binary, &config)?;
            fixture.wait_ready(address, deadline)?;
            let mut stream = TcpStream::connect_timeout(&address, remaining(deadline)?)?;
            let expected_first = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\
                 Keep-Alive: timeout=60\r\nProxy-Connection: keep-alive\r\n\
                 X-Origin: first\r\n\r\n{}",
                bodies.0.len(),
                bodies.0
            );
            let expected_second = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\
                 Keep-Alive: timeout=60\r\nProxy-Connection: keep-alive\r\n\
                 X-Origin: second\r\n\r\n{}",
                bodies.1.len(),
                bodies.1
            );
            let mut replies = Vec::new();
            for (origin, expected) in [(first, expected_first), (second, expected_second)] {
                let request = format!(
                    "GET http://{origin}/path?q=1 HTTP/1.1\r\nHost: {origin}\r\n\
                     X-Probe: keepalive\r\nProxy-Connection: keep-alive\r\n\r\n"
                );
                write_all(&mut stream, request.as_bytes(), deadline)?;
                let mut reply = vec![0; expected.len()];
                read_exact(&mut stream, &mut reply, deadline)?;
                if String::from_utf8_lossy(&reply) != expected {
                    return Err(io::Error::other(format!(
                        "unexpected framed reply: {}",
                        String::from_utf8_lossy(&reply)
                    )));
                }
                replies.push(reply);
            }
            fixture.check_alive()?;
            let first_seen = first_head
                .recv_timeout(remaining(deadline)?)
                .map_err(|_| io::Error::other("first origin saw no request"))?;
            let second_seen = second_head
                .recv_timeout(remaining(deadline)?)
                .map_err(|_| io::Error::other("second origin saw no request"))?;
            Ok((
                (first_seen, replies[0].clone()),
                (second_seen, replies[1].clone()),
            ))
        })();
        match outcome {
            Ok(result) => {
                replies.push(result.0.1.clone());
                replies.push(result.1.1.clone());
                heads.push(result.0.0);
                heads.push(result.1.0);
            }
            Err(error) => panic!(
                "plain HTTP keepalive {label}: {error}{}",
                fixture.diagnostics()
            ),
        }
    }
    // Two origins per binary, each reached by its own request.
    assert_eq!(heads.len(), 4);
    for (index, head) in heads.iter().enumerate() {
        let text = String::from_utf8_lossy(head);
        let target = if index % 2 == 0 { "first" } else { "second" };
        assert!(
            text.starts_with("GET /path?q=1 HTTP/1.1\r\nHost: 127.0.0.1:"),
            "{target} origin received {text}"
        );
        assert!(text.contains("Connection: close\r\n"), "{text}");
        assert!(text.contains("X-Probe: keepalive\r\n"), "{text}");
        assert!(!text.contains("Proxy-Connection"), "{text}");
    }
    let (rust_first, rust_second) = (&replies[0], &replies[1]);
    let (go_first, go_second) = (&replies[2], &replies[3]);
    assert_eq!(
        String::from_utf8_lossy(rust_first),
        String::from_utf8_lossy(go_first),
        "rust and go frame the first reply differently"
    );
    assert_eq!(
        String::from_utf8_lossy(rust_second),
        String::from_utf8_lossy(go_second),
        "rust and go frame the second reply differently"
    );
    eprintln!(
        "INTEROP PASSED plain HTTP keepalive: two targets on one connection in both cores, replies byte-identical"
    );
}
