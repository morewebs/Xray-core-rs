use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

async fn proxy_client(
    mut stream: xray_core::transport::BoxStream,
    case: Case,
    target: SocketAddr,
) -> anyhow::Result<xray_core::transport::BoxStream> {
    use xray_core::{
        address::{Address, Destination},
        protocol::{trojan, vless, vmess},
    };
    let destination = Destination {
        address: Address::Ip(target.ip()),
        port: target.port(),
    };
    match case {
        Case::Http(_) => {
            stream
                .write_all(
                    format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n").as_bytes(),
                )
                .await?;
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                anyhow::ensure!(header.len() < 4096, "HTTP Unix CONNECT response too large");
                header.push(stream.read_u8().await?);
            }
            anyhow::ensure!(
                header.starts_with(b"HTTP/1.1 200") || header.starts_with(b"HTTP/1.0 200"),
                "Unix HTTP CONNECT rejected: {}",
                String::from_utf8_lossy(&header)
            );
            Ok(stream)
        }
        Case::Vless => {
            let account = vless::Account {
                id: uuid::Uuid::parse_str(USER_ID)?.into_bytes(),
                email: String::new(),
                flow: String::new(),
                level: 0,
            };
            vless::write_request(&mut stream, &account, &destination).await?;
            Ok(Box::new(vless::VlessStream::new(stream)))
        }
        Case::Vmess(_) => {
            vmess::stream::connect(
                stream,
                &vmess::Account::from_user_id(USER_ID, "")?,
                &destination,
            )
            .await
        }
        Case::Trojan => {
            trojan::write_request(
                &mut stream,
                &trojan::Account::new(PASSWORD, ""),
                &destination,
            )
            .await?;
            Ok(stream)
        }
        _ => unreachable!("source-advertised Unix proxy family"),
    }
}

fn generic_proxy(case: Case) {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED Unix proxy {case:?}: XRAY_GO_BINARY absent");
        return;
    };
    let go = PathBuf::from(go);
    let mut fixture = Fixture::new().unwrap();
    let deadline = Instant::now() + CASE_TIMEOUT;
    let outcome = (|| -> io::Result<()> {
        let echo = Echo::start(deadline)?;
        let runtime = tokio::runtime::Runtime::new()?;
        for (engine, binary) in [
            ("go", go.as_path()),
            ("rust", Path::new(env!("CARGO_BIN_EXE_xray"))),
        ] {
            let socket = fixture.root.join(format!("{engine}.sock"));
            let advisory = SocketAddr::from((Ipv4Addr::LOCALHOST, 1));
            let (mut config, _) = configs(case, advisory, advisory);
            config["inbounds"][0]["listen"] = json!(socket.to_str().unwrap());
            config["inbounds"][0]
                .as_object_mut()
                .unwrap()
                .remove("port");
            config["outbounds"][0]["settings"]["finalRules"] = json!([{"action":"allow","network":"tcp","ip":["127.0.0.1/32"],"port":echo.address.port()}]);
            fixture.spawn(engine, binary, &config)?;
            for session in 0..2 {
                let stream = loop {
                    fixture.check_alive()?;
                    remaining(deadline)?;
                    match runtime.block_on(xray_core::transport::unix_listener::unix_dial(
                        socket.to_str().unwrap(),
                    )) {
                        Ok(stream) => break stream,
                        Err(_) => thread::sleep(Duration::from_millis(10)),
                    }
                };
                runtime.block_on(async {
                    tokio::time::timeout(remaining(deadline)?, async {
                        let mut stream = proxy_client(stream, case, echo.address)
                            .await
                            .map_err(io::Error::other)?;
                        for payload in [
                            format!("{engine} Unix {case:?} session{session}"),
                            "authenticated Unix second payload".into(),
                        ] {
                            stream.write_all(payload.as_bytes()).await?;
                            let mut reply = vec![0; payload.len()];
                            stream.read_exact(&mut reply).await?;
                            if !payload
                                .bytes()
                                .zip(reply)
                                .all(|(sent, received)| sent ^ 0xa5 == received)
                            {
                                return Err(io::Error::other("Unix proxy payload changed"));
                            }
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
        panic!("Unix proxy {case:?}: {error}{}", fixture.diagnostics());
    }
    eprintln!(
        "INTEROP PASSED Unix {case:?}: both actual cores,two authenticated sessions,two transformed payloads each"
    );
}

#[test]
#[cfg(any(unix, windows))]
fn unix_http_connect_listener_matches_go() {
    generic_proxy(Case::Http(false));
}
#[test]
#[cfg(any(unix, windows))]
fn unix_vless_listener_matches_go() {
    generic_proxy(Case::Vless);
}
#[test]
#[cfg(any(unix, windows))]
fn unix_vmess_aead_listener_matches_go() {
    generic_proxy(Case::Vmess("aes-128-gcm"));
}
#[test]
#[cfg(any(unix, windows))]
fn unix_trojan_listener_matches_go() {
    generic_proxy(Case::Trojan);
}

/// Independent processes exercise the same filesystem address, permissions,
/// repeated sessions and failed-bind ownership contract on every AF_UNIX OS.
#[test]
#[cfg(any(unix, windows))]
fn filesystem_unix_listener_permissions_and_duplicate_bind_match_go() {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED Unix process comparison: XRAY_GO_BINARY absent");
        return;
    };
    let go = PathBuf::from(go);
    let mut fixture = Fixture::new().unwrap();
    let deadline = Instant::now() + CASE_TIMEOUT;
    let result = (|| -> io::Result<()> {
        let echo = Echo::start(deadline)?;
        let runtime = tokio::runtime::Runtime::new()?;
        for (engine, binary) in [
            ("go", go.as_path()),
            ("rust", Path::new(env!("CARGO_BIN_EXE_xray"))),
        ] {
            let socket = fixture.root.join(format!("{engine}.sock"));
            let config = json!({"log":{"loglevel":"debug"},"inbounds":[{
                "listen":format!("{},0600",socket.display()),"protocol":"dokodemo-door",
                "settings":{"address":"127.0.0.1","port":echo.address.port(),"network":"tcp"}}],
                "outbounds":[{"protocol":"freedom"}]});
            fixture.spawn(engine, binary, &config)?;
            for session in 0..2 {
                let mut stream = loop {
                    fixture.check_alive()?;
                    remaining(deadline)?;
                    match runtime.block_on(xray_core::transport::unix_listener::unix_dial(
                        socket.to_str().unwrap(),
                    )) {
                        Ok(stream) => break stream,
                        Err(_) => thread::sleep(Duration::from_millis(10)),
                    }
                };
                runtime.block_on(async {
                    let payload = format!("{engine} Unix process session{session}");
                    stream.write_all(payload.as_bytes()).await?;
                    let mut reply = vec![0; payload.len()];
                    tokio::time::timeout(remaining(deadline)?, stream.read_exact(&mut reply))
                        .await
                        .map_err(io::Error::other)??;
                    assert!(
                        payload
                            .bytes()
                            .zip(reply)
                            .all(|(sent, received)| sent ^ 0xa5 == received)
                    );
                    Ok::<_, io::Error>(())
                })?;
            }
            #[cfg(windows)]
            {
                // Windows source FileLocker is a no-op: duplicate bind must
                // fail, and must leave the active owner usable.
                let duplicate = format!("{engine}-duplicate");
                fixture.spawn(&duplicate, binary, &config)?;
                let (_, child) = fixture.children.last_mut().unwrap();
                while child.try_wait()?.is_none() {
                    remaining(deadline)?;
                    thread::sleep(Duration::from_millis(10));
                }
                let (_, mut stopped) = fixture.children.pop().unwrap();
                stopped.wait()?;
                assert!(socket.exists());
                let mut stream = runtime
                    .block_on(xray_core::transport::unix_listener::unix_dial(
                        socket.to_str().unwrap(),
                    ))
                    .map_err(io::Error::other)?;
                runtime.block_on(async {
                    stream.write_all(b"owner").await?;
                    let mut reply = [0; 5];
                    tokio::time::timeout(remaining(deadline)?, stream.read_exact(&mut reply))
                        .await
                        .map_err(io::Error::other)??;
                    assert_eq!(reply, b"owner".map(|byte| byte ^ 0xa5));
                    Ok::<_, io::Error>(())
                })?;
            }
        }
        Ok(())
    })();
    if let Err(error) = result {
        panic!("Unix listener comparison: {error}{}", fixture.diagnostics());
    }
    eprintln!(
        "INTEROP PASSED filesystem Unix listeners: both actual cores,0600 permission,two transformed sessions and Windows failed-bind ownership"
    );
}
