//! Header policy measured independently against the source CLI.
use super::*;
use std::sync::Mutex;

#[derive(Debug)]
struct Observed {
    path: String,
    auth: String,
    referer: String,
    connection: String,
}

async fn session(
    mut stream: tokio::net::TcpStream,
    address: SocketAddr,
    observed: Arc<Mutex<Vec<Observed>>>,
) -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(5),async {
        let mut bytes=Vec::new();
        while !bytes.ends_with(b"\r\n\r\n") {
            if bytes.len()>=8192 {return Err(io::Error::other("HTTP policy headers too large"));}
            bytes.push(stream.read_u8().await?);
        }
        let head=std::str::from_utf8(&bytes).map_err(io::Error::other)?;
        let path=head.lines().next().and_then(|l|l.split_whitespace().nth(1)).unwrap_or_default().to_owned();
        let header=|name:&str|head.lines().filter_map(|l|l.split_once(':')).find(|(key,_)|key.eq_ignore_ascii_case(name)).map(|(_,v)|v.trim().to_owned()).unwrap_or_default();
        if header("user-agent")!="Go-http-client/1.1" {return Err(io::Error::other("source HTTP User-Agent differs"));}
        observed.lock().unwrap().push(Observed{path:path.clone(),auth:header("authorization"),referer:header("referer"),connection:header("connection")});
        let location=match path.as_str() {
            "/relative.json"=>Some("/basic.json".to_owned()),
            "/absolute.json"=>Some(format!("http://{address}/basic.json")),
            "/cross.json"=>Some(format!("http://localhost:{}/basic.json",address.port())),
            "/loop.json"=>Some("/loop.json".to_owned()),
            "/basic.json"=>None,
            _=>return Err(io::Error::other(format!("unexpected source-policy path {path}"))),
        };
        if let Some(location)=location {
            stream.write_all(format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").as_bytes()).await?;
        } else {
            stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{CONTENT}",CONTENT.len()).as_bytes()).await?;
        }
        stream.shutdown().await
    }).await.map_err(io::Error::other)?
}

pub(super) fn run(
    runtime: &tokio::runtime::Runtime,
    fixture: &mut Fixture,
    go: &Path,
) -> io::Result<()> {
    let listener = ports::acquire("remote HTTP policy listener", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })?;
    listener.set_nonblocking(true)?;
    let listener = runtime.block_on(async { tokio::net::TcpListener::from_std(listener) })?;
    let address = listener.local_addr()?;
    let observed = Arc::new(Mutex::new(Vec::<Observed>::new()));
    let capture = Arc::clone(&observed);
    let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
    let worker=runtime.spawn(async move {
        let mut sessions=tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _=&mut stopped=>break,
                accepted=listener.accept()=>{
                    let (stream,_)=accepted?;
                    sessions.spawn(session(stream,address,Arc::clone(&capture)));
                },
                result=sessions.join_next(),if !sessions.is_empty()=>result.unwrap().map_err(io::Error::other)??,
            }
        }
        sessions.abort_all();while sessions.join_next().await.is_some(){}
        Ok::<_,io::Error>(())
    });
    let result = (|| -> io::Result<()> {
        for (engine, binary) in [("go", go), ("rust", Path::new(env!("CARGO_BIN_EXE_xray")))] {
            for (name, path, expected, count, final_auth) in [
                ("auth", "/basic.json", true, 1, true),
                ("relative", "/relative.json", true, 2, true),
                ("absolute", "/absolute.json", true, 2, false),
                ("cross", "/cross.json", true, 2, false),
                ("limit", "/loop.json", false, 10, true),
            ] {
                observed.lock().unwrap().clear();
                let log_path = fixture.root.join(format!("{engine}-policy-{name}.log"));
                let log = fs::File::create(&log_path)?;
                let child = Command::new(binary)
                    .args(["run", "-test", "-format", "json", "-c"])
                    .arg(format!("http://u%3Aa:p%40ss@{address}{path}"))
                    .env_remove("xray.json.strict")
                    .env("XRAY_JSON_STRICT", "false")
                    .stdin(Stdio::null())
                    .stdout(Stdio::from(log.try_clone()?))
                    .stderr(Stdio::from(log))
                    .spawn()?;
                let index = fixture.children.len();
                fixture
                    .children
                    .push((format!("{engine}-policy-{name}"), child));
                let deadline = Instant::now() + Duration::from_secs(8);
                let status = loop {
                    if let Some(status) = fixture.children[index].1.try_wait()? {
                        break status;
                    }
                    if Instant::now() >= deadline || worker.is_finished() {
                        return Err(io::Error::other(
                            "HTTP policy fixture or child did not complete",
                        ));
                    }
                    thread::sleep(Duration::from_millis(5));
                };
                let capture = observed.lock().unwrap();
                if status.success() != expected
                    || capture.len() != count
                    || capture[0].auth != "Basic dTphOnBAc3M="
                    || capture[0].connection != "close"
                {
                    return Err(io::Error::other(format!(
                        "{engine}/{name} source policy mismatch: status={status} observed={capture:?} log={}",
                        fs::read_to_string(log_path)?
                    )));
                }
                if count > 1 {
                    let last = capture.last().unwrap();
                    let expected_auth = if final_auth { "Basic dTphOnBAc3M=" } else { "" };
                    if last.auth != expected_auth
                        || !last.connection.is_empty()
                        || last.referer != format!("http://{address}{path}")
                        || (name != "limit" && last.path != "/basic.json")
                    {
                        return Err(io::Error::other(format!(
                            "{engine}/{name} redirect headers mismatch: {capture:?}"
                        )));
                    }
                }
            }
        }
        untrusted_https(runtime, fixture, go)?;
        Ok(())
    })();
    let _ = stop.send(());
    let server = runtime.block_on(worker).map_err(io::Error::other)?;
    result?;
    server
}

fn untrusted_https(
    runtime: &tokio::runtime::Runtime,
    fixture: &mut Fixture,
    go: &Path,
) -> io::Result<()> {
    use rcgen::{CertificateParams, KeyPair};
    use xray_core::transport::tls::{TlsServer, TlsSettings};
    let key = KeyPair::generate().map_err(io::Error::other)?;
    let certificate = CertificateParams::new(vec!["127.0.0.1".to_owned()])
        .map_err(io::Error::other)?
        .self_signed(&key)
        .map_err(io::Error::other)?;
    let settings:TlsSettings=serde_json::from_value(json!({"alpn":["http/1.1"],"certificates":[{"certificate":certificate.pem().lines().collect::<Vec<_>>(),"key":key.serialize_pem().lines().collect::<Vec<_>>()}]})).map_err(io::Error::other)?;
    let tls = Arc::new(TlsServer::new(&settings).map_err(io::Error::other)?);
    let listener = ports::acquire("untrusted HTTPS fixture listener", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })?;
    listener.set_nonblocking(true)?;
    let listener = runtime.block_on(async { tokio::net::TcpListener::from_std(listener) })?;
    let address = listener.local_addr()?;
    let connections = Arc::new(AtomicU64::new(0));
    let requests = Arc::new(AtomicU64::new(0));
    let accepted = Arc::clone(&connections);
    let application = Arc::clone(&requests);
    let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
    let worker=runtime.spawn(async move {
        let mut sessions=tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _=&mut stopped=>break,
                incoming=listener.accept()=>{
                    let (stream,_)=incoming?;accepted.fetch_add(1,Ordering::SeqCst);
                    let tls=Arc::clone(&tls);let application=Arc::clone(&application);
                    sessions.spawn(async move {
                        if let Ok(mut stream)=tls.accept(Box::new(stream)).await
                            && stream.read_u8().await.is_ok() {
                                application.fetch_add(1,Ordering::SeqCst);
                                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{CONTENT}",CONTENT.len()).as_bytes()).await?;
                            }
                        Ok::<_,io::Error>(())
                    });
                },
                result=sessions.join_next(),if !sessions.is_empty()=>result.unwrap().map_err(io::Error::other)??,
            }
        }
        sessions.abort_all();while sessions.join_next().await.is_some(){}
        Ok::<_,io::Error>(())
    });
    let result = (|| -> io::Result<()> {
        for (engine, binary) in [("go", go), ("rust", Path::new(env!("CARGO_BIN_EXE_xray")))] {
            let log_path = fixture.root.join(format!("{engine}-remote-https.log"));
            let log = fs::File::create(&log_path)?;
            let child = Command::new(binary)
                .args(["run", "-test", "-format", "json", "-c"])
                .arg(format!("https://{address}/config.json"))
                .env_remove("SSL_CERT_FILE")
                .env_remove("SSL_CERT_DIR")
                .env_remove("xray.json.strict")
                .env("XRAY_JSON_STRICT", "false")
                .stdin(Stdio::null())
                .stdout(Stdio::from(log.try_clone()?))
                .stderr(Stdio::from(log))
                .spawn()?;
            let index = fixture.children.len();
            fixture
                .children
                .push((format!("{engine}-remote-https"), child));
            let deadline = Instant::now() + Duration::from_secs(8);
            let status = loop {
                if let Some(status) = fixture.children[index].1.try_wait()? {
                    break status;
                }
                if Instant::now() >= deadline {
                    return Err(io::Error::other(
                        "untrusted HTTPS config child exceeded bounded fixture deadline",
                    ));
                }
                thread::sleep(Duration::from_millis(5));
            };
            if status.success() {
                return Err(io::Error::other(format!(
                    "{engine} accepted an untrusted remote configuration certificate: {}",
                    fs::read_to_string(log_path)?
                )));
            }
        }
        if connections.load(Ordering::SeqCst) != 2 || requests.load(Ordering::SeqCst) != 0 {
            return Err(io::Error::other(
                "remote HTTPS rejection must perform actual TLS and admit zero HTTP requests",
            ));
        }
        Ok(())
    })();
    let _ = stop.send(());
    let server = runtime.block_on(worker).map_err(io::Error::other)?;
    result?;
    server
}
