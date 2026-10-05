//! Independent native HTTP-over-Unix fixture serving both actual CLIs.
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use xray_core::transport::unix_listener::{UnixListenAddress, UnixListener};
#[path = "remote_http.rs"]
mod http_policy;

const CONTENT: &str = r#"{"outbounds":[{"protocol":"freedom","tag":"remote-fixture"}]}"#;

async fn serve(
    mut stream: xray_core::transport::BoxStream,
    requests: Arc<AtomicU64>,
) -> io::Result<()> {
    tokio::time::timeout(Duration::from_secs(5),async {
        let mut header=Vec::new();
        while !header.ends_with(b"\r\n\r\n") {
            if header.len()>=8192{return Err(io::Error::other("remote fixture request headers too large"));}
            header.push(stream.read_u8().await?);
        }
        let header=std::str::from_utf8(&header).map_err(io::Error::other)?;
        let target=header.lines().next().and_then(|l|l.split_whitespace().nth(1)).unwrap_or_default();
        requests.fetch_add(1,Ordering::SeqCst);
        let body=CONTENT.as_bytes();
        match target {
            "/chunks.json"=>{
                stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Fixture\r\nConnection: close\r\n\r\n").await?;
                for part in [&body[..13],&body[13..31],&body[31..]] {
                    stream.write_all(format!("{:x};fixture=yes\r\n",part.len()).as_bytes()).await?;
                    stream.write_all(part).await?;stream.write_all(b"\r\n").await?;stream.flush().await?;
                }
                stream.write_all(b"0\r\nX-Fixture: complete\r\n\r\n").await?;
            }
            "/gzip.json"=>{
                if !header.to_ascii_lowercase().contains("accept-encoding: gzip") {return Err(io::Error::other("HTTP transport omitted source automatic gzip negotiation"));}
                let mut gzip=flate2::write::GzEncoder::new(Vec::new(),flate2::Compression::default());
                Write::write_all(&mut gzip,body)?;
                let encoded=gzip.finish()?;
                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",encoded.len()).as_bytes()).await?;
                stream.write_all(&encoded).await?;
            }
            "/redirect.json"=>stream.write_all(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /chunks.json\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?,
            "/status.json"=>stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await?,
            "/comments.json"=>{
                let content=format!("{{/*source accepts comments by default*/{}",&CONTENT[1..]);
                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",content.len()).as_bytes()).await?;
                stream.write_all(content.as_bytes()).await?;
            }
            "/length.json"|"/api"|"/query.json?x=1"=>{
                // A framed body must finish before EOF, even if its server
                // ignores request Connection:close and keeps its write open.
                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",body.len()).as_bytes()).await?;
                stream.write_all(body).await?;stream.flush().await?;
                let mut byte=[0];
                if stream.read(&mut byte).await?!=0{return Err(io::Error::other("unexpected bytes after config GET"));}
            }
            _=>return Err(io::Error::other(format!("unexpected fixture target {target}"))),
        }
        stream.shutdown().await
    }).await.map_err(io::Error::other)?
}

#[test]
fn remote_unix_configuration_framing_and_format_admission_match_go() {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED remote Unix config: XRAY_GO_BINARY absent");
        return;
    };
    let go = PathBuf::from(go);
    let mut fixture = Fixture::new().unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let socket = fixture.root.join("p.sock");
    let mut listener = runtime
        .block_on(UnixListener::bind(
            &UnixListenAddress::parse(socket.to_str().unwrap()).unwrap(),
        ))
        .unwrap();
    let requests = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&requests);
    let (stop, mut stopped) = tokio::sync::oneshot::channel::<()>();
    let worker = runtime.spawn(async move {
        let mut sessions = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _=&mut stopped=>break,
                accepted=listener.accept()=>{
                    let (stream,_,_)=accepted?;
                    sessions.spawn(serve(stream,Arc::clone(&counter)));
                },
                result=sessions.join_next(),if !sessions.is_empty()=>{
                    result.unwrap().map_err(io::Error::other)??;
                }
            }
        }
        sessions.abort_all();
        while sessions.join_next().await.is_some() {}
        Ok::<_, io::Error>(())
    });
    let result = (|| -> io::Result<()> {
        for (engine, binary) in [
            ("go", go.as_path()),
            ("rust", Path::new(env!("CARGO_BIN_EXE_xray"))),
        ] {
            for (name, path, explicit, strict, expected, count) in [
                ("content_length", "/length.json", false, false, true, 1),
                ("chunked", "/chunks.json", false, false, true, 1),
                ("gzip", "/gzip.json", false, false, true, 1),
                ("redirect307", "/redirect.json", false, false, true, 2),
                ("comments_default", "/comments.json", false, false, true, 1),
                ("comments_strict", "/comments.json", false, true, false, 1),
                ("status503", "/status.json", false, false, false, 1),
                ("missing_extension_auto", "/api", false, false, false, 0),
                ("missing_extension_explicit", "/api", true, false, true, 1),
                (
                    "query_extension_auto",
                    "/query.json?x=1",
                    false,
                    false,
                    false,
                    0,
                ),
                (
                    "query_extension_explicit",
                    "/query.json?x=1",
                    true,
                    false,
                    true,
                    1,
                ),
            ] {
                let before = requests.load(Ordering::SeqCst);
                let log_path = fixture.root.join(format!("{engine}-{name}.log"));
                let log = fs::File::create(&log_path)?;
                let mut command = Command::new(binary);
                command
                    .args(["run", "-test", "-c"])
                    .arg(format!("http+unix://{}{path}", socket.display()));
                if explicit {
                    command.args(["-format", "json"]);
                }
                command
                    .env_remove("xray.json.strict")
                    .env("XRAY_JSON_STRICT", if strict { "true" } else { "false" })
                    .stdin(Stdio::null())
                    .stdout(Stdio::from(log.try_clone()?))
                    .stderr(Stdio::from(log));
                let child = command.spawn()?;
                let index = fixture.children.len();
                fixture.children.push((format!("{engine}-{name}"), child));
                let deadline = Instant::now() + Duration::from_secs(8);
                let status = loop {
                    if let Some(status) = fixture.children[index].1.try_wait()? {
                        break status;
                    }
                    if Instant::now() >= deadline {
                        return Err(io::Error::other(format!(
                            "{engine}/{name} config child exceeded bounded fixture deadline"
                        )));
                    }
                    if worker.is_finished() {
                        return Err(io::Error::other(
                            "remote Unix HTTP fixture terminated early",
                        ));
                    }
                    thread::sleep(Duration::from_millis(5));
                };
                if status.success() != expected || requests.load(Ordering::SeqCst) - before != count
                {
                    return Err(io::Error::other(format!(
                        "{engine}/{name}: expected accepted={expected} requests={count}, actual status={status} requests={} log={}",
                        requests.load(Ordering::SeqCst) - before,
                        fs::read_to_string(log_path)?
                    )));
                }
            }
        }
        http_policy::run(&runtime, &mut fixture, &go)?;
        Ok(())
    })();
    let _ = stop.send(());
    let server_result = runtime.block_on(worker).unwrap();
    result.unwrap();
    server_result.unwrap();
    assert!(
        !socket.exists(),
        "owned Unix fixture socket must be removed on listener drop"
    );
    eprintln!(
        "INTEROP PASSED remote config:22 Unix plus12 HTTP/HTTPS CLI validations; chunking/gzip/redirect/frame EOF, strict comments, source format/redirect-auth policy and actual untrusted TLS rejection"
    );
}
