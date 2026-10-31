//! Per-rule webhook actors compared through actual process routing and RPC reloads.
use super::*;
use tokio::sync::watch;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, oneshot},
    task::JoinSet,
};
use wire::routing_service_client::RoutingServiceClient;
use xray_core::transport::{
    BoxStream,
    unix_listener::{UnixListenAddress, UnixListener},
};
use xray_proto::xray::{self as p, app::router::command as wire};

struct Record {
    event: Value,
    method: String,
    headers: std::collections::BTreeMap<String, String>,
    release: Option<oneshot::Sender<()>>,
}
struct Capture {
    url: String,
    records: mpsc::UnboundedReceiver<Record>,
    hold: Arc<AtomicBool>,
    stop: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}
impl Capture {
    async fn tcp() -> Self {
        // `tokio::net::TcpListener::bind` is the std bind plus runtime
        // adoption, so bind through the shared retrying helper first and adopt
        // the granted listener instead of binding a possibly excluded port.
        let listener = ports::acquire("webhook capture listener", || {
            TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        })
        .unwrap();
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let url = format!("http://{}/event", listener.local_addr().unwrap());
        let listener = Arc::new(listener);
        Self::start(url, move || {
            let listener = listener.clone();
            async move {
                let (stream, _) = listener.accept().await?;
                Ok(Box::new(stream) as BoxStream)
            }
        })
    }
    async fn unix(path: &Path) -> Self {
        let path = path.to_str().unwrap();
        let listener = Arc::new(tokio::sync::Mutex::new(
            UnixListener::bind(&UnixListenAddress::parse(path).unwrap())
                .await
                .unwrap(),
        ));
        Self::start(format!("{path}:/event"), move || {
            let listener = listener.clone();
            async move {
                let (stream, _, _) = listener.lock().await.accept().await?;
                Ok(stream)
            }
        })
    }
    fn start<F, Fut>(url: String, mut accept: F) -> Self
    where
        F: FnMut() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = io::Result<BoxStream>> + Send + 'static,
    {
        let (send, records) = mpsc::unbounded_channel();
        let (stop, mut halt) = watch::channel(false);
        let hold = Arc::new(AtomicBool::new(false));
        let pause = hold.clone();
        let task = tokio::spawn(async move {
            let mut workers = JoinSet::new();
            loop {
                tokio::select! {
                    _=halt.changed()=>break,
                    result=workers.join_next(),if !workers.is_empty()=>{result.unwrap().unwrap();},
                    stream=accept()=>{let stream=stream.unwrap();let send=send.clone();let hold=pause.clone();let mut stop=halt.clone();workers.spawn(async move{if *stop.borrow(){return;}tokio::select!{_=stop.changed()=>{},result=serve(stream,send,hold)=>result.unwrap()}});}
                }
            }
            while workers.join_next().await.is_some() {}
        });
        Self {
            url,
            records,
            hold,
            stop,
            task,
        }
    }
    async fn next(&mut self) -> Record {
        tokio::time::timeout(Duration::from_secs(3), self.records.recv())
            .await
            .unwrap()
            .unwrap()
    }
    async fn empty(&mut self) {
        assert!(
            tokio::time::timeout(Duration::from_millis(150), self.records.recv())
                .await
                .is_err()
        );
    }
    async fn close(self) {
        self.stop.send(true).unwrap();
        self.task.await.unwrap();
    }
}
async fn serve(
    mut stream: BoxStream,
    send: mpsc::UnboundedSender<Record>,
    hold: Arc<AtomicBool>,
) -> io::Result<()> {
    let mut buffered = Vec::new();
    loop {
        let end = loop {
            if let Some(index) = buffered.windows(4).position(|bytes| bytes == b"\r\n\r\n") {
                break index + 4;
            }
            let mut part = [0; 1024];
            let count = stream.read(&mut part).await?;
            if count == 0 {
                return Ok(());
            }
            buffered.extend_from_slice(&part[..count]);
            assert!(buffered.len() < 65536);
        };
        let head = String::from_utf8(buffered[..end].to_vec()).unwrap();
        let mut lines = head.split("\r\n");
        let method = lines.next().unwrap().to_owned();
        let mut headers = std::collections::BTreeMap::new();
        for field in lines.filter(|line| !line.is_empty()) {
            let (name, value) = field.split_once(':').unwrap();
            headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
        }
        let length = headers
            .get("content-length")
            .map_or(0, |value| value.parse::<usize>().unwrap());
        while buffered.len() < end + length {
            let mut part = [0; 1024];
            let count = stream.read(&mut part).await?;
            if count == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            buffered.extend_from_slice(&part[..count]);
        }
        let event = if length == 0 {
            Value::Null
        } else {
            serde_json::from_slice(&buffered[end..end + length]).unwrap()
        };
        buffered.drain(..end + length);
        let (release, wait) = if hold.load(Ordering::Acquire) {
            let (send, receive) = oneshot::channel();
            (Some(send), Some(receive))
        } else {
            (None, None)
        };
        send.send(Record {
            event,
            method: method.clone(),
            headers,
            release,
        })
        .map_err(|_| io::Error::other("capture receiver closed"))?;
        if let Some(wait) = wait {
            let _ = wait.await;
        }
        let response = if method.starts_with("POST /redirect307 ") {
            "HTTP/1.1 307 Fixture\r\nLocation: /event\r\nContent-Length: 0\r\n\r\n"
        } else if method.starts_with("POST /redirect302 ") {
            "HTTP/1.1 302 Fixture\r\nLocation: /event\r\nContent-Length: 0\r\n\r\n"
        } else {
            "HTTP/1.1 503 Fixture\r\nContent-Length: 0\r\n\r\n"
        };
        stream.write_all(response.as_bytes()).await?;
        stream.flush().await?;
    }
}
fn context(user: &str) -> wire::RoutingContext {
    wire::RoutingContext {
        user: user.into(),
        network: 2,
        inbound_tag: "entry".into(),
        protocol: "tls".into(),
        source_i_ps: vec![vec![127, 0, 0, 1]],
        target_i_ps: vec![vec![192, 0, 2, 2]],
        source_port: 1234,
        target_port: 443,
        target_domain: "original.fixture.test".into(),
        local_i_ps: vec![vec![127, 0, 0, 2]],
        local_port: 4321,
        ..Default::default()
    }
}
fn rule(url: &str, network: i32) -> p::app::router::RoutingRule {
    p::app::router::RoutingRule {
        rule_tag: if network == 2 { "event" } else { "append" }.into(),
        networks: vec![network],
        target_tag: Some(p::app::router::routing_rule::TargetTag::Tag(
            "blocked".into(),
        )),
        webhook: Some(p::app::router::WebhookConfig {
            url: url.into(),
            deduplication: 60,
            headers: std::collections::HashMap::from([
                ("Content-Type".into(), "application/fixture".into()),
                ("X-Fixture".into(), "owned".into()),
            ]),
        }),
        ..Default::default()
    }
}
async fn reload(
    client: &mut RoutingServiceClient<tonic::transport::Channel>,
    rule: p::app::router::RoutingRule,
    append: bool,
) {
    client
        .add_rule(wire::AddRuleRequest {
            config: Some(p::common::serial::TypedMessage::pack(
                &p::app::router::Config {
                    rule: vec![rule],
                    ..Default::default()
                },
            )),
            should_append: append,
        })
        .await
        .unwrap();
}
async fn route(client: &mut RoutingServiceClient<tonic::transport::Channel>, user: &str) {
    let result = client
        .test_route(wire::TestRouteRequest {
            routing_context: Some(context(user)),
            field_selectors: vec!["outbound".into()],
            publish_result: false,
        })
        .await
        .unwrap()
        .into_inner();
    assert_eq!(result.outbound_tag, "blocked");
}
fn normalized(mut record: Record) -> Value {
    if let Some(event) = record.event.as_object_mut() {
        assert!(event.remove("ts").unwrap().as_i64().is_some());
    }
    json!({"event":record.event,"method":record.method,"contentType":record.headers.get("content-type"),"fixture":record.headers.get("x-fixture")})
}
async fn backend(binary: &Path, label: &str) -> Vec<Value> {
    let mut fixture = Fixture::new().unwrap();
    let mut http = Capture::tcp().await;
    let mut unix = Capture::unix(&fixture.root.join("w.sock")).await;
    let reserved = ports::acquire("webhook API reservation", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    let api = reserved.local_addr().unwrap();
    drop(reserved);
    let reserved = ports::acquire("webhook proxy reservation", || {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
    })
    .unwrap();
    let proxy = reserved.local_addr().unwrap();
    drop(reserved);
    let config = json!({"inbounds":[{"listen":"127.0.0.1","port":proxy.port(),"tag":"entry","protocol":"vless","settings":{"decryption":"none","clients":[{"id":USER_ID,"email":"session@fixture.test","level":7}]}}],"api":{"tag":"api","listen":api.to_string(),"services":["RoutingService"]},"outbounds":[{"tag":"blocked","protocol":"blackhole"}],"routing":{"rules":[{"network":"tcp","outboundTag":"blocked","ruleTag":"event","webhook":{"url":http.url,"deduplication":60,"headers":{"Content-Type":"application/fixture","X-Fixture":"owned"}}}]}});
    fixture.spawn(label, binary, &config).unwrap();
    fixture
        .wait_ready(api, Instant::now() + CASE_TIMEOUT)
        .unwrap();
    let channel = tonic::transport::Endpoint::from_shared(format!("http://{api}"))
        .unwrap()
        .connect()
        .await
        .unwrap();
    let mut client = RoutingServiceClient::new(channel);
    let mut events = Vec::new();
    let source = {
        let mut stream = TcpStream::connect(proxy).unwrap();
        let source = stream.local_addr().unwrap();
        let hex = USER_ID.replace('-', "");
        let mut frame = vec![0];
        for index in (0..hex.len()).step_by(2) {
            frame.push(u8::from_str_radix(&hex[index..index + 2], 16).unwrap());
        }
        frame.extend_from_slice(b"\0\x01\x01\xbb\x02\x0ctarget.testx");
        stream.write_all(&frame).unwrap();
        source
    };
    let mut session = http.next().await;
    assert_eq!(session.event["email"], "session@fixture.test");
    assert_eq!(session.event["level"], 7);
    assert_eq!(session.event["inboundName"], "vless");
    assert_eq!(session.event["originalTarget"], "tcp:target.testx:443");
    assert_eq!(session.event["routeTarget"], Value::Null);
    assert_eq!(session.event["inboundLocal"], proxy.to_string());
    assert_eq!(session.event["source"], source.to_string());
    session.event["inboundLocal"] = Value::Null;
    session.event["source"] = Value::Null;
    events.push(normalized(session));
    route(&mut client, "Route@fixture.test").await;
    let first = http.next().await;
    assert_eq!(first.event["level"], Value::Null);
    assert_eq!(first.event["inboundName"], Value::Null);
    assert_eq!(first.event["originalTarget"], Value::Null);
    assert_eq!(first.event["inboundLocal"], "127.0.0.2:4321");
    assert_eq!(first.event["destination"], "original.fixture.test:443");
    events.push(normalized(first));
    route(&mut client, "Route@fixture.test").await;
    http.empty().await;
    route(&mut client, "route@fixture.test").await;
    events.push(normalized(http.next().await));
    route(&mut client, "").await;
    events.push(normalized(http.next().await));
    route(&mut client, "").await;
    events.push(normalized(http.next().await));
    reload(&mut client, rule(&http.url, 3), true).await;
    route(&mut client, "Route@fixture.test").await;
    http.empty().await;
    reload(&mut client, rule(&http.url, 2), false).await;
    route(&mut client, "Route@fixture.test").await;
    events.push(normalized(http.next().await));
    for status in [307, 302] {
        reload(
            &mut client,
            rule(
                &http.url.replace("/event", &format!("/redirect{status}")),
                2,
            ),
            false,
        )
        .await;
        route(&mut client, "redirect").await;
        events.push(normalized(http.next().await));
        events.push(normalized(http.next().await));
    }
    reload(&mut client, rule(&unix.url, 2), false).await;
    route(&mut client, "unix").await;
    events.push(normalized(unix.next().await));
    reload(&mut client, rule(&http.url, 2), false).await;
    http.hold.store(true, Ordering::Release);
    route(&mut client, "drain").await;
    let held = http.next().await;
    let mut removal_client = client.clone();
    let mut removal = tokio::spawn(async move {
        removal_client
            .remove_rule(wire::RemoveRuleRequest {
                rule_tag: "event".into(),
            })
            .await
            .unwrap();
    });
    assert!(
        tokio::time::timeout(Duration::from_millis(150), &mut removal)
            .await
            .is_err()
    );
    held.release.unwrap().send(()).unwrap();
    tokio::time::timeout(Duration::from_secs(3), removal)
        .await
        .unwrap()
        .unwrap();
    let error = client
        .test_route(wire::TestRouteRequest {
            routing_context: Some(context("after-removal")),
            ..Default::default()
        })
        .await
        .unwrap_err();
    assert_eq!(error.code(), tonic::Code::Unknown);
    http.empty().await;
    unix.empty().await;
    fixture.check_alive().unwrap();
    drop(client);
    http.close().await;
    unix.close().await;
    events
}
#[test]
fn routing_webhook_api_reload_dedup_http_and_unix_match_go() {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED webhook process interoperability: XRAY_GO_BINARY absent");
        return;
    };
    let go = PathBuf::from(go);
    assert!(go.is_file());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let reference = backend(&go, "go-webhook").await;
        let native = backend(Path::new(env!("CARGO_BIN_EXE_xray")), "rust-webhook").await;
        assert_eq!(native, reference);
    });
    eprintln!("INTEROP PASSED: webhook actor metadata/dedup/reload/redirect/Unix/drain");
}

async fn packet_backend(binary: &Path, go: &Path, label: &str) -> Vec<Value> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let mut events = Vec::new();
    for (name, case, expected_name, expected_level) in [
        ("socks", Case::Socks(false), "socks", 7),
        ("vless", Case::Vless, "vless", 7),
        ("vmess", Case::Vmess("aes-128-gcm"), "vmess", 7),
        ("trojan", Case::Trojan, "trojan", 7),
        ("legacy", Case::Shadowsocks("aes-128-gcm"), "shadowsocks", 7),
        (
            "modern",
            Case::Shadowsocks("2022-blake3-aes-128-gcm"),
            "shadowsocks-2022",
            0,
        ),
        (
            "multi",
            Case::Shadowsocks("2022-blake3-aes-128-gcm"),
            "shadowsocks-2022-multi",
            7,
        ),
        ("vless_xudp", Case::Vless, "vless", 7),
        ("vmess_xudp", Case::Vmess("aes-128-gcm"), "vmess", 7),
    ] {
        let mut fixture = Fixture::new().unwrap();
        let mut http = Capture::tcp().await;
        let server_reservation = super::shadowsocks_users::reserve_tcp_udp().unwrap();
        let client_reservation = super::shadowsocks_users::reserve_tcp_udp().unwrap();
        let server = server_reservation.0.local_addr().unwrap();
        let client = client_reservation.0.local_addr().unwrap();
        let (mut server_config, mut client_config) = configs(case, server, client);
        let settings = &mut server_config["inbounds"][0]["settings"];
        // `settings["clients"]` would *insert* a null entry for the protocols
        // that have no client list, and the strict native decoder rejects the
        // resulting unknown field (Go silently ignores unknown JSON fields).
        // Inspect the map instead of indexing it.
        let has_clients = settings
            .get("clients")
            .is_some_and(serde_json::Value::is_array);
        if has_clients {
            let clients = settings["clients"].as_array_mut().unwrap();
            clients[0]["email"] = json!("packet@fixture.test");
            clients[0]["level"] = json!(7);
        } else if name == "socks" {
            settings["udp"] = json!(true);
            settings["userLevel"] = json!(7);
        } else {
            settings["network"] = json!("tcp,udp");
            settings["email"] = json!("packet@fixture.test");
            settings["level"] = json!(7);
        }
        if name == "multi" {
            let key = STANDARD.encode([22; 16]);
            settings["clients"] = json!([{"password":key,"email":"packet@fixture.test","level":7}]);
            let root = client_config["outbounds"][0]["settings"]["servers"][0]["password"]
                .as_str()
                .unwrap();
            client_config["outbounds"][0]["settings"]["servers"][0]["password"] =
                json!(format!("{root}:{key}"));
        }
        server_config["inbounds"][0]["tag"] = json!("packet-entry");
        server_config["outbounds"] = json!([{"protocol":"blackhole","tag":"blocked"}]);
        server_config["routing"] =
            json!({"rules":[{"network":"udp","outboundTag":"blocked","webhook":{"url":http.url}}]});
        client_config["inbounds"][0]["settings"]["udp"] = json!(true);
        client_config["outbounds"][0]["mux"] = if name.ends_with("_xudp") {
            json!({"enabled":true,"concurrency":8,"xudpConcurrency":8,"xudpProxyUDP443":"allow"})
        } else {
            json!({"enabled":false})
        };
        drop(server_reservation);
        drop(client_reservation);
        fixture
            .spawn(&format!("{label}-{name}"), binary, &server_config)
            .unwrap();
        fixture
            .spawn("go-packet-client", go, &client_config)
            .unwrap();
        fixture
            .wait_ready(server, Instant::now() + CASE_TIMEOUT)
            .unwrap();
        fixture
            .wait_ready(client, Instant::now() + CASE_TIMEOUT)
            .unwrap();
        let mut control = tokio::net::TcpStream::connect(client).await.unwrap();
        let socket = ports::acquire("webhook SOCKS UDP association socket", || {
            std::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
        })
        .unwrap();
        socket.set_nonblocking(true).unwrap();
        let socket = tokio::net::UdpSocket::from_std(socket).unwrap();
        control.write_all(&[5, 1, 0]).await.unwrap();
        let mut greeting = [0; 2];
        control.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 0]);
        let mut request = vec![5, 3, 0, 1, 127, 0, 0, 1];
        request.extend_from_slice(&socket.local_addr().unwrap().port().to_be_bytes());
        control.write_all(&request).await.unwrap();
        let mut answer = [0; 10];
        control.read_exact(&mut answer).await.unwrap();
        assert_eq!(answer[..4], [5, 0, 0, 1]);
        let relay = SocketAddr::from((
            [127, 0, 0, 1],
            u16::from_be_bytes(answer[8..10].try_into().unwrap()),
        ));
        let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
        packet.extend_from_slice(&4343u16.to_be_bytes());
        packet.extend_from_slice(b"owned-packet");
        socket.send_to(&packet, relay).await.unwrap();
        let mut capture = http.next().await;
        assert_eq!(
            capture.event["inboundName"],
            expected_name,
            "{label} {name} {}",
            fixture.diagnostics()
        );
        assert_eq!(capture.event["level"], expected_level);
        assert_eq!(
            capture.event["email"],
            if name == "socks" {
                Value::Null
            } else {
                json!("packet@fixture.test")
            }
        );
        assert_eq!(capture.event["network"], "udp");
        assert_eq!(capture.event["destination"], "127.0.0.1:4343");
        assert_eq!(capture.event["originalTarget"], "udp:127.0.0.1:4343");
        assert_eq!(capture.event["routeTarget"], Value::Null);
        let local: SocketAddr = capture.event["inboundLocal"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(local.ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(local.port(), 0);
        if name != "socks" {
            assert_eq!(local, server);
        }
        let source: SocketAddr = capture.event["source"].as_str().unwrap().parse().unwrap();
        assert_eq!(source.ip(), Ipv4Addr::LOCALHOST);
        assert_ne!(source.port(), 0);
        capture.event["source"] = Value::Null;
        capture.event["inboundLocal"] = Value::Null;
        events.push(json!({"case":name,"capture":normalized(capture)}));
        drop(control);
        drop(socket);
        http.close().await;
    }
    events
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn routing_webhook_packet_session_metadata_matches_go() {
    let Some(go) = env::var_os("XRAY_GO_BINARY") else {
        eprintln!("SKIPPED webhook packet session metadata: XRAY_GO_BINARY absent");
        return;
    };
    let go = PathBuf::from(go);
    let expected = tokio::time::timeout(Duration::from_secs(60), packet_backend(&go, &go, "go"))
        .await
        .unwrap();
    let actual = tokio::time::timeout(
        Duration::from_secs(60),
        packet_backend(Path::new(env!("CARGO_BIN_EXE_xray")), &go, "rust"),
    )
    .await
    .unwrap();
    assert_eq!(actual, expected);
    eprintln!(
        "INTEROP PASSED routing_webhook_packet_session_metadata_matches_go (nine packet modes)"
    );
}
