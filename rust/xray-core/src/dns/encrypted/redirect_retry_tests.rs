//! Owned dual-origin and HTTP/2 failure fixtures exercise the actual client.
use super::{
    tests::{dns_reply, question, tls_pair},
    *,
};
use bytes::Bytes;
use http::{Method, StatusCode, header};
use std::sync::{
    Mutex,
    atomic::{AtomicUsize, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::mpsc,
    task::JoinHandle,
};
use tokio_rustls::TlsAcceptor;

#[derive(Debug)]
struct Seen {
    method: Method,
    uri: Uri,
    headers: http::HeaderMap,
    body: Vec<u8>,
    sni: Option<String>,
}
enum Behavior {
    Redirect(StatusCode, String, Arc<Mutex<Vec<u8>>>, bool),
    Answer(Arc<Mutex<Vec<u8>>>),
    RefuseOnce,
    RefuseAlways,
    GoawayOnce,
    ShortBodyOnce,
}
struct Fixture {
    address: SocketAddr,
    connections: Arc<AtomicUsize>,
    requests: Arc<AtomicUsize>,
    events: mpsc::UnboundedReceiver<Seen>,
    stop: CancellationToken,
    task: JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.stop.cancel();
        self.task.abort();
    }
}
/// Emit a real GOAWAY with lastStreamID=0. h2::server accepts stream1
/// before exposing its request, so abrupt_shutdown there acknowledges that
/// request and cannot represent this source-retry condition.
async fn raw_unprocessed_goaway(stream: &mut BoxStream) -> anyhow::Result<Vec<u8>> {
    let mut preface = [0; 24];
    stream.read_exact(&mut preface).await?;
    anyhow::ensure!(
        &preface == b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        "h2 client preface"
    );
    stream.write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0]).await?;
    let mut query = Vec::new();
    loop {
        let mut header = [0; 9];
        stream.read_exact(&mut header).await?;
        let length =
            (usize::from(header[0]) << 16) | (usize::from(header[1]) << 8) | usize::from(header[2]);
        anyhow::ensure!(length <= 16_384, "fixture frame bound");
        let mut payload = vec![0; length];
        stream.read_exact(&mut payload).await?;
        match header[3] {
            4 if header[4] & 1 == 0 => stream.write_all(&[0, 0, 0, 4, 1, 0, 0, 0, 0]).await?,
            0 => {
                query.extend_from_slice(&payload);
                if header[4] & 1 != 0 {
                    // Frame header: length8, typeGOAWAY, connection stream0.
                    // Payload: last processed stream0 and errorNO_ERROR.
                    stream
                        .write_all(&[0, 0, 8, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
                        .await?;
                    stream.flush().await?;
                    return Ok(query);
                }
            }
            _ => {}
        }
    }
}

async fn fixture(behavior: Behavior, tls: Option<TlsSettings>) -> Fixture {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let requests = Arc::new(AtomicUsize::new(0));
    let connection_count = connections.clone();
    let count = requests.clone();
    let behavior = Arc::new(behavior);
    let (send, events) = mpsc::unbounded_channel();
    let stop = CancellationToken::new();
    let task_stop = stop.clone();
    let acceptor = tls.map(|settings| TlsAcceptor::from(settings.build_server_config().unwrap()));
    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            let accepted = tokio::select! { _ = task_stop.cancelled() => break, result = listener.accept() => result };
            let Ok((stream, _)) = accepted else { break };
            let connection_number = connection_count.fetch_add(1, Ordering::SeqCst);
            let behavior = behavior.clone();
            let count = count.clone();
            let send = send.clone();
            let acceptor = acceptor.clone();
            tasks.spawn(async move {
                let (mut stream, sni): (BoxStream, _) = if let Some(acceptor) = acceptor {
                    let Ok(stream) = acceptor.accept(stream).await else {
                        return;
                    };
                    let sni = stream.get_ref().1.server_name().map(str::to_owned);
                    (Box::new(stream), sni)
                } else {
                    (Box::new(stream), None)
                };
                if matches!(behavior.as_ref(), Behavior::GoawayOnce) && connection_number == 0 {
                    let query = raw_unprocessed_goaway(&mut stream).await.unwrap();
                    count.fetch_add(1, Ordering::SeqCst);
                    send.send(Seen {
                        method: Method::POST,
                        uri: "/dns-query".parse().unwrap(),
                        headers: Default::default(),
                        body: query,
                        sni,
                    })
                    .unwrap();
                    // Keep the carrier alive until the client retires it, so
                    // the observed failure is GOAWAY rather than an EOF race.
                    let _ = tokio::io::copy(&mut stream, &mut tokio::io::sink()).await;
                    return;
                }
                let Ok(mut connection) = h2::server::handshake(stream).await else {
                    return;
                };
                let mut replies = tokio::task::JoinSet::new();
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let number = count.fetch_add(1, Ordering::SeqCst);
                    let behavior = behavior.clone();
                    let send = send.clone();
                    let sni = sni.clone();
                    replies.spawn(async move {
                        let (parts, mut body) = request.into_parts();
                        let mut query = Vec::new();
                        while let Some(Ok(chunk)) = body.data().await {
                            query.extend_from_slice(&chunk);
                            body.flow_control().release_capacity(chunk.len()).unwrap();
                        }
                        send.send(Seen {
                            method: parts.method.clone(),
                            uri: parts.uri,
                            headers: parts.headers,
                            body: query.clone(),
                            sni,
                        })
                        .unwrap();
                        if matches!(behavior.as_ref(), Behavior::RefuseAlways)
                            || (matches!(behavior.as_ref(), Behavior::RefuseOnce) && number == 0)
                        {
                            respond.send_reset(h2::Reason::REFUSED_STREAM);
                            return;
                        }
                        if let Behavior::Redirect(status, location, stored, large) =
                            behavior.as_ref()
                        {
                            *stored.lock().unwrap() = query;
                            let mut response = http::Response::builder()
                                .status(*status)
                                .header(header::LOCATION, location);
                            if *large {
                                response = response.header(header::CONTENT_LENGTH, 1_000_000);
                            }
                            let mut sent = respond
                                .send_response(response.body(()).unwrap(), !*large)
                                .unwrap();
                            if *large {
                                // A source-compatible client skips the advertised
                                // large body rather than waiting for its end.
                                let _ = sent.send_data(Bytes::from_static(b"partial"), false);
                                std::future::pending::<()>().await;
                            }
                            return;
                        }
                        if query.is_empty()
                            && let Behavior::Answer(stored) = behavior.as_ref()
                        {
                            query = stored.lock().unwrap().clone();
                        }
                        let payload = dns_reply(&query);
                        let mut response =
                            http::Response::builder().header(header::CONTENT_LENGTH, payload.len());
                        if matches!(behavior.as_ref(), Behavior::ShortBodyOnce) && number == 0 {
                            response = response.header("fixture-cut", "true");
                        }
                        let Ok(mut send) = respond.send_response(response.body(()).unwrap(), false)
                        else {
                            return;
                        };
                        let payload = if matches!(behavior.as_ref(), Behavior::ShortBodyOnce)
                            && number == 0
                        {
                            payload[..12].to_vec()
                        } else {
                            payload
                        };
                        let _ = send.send_data(Bytes::from(payload), true);
                    });
                }
                replies.abort_all();
                while replies.join_next().await.is_some() {}
            });
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    });
    Fixture {
        address,
        connections,
        requests,
        events,
        stop,
        task,
    }
}

async fn cross_origin(status: StatusCode, secure: bool, large: bool) {
    let stored = Arc::new(Mutex::new(Vec::new()));
    let (server_tls, client_tls) = tls_pair("h2");
    let mut second = fixture(
        Behavior::Answer(stored.clone()),
        secure.then_some(server_tls.clone()),
    )
    .await;
    let next = format!(
        "https://redirected.example:{}/answer",
        second.address.port()
    );
    let mut first = fixture(
        Behavior::Redirect(status, next.clone(), stored, large),
        secure.then_some(server_tls),
    )
    .await;
    let scheme = if secure { "https" } else { "h2c" };
    let original = format!(
        "{scheme}://resolver.example:{}/dns-query",
        first.address.port()
    );
    let mut config = EncryptedConfig::new(EncryptedEndpoint::parse(&original).unwrap());
    config.tls = client_tls;
    config.timeout = Duration::from_secs(2);
    let client = EncryptedClient::new(config).unwrap();
    let dials = Arc::new(Mutex::new(Vec::new()));
    let record = dials.clone();
    let first_address = first.address;
    let second_address = second.address;
    for _ in 0..2 {
        client
            .query_with_factory(&question(), &CancellationToken::new(), |target| {
                record
                    .lock()
                    .unwrap()
                    .push((target.host.clone(), target.port));
                let address = if target.port == first_address.port() {
                    first_address
                } else {
                    assert_eq!(target.port, second_address.port());
                    second_address
                };
                async move { Ok(Box::new(TcpStream::connect(address).await?) as BoxStream) }
            })
            .await
            .unwrap();
        let first_seen = first.events.recv().await.unwrap();
        let second_seen = second.events.recv().await.unwrap();
        assert_eq!(first_seen.method, Method::POST);
        assert_eq!(second_seen.uri.to_string(), next);
        assert_eq!(
            first_seen.headers["x-padding"],
            second_seen.headers["x-padding"]
        );
        for header in [
            "user-agent",
            "sec-ch-ua",
            "sec-ch-ua-platform",
            "sec-fetch-mode",
            "priority",
        ] {
            assert_eq!(first_seen.headers[header], second_seen.headers[header]);
        }
        assert_eq!(second_seen.headers["sec-fetch-mode"], "cors");
        assert!(
            second_seen.headers[header::REFERER]
                .to_str()
                .unwrap()
                .ends_with("/dns-query")
        );
        if status == StatusCode::FOUND {
            assert_eq!(second_seen.method, Method::GET);
            assert!(second_seen.body.is_empty());
            assert!(!second_seen.headers.contains_key(header::CONTENT_TYPE));
            assert!(!second_seen.headers.contains_key(header::CONTENT_LENGTH));
        } else {
            assert_eq!(second_seen.method, Method::POST);
            assert_eq!(first_seen.body, second_seen.body);
        }
        if secure {
            assert_eq!(second_seen.sni.as_deref(), Some("resolver.example"));
        }
    }
    assert_eq!(
        *dials.lock().unwrap(),
        [
            ("resolver.example".into(), first.address.port()),
            ("redirected.example".into(), second.address.port())
        ]
    );
    assert_eq!(first.connections.load(Ordering::SeqCst), 1);
    assert_eq!(second.connections.load(Ordering::SeqCst), 1);
    drop(client);
}

#[tokio::test]
async fn cross_origin_h2c_307_replays_body_and_reuses_both_origins() {
    tokio::time::timeout(
        Duration::from_secs(5),
        cross_origin(StatusCode::TEMPORARY_REDIRECT, false, false),
    )
    .await
    .unwrap();
}
#[tokio::test]
async fn cross_origin_302_discards_body_headers_and_preserves_padding() {
    tokio::time::timeout(
        Duration::from_secs(5),
        cross_origin(StatusCode::FOUND, false, false),
    )
    .await
    .unwrap();
}
#[tokio::test]
async fn cross_origin_https_preserves_original_go_verification_name() {
    tokio::time::timeout(
        Duration::from_secs(5),
        cross_origin(StatusCode::TEMPORARY_REDIRECT, true, false),
    )
    .await
    .unwrap();
}

async fn local_client(fixture: &Fixture, timeout: Duration) -> EncryptedClient {
    let mut config = EncryptedConfig::new(
        EncryptedEndpoint::parse(&format!(
            "h2c+local://127.0.0.1:{}/dns-query",
            fixture.address.port()
        ))
        .unwrap(),
    );
    config.timeout = timeout;
    EncryptedClient::new(config).unwrap()
}
#[tokio::test]
async fn refused_stream_replays_same_post_on_healthy_pooled_connection() {
    let mut server = fixture(Behavior::RefuseOnce, None).await;
    let client = local_client(&server, Duration::from_secs(2)).await;
    client
        .query(&question(), &CancellationToken::new())
        .await
        .unwrap();
    let original = server.events.recv().await.unwrap();
    let retried = server.events.recv().await.unwrap();
    assert_eq!(original.body, retried.body);
    assert_eq!(original.headers["x-padding"], retried.headers["x-padding"]);
    assert_eq!(server.connections.load(Ordering::SeqCst), 1);
    assert_eq!(server.requests.load(Ordering::SeqCst), 2);
}
#[tokio::test]
async fn unprocessed_goaway_request_redials_once_and_preserves_question() {
    let mut server = fixture(Behavior::GoawayOnce, None).await;
    let client = local_client(&server, Duration::from_secs(2)).await;
    client
        .query(&question(), &CancellationToken::new())
        .await
        .unwrap();
    let original = server.events.recv().await.unwrap();
    let retried = server.events.recv().await.unwrap();
    assert_eq!(original.body, retried.body);
    assert_eq!(server.connections.load(Ordering::SeqCst), 2);
    assert_eq!(server.requests.load(Ordering::SeqCst), 2);
}
#[tokio::test]
async fn retry_backoff_obeys_original_deadline_and_cancellation() {
    let server = fixture(Behavior::RefuseAlways, None).await;
    let client = local_client(&server, Duration::from_millis(350)).await;
    assert!(
        client
            .query(&question(), &CancellationToken::new())
            .await
            .unwrap_err()
            .downcast_ref::<DnsError>()
            .is_some()
    );
    assert_eq!(
        server.requests.load(Ordering::SeqCst),
        2,
        "first retry immediate; next source backoff exceeds budget"
    );
    let cancel = CancellationToken::new();
    let observe = server.requests.clone();
    let trigger = cancel.clone();
    let cancel_task = tokio::spawn(async move {
        while observe.load(Ordering::SeqCst) < 4 {
            tokio::task::yield_now().await;
        }
        trigger.cancel();
    });
    let client = local_client(&server, Duration::from_secs(2)).await;
    let error = client.query(&question(), &cancel).await.unwrap_err();
    cancel_task.abort();
    let _ = cancel_task.await;
    assert!(error.to_string().contains("cancelled"));
    assert_eq!(server.requests.load(Ordering::SeqCst), 4);
}
#[tokio::test]
async fn response_body_failure_is_not_replayed_after_headers_arrive() {
    let server = fixture(Behavior::ShortBodyOnce, None).await;
    let client = local_client(&server, Duration::from_secs(2)).await;
    assert!(
        client
            .query(&question(), &CancellationToken::new())
            .await
            .is_err()
    );
    assert_eq!(server.requests.load(Ordering::SeqCst), 1);
    client
        .query(&question(), &CancellationToken::new())
        .await
        .unwrap();
    assert_eq!(server.requests.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn large_redirect_body_does_not_block_new_origin_dialing() {
    tokio::time::timeout(
        Duration::from_secs(5),
        cross_origin(StatusCode::TEMPORARY_REDIRECT, false, true),
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn legacy_once_dialer_still_accepts_owned_nonclone_capture_and_rejects_second_dial() {
    let stored = Arc::new(Mutex::new(Vec::new()));
    let second = fixture(Behavior::Answer(stored.clone()), None).await;
    let first = fixture(
        Behavior::Redirect(
            StatusCode::TEMPORARY_REDIRECT,
            format!(
                "https://redirected.example:{}/answer",
                second.address.port()
            ),
            stored,
            false,
        ),
        None,
    )
    .await;
    let config = EncryptedConfig::new(
        EncryptedEndpoint::parse(&format!(
            "h2c://resolver.example:{}/dns-query",
            first.address.port()
        ))
        .unwrap(),
    );
    let client = EncryptedClient::new(config).unwrap();
    let stream = TcpStream::connect(first.address).await.unwrap();
    let error = client
        .query_with_dialer(
            &question(),
            &CancellationToken::new(),
            move |_| async move { Ok(Box::new(stream) as BoxStream) },
        )
        .await
        .unwrap_err();
    assert!(format!("{error:#}").contains("repeatable dial factory"));
    assert_eq!(first.connections.load(Ordering::SeqCst), 1);
    assert_eq!(second.connections.load(Ordering::SeqCst), 0);
}
