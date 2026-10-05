//! Trojan UDP-over-TCP association, ported from `proxy/trojan/server.go`
//! `handleUDPPayload` over the `trojan_udp` frame codec.
//!
//! Go retains the first routed link across per-frame target changes. Its
//! dispatcher link expires after 60s without downlink traffic; the authenticated
//! association retains its separate user-policy inactivity deadline. A changed
//! destination chooses another handler only after that link has closed.
//! Native packet-capable proxy sessions retain frame destination metadata;
//! configured Freedom's FinalMask wrapper keeps the original socket target.

use std::{io, net::SocketAddr, sync::Arc};

use anyhow::{Context, Result, ensure};
use tokio::{
    io::AsyncWriteExt,
    sync::mpsc,
    task::{JoinHandle, JoinSet},
    time::{sleep_until, timeout},
};
use tokio_util::sync::CancellationToken;

use super::{Dispatcher, udp};
use crate::{
    protocol::{Request, trojan_udp, trojan_udp::UdpFrame},
    transport::BoxStream,
};

#[allow(clippy::too_many_arguments)]
pub(super) async fn serve(
    stream: BoxStream,
    request: Request,
    source: SocketAddr,
    bound: SocketAddr,
    dispatcher: &Dispatcher,
    tag: &str,
    cancel: &CancellationToken,
) -> Result<()> {
    let metadata = udp::SessionMetadata::proxy(
        "trojan",
        request.level,
        (bound.port() != 0).then_some(bound),
    );
    let policy = dispatcher.policy.for_level(request.level);
    ensure!(
        !policy.timeouts.connection_idle.is_zero(),
        "proxy session inactivity timeout"
    );
    let udp_dispatcher = dispatcher
        .udp
        .as_ref()
        .context("Trojan UDP dispatcher unavailable")?
        .clone();
    let limits = udp::Limits {
        idle_timeout: policy.timeouts.connection_idle,
        operation_timeout: policy
            .timeouts
            .connection_idle
            .min(udp::Limits::default().operation_timeout),
        ..udp::Limits::default()
    };
    limits.validate()?;

    let (reader, writer) = tokio::io::split(stream);
    let (frame_tx, mut frame_rx) = mpsc::channel::<UdpFrame>(limits.response_queue);
    let (reply_tx, mut reply_rx) =
        mpsc::channel::<super::udp_affinity::Reply>(limits.response_queue);
    let (out_tx, out_rx) = mpsc::channel::<UdpFrame>(limits.response_queue);
    let stop = cancel.child_token();

    // Client direction: decode frames off the TCP stream. Returning means the
    // zero-length close frame, a clean EOF, or a malformed frame (error).
    let mut read_pump: JoinHandle<Result<()>> = tokio::spawn(async move {
        let mut reader = reader;
        trojan_udp::pump_frames_to_queue(&mut reader, frame_tx).await
    });
    // Server direction: response frames, then the zero-length close frame
    // addressed to the request's own destination (Go `PacketWriter.Target`),
    // then the TCP write side is shut down with the association.
    let close_target = request.destination.clone();
    let mut write_pump: JoinHandle<Result<()>> = tokio::spawn(async move {
        let mut writer = writer;
        trojan_udp::pump_queue_to_frames(&mut writer, &close_target, out_rx).await?;
        writer
            .shutdown()
            .await
            .map_err(io::Error::other)
            .context("shutdown Trojan UDP reply stream")?;
        Ok(())
    });

    let inbound_tag: Arc<str> = tag.into();
    let user: Arc<str> = request.user.into();
    let replies = reply_tx.clone();
    let handler: super::udp_affinity::ReplyHandler = Arc::new(move |reply| {
        let replies = replies.clone();
        Box::pin(async move {
            let _ = replies.send(reply).await;
        })
    });
    let association = Arc::new(super::udp_affinity::Association::new(
        udp_dispatcher,
        dispatcher.xudp_identity.cone,
        &stop,
        handler,
        limits.peer_idle_timeout,
        limits.operation_timeout,
    ));
    let mut pending = JoinSet::new();
    let mut sends = JoinSet::new();
    let mut counters = Counters::default();
    let mut idle_since = tokio::time::Instant::now();
    let mut read_finished = false;
    let mut write_finished = false;

    let result: Result<EndReason> = loop {
        tokio::select! {
            biased;
            _ = cancel.cancelled() => break Ok(EndReason::Cancelled),
            _ = sleep_until(idle_since + limits.idle_timeout) => break Ok(EndReason::IdleTimeout),
            // The client direction ended. Frames decoded before the terminator
            // were dispatched in order by Go's requestDone, so drain them
            // before ending the whole association (Go returns on io.EOF).
            result = &mut read_pump => {
                read_finished = true;
                while let Ok(frame) = frame_rx.try_recv() {
                    enqueue_dispatch(
                        frame, &mut pending, &mut counters, &limits, source,
                        &inbound_tag, &user, &metadata, &association,
                    );
                }
                break match result {
                    Ok(Ok(())) => Ok(EndReason::ClientClosed),
                    Ok(Err(error)) => Err(error),
                    Err(error) => Err(error).context("Trojan UDP frame pump task panicked"),
                };
            }
            // Only reachable while out_tx is alive, i.e. a write error on the
            // client stream; Go cancels the association on write failure.
            result = &mut write_pump => {
                write_finished = true;
                break match result {
                    Ok(Ok(())) => Ok(EndReason::WriterClosed),
                    Ok(Err(error)) => Err(error),
                    Err(error) => Err(error).context("Trojan UDP reply writer task panicked"),
                };
            }
            frame = frame_rx.recv() => {
                let Some(frame) = frame else { continue };
                idle_since = tokio::time::Instant::now();
                enqueue_dispatch(
                    frame, &mut pending, &mut counters, &limits, source,
                    &inbound_tag, &user, &metadata, &association,
                );
            }
            completed = pending.join_next(), if !pending.is_empty() => {
                match completed {
                    Some(Ok((Ok(true), size))) => apply_send_report(&mut counters, Ok(Ok(SendReport::Uplink(size)))),
                    Some(Ok((Ok(false), _))) => counters.policy_drops += 1,
                    _ => counters.dispatch_errors += 1,
                }
            }
            response = reply_rx.recv() => {
                let Some(response) = response else { continue; };
                if !response.is_current() { continue; }
                idle_since = tokio::time::Instant::now();
                if sends.len() >= limits.max_pending { counters.capacity_drops += 1; continue; }
                let frame = UdpFrame::new(response.target.destination(), response.payload);
                let payload_len = frame.payload.len();
                let out_tx = out_tx.clone();
                let stop_token = stop.clone();
                let duration = limits.operation_timeout;
                sends.spawn(async move {
                    tokio::select! {
                        biased;
                        _ = stop_token.cancelled() => Ok(SendReport::Cancelled),
                        result = timeout(duration, out_tx.send(frame)) => {
                            if result.is_err() {
                                return Err(timed_out("Trojan UDP response queue closed"));
                            }
                            Ok(SendReport::Downlink(payload_len))
                        }
                    }
                });
            }
            completed = sends.join_next(), if !sends.is_empty() => {
                if let Some(completed) = completed { apply_send_report(&mut counters, completed); }
            }
        }
    };
    // Tear down: stop peers and in-flight work, then let the reply writer
    // flush the close frame and shut the TCP stream down, bounded.
    stop.cancel();
    pending.abort_all();
    sends.abort_all();
    while pending.join_next().await.is_some() {}
    drop(association);
    while let Some(completed) = sends.join_next().await {
        apply_send_report(&mut counters, completed);
    }
    if !read_finished {
        read_pump.abort();
        let _ = read_pump.await;
    }
    drop(out_tx);
    if !write_finished {
        match timeout(limits.operation_timeout, &mut write_pump).await {
            Ok(Ok(Ok(()))) => (),
            Ok(Ok(Err(error))) => {
                tracing::warn!(inbound = tag, %error, "Trojan UDP reply writer failed")
            }
            Ok(Err(error)) => {
                tracing::warn!(inbound = tag, %error, "Trojan UDP reply writer task panicked")
            }
            Err(_) => {
                write_pump.abort();
                let _ = write_pump.await;
                tracing::warn!(inbound = tag, "Trojan UDP close frame flush timed out");
            }
        }
    }
    tracing::debug!(
        inbound = tag,
        reason = ?result,
        counters = ?counters,
        "Trojan UDP association closed"
    );
    result?;
    Ok(())
}

/// Enqueue one frame on this association's first selected link.
#[allow(clippy::too_many_arguments)]
fn enqueue_dispatch(
    frame: UdpFrame,
    pending: &mut JoinSet<(io::Result<bool>, usize)>,
    counters: &mut Counters,
    limits: &udp::Limits,
    source: SocketAddr,
    inbound_tag: &Arc<str>,
    user: &Arc<str>,
    metadata: &udp::SessionMetadata,
    association: &Arc<super::udp_affinity::Association>,
) {
    if !udp::valid_destination(&frame.destination) {
        counters.malformed_frames += 1;
        return;
    }
    counters.accepted_packets += 1;
    if pending.len() >= limits.max_pending {
        counters.capacity_drops += 1;
        return;
    }
    let context = udp::DispatchContext {
        session: Some(metadata.clone()),
        destination: frame.destination,
        source,
        inbound_tag: inbound_tag.clone(),
        user: user.clone(),
        network: "udp",
    };
    let target =
        crate::mux::Target::from_destination(crate::mux::Network::Udp, &context.destination);
    let size = frame.payload.len();
    let forward = association.enqueue(context, target, frame.payload, "trojan");
    pending.spawn(async move { (forward.await, size) });
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EndReason {
    ClientClosed,
    IdleTimeout,
    Cancelled,
    WriterClosed,
}

#[derive(Debug, Default)]
struct Counters {
    accepted_packets: u64,
    malformed_frames: u64,
    policy_drops: u64,
    dispatch_errors: u64,
    capacity_drops: u64,
    send_errors: u64,
    uplink_bytes: u64,
    downlink_bytes: u64,
}

enum SendReport {
    Uplink(usize),
    Downlink(usize),
    Cancelled,
}

fn apply_send_report(
    counters: &mut Counters,
    completed: Result<io::Result<SendReport>, tokio::task::JoinError>,
) {
    match completed {
        Ok(Ok(SendReport::Uplink(count))) => {
            counters.uplink_bytes = counters.uplink_bytes.saturating_add(count as u64);
        }
        Ok(Ok(SendReport::Downlink(count))) => {
            counters.downlink_bytes = counters.downlink_bytes.saturating_add(count as u64);
        }
        Ok(Ok(SendReport::Cancelled)) => (),
        Err(error) if error.is_cancelled() => (),
        _ => counters.send_errors = counters.send_errors.saturating_add(1),
    }
}

fn timed_out(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Config, Server, address::Destination};
    use serde_json::json;
    use sha2::{Digest, Sha224};
    use std::time::Duration;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpStream, UdpSocket},
        task::JoinHandle,
        time::timeout,
    };

    const WAIT: Duration = Duration::from_secs(5);

    /// A loopback UDP socket that echoes every datagram back to its source.
    struct Echo {
        address: SocketAddr,
        task: JoinHandle<()>,
    }
    impl Drop for Echo {
        fn drop(&mut self) {
            self.task.abort();
        }
    }
    async fn udp_echo() -> Echo {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = socket.local_addr().unwrap();
        let task = tokio::spawn(async move {
            let mut buffer = vec![0u8; 65_536];
            loop {
                let (size, source) = socket.recv_from(&mut buffer).await.unwrap();
                socket.send_to(&buffer[..size], source).await.unwrap();
            }
        });
        Echo { address, task }
    }

    /// The lowercase hex SHA-224 password hash of a Trojan request header.
    fn trojan_key_hex(password: &str) -> Vec<u8> {
        let digest = Sha224::digest(password.as_bytes());
        let mut key = Vec::with_capacity(56);
        for byte in digest {
            key.extend_from_slice(format!("{byte:02x}").as_bytes());
        }
        key
    }

    #[tokio::test]
    async fn completed_client_pump_is_joined_once_and_association_finishes_without_panic() {
        let dispatcher = super::super::retirement_tests::dispatcher(
            Config::from_json(r#"{"outbounds":[{"protocol":"freedom"}]}"#).unwrap(),
        );
        let (mut client, server) = tokio::io::duplex(1024);
        let destination = Destination::new("close.fixture.test", 443).unwrap();
        let request = Request {
            destination: destination.clone(),
            level: 0,
            user: String::new(),
            initial_payload: Vec::new(),
            attributes: Default::default(),
            reply: crate::protocol::Reply::None,
        };
        let task = tokio::spawn(async move {
            let result = serve(
                Box::new(server),
                request,
                "127.0.0.1:1234".parse().unwrap(),
                "127.0.0.1:4321".parse().unwrap(),
                &dispatcher,
                "trojan",
                &CancellationToken::new(),
            )
            .await;
            dispatcher.cancel.cancel();
            result
        });
        trojan_udp::write_frame(&mut client, &UdpFrame::new(destination.clone(), Vec::new()))
            .await
            .unwrap();
        assert_eq!(
            timeout(WAIT, Destination::read_socks(&mut client))
                .await
                .unwrap()
                .unwrap(),
            destination
        );
        let mut close = [0; 4];
        client.read_exact(&mut close).await.unwrap();
        assert_eq!(close, [0, 0, b'\r', b'\n']);
        assert_eq!(
            client.read_u8().await.unwrap_err().kind(),
            io::ErrorKind::UnexpectedEof
        );
        timeout(WAIT, task)
            .await
            .expect("association completes")
            .expect("association did not panic")
            .unwrap();
    }

    #[tokio::test]
    async fn trojan_udp_inbound_relays_frames_and_closes_the_association() {
        timeout(Duration::from_secs(10), async {
            let echo = udp_echo().await;
            let config = Config::from_json(
                &json!({
                    "inbounds": [{
                        "listen": "127.0.0.1", "port": 0, "tag": "trojan-in",
                        "protocol": "trojan",
                        "settings": {"clients": [{"password": "password", "email": "love@example.com"}]}
                    }],
                    "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {
                        "finalRules": [{"action":"allow", "network":"udp", "ip":["127.0.0.1/32"], "port":echo.address.port()}]
                    }}]
                })
                .to_string(),
            )
            .unwrap();
            let server = Server::start(config).await.unwrap();
            let mut client = TcpStream::connect(server.local_addresses()[0])
                .await
                .unwrap();

            // Trojan UDP request header: hash, CRLF, command 3, SOCKS
            // address, CRLF. The request's own destination is only the
            // close-frame target (Go `PacketWriter.Target`).
            let request_destination = Destination::new("trojan-udp.example", 443).unwrap();
            let mut header = trojan_key_hex("password");
            header.extend_from_slice(b"\r\n\x03");
            request_destination.write_socks(&mut header).await.unwrap();
            header.extend_from_slice(b"\r\n");
            client.write_all(&header).await.unwrap();

            // One datagram frame to the echo socket relays through the UDP
            // dispatcher and returns as a frame whose destination is the
            // remote UDP source.
            trojan_udp::write_frame(
                &mut client,
                &UdpFrame::new(Destination::from(echo.address), b"trojan-udp-ping".to_vec()),
            )
            .await
            .unwrap();
            let reply = timeout(WAIT, trojan_udp::read_frame(&mut client))
                .await
                .unwrap()
                .unwrap()
                .expect("echo reply frame");
            assert_eq!(reply.destination, Destination::from(echo.address));
            assert_eq!(reply.payload, b"trojan-udp-ping");

            // Go retains the first selected link. JSON Freedom's FinalMask
            // wrapper keeps its original dial endpoint even when subsequent
            // frames carry a different destination outside its final rule.
            trojan_udp::write_frame(
                &mut client,
                &UdpFrame::new(
                    Destination::new("127.0.0.1", 1).unwrap(),
                    b"nowhere".to_vec(),
                ),
            )
            .await
            .unwrap();
            let retained = timeout(WAIT, trojan_udp::read_frame(&mut client))
                .await
                .unwrap()
                .unwrap()
                .expect("reply on the retained first link");
            assert_eq!(retained.destination, Destination::from(echo.address));
            assert_eq!(retained.payload, b"nowhere");

            // The zero-length close frame ends the association: the server
            // answers with its own close frame addressed to the request's
            // destination and then closes the stream, exactly like Go's
            // requestDone EOF path.
            trojan_udp::write_frame(
                &mut client,
                &UdpFrame::new(Destination::from(echo.address), Vec::new()),
            )
            .await
            .unwrap();
            let close_target = timeout(WAIT, Destination::read_socks(&mut client))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(close_target, request_destination);
            let mut tail = [0u8; 4];
            timeout(WAIT, client.read_exact(&mut tail))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&tail, b"\x00\x00\r\n");
            assert_eq!(
                timeout(WAIT, client.read_u8())
                    .await
                    .unwrap()
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::UnexpectedEof
            );

            server.shutdown().await.unwrap();
        })
        .await
        .unwrap();
    }
}
