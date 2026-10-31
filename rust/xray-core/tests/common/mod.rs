//! Shared port-allocation helpers for the integration tests.
//!
//! `cargo test --workspace` runs many test binaries in parallel, so a port that
//! a test probes and releases can be taken by another binary before the runtime
//! binds it. These helpers keep the probe sockets held until immediately before
//! the bind and retry the probe+start cycle on a bind conflict only; any other
//! startup error still panics with its own message.

#![allow(dead_code)]

use std::io;

use tokio::net::{TcpListener, UdpSocket};
use xray_core::{Config, Server};

/// Total probe+start attempts for one fixture. Each attempt is cheap; the
/// budget keeps exhaustion negligible under the full parallel suite.
pub const PORT_ATTEMPTS: usize = 256;

/// Windows frequently hands a TCP-chosen ephemeral port to a UDP bind that
/// then fails (and vice versa), so a shared TCP+UDP port is only credible once
/// both transports have bound it. WSAEADDRINUSE and WSAEACCES are both
/// transient for this purpose; nothing else is retried.
pub fn retryable_port_error(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
    )
}

/// `Server::start` wraps listener bind failures with context, so walk the
/// source chain instead of matching the formatted message.
pub fn bind_conflict(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| {
        cause
            .downcast_ref::<io::Error>()
            .is_some_and(retryable_port_error)
    })
}

/// Pick one explicit port that both transports accept, keep the probes until
/// immediately before the bind, and rebuild+retry the server when another test
/// wins the port in the gap. Returns the started server and its port.
pub async fn start_with_shared_port(build: impl Fn(u16) -> Config) -> (Server, u16) {
    let mut last_error = None;
    for _ in 0..PORT_ATTEMPTS {
        let udp_probe = match UdpSocket::bind("127.0.0.1:0").await {
            Ok(socket) => socket,
            Err(error) if retryable_port_error(&error) => {
                last_error = Some(error.to_string());
                continue;
            }
            Err(error) => panic!("reserve UDP fixture port: {error}"),
        };
        let port = udp_probe.local_addr().unwrap().port();
        let tcp_probe = match TcpListener::bind(("127.0.0.1", port)).await {
            Ok(listener) => listener,
            Err(error) if retryable_port_error(&error) => {
                last_error = Some(error.to_string());
                continue;
            }
            Err(error) => panic!("reserve TCP fixture port: {error}"),
        };
        drop((tcp_probe, udp_probe));
        match Server::start(build(port)).await {
            Ok(server) => return (server, port),
            Err(error) if bind_conflict(&error) => last_error = Some(format!("{error:?}")),
            Err(error) => panic!("fixture startup failed for a non-bind reason: {error:?}"),
        }
    }
    panic!("no TCP+UDP port candidate after {PORT_ATTEMPTS} attempts: {last_error:?}");
}
