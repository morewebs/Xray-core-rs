//! CONTRACT (fixed by the integrator): DNS-app plumbing for the runtime.
//!
//! OWNER: wiring batch agent A-DNS. `resolver` adapts the configured
//! `dns::app::DnsApp` to the `udp_routing::UdpResolver` seam used by the SOCKS
//! and relay UDP dispatchers. The same agent also owns the freedom
//! `domainStrategy` resolution behavior in `runtime/admission.rs` and
//! `protocol/freedom.rs`, and the resolver selection in
//! `runtime/udp_integration.rs`. The resolver must consult `DnsApp::lookup_ip`
//! with the query family implied by the strategy and must never fall back to
//! the system resolver behind a configured app (Go's semantics).

use std::sync::Arc;

use crate::dns::{QueryOptions, app::DnsApp};

/// A `UdpResolver` backed by the configured DNS app.
///
/// Queries run with `QueryOptions::BOTH` and the app narrows the families per
/// its own configured `queryStrategy` (global and per-server) inside
/// `lookup_ip`, so the UDP routing path receives exactly the app's
/// configured answers and can keep its own address validation. The app's
/// errors propagate unchanged: a configured resolver is never silently
/// replaced by the system one.
pub(super) fn resolver(app: Arc<DnsApp>) -> Arc<dyn super::udp_routing::UdpResolver> {
    struct AppResolver(Arc<DnsApp>);

    impl super::udp_routing::UdpResolver for AppResolver {
        fn resolve_routing(&self, host: String) -> super::udp_routing::ResolveFuture {
            let app = Arc::clone(&self.0);
            Box::pin(async move {
                app.lookup_real_ip(&host, QueryOptions::BOTH)
                    .await
                    .map(|answer| answer.ips)
                    .map_err(std::io::Error::other)
            })
        }

        fn resolve_options(
            &self,
            host: String,
            options: QueryOptions,
        ) -> super::udp_routing::ResolveFuture {
            let app = Arc::clone(&self.0);
            Box::pin(async move {
                app.lookup_ip(&host, options)
                    .await
                    .map(|answer| answer.ips)
                    .map_err(std::io::Error::other)
            })
        }

        fn resolve(&self, host: String) -> super::udp_routing::ResolveFuture {
            let app = Arc::clone(&self.0);
            Box::pin(async move {
                let answer = app
                    .lookup_ip(&host, QueryOptions::BOTH)
                    .await
                    .map_err(std::io::Error::other)?;
                Ok(answer.ips)
            })
        }
    }

    Arc::new(AppResolver(app))
}

// ---------------------------------------------------------------------------
// DNS proxy seams (the dns inbound/outbound over DnsApp + the dialer)
// ---------------------------------------------------------------------------

/// Weak ownership prevents DNS caches from keeping the dispatcher alive.
struct AppNetwork {
    dispatcher: std::sync::Weak<super::Dispatcher>,
    cancel: tokio_util::sync::CancellationToken,
}

struct DnsXudpLease(Arc<super::mux_runtime::XudpLease>);
impl Drop for DnsXudpLease {
    fn drop(&mut self) {
        let lease = self.0.clone();
        tokio::spawn(async move {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(1), lease.close()).await;
        });
    }
}

pub(super) fn attach(
    dispatcher: &Arc<super::Dispatcher>,
    cancel: tokio_util::sync::CancellationToken,
) -> anyhow::Result<()> {
    if let Some(app) = &dispatcher.dns {
        app.attach_network(Arc::new(AppNetwork {
            dispatcher: Arc::downgrade(dispatcher),
            cancel,
        }))?;
    }
    Ok(())
}

impl crate::dns::app_network::AppNetwork for AppNetwork {
    fn cancellation(&self) -> tokio_util::sync::CancellationToken {
        self.cancel.clone()
    }

    fn connect_tcp<'a>(
        &'a self,
        tag: &'a str,
        target: &'a crate::address::Destination,
        protocol: &'static str,
    ) -> crate::dns::app_network::NetworkFuture<'a, crate::transport::BoxStream> {
        Box::pin(async move {
            let dispatcher = self
                .dispatcher
                .upgrade()
                .ok_or_else(|| std::io::Error::other("DNS dispatcher stopped"))?;
            let operation = async {
                let (selected, _) = crate::router::webhook::with_session(
                    super::udp::SessionMetadata::default().event(target, target, target, "tcp"),
                    dispatcher.select_route(
                        &crate::router::RouteContext {
                            destination: target,
                            source: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
                            inbound_tag: tag,
                            user: "",
                            network: "tcp",
                        },
                        Some(protocol),
                        true,
                    ),
                )
                .await;
                let entry = dispatcher
                    .outbound_snapshot(selected)
                    .ok_or_else(|| std::io::Error::other("DNS selected an unavailable outbound"))?;
                if entry.protocol.is_none() {
                    let reverse = dispatcher.reverse.get().ok_or_else(|| {
                        std::io::Error::other("DNS selected an unavailable reverse portal")
                    })?;
                    return reverse
                        .open_session(&entry.tag, target)
                        .await
                        .map_err(std::io::Error::other);
                }
                let outbound = entry.protocol.as_ref().expect("portal handled above");
                let admission =
                    super::admission::admit(outbound, "dns", target, dispatcher.dns.as_ref())
                        .await
                        .map_err(std::io::Error::other)?;
                let resolved = match admission {
                    crate::protocol::freedom::Admission::Allowed(addresses) => addresses,
                    crate::protocol::freedom::Admission::Blocked(delay) => {
                        tokio::time::sleep(delay).await;
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::PermissionDenied,
                            "DNS target blocked by freedom final rule",
                        ));
                    }
                };
                if matches!(outbound, crate::config::Outbound::Masque { .. }) {
                    return dispatcher
                        .masque_stream(&entry.spec, target)
                        .await
                        .map(|(stream, _)| stream)
                        .map_err(std::io::Error::other);
                }
                if entry.mux.as_ref().is_some_and(|mux| mux.tcp.is_some()) {
                    return dispatcher
                        .mux_open_stream(&entry, target)
                        .await
                        .map_err(std::io::Error::other);
                }
                let counters = dispatcher
                    .stats
                    .as_ref()
                    .map(|stats| {
                        stats.outbound_counters(&entry.tag, dispatcher.policy.for_system().stats)
                    })
                    .unwrap_or_default();
                super::establish(
                    &dispatcher,
                    outbound,
                    &entry.transport,
                    target,
                    resolved.as_deref(),
                    counters,
                    &entry.spec,
                )
                .await
                .map(|(stream, _)| stream)
                .map_err(std::io::Error::other)
            };
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "DNS runtime stopped")),
                result = tokio::time::timeout(super::DIAL_TIMEOUT.min(dispatcher.policy.for_level(0).timeouts.connection_idle), operation) => result.map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "DNS outbound dial timed out"))?,
            }
        })
    }

    fn exchange_udp<'a>(
        &'a self,
        tag: &'a str,
        target: &'a crate::address::Destination,
        query: &'a [u8],
    ) -> crate::dns::app_network::NetworkFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let dispatcher = self
                .dispatcher
                .upgrade()
                .ok_or_else(|| std::io::Error::other("DNS dispatcher stopped"))?;
            let operation = async {
                let udp = dispatcher
                    .udp
                    .as_ref()
                    .ok_or_else(|| std::io::Error::other("DNS UDP dispatcher unavailable"))?;
                // Go replaces the inbound with its tag alone. Internal
                // exchanges own fresh leases, so no fabricated source is needed.
                let context = super::udp::DispatchContext {
                    session: Some(super::udp::SessionMetadata::default()),
                    destination: target.clone(),
                    source: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
                    inbound_tag: tag.into(),
                    user: "".into(),
                    network: "udp",
                };
                let action = udp.dispatch_internal(context, query, None, true).await?;
                let request = crate::dns::wire::decode(query).map_err(std::io::Error::other)?;
                let question = &request.questions[0];
                match action {
                    super::udp::DispatchAction::Drop => {
                        std::future::pending::<()>().await;
                        unreachable!()
                    }
                    super::udp::DispatchAction::Xudp { lease } => {
                        let lease = DnsXudpLease(lease);
                        lease
                            .0
                            .send(
                                crate::mux::Target::from_destination(
                                    crate::mux::Network::Udp,
                                    target,
                                ),
                                query,
                            )
                            .await?;
                        loop {
                            let (_, response) = lease.0.recv().await.ok_or_else(|| {
                                std::io::Error::new(
                                    std::io::ErrorKind::UnexpectedEof,
                                    "DNS XUDP session closed",
                                )
                            })?;
                            if dns_response_matches(&response, request.header.id, question) {
                                return Ok(response);
                            }
                        }
                    }
                    action => {
                        let (target, counters) = match action {
                            super::udp::DispatchAction::Direct(target) => {
                                (target, Default::default())
                            }
                            super::udp::DispatchAction::TrackedDirect {
                                target, counters, ..
                            } => (target, counters),
                            _ => unreachable!(),
                        };
                        let socket = tokio::net::UdpSocket::bind(if target.is_ipv4() {
                            "0.0.0.0:0"
                        } else {
                            "[::]:0"
                        })
                        .await?;
                        socket.connect(target).await?;
                        counters.add_uplink(query.len());
                        if socket.send(query).await? != query.len() {
                            return Err(std::io::Error::other("short DNS UDP send"));
                        }
                        let mut buffer = vec![0; crate::dns::wire::MAX_MESSAGE_SIZE];
                        loop {
                            let size = socket.recv(&mut buffer).await?;
                            counters.add_downlink(size);
                            if dns_response_matches(&buffer[..size], request.header.id, question) {
                                buffer.truncate(size);
                                return Ok(buffer);
                            }
                        }
                    }
                }
            };
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "DNS runtime stopped")),
                result = tokio::time::timeout(super::udp::Limits::default().operation_timeout.min(dispatcher.policy.for_level(0).timeouts.connection_idle), operation) => result.map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "DNS UDP exchange timed out"))?,
            }
        })
    }
}

fn dns_response_matches(bytes: &[u8], id: u16, question: &crate::dns::Question) -> bool {
    crate::dns::wire::decode_question_section(bytes).is_ok_and(|response| {
        response.header.id == id
            && response.header.is_response()
            && response.header.opcode() == 0
            && response.questions.len() == 1
            && response.questions[0]
                .name
                .eq_ignore_ascii_case(&question.name)
            && response.questions[0].record_type == question.record_type
            && response.questions[0].class == question.class
    })
}

/// `DnsQuery` over the configured DNS app (Go's dns.Client).
pub(super) struct DnsAppQuery(pub Arc<crate::dns::app::DnsApp>);

impl crate::protocol::dns_proxy::DnsQuery for DnsAppQuery {
    fn lookup(
        &self,
        domain: &str,
        ipv4: bool,
        ipv6: bool,
    ) -> crate::protocol::dns_proxy::DnsLookupFuture {
        let app = self.0.clone();
        let domain = domain.to_owned();
        Box::pin(async move {
            let options = if ipv4 && !ipv6 {
                crate::dns::QueryOptions::IPV4
            } else if ipv6 && !ipv4 {
                crate::dns::QueryOptions::IPV6
            } else {
                crate::dns::QueryOptions::default()
            };
            let result = app
                .lookup_ip(&domain, options)
                .await
                .map_err(std::io::Error::other)?;
            // Go's ErrEmptyResponse answers an empty NOERROR, not an error.
            Ok(result.ips)
        })
    }
}

/// `DnsForwardDial` over the runtime's outbound establish path (Go's
/// internet.Dialer.Dial for the rewrite server).
pub(super) struct RuntimeDial(pub Arc<super::Dispatcher>);

impl crate::protocol::dns_proxy::DnsForwardDial for RuntimeDial {
    fn dial_forward(
        &self,
        destination: &crate::address::Destination,
    ) -> crate::protocol::dns_proxy::DnsDialFuture {
        let dispatcher = self.0.clone();
        let destination = destination.clone();
        Box::pin(async move {
            let (selected, _routed) = dispatcher
                .select_route(
                    &crate::router::RouteContext {
                        destination: &destination,
                        source: std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
                        inbound_tag: "dns",
                        user: "",
                        network: "tcp",
                    },
                    None,
                    true,
                )
                .await;
            let entry = dispatcher
                .outbound_snapshot(selected)
                .ok_or_else(|| std::io::Error::other("dns forward selected a missing outbound"))?;
            let outbound = entry
                .protocol
                .as_ref()
                .ok_or_else(|| std::io::Error::other("dns forward selected a portal"))?;
            let transport = &entry.transport;
            let (stream, _) = super::establish(
                &dispatcher,
                outbound,
                transport,
                &destination,
                None,
                Default::default(),
                &entry.spec,
            )
            .await
            .map_err(std::io::Error::other)?;
            Ok(stream)
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{
        net::{IpAddr, SocketAddr},
        sync::{Arc, Mutex},
    };

    use tokio::{net::UdpSocket, task::JoinHandle, time::timeout};

    use super::super::udp_routing;
    use super::*;
    use crate::dns::{RecordType, wire};

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    /// Local UDP DNS fixture, built like `dns/app.rs`'s own tests: answers
    /// every query with `answers` filtered to the queried family and wrapped
    /// by `wire::encode_response`, recording (name, record type) per query.
    struct UdpFixture {
        address: SocketAddr,
        log: Arc<Mutex<Vec<(String, u16)>>>,
        task: JoinHandle<()>,
    }

    impl UdpFixture {
        async fn start(answers: Vec<IpAddr>, ttl: u32, code: u16) -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let address = socket.local_addr().unwrap();
            let log = Arc::new(Mutex::new(Vec::new()));
            let logger = log.clone();
            let task = tokio::spawn(async move {
                let mut buffer = [0; 512];
                while let Ok((size, peer)) = socket.recv_from(&mut buffer).await {
                    let Ok(query) = wire::decode(&buffer[..size]) else {
                        continue;
                    };
                    let question = query.questions[0].clone();
                    let ips: Vec<IpAddr> = answers
                        .iter()
                        .copied()
                        .filter(|answer| {
                            (question.record_type == RecordType::A) == answer.is_ipv4()
                        })
                        .collect();
                    logger
                        .lock()
                        .unwrap()
                        .push((question.name.clone(), question.record_type.0));
                    let Ok(response) = wire::encode_response(
                        query.header.id,
                        &question,
                        &ips,
                        ttl,
                        code,
                        None,
                        wire::MAX_MESSAGE_SIZE,
                    ) else {
                        continue;
                    };
                    let _ = socket.send_to(&response, peer).await;
                }
            });
            Self { address, log, task }
        }

        fn types(&self) -> Vec<u16> {
            self.log
                .lock()
                .unwrap()
                .iter()
                .map(|(_, kind)| *kind)
                .collect()
        }
    }

    impl Drop for UdpFixture {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn app(fixture: &UdpFixture) -> Arc<DnsApp> {
        Arc::new(
            DnsApp::from_value(&serde_json::json!({
                "servers": [
                    {"address": "127.0.0.1", "port": fixture.address.port(), "timeoutMs": 500}
                ]
            }))
            .unwrap(),
        )
    }

    async fn resolve(
        resolver: &Arc<dyn udp_routing::UdpResolver>,
        host: &str,
    ) -> std::io::Result<Vec<IpAddr>> {
        timeout(
            std::time::Duration::from_secs(5),
            resolver.resolve(host.to_owned()),
        )
        .await
        .expect("resolve bounded")
    }

    #[tokio::test]
    async fn resolver_answers_through_the_configured_app() {
        let fixture = UdpFixture::start(vec![ip("192.0.2.10"), ip("2001:db8::10")], 60, 0).await;
        let resolver = resolver(app(&fixture));
        let ips = resolve(&resolver, "www.test").await.unwrap();
        assert_eq!(ips, [ip("192.0.2.10"), ip("2001:db8::10")]);
        let mut types = fixture.types();
        types.sort_unstable();
        assert_eq!(types, [1, 28]);
    }

    #[tokio::test]
    async fn routing_resolver_excludes_fake_leases_and_queries_configured_dns() {
        let fixture = UdpFixture::start(vec![ip("192.0.2.10"), ip("2001:db8::10")], 60, 0).await;
        let app = Arc::new(DnsApp::from_value(&serde_json::json!({
            "servers": ["fakedns", {"address":"127.0.0.1", "port":fixture.address.port(), "timeoutMs":500}]
        })).unwrap());
        let resolver = resolver(app.clone());
        let ordinary = resolve(&resolver, "routing.test").await.unwrap();
        assert!(
            ordinary
                .iter()
                .all(|address| app.fake_dns_domain(*address).is_some())
        );
        assert!(fixture.types().is_empty());
        let real = timeout(
            std::time::Duration::from_secs(5),
            resolver.resolve_routing("routing.test".into()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(real, [ip("192.0.2.10"), ip("2001:db8::10")]);
        let mut types = fixture.types();
        types.sort_unstable();
        assert_eq!(types, [1, 28]);
    }

    #[tokio::test]
    async fn skipped_fake_dns_does_not_change_real_dns_error_kind() {
        let fixture = UdpFixture::start(vec![], 60, 3).await;
        let app = DnsApp::from_value(&serde_json::json!({
            "servers":["fakedns", {"address":"127.0.0.1", "port":fixture.address.port(), "timeoutMs":500}]
        })).unwrap();
        let error = app
            .lookup_real_ip("missing.test", QueryOptions::BOTH)
            .await
            .unwrap_err();
        assert!(
            matches!(
                error.downcast_ref::<crate::dns::DnsError>(),
                Some(crate::dns::DnsError::ResponseCode(3))
            ),
            "{error:#}"
        );
    }

    #[tokio::test]
    async fn app_query_strategy_narrows_the_resolver_families() {
        let fixture = UdpFixture::start(vec![ip("192.0.2.11"), ip("2001:db8::11")], 60, 0).await;
        let app = Arc::new(
            DnsApp::from_value(&serde_json::json!({
                "queryStrategy": "UseIPv4",
                "servers": [
                    {"address": "127.0.0.1", "port": fixture.address.port(), "timeoutMs": 500}
                ]
            }))
            .unwrap(),
        );
        let ips = resolve(&resolver(app), "v4only.test").await.unwrap();
        assert_eq!(ips, [ip("192.0.2.11")]);
        assert_eq!(fixture.types(), [1]);
    }

    #[tokio::test]
    async fn app_errors_propagate_without_system_fallback() {
        let nxdomain = UdpFixture::start(vec![], 60, 3).await;
        let error = resolve(&resolver(app(&nxdomain)), "nx.test")
            .await
            .unwrap_err();
        // Go's "returning nil for domain" wrapper, carried by the app error.
        assert!(
            error
                .to_string()
                .contains("returning nil for domain nx.test"),
            "{error}"
        );
        // The app's policy error is returned verbatim every time, never
        // retried against the system resolver.
        assert_eq!(
            resolve(&resolver(app(&nxdomain)), "nx.test")
                .await
                .unwrap_err()
                .to_string(),
            error.to_string()
        );
    }
}
