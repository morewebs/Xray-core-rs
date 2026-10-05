//! app/router/webhook.go: per-rule notification ownership and fixed-window dedup.
use super::RouteContext;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::task::JoinSet;

#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WebhookConfig {
    pub url: String,
    pub deduplication: u32,
    pub headers: BTreeMap<String, String>,
}
impl<'de> Deserialize<'de> for WebhookConfig {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(d)?;
        let fields = value
            .as_object()
            .ok_or_else(|| serde::de::Error::custom("webhook must be an object"))?;
        let mut result = Self::default();
        for (name, value) in fields {
            match name.to_ascii_lowercase().as_str() {
                "url" => {
                    if !value.is_null() {
                        result.url = serde_json::from_value(value.clone())
                            .map_err(serde::de::Error::custom)?;
                    }
                }
                "deduplication" => {
                    if !value.is_null() {
                        result.deduplication = serde_json::from_value(value.clone())
                            .map_err(serde::de::Error::custom)?;
                    }
                }
                "headers" => {
                    if !value.is_null() {
                        let values = value.as_object().ok_or_else(|| {
                            serde::de::Error::custom("webhook headers must be an object")
                        })?;
                        for (name, value) in values {
                            let value = if value.is_null() {
                                String::new()
                            } else {
                                serde_json::from_value(value.clone())
                                    .map_err(serde::de::Error::custom)?
                            };
                            result.headers.insert(name.clone(), value);
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(result)
    }
}
/// Options remain nullable and serialize every field, as the source pointer fields do.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Event {
    pub email: Option<String>,
    pub level: Option<u32>,
    pub protocol: Option<String>,
    pub network: Option<String>,
    pub source: Option<String>,
    pub destination: Option<String>,
    pub original_target: Option<String>,
    pub route_target: Option<String>,
    pub inbound_tag: Option<String>,
    pub inbound_name: Option<String>,
    pub inbound_local: Option<String>,
    pub outbound_tag: Option<String>,
    #[serde(rename = "ts")]
    pub timestamp: i64,
}
tokio::task_local! {static SESSION:Event;}
pub(crate) async fn with_session<F: std::future::Future>(event: Event, future: F) -> F::Output {
    SESSION.scope(event, future).await
}
impl Event {
    pub(crate) fn from_route(
        context: &RouteContext<'_>,
        protocol: Option<&str>,
        outbound: &str,
    ) -> Self {
        let mut event = SESSION.try_with(Clone::clone).unwrap_or_default();
        event.email = (!context.user.is_empty()).then(|| context.user.to_owned());
        event.protocol = Some(protocol.unwrap_or_default().into());
        event.network = Some(context.network.into());
        event.source = (!(context.source.ip().is_unspecified() && context.source.port() == 0))
            .then(|| context.source.to_string());
        event.destination = Some(context.destination.to_string());
        event.inbound_tag = Some(context.inbound_tag.into());
        event.outbound_tag = Some(outbound.into());
        event.timestamp = now();
        event
    }
    pub(crate) fn from_wire(
        wire: &xray_proto::xray::app::router::command::RoutingContext,
        outbound: &str,
    ) -> Self {
        fn ip(bytes: &[u8]) -> Option<std::net::IpAddr> {
            match bytes.len() {
                4 => Some(std::net::IpAddr::from(<[u8; 4]>::try_from(bytes).ok()?)),
                16 => Some(std::net::IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?)),
                _ => None,
            }
        }
        let join = |bytes: &[Vec<u8>], port: u32| {
            bytes
                .first()
                .and_then(|bytes| ip(bytes))
                .map(|ip| std::net::SocketAddr::new(ip, port as u16).to_string())
        };
        let destination = if wire.target_domain.is_empty() {
            join(&wire.target_i_ps, wire.target_port)
        } else {
            Some(if wire.target_domain.contains(':') {
                format!("[{}]:{}", wire.target_domain, wire.target_port as u16)
            } else {
                format!("{}:{}", wire.target_domain, wire.target_port as u16)
            })
        };
        Self {
            email: (!wire.user.is_empty()).then(|| wire.user.clone()),
            protocol: Some(wire.protocol.clone()),
            network: Some(
                match wire.network {
                    2 => "tcp",
                    3 => "udp",
                    4 => "unix",
                    _ => "unknown",
                }
                .into(),
            ),
            source: join(&wire.source_i_ps, wire.source_port),
            destination,
            inbound_local: join(&wire.local_i_ps, wire.local_port),
            inbound_tag: Some(wire.inbound_tag.clone()),
            outbound_tag: Some(outbound.into()),
            timestamp: now(),
            ..Default::default()
        }
    }
}
fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
#[derive(Debug, Default)]
struct State {
    closed: bool,
    finished: bool,
    seen: HashMap<String, Instant>,
    last_sweep: Option<Instant>,
    tasks: JoinSet<()>,
}
#[derive(Debug)]
pub(crate) struct Notifier {
    config: WebhookConfig,
    state: Mutex<State>,
    close_gate: tokio::sync::Mutex<()>,
    transport: Arc<Mutex<Option<Arc<PostClient>>>>,
}
impl Notifier {
    pub(crate) fn new(config: &WebhookConfig) -> Option<Arc<Self>> {
        (!config.url.is_empty()).then(|| {
            Arc::new(Self {
                config: config.clone(),
                state: Default::default(),
                close_gate: Default::default(),
                transport: Default::default(),
            })
        })
    }
    pub(crate) fn fire(&self, event: Event) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            tracing::warn!("webhook requires an active runtime");
            return;
        };
        let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
        while state.tasks.try_join_next().is_some() {}
        let email = event.email.as_deref().unwrap_or_default();
        let ttl = Duration::from_secs(u64::from(self.config.deduplication));
        let instant = Instant::now();
        if !ttl.is_zero() && !email.is_empty() {
            if state
                .last_sweep
                .is_none_or(|last| instant.duration_since(last) >= ttl)
            {
                state
                    .seen
                    .retain(|_, time| instant.duration_since(*time) < ttl);
                state.last_sweep = Some(instant);
            }
            if state
                .seen
                .get(email)
                .is_some_and(|last| instant.duration_since(*last) < ttl)
            {
                return;
            }
            state.seen.insert(email.into(), instant);
        }
        if state.closed {
            return;
        }
        let config = self.config.clone();
        let transport = self.transport.clone();
        state.tasks.spawn_on(
            async move {
                let client = {
                    let mut value = transport.lock().unwrap_or_else(|p| p.into_inner());
                    if value.is_none() {
                        match PostClient::new(&config.url) {
                            Ok(client) => *value = Some(Arc::new(client)),
                            Err(error) => {
                                tracing::info!(%error,"webhook client creation failed");
                                return;
                            }
                        }
                    }
                    value.as_ref().unwrap().clone()
                };
                if let Err(error) =
                    tokio::time::timeout(Duration::from_secs(5), client.post(&config, &event))
                        .await
                        .context("webhook5-second timeout")
                        .and_then(|result| result)
                {
                    tracing::info!(%error,"webhook POST failed");
                }
            },
            &handle,
        );
    }
    pub(crate) async fn close(&self) {
        // Keep JoinSet in the actor across awaits. Canceling a management RPC
        // neither aborts nor detaches the admitted POSTs; a later close resumes.
        let _gate = self.close_gate.lock().await;
        {
            let mut state = self.state.lock().unwrap_or_else(|p| p.into_inner());
            state.closed = true;
            if state.finished {
                return;
            }
        }
        loop {
            let task = std::future::poll_fn(|cx| {
                self.state
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .tasks
                    .poll_join_next(cx)
            })
            .await;
            if task.is_none() {
                break;
            }
        }
        self.transport
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        self.state
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .finished = true;
    }
}
#[derive(Debug)]
struct PostClient {
    url: reqwest::Url,
    unix: Option<crate::transport::http_unix::Client>,
    client: Option<reqwest::Client>,
}
impl PostClient {
    fn new(raw: &str) -> Result<Self> {
        let (url, socket) = crate::transport::http_unix::split_url(raw);
        let url = reqwest::Url::parse(&url)?;
        let unix = socket
            .as_deref()
            .map(crate::transport::http_unix::Client::new)
            .transpose()?;
        let client = if unix.is_none() {
            let tls = crate::transport::tls::TlsSettings::default().build_client_config()?;
            Some(
                reqwest::Client::builder()
                    .use_preconfigured_tls((*tls).clone())
                    .redirect(reqwest::redirect::Policy::none())
                    .build()?,
            )
        } else {
            None
        };
        Ok(Self { url, unix, client })
    }
    async fn post(&self, config: &WebhookConfig, event: &Event) -> Result<()> {
        let mut url = self.url.clone();
        let initial = url.clone();
        let unix = &self.unix;
        let client = &self.client;
        let mut original = BTreeMap::from([("content-type".into(), "application/json".into())]);
        for (name, value) in &config.headers {
            original.insert(name.to_ascii_lowercase(), value.clone());
        }
        let body = serde_json::to_vec(event)?;
        let mut method = "POST";
        let mut referer: Option<String> = None;
        for hop in 0..10 {
            ensure!(
                matches!(url.scheme(), "http" | "https"),
                "unsupported webhook URL scheme"
            );
            let mut headers = original.clone();
            if method == "GET" {
                headers.remove("content-type");
                headers.remove("content-length");
            }
            if !sensitive_allowed(&initial, &url) {
                for name in ["authorization", "www-authenticate", "cookie", "cookie2"] {
                    headers.remove(name);
                }
            }
            if let Some(referer) = &referer {
                headers.insert("referer".into(), referer.clone());
            }
            let payload = if method == "POST" {
                body.as_slice()
            } else {
                &[]
            };
            let (status, location) = if let Some(unix) = unix {
                let (status, response) = unix.send(&url, method, &headers, payload).await?;
                (status, response.get("location").cloned())
            } else {
                let client = client.as_ref().unwrap();
                let mut request =
                    client.request(reqwest::Method::from_bytes(method.as_bytes())?, url.clone());
                headers
                    .entry("user-agent".into())
                    .or_insert_with(|| "Go-http-client/1.1".into());
                for (name, value) in &headers {
                    if !matches!(
                        name.as_str(),
                        "host" | "content-length" | "transfer-encoding"
                    ) {
                        request = request.header(name, value);
                    }
                }
                if !payload.is_empty() {
                    request = request.body(payload.to_vec());
                }
                let mut response = request.send().await?;
                let status = response.status().as_u16();
                let location = response
                    .headers()
                    .get("location")
                    .map(|v| v.to_str().map(str::to_owned))
                    .transpose()?;
                while response.chunk().await?.is_some() {}
                (status, location)
            };
            if matches!(status, 301 | 302 | 303 | 307 | 308)
                && let Some(location) = location.filter(|value| !value.is_empty())
            {
                ensure!(hop < 9, "stopped after10 redirects");
                let next = url.join(&location)?;
                referer = if url.scheme() == "https" && next.scheme() == "http" {
                    None
                } else {
                    let mut value = url.clone();
                    value.set_username("").ok();
                    value.set_password(None).ok();
                    Some(value.to_string())
                };
                if matches!(status, 301 | 302 | 303) {
                    method = "GET";
                }
                url = next;
                continue;
            }
            if status >= 400 {
                tracing::warn!(status, "webhook POST returned error status");
            }
            return Ok(());
        }
        anyhow::bail!("stopped after10 redirects")
    }
}
impl Drop for PostClient {
    fn drop(&mut self) {
        if let Some(unix) = &self.unix {
            unix.close_idle();
        }
    }
}
fn sensitive_allowed(initial: &reqwest::Url, target: &reqwest::Url) -> bool {
    let a = initial.host_str().unwrap_or_default();
    let b = target.host_str().unwrap_or_default();
    b == a
        || (!a.contains(':')
            && b.strip_suffix(a)
                .is_some_and(|prefix| prefix.ends_with('.')))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    #[test]
    fn builder_case_null_unknown_and_invalid_url_follow_source_admission() {
        let config:WebhookConfig=serde_json::from_value(serde_json::json!({"URL":"not-a-valid-url","DEDUPLICATION":7,"HEADERS":{"X-Null":null},"future":true})).unwrap();
        assert_eq!(config.url, "not-a-valid-url");
        assert_eq!(config.deduplication, 7);
        assert_eq!(config.headers["X-Null"], "");
        assert!(Notifier::new(&config).is_some());
        assert!(Notifier::new(&WebhookConfig::default()).is_none());
        assert!(
            serde_json::from_value::<WebhookConfig>(serde_json::json!({"deduplication":-1}))
                .is_err()
        );
    }
    #[test]
    fn raw_api_event_preserves_first_ipv6_domain_precedence_and_null_session_fields() {
        let wire = xray_proto::xray::app::router::command::RoutingContext {
            network: 3,
            source_i_ps: vec![
                std::net::Ipv6Addr::LOCALHOST.octets().to_vec(),
                vec![127, 0, 0, 1],
            ],
            source_port: 19,
            target_domain: "fixture.test".into(),
            target_i_ps: vec![vec![192, 0, 2, 1]],
            target_port: 53,
            local_i_ps: vec![vec![127, 0, 0, 2]],
            local_port: 23,
            ..Default::default()
        };
        let event = serde_json::to_value(Event::from_wire(&wire, "selected")).unwrap();
        assert_eq!(event["source"], "[::1]:19");
        assert_eq!(event["destination"], "fixture.test:53");
        assert_eq!(event["inboundLocal"], "127.0.0.2:23");
        for field in [
            "email",
            "level",
            "inboundName",
            "originalTarget",
            "routeTarget",
        ] {
            assert!(event[field].is_null());
        }
        assert_eq!(event.as_object().unwrap().len(), 13);
    }
    async fn request(
        reader: &mut tokio::io::BufReader<tokio::net::TcpStream>,
    ) -> serde_json::Value {
        use tokio::io::AsyncBufReadExt;
        let mut length = 0;
        loop {
            let mut line = String::new();
            assert!(reader.read_line(&mut line).await.unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            if let Some((name, value)) = line.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                length = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).await.unwrap();
        serde_json::from_slice(&body).unwrap()
    }
    #[tokio::test]
    async fn canceled_close_retains_admitted_post_and_following_close_drains_and_drops_idle_socket()
    {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = WebhookConfig {
            url: format!("http://{}/event", listener.local_addr().unwrap()),
            ..Default::default()
        };
        let actor = Notifier::new(&config).unwrap();
        let (received, receive) = tokio::sync::oneshot::channel();
        let (release, wait) = tokio::sync::oneshot::channel();
        let worker = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = tokio::io::BufReader::new(stream);
            let event = request(&mut reader).await;
            received.send(event).unwrap();
            wait.await.unwrap();
            reader
                .get_mut()
                .write_all(b"HTTP/1.1 503 Fixture\r\nContent-Length: 0\r\n\r\n")
                .await
                .unwrap();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), reader.read_u8())
                    .await
                    .unwrap()
                    .unwrap_err()
                    .kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        });
        actor.fire(Event {
            email: Some("admitted".into()),
            ..Default::default()
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), receive)
                .await
                .unwrap()
                .unwrap()["email"],
            "admitted"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(25), actor.close())
                .await
                .is_err()
        );
        {
            let state = actor.state.lock().unwrap();
            assert!(state.closed && !state.finished);
            assert_eq!(state.tasks.len(), 1);
        }
        actor.fire(Event {
            email: Some("retired".into()),
            ..Default::default()
        });
        assert_eq!(actor.state.lock().unwrap().tasks.len(), 1);
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), actor.close())
            .await
            .unwrap();
        worker.await.unwrap();
        assert!(actor.state.lock().unwrap().finished);
    }
    #[tokio::test]
    async fn fixed_windows_are_email_case_sensitive_and_anonymous_posts_reuse_pooled_connection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let config = WebhookConfig {
            url: format!("http://{}/event", listener.local_addr().unwrap()),
            deduplication: 60,
            ..Default::default()
        };
        let actor = Notifier::new(&config).unwrap();
        let (send, mut received) = tokio::sync::mpsc::unbounded_channel();
        let worker = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let mut reader = tokio::io::BufReader::new(stream);
            for _ in 0..6 {
                let event = request(&mut reader).await;
                reader
                    .get_mut()
                    .write_all(b"HTTP/1.1 200 Fixture\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
                send.send(event["email"].clone()).unwrap();
            }
        });
        for email in [Some("A"), Some("a"), None, None] {
            actor.fire(Event {
                email: email.map(str::to_owned),
                ..Default::default()
            });
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(2), received.recv())
                    .await
                    .unwrap()
                    .unwrap(),
                email.map_or(serde_json::Value::Null, |email| serde_json::json!(email))
            );
            // Wait for response drain and pool return, not merely server receipt.
            std::future::poll_fn(|cx| {
                let mut state = actor.state.lock().unwrap();
                if state.tasks.is_empty() {
                    return std::task::Poll::Ready(());
                }
                match state.tasks.poll_join_next(cx) {
                    std::task::Poll::Ready(_) => std::task::Poll::Ready(()),
                    std::task::Poll::Pending => std::task::Poll::Pending,
                }
            })
            .await;
        }
        actor.fire(Event {
            email: Some("A".into()),
            ..Default::default()
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(25), received.recv())
                .await
                .is_err()
        );
        actor
            .state
            .lock()
            .unwrap()
            .seen
            .insert("A".into(), Instant::now() - Duration::from_secs(61));
        actor.fire(Event {
            email: Some("A".into()),
            ..Default::default()
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), received.recv())
                .await
                .unwrap()
                .unwrap(),
            "A"
        );
        std::future::poll_fn(|cx| actor.state.lock().unwrap().tasks.poll_join_next(cx)).await;
        actor.fire(Event {
            email: Some("B".into()),
            ..Default::default()
        });
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(2), received.recv())
                .await
                .unwrap()
                .unwrap(),
            "B"
        );
        tokio::time::timeout(Duration::from_secs(2), actor.close())
            .await
            .unwrap();
        worker.await.unwrap();
    }
}
