//! XHTTP connection-multiplexing policy (`xmux`).
//!
//! Source: `transport/internet/splithttp/config.go` (XmuxConfig and its
//! normalized getters), `transport/internet/splithttp/mux.go` (XmuxManager,
//! XmuxClient), `transport/internet/splithttp/dialer.go` (where the client is
//! acquired, held for the connection lifetime, and rotated per request), and
//! `infra/conf/transport_method.go` plus `infra/conf/common.go` (JSON keys,
//! range syntax, defaults and validation).
//!
//! The manager never blocks: like Go it only decides which logical client (one
//! HTTP connection identity) a request or connection belongs to, creating a new
//! one when the configured shape says so. [`Manager`] is therefore shared by
//! every XHTTP connection that uses the same settings, exactly as Go's
//! `globalDialerMap` shares one manager per (destination, streamSettings).

use std::{
    io,
    sync::atomic::{AtomicI32, Ordering},
    time::{Duration, Instant},
};

use rand::Rng;
use serde_json::Value;

use super::invalid;

/// Go `Int32Range`: an inclusive integer range parsed from `"from-to"`, a
/// plain integer, or an empty string (0). `From`/`To` are ordered, and
/// [`IntRange::rand`] reproduces Go's `crypto.RandBetween`, whose upper bound
/// is exclusive and which collapses a span of one to its lower bound.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IntRange {
    from: i32,
    to: i32,
}

impl IntRange {
    const ZERO: Self = Self { from: 0, to: 0 };

    fn parse(value: &Value) -> io::Result<Self> {
        let (left, right) = if let Some(number) = value.as_i64() {
            let number =
                i32::try_from(number).map_err(|_| invalid("XHTTP xmux range exceeds int32"))?;
            (number, number)
        } else if let Some(text) = value.as_str() {
            parse_range_string(text)?
        } else {
            return Err(invalid(
                "Invalid integer range, expected either string of form \"1-2\" or plain integer.",
            ));
        };
        Ok(Self {
            from: left.min(right),
            to: left.max(right),
        })
    }

    fn rand(self) -> i32 {
        let span = i64::from(self.to) - i64::from(self.from);
        if span <= 1 {
            return self.from;
        }
        self.from + rand::thread_rng().gen_range(0..span) as i32
    }
}

/// Go's `ParseRangeString`/`splitFromSecondDash`: negative bounds are valid.
fn parse_range_string(text: &str) -> io::Result<(i32, i32)> {
    if let Ok(value) = text.parse::<i32>() {
        return Ok((value, value));
    }
    if text.is_empty() {
        return Ok((0, 0));
    }
    let pair = if text.starts_with('-') {
        // "-114-514" and "-1919--810": the first dash belongs to a negative
        // lower bound, so split after the second dash.
        let parts: Vec<_> = text.splitn(3, '-').collect();
        match parts.as_slice() {
            [first, second, rest] => Some((format!("{first}-{second}"), (*rest).to_owned())),
            _ => None,
        }
    } else {
        text.split_once('-')
            .map(|(left, right)| (left.to_owned(), right.to_owned()))
    };
    let Some((left, right)) = pair else {
        return Err(invalid(
            "Invalid integer range, expected either string of form \"1-2\" or plain integer.",
        ));
    };
    match (left.parse::<i32>(), right.parse::<i32>()) {
        (Ok(left), Ok(right)) => Ok((left, right)),
        _ => Err(invalid(
            "Invalid integer range, expected either string of form \"1-2\" or plain integer.",
        )),
    }
}

/// Go `Int32Range` parser shared with the XHTTP session-ID length setting:
/// plain integer, `"from-to"` (negatives allowed), empty string (0), bounds
/// ordered. The caller applies Go's normalized-getter defaults.
pub(crate) fn parse_int_range(value: Option<&Value>) -> io::Result<Option<(i32, i32)>> {
    value
        .filter(|value| !value.is_null())
        .map(|value| IntRange::parse(value).map(|range| (range.from, range.to)))
        .transpose()
}

/// Go `crypto.RandBetween` over an i32 range (half-open, collapses span 1).
pub(crate) fn rand_between(from: i32, to: i32) -> i32 {
    IntRange {
        from: from.min(to),
        to: from.max(to),
    }
    .rand()
}

/// Validated `xmux` settings. `None` is Go's nil `*RangeConfig`, which its
/// normalized getters turn into 0..0; the JSON `Build` path materializes the
/// documented defaults instead (see [`Config::from_json`]). The derived zero
/// value is the XmuxConfig Go's dialer sees when the protobuf message is
/// absent: every getter normalizes to 0..0 and the manager applies no limits.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    max_concurrency: Option<IntRange>,
    max_connections: Option<IntRange>,
    c_max_reuse_times: Option<IntRange>,
    h_max_request_times: Option<IntRange>,
    h_max_reusable_secs: Option<IntRange>,
    h_keep_alive_period: i64,
}

impl Config {
    /// `SplitHTTPConfig.Build`'s Xmux arm: parse, validate the mutual
    /// exclusion, then apply Go's all-zero defaults.
    pub fn from_json(value: Option<&Value>) -> io::Result<Self> {
        let mut config = Self::default();
        let Some(value) = value.filter(|value| !value.is_null()) else {
            return Ok(Self::default().with_build_defaults());
        };
        let object = value
            .as_object()
            .ok_or_else(|| invalid("XHTTP xmux must be an object"))?;
        let range = |key: &str| -> io::Result<Option<IntRange>> {
            object
                .get(key)
                .filter(|value| !value.is_null())
                .map(IntRange::parse)
                .transpose()
        };
        config.max_concurrency = range("maxConcurrency")?;
        config.max_connections = range("maxConnections")?;
        config.c_max_reuse_times = range("cMaxReuseTimes")?;
        config.h_max_request_times = range("hMaxRequestTimes")?;
        config.h_max_reusable_secs = range("hMaxReusableSecs")?;
        if let Some(value) = object.get("hKeepAlivePeriod").filter(|v| !v.is_null()) {
            config.h_keep_alive_period = value
                .as_i64()
                .ok_or_else(|| invalid("hKeepAlivePeriod must be an integer"))?;
        }
        if config.upper("max_connections") > 0 && config.upper("max_concurrency") > 0 {
            return Err(invalid(
                "maxConnections cannot be specified together with maxConcurrency",
            ));
        }
        Ok(config.with_build_defaults())
    }

    fn upper(&self, field: &str) -> i32 {
        self.range(field).unwrap_or(IntRange::ZERO).to
    }

    fn range(&self, field: &str) -> Option<IntRange> {
        match field {
            "max_concurrency" => self.max_concurrency,
            "max_connections" => self.max_connections,
            "c_max_reuse_times" => self.c_max_reuse_times,
            "h_max_request_times" => self.h_max_request_times,
            "h_max_reusable_secs" => self.h_max_reusable_secs,
            other => unreachable!("unknown xmux range {other}"),
        }
    }

    /// Go `Build`: `if c.Xmux == (XmuxConfig{})` — every range zero (absent or
    /// explicitly zero) and no keepalive — becomes the documented defaults.
    fn with_build_defaults(self) -> Self {
        let zero = self.range_is_zero("max_concurrency")
            && self.range_is_zero("max_connections")
            && self.range_is_zero("c_max_reuse_times")
            && self.range_is_zero("h_max_request_times")
            && self.range_is_zero("h_max_reusable_secs")
            && self.h_keep_alive_period == 0;
        if !zero {
            return self;
        }
        Self {
            max_connections: Some(IntRange { from: 3, to: 3 }),
            h_max_request_times: Some(IntRange { from: 600, to: 900 }),
            h_max_reusable_secs: Some(IntRange {
                from: 1800,
                to: 3000,
            }),
            ..self
        }
    }

    fn range_is_zero(&self, field: &str) -> bool {
        self.range(field)
            .is_none_or(|range| range.from == 0 && range.to == 0)
    }

    /// `hKeepAlivePeriod` is Go's HTTP/2 and HTTP/3 read-idle keepalive. The
    /// native HTTP/1.1 facade sends `Connection: close` exactly like Go's
    /// HTTP/1.1 branch, which ignores the knob too; parsing it keeps Go's
    /// acceptance set instead of dropping the documented key.
    pub fn keep_alive_period(&self) -> Duration {
        Duration::from_secs(u64::try_from(self.h_keep_alive_period.max(0)).unwrap_or(0))
    }

    /// Go's normalized getters: nil ranges behave as 0..0.
    fn normalized(&self, field: &str) -> i32 {
        self.range(field).unwrap_or(IntRange::ZERO).rand()
    }

    /// The materialized ranges, for the protobuf encoder. This is exactly what
    /// [`Config::from_json`] decided, so `xray convert pb` writes what the
    /// decoder accepts instead of re-deriving Go's defaults.
    pub fn ranges(&self) -> Ranges {
        let pair = |range: Option<IntRange>| range.map(|range| (range.from, range.to));
        Ranges {
            max_concurrency: pair(self.max_concurrency),
            max_connections: pair(self.max_connections),
            c_max_reuse_times: pair(self.c_max_reuse_times),
            h_max_request_times: pair(self.h_max_request_times),
            h_max_reusable_secs: pair(self.h_max_reusable_secs),
            h_keep_alive_period: self.h_keep_alive_period,
        }
    }
}

/// The five XmuxConfig ranges after Go's JSON `Build` defaulting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ranges {
    pub max_concurrency: Option<(i32, i32)>,
    pub max_connections: Option<(i32, i32)>,
    pub c_max_reuse_times: Option<(i32, i32)>,
    pub h_max_request_times: Option<(i32, i32)>,
    pub h_max_reusable_secs: Option<(i32, i32)>,
    pub h_keep_alive_period: i64,
}

/// One XHTTP client identity: the connection pool a manager hands out. Go
/// tracks it with `XmuxConn`, `Running`, `leftUsage`, `LeftRequests` and
/// `UnreusableAt`; the native facade has no reusable HTTP client to close, so
/// connection reuse is expressed purely through these counters.
#[derive(Debug)]
pub struct Client {
    running: AtomicI32,
    left_usage: AtomicI32,
    left_requests: AtomicI32,
    unreusable_at: Option<Instant>,
}

impl Client {
    pub fn add_running(&self) {
        self.running.fetch_add(1, Ordering::Relaxed);
    }

    pub fn done_running(&self) {
        let running = self.running.fetch_sub(1, Ordering::Relaxed);
        debug_assert!(running >= 1, "xmux running count underflow");
    }

    pub fn running(&self) -> i32 {
        self.running.load(Ordering::Relaxed)
    }

    /// `LeftRequests.Add(-1) <= 0`: the caller rotates to a fresh client.
    pub fn consume_request(&self) -> i32 {
        self.left_requests.fetch_sub(1, Ordering::Relaxed) - 1
    }

    pub fn requests_left(&self) -> i32 {
        self.left_requests.load(Ordering::Relaxed)
    }

    /// `UnreusableAt != time.Time{} && now.After(UnreusableAt)`.
    pub fn expired(&self, now: Instant) -> bool {
        self.unreusable_at.is_some_and(|at| now > at)
    }

    fn reclaimable(&self, now: Instant) -> bool {
        self.left_usage.load(Ordering::Relaxed) == 0
            || self.requests_left() <= 0
            || self.expired(now)
    }
}

/// Go `XmuxManager`: up to `connections` clients are created eagerly, each
/// client carries at most `concurrency` running requests when that knob is set,
/// and `cMaxReuseTimes`/`hMaxRequestTimes`/`hMaxReusableSecs` decide when a
/// client is discarded.
#[derive(Debug)]
pub struct Manager {
    config: Config,
    concurrency: i32,
    connections: i32,
    clients: Vec<std::sync::Arc<Client>>,
    created: usize,
}

impl Manager {
    pub fn new(config: Config) -> Self {
        let concurrency = config.normalized("max_concurrency");
        let connections = config.normalized("max_connections");
        Self {
            config,
            concurrency,
            connections,
            clients: Vec::new(),
            created: 0,
        }
    }

    fn new_client(&mut self) -> std::sync::Arc<Client> {
        let reuse = self.config.normalized("c_max_reuse_times");
        let requests = self.config.normalized("h_max_request_times");
        let reusable = self.config.normalized("h_max_reusable_secs");
        let client = Client {
            running: AtomicI32::new(0),
            left_usage: AtomicI32::new(if reuse > 0 { reuse - 1 } else { -1 }),
            left_requests: AtomicI32::new(if requests > 0 { requests } else { i32::MAX }),
            unreusable_at: (reusable > 0)
                .then(|| Instant::now() + Duration::from_secs(reusable as u64)),
        };
        let client = std::sync::Arc::new(client);
        self.clients.push(std::sync::Arc::clone(&client));
        self.created += 1;
        client
    }

    /// Go `GetXmuxClient` (called under the manager lock).
    pub fn get(&mut self) -> std::sync::Arc<Client> {
        let now = Instant::now();
        let clients = &mut self.clients;
        clients.retain(|client| !client.reclaimable(now));
        if clients.is_empty() {
            return self.new_client();
        }
        let eager = i32::try_from(clients.len()).unwrap_or(i32::MAX);
        if self.connections > 0 && eager < self.connections {
            return self.new_client();
        }
        let candidates: Vec<_> = if self.concurrency > 0 {
            clients
                .iter()
                .filter(|client| client.running() < self.concurrency)
                .cloned()
                .collect()
        } else {
            clients.clone()
        };
        if candidates.is_empty() {
            return self.new_client();
        }
        let index = rand::thread_rng().gen_range(0..candidates.len());
        let client = std::sync::Arc::clone(&candidates[index]);
        if client.left_usage.load(Ordering::Relaxed) > 0 {
            client.left_usage.fetch_sub(1, Ordering::Relaxed);
        }
        client
    }

    /// Number of live client identities (Go's `len(xmuxClients)`).
    pub fn client_count(&self) -> usize {
        self.clients.len()
    }

    /// Total client identities ever created by this manager (one per logical
    /// connection).
    pub fn connections_created(&self) -> usize {
        self.created
    }

    /// Per-client running request counts, for the counting fixture.
    pub fn running(&self) -> Vec<i32> {
        self.clients.iter().map(|client| client.running()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parse(value: Value) -> Config {
        Config::from_json(Some(&value)).unwrap()
    }

    #[test]
    fn go_range_spellings_parse_with_ordered_bounds() {
        let config = parse(json!({
            "maxConcurrency": "16-32",
            "cMaxReuseTimes": 4,
            "hMaxReusableSecs": "-1919--810",
        }));
        assert_eq!(config.max_concurrency, Some(IntRange { from: 16, to: 32 }));
        assert_eq!(config.c_max_reuse_times, Some(IntRange { from: 4, to: 4 }));
        assert_eq!(
            config.h_max_reusable_secs,
            Some(IntRange {
                from: -1919,
                to: -810
            })
        );
    }

    #[test]
    fn reversed_ranges_are_exchanged_like_go() {
        let config = parse(json!({"maxConcurrency": "32-16"}));
        assert_eq!(config.max_concurrency, Some(IntRange { from: 16, to: 32 }));
    }

    #[test]
    fn malformed_ranges_are_rejected_with_go_text() {
        for value in [
            json!({"maxConcurrency": "nope"}),
            json!({"maxConcurrency": true}),
        ] {
            let error = Config::from_json(Some(&value)).unwrap_err();
            assert_eq!(
                error.to_string(),
                "Invalid integer range, expected either string of form \"1-2\" or plain integer."
            );
        }
    }

    #[test]
    fn zero_or_absent_xmux_gets_go_build_defaults() {
        for value in [
            json!({}),
            json!({"maxConcurrency": 0}),
            json!({"maxConnections": "0-0"}),
        ] {
            let config = parse(value);
            assert_eq!(config.max_connections, Some(IntRange { from: 3, to: 3 }));
            assert_eq!(
                config.h_max_request_times,
                Some(IntRange { from: 600, to: 900 })
            );
            assert_eq!(
                config.h_max_reusable_secs,
                Some(IntRange {
                    from: 1800,
                    to: 3000
                })
            );
        }
    }

    #[test]
    fn max_connections_and_max_concurrency_are_mutually_exclusive() {
        let error = Config::from_json(Some(&json!({
            "maxConnections": "2-4",
            "maxConcurrency": "2-4",
        })))
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            "maxConnections cannot be specified together with maxConcurrency"
        );
    }

    #[test]
    fn non_zero_xmux_is_used_verbatim() {
        let config = parse(json!({"maxConnections": "2-4", "hKeepAlivePeriod": 30}));
        assert_eq!(config.max_connections, Some(IntRange { from: 2, to: 4 }));
        assert_eq!(config.max_concurrency, None);
        assert_eq!(config.h_max_request_times, None);
        assert_eq!(config.keep_alive_period(), Duration::from_secs(30));
    }

    // The four tests below mirror Go's mux_test.go numbers exactly, and add a
    // counted connection/stream ledger: `connections_created` is the number of
    // distinct XmuxConn identities, `running` the concurrent streams per
    // connection. Distinctness is checked with `Arc::ptr_eq` while keeping the
    // handles alive, so a freed allocation cannot be confused with the same
    // connection.
    fn distinct(manager: &mut Manager, calls: usize, add_running: bool) -> usize {
        let mut seen: Vec<std::sync::Arc<Client>> = Vec::new();
        for _ in 0..calls {
            let client = manager.get();
            if add_running {
                client.add_running();
            }
            if !seen
                .iter()
                .any(|known| std::sync::Arc::ptr_eq(known, &client))
            {
                seen.push(client);
            }
        }
        seen.len()
    }

    #[test]
    fn max_connections_matches_go_mux_test() {
        let mut manager = Manager::new(parse(json!({"maxConnections": "4-4"})));
        assert_eq!(
            distinct(&mut manager, 8, false),
            4,
            "Go's TestMaxConnections expects 4"
        );
        assert_eq!(manager.connections_created(), 4);
        assert_eq!(manager.client_count(), 4);
    }

    #[test]
    fn c_max_reuse_times_matches_go_mux_test() {
        let mut manager = Manager::new(parse(json!({"cMaxReuseTimes": "2-2"})));
        assert_eq!(
            distinct(&mut manager, 64, false),
            32,
            "Go's TestCMaxReuseTimes expects 32"
        );
        assert_eq!(manager.connections_created(), 32);
    }

    #[test]
    fn max_concurrency_matches_go_mux_test() {
        let mut manager = Manager::new(parse(json!({"maxConcurrency": "2-2"})));
        assert_eq!(
            distinct(&mut manager, 64, true),
            32,
            "Go's TestMaxConcurrency expects 32"
        );
        assert_eq!(manager.connections_created(), 32);
        for client in &manager.clients {
            assert!(
                client.running() <= 2,
                "no client may exceed the configured concurrency: {}",
                client.running()
            );
        }
    }

    #[test]
    fn zero_config_matches_go_mux_test() {
        // Go's TestDefault constructs the zero XmuxConfig directly, not the
        // JSON Build defaults; the manager then applies no limits.
        let mut manager = Manager::new(Config::default());
        assert_eq!(
            distinct(&mut manager, 64, true),
            1,
            "Go's TestDefault expects 1 with a zero config"
        );
        assert_eq!(manager.connections_created(), 1);
        assert_eq!(manager.running(), vec![64]);
    }

    #[test]
    fn request_budget_rotation_matches_go_dialer() {
        let mut manager = Manager::new(parse(
            json!({"maxConnections": "8-8", "hMaxRequestTimes": "2-2"}),
        ));
        let first = manager.get();
        // Go decrements once per open stream and rotates when it reaches zero.
        assert_eq!(first.consume_request(), 1);
        assert_eq!(
            first.consume_request(),
            0,
            "second request empties the budget"
        );
        let next = manager.get();
        assert!(!std::sync::Arc::ptr_eq(&first, &next));
        assert_eq!(next.requests_left(), 2);
    }
}
