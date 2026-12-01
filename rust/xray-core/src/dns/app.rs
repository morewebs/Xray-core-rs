// P39 dns_app: Go DNS app composition (server selection and query routing).
#![allow(dead_code)]

//! DNS application layer porting `app/dns/dns.go`, `dnscommon.go`, the
//! selection parts of `nameserver*.go`, `hosts.go` and `infra/conf/dns.go`.
//!
//! `DnsApp` parses the full Xray JSON `dns` object, builds one cached classic
//! [`Resolver`] per configured nameserver (reusing the existing wire, resolver
//! and cache layers by import), and routes each lookup the way the Go app does:
//! static hosts first (TTL 10, family-filtered, alias unwrapping up to five
//! hops), then the domain-rule matched servers in configuration order, then
//! the fallback servers unless `skipFallback`/`disableFallback`/
//! `disableFallbackIfMatch` says otherwise, honoring `finalQuery` cutoffs and
//! falling back to the first configured server when the policy selects none.
//! Every client error (including NXDOMAIN/NODATA) lets the next client run,
//! as in Go's serial query mode.
//!
//! Parallel queries race adjacent policy-equivalent servers while preserving
//! group priority and completing background cache fills. Localhost/default OS
//! DNS, OS hosts snapshots and UseSystem route-family detection mirror Go.
//! Unsupported transport variants are rejected explicitly. Go's error tree is flattened to
//! `DnsError` kinds; the merged failure keeps Go's
//! "returning nil for domain" wrapper text.

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;

use super::{CacheConfig, DnsError, QueryOptions, Resolver, ResolverConfig, Upstream, wire};
use crate::geodata::{
    self, DomainMatcher, DynamicDomainMatcher, DynamicIpMatcher, GeoDataRegistry, GeoDataStore,
    IpMatcher,
};

#[derive(Clone, Debug)]
enum DomainSelector {
    Snapshot(DomainMatcher),
    Live(Arc<DynamicDomainMatcher>),
}
impl DomainSelector {
    fn matching_rules(&self, name: &str) -> Vec<u32> {
        match self {
            Self::Snapshot(matcher) => matcher.matching_rules(name),
            Self::Live(matcher) => matcher.matching_rules(name),
        }
    }
    fn match_any(&self, name: &str) -> bool {
        match self {
            Self::Snapshot(matcher) => matcher.match_any(name),
            Self::Live(matcher) => matcher.match_any(name),
        }
    }
    fn match_host(&self, name: &str) -> bool {
        match self {
            Self::Snapshot(matcher) => matcher.match_host(name),
            Self::Live(matcher) => matcher.match_host(name),
        }
    }
}
#[derive(Debug)]
enum IpSelector {
    Snapshot(IpMatcher),
    Live(Arc<DynamicIpMatcher>),
}
impl IpSelector {
    fn filter_ips(&self, ips: &[IpAddr]) -> (Vec<IpAddr>, Vec<IpAddr>) {
        match self {
            Self::Snapshot(matcher) => matcher.filter_ips(ips),
            Self::Live(matcher) => matcher.filter_ips(ips),
        }
    }
}
enum SelectorBuilder<'a> {
    Snapshot(&'a GeoDataStore),
    Live(&'a Arc<GeoDataRegistry>),
}
impl SelectorBuilder<'_> {
    fn parse_domain_rule(
        &self,
        value: &str,
        kind: geodata::domain::Type,
    ) -> Result<geodata::DomainRule> {
        match self {
            Self::Snapshot(store) => store.parse_domain_rule(value, kind),
            Self::Live(store) => store.parse_domain_rule(value, kind),
        }
    }
    fn parse_domain_rules(
        &self,
        values: &[String],
        kind: geodata::domain::Type,
    ) -> Result<Vec<geodata::DomainRule>> {
        match self {
            Self::Snapshot(store) => store.parse_domain_rules(values, kind),
            Self::Live(store) => store.parse_domain_rules(values, kind),
        }
    }
    fn parse_ip_rules(&self, values: &[String]) -> Result<Vec<geodata::IpRule>> {
        match self {
            Self::Snapshot(store) => store.parse_ip_rules(values),
            Self::Live(store) => store.parse_ip_rules(values),
        }
    }
    fn build_domain_matcher(&self, rules: &[geodata::DomainRule]) -> Result<DomainSelector> {
        match self {
            Self::Snapshot(store) => {
                Ok(DomainSelector::Snapshot(store.build_domain_matcher(rules)?))
            }
            Self::Live(store) => Ok(DomainSelector::Live(store.build_domain_matcher(rules)?)),
        }
    }
    fn build_ip_matcher(&self, rules: &[geodata::IpRule]) -> Result<IpSelector> {
        match self {
            Self::Snapshot(store) => Ok(IpSelector::Snapshot(store.build_ip_matcher(rules)?)),
            Self::Live(store) => Ok(IpSelector::Live(store.build_ip_matcher(rules)?)),
        }
    }
}

/// Go `app/dns.LookupIP` returns hosts answers with TTL 10.
pub const HOSTS_TTL: u32 = 10;

// ---------------------------------------------------------------------------
// Configuration (infra/conf/dns.go JSON shape)
// ---------------------------------------------------------------------------

/// JSON `dns` object. Unknown keys fail rather than silently discarding policy.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct DnsAppConfig {
    #[serde(deserialize_with = "null_vec")]
    pub servers: Vec<NameServerConfig>,
    pub hosts: Option<BTreeMap<String, HostValue>>,
    /// Wire-only projection preserving repeated/overlapping host selectors.
    #[serde(rename = "_hostEntries")]
    pub host_entries: Vec<(String, HostValue)>,
    pub client_ip: Option<IpAddr>,
    pub tag: String,
    pub query_strategy: String,
    pub disable_cache: bool,
    pub serve_stale: bool,
    #[serde(rename = "serveExpiredTTL")]
    pub serve_expired_ttl: u32,
    pub disable_fallback: bool,
    pub disable_fallback_if_match: bool,
    pub enable_parallel_query: bool,
    pub use_system_hosts: bool,
}

/// A `servers` entry: bare address string or the advanced object form.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum NameServerConfig {
    Address(String),
    Options(NameServerOptions),
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "camelCase")]
pub struct NameServerOptions {
    pub address: String,
    pub client_ip: Option<IpAddr>,
    pub port: u16,
    pub skip_fallback: bool,
    #[serde(deserialize_with = "string_list")]
    pub domains: Vec<String>,
    #[serde(rename = "expectedIPs", deserialize_with = "string_list")]
    pub expected_ips: Vec<String>,
    #[serde(rename = "expectIPs", deserialize_with = "string_list")]
    pub expect_ips: Vec<String>,
    pub query_strategy: String,
    pub tag: String,
    pub timeout_ms: u64,
    pub disable_cache: Option<bool>,
    pub serve_stale: Option<bool>,
    #[serde(rename = "serveExpiredTTL")]
    pub serve_expired_ttl: Option<u32>,
    pub final_query: bool,
    #[serde(rename = "unexpectedIPs", deserialize_with = "string_list")]
    pub unexpected_ips: Vec<String>,
    /// Preserve the wire's grouping identity through the protobuf projection.
    /// JSON configurations calculate it from Go's uncompiled policy fields.
    #[serde(rename = "_policyID")]
    pub policy_id: Option<u32>,
}

/// Go infra/conf.DNSConfig.Build policy keys deliberately include the raw
/// strategy aliases and tags, while excluding server address/cache/timeout.
pub(crate) fn assign_policy_ids(servers: &[NameServerConfig]) -> Vec<u32> {
    let mut identities = BTreeMap::<String, u32>::new();
    servers
        .iter()
        .map(|server| {
            let options = match server {
                NameServerConfig::Address(address) => NameServerOptions {
                    address: address.clone(),
                    ..Default::default()
                },
                NameServerConfig::Options(options) => options.clone(),
            };
            if let Some(id) = options.policy_id {
                return id;
            }
            let mut key = format!(
                "client={}|skip={}|qs={}|tag={}|",
                options
                    .client_ip
                    .map(canonical_ip)
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| "none".into()),
                u8::from(options.skip_fallback),
                options.query_strategy.trim().to_lowercase(),
                options.tag.trim().to_lowercase()
            );
            for (tag, values) in [
                ("domains", &options.domains),
                ("expected", &options.expected_ips),
                ("expect", &options.expect_ips),
                ("unexpected", &options.unexpected_ips),
            ] {
                let mut values: Vec<_> = values
                    .iter()
                    .map(|value| value.trim().to_lowercase())
                    .collect();
                values.sort();
                key.push_str(tag);
                key.push('=');
                key.push_str(&if values.is_empty() {
                    "[]".into()
                } else {
                    values.join(",")
                });
                key.push('|');
            }
            let next = identities.len() as u32 + 1;
            *identities.entry(key).or_insert(next)
        })
        .collect()
}

/// A `hosts` value: one address or a list of addresses.
#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum HostValue {
    Address(String),
    Addresses(Vec<String>),
}

fn null_vec<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<T>, D::Error> {
    Ok(Option::<Vec<T>>::deserialize(deserializer)?.unwrap_or_default())
}

fn string_list<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Vec<String>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Values {
        Single(String),
        Multiple(Vec<String>),
    }
    Ok(match Option::<Values>::deserialize(deserializer)? {
        Some(Values::Single(value)) => vec![value],
        Some(Values::Multiple(values)) => values,
        None => Vec::new(),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QueryStrategy {
    UseIp,
    UseIp4,
    UseIp6,
    UseSys,
}

/// Go `infra/conf.resolveQueryStrategy`: known aliases map to their strategy
/// and anything else (including typos) falls back to `USE_IP`.
fn resolve_query_strategy(value: &str) -> QueryStrategy {
    match value.to_ascii_lowercase().as_str() {
        "useip4" | "useipv4" | "use_ip4" | "use_ipv4" | "use_ip_v4" | "use-ip4" | "use-ipv4"
        | "use-ip-v4" => QueryStrategy::UseIp4,
        "useip6" | "useipv6" | "use_ip6" | "use_ipv6" | "use_ip_v6" | "use-ip6" | "use-ipv6"
        | "use-ip-v6" => QueryStrategy::UseIp6,
        "usesys" | "usesystem" | "use_sys" | "use_system" | "use-sys" | "use-system" => {
            QueryStrategy::UseSys
        }
        _ => QueryStrategy::UseIp,
    }
}

/// Go `app/dns.ResolveIpOptionOverride`: per-server strategy narrows the
/// effective option relative to the global one.
fn strategy_options(strategy: QueryStrategy, global: QueryOptions) -> QueryOptions {
    match strategy {
        QueryStrategy::UseIp | QueryStrategy::UseSys => global,
        QueryStrategy::UseIp4 => QueryOptions {
            ipv4: global.ipv4,
            ipv6: false,
        },
        QueryStrategy::UseIp6 => QueryOptions {
            ipv4: false,
            ipv6: global.ipv6,
        },
    }
}

fn intersect(left: QueryOptions, right: QueryOptions) -> QueryOptions {
    QueryOptions {
        ipv4: left.ipv4 && right.ipv4,
        ipv6: left.ipv6 && right.ipv6,
    }
}

fn has_family(options: QueryOptions) -> bool {
    options.ipv4 || options.ipv6
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    // Go's net.IPAddress family check treats IPv4-mapped IPv6 as IPv4.
    match ip {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
        ip => ip,
    }
}

/// Trim one trailing dot as Go's LookupIP does; the result must be non-empty.
fn normalize_domain(domain: &str) -> Result<String> {
    let name = domain.strip_suffix('.').unwrap_or(domain);
    ensure!(!name.is_empty(), "empty domain name");
    Ok(name.to_owned())
}

// ---------------------------------------------------------------------------
// Classic endpoint parsing (app/dns/nameserver.go NewServer, classic part)
// ---------------------------------------------------------------------------

fn parse_upstream(
    address: &str,
    port: u16,
    fake_dns: Option<&std::sync::Arc<super::fakedns::FakeDnsEngine>>,
) -> Result<super::ServerLink> {
    ensure!(!address.is_empty(), "nameserver address is not specified");
    if address.eq_ignore_ascii_case("localhost") {
        bail!("system DNS uses an OS client rather than a DNS wire transport");
    }
    if address.eq_ignore_ascii_case("fakedns") {
        // Callers supply the engine (Go's post-processing installs defaults
        // when the root fakeDns key is absent).
        return match fake_dns {
            Some(engine) => Ok(super::ServerLink::FakeDns(engine.clone())),
            None => bail!(
                "DNS nameserver {address:?} requires the FakeDNS engine,                  which is not configured"
            ),
        };
    }
    if let Some((scheme, _)) = address.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        return match scheme.as_str() {
            "udp" | "tcp" | "tcp+local" => {
                let uri: http::Uri = address.parse().context("invalid classic DNS URL")?;
                let authority = uri
                    .authority()
                    .context("classic DNS URL requires authority")?;
                let target =
                    crate::address::Destination::parse_authority(authority.as_str(), Some(53))?;
                Ok(classic_link(
                    target,
                    if scheme == "udp" {
                        super::Transport::Udp
                    } else {
                        super::Transport::Tcp
                    },
                ))
            }
            "https" | "https+local" | "h2c" | "h2c+local" | "tls" | "tls+local" => {
                Ok(super::ServerLink::Encrypted(build_encrypted(address)?))
            }
            "quic+local" => Ok(super::ServerLink::Doq(build_doq(address)?)),
            "quic" => bail!(
                "DNS nameserver scheme {scheme:?} is not supported; only quic+local is \
                 DNS-over-QUIC in the Go reference"
            ),
            _ => bail!("unsupported DNS nameserver scheme {scheme:?}"),
        };
    }
    let host = address
        .strip_prefix('[')
        .and_then(|name| name.strip_suffix(']'))
        .unwrap_or(address);
    Ok(classic_link(
        crate::address::Destination::new(host, if port == 0 { 53 } else { port })?,
        super::Transport::Udp,
    ))
}

fn classic_link(
    destination: crate::address::Destination,
    transport: super::Transport,
) -> super::ServerLink {
    match destination.address {
        crate::address::Address::Ip(ip) => super::ServerLink::Classic(Upstream {
            address: SocketAddr::new(ip, destination.port),
            transport,
        }),
        _ => super::ServerLink::Domain {
            destination,
            transport,
        },
    }
}

/// Go's `quic+local` nameserver. The native `#ip` bootstrap extension pins the
/// QUIC dial addresses without changing the TLS verification name, matching the
/// DoH/DoT nameserver rule that a hostname needs explicit numeric pins.
fn build_doq(address: &str) -> Result<std::sync::Arc<super::doq::DoqClient>> {
    let (url, fragment) = match address.split_once('#') {
        Some((url, fragment)) => (url, Some(fragment)),
        None => (address, None),
    };
    let bootstrap = match fragment {
        None => Vec::new(),
        Some(fragment) => fragment
            .split(',')
            .map(|ip| {
                ip.parse::<IpAddr>()
                    .with_context(|| format!("invalid bootstrap address {ip:?}"))
            })
            .collect::<Result<Vec<_>>>()?,
    };
    let endpoint = super::doq::DoqEndpoint::parse(url)
        .with_context(|| format!("DNS nameserver {address:?}"))?;
    let mut config = super::doq::DoqConfig::new(endpoint);
    config.bootstrap = bootstrap;
    config.timeout = Duration::from_secs(5);
    Ok(std::sync::Arc::new(
        super::doq::DoqClient::new(config)
            .with_context(|| format!("DNS nameserver {address:?}"))?,
    ))
}

/// Preserve the URL's routed/local mode. The native `#ip` bootstrap extension
/// pins dial addresses without changing TLS identity; routed requests still
/// pass through the selected outbound.
fn build_encrypted(address: &str) -> Result<std::sync::Arc<super::encrypted::EncryptedClient>> {
    let (url, fragment) = match address.split_once('#') {
        Some((url, fragment)) => (url, Some(fragment)),
        None => (address, None),
    };
    let bootstrap = match fragment {
        None => Vec::new(),
        Some(fragment) => fragment
            .split(',')
            .map(|ip| {
                ip.parse::<IpAddr>()
                    .with_context(|| format!("invalid bootstrap address {ip:?}"))
            })
            .collect::<Result<Vec<_>>>()?,
    };
    let endpoint = super::encrypted::EncryptedEndpoint::parse(url)
        .with_context(|| format!("DNS nameserver {address:?}"))?;
    let mut config = super::encrypted::EncryptedConfig::new(endpoint.clone());
    config.bootstrap = bootstrap;
    config.timeout = Duration::from_secs(5);
    Ok(std::sync::Arc::new(
        super::encrypted::EncryptedClient::new(config)
            .with_context(|| format!("DNS nameserver {address:?}"))?,
    ))
}

// ---------------------------------------------------------------------------
// Static hosts (app/dns/hosts.go + infra/conf/dns.go HostsWrapper)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum HostResponse {
    Ip(IpAddr),
    Alias(String),
    ResponseCode(u16),
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum HostLookup {
    NotFound,
    /// Recorded mappings; an empty list is a terminal empty response.
    Addresses(Vec<IpAddr>),
    /// Unmapped alias (or an alias at the source's five-hop bound).
    Alias(String),
}

#[derive(Clone, Debug, Default)]
struct StaticHosts {
    matcher: Option<DomainSelector>,
    responses: Vec<Vec<HostResponse>>,
}

impl StaticHosts {
    fn build(geodata: &GeoDataStore, hosts: &BTreeMap<String, HostValue>) -> Result<Self> {
        Self::build_entries(
            &SelectorBuilder::Snapshot(geodata),
            &hosts
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect::<Vec<_>>(),
        )
    }

    fn build_entries(geodata: &SelectorBuilder<'_>, hosts: &[(String, HostValue)]) -> Result<Self> {
        let mut rules = Vec::with_capacity(hosts.len());
        let mut responses = Vec::with_capacity(hosts.len());
        // The Go input is a map with unspecified iteration order; lexical
        // order makes overlapping host mappings deterministic in Rust.
        for (rule, value) in hosts {
            rules.push(
                geodata
                    .parse_domain_rule(rule, geodata::domain::Type::Full)
                    .with_context(|| format!("DNS host mapping rule {rule:?}"))?,
            );
            responses.push(
                compile_host_response(value)
                    .with_context(|| format!("DNS host mapping {rule:?}"))?,
            );
        }
        let matcher = if rules.is_empty() {
            None
        } else {
            Some(geodata.build_domain_matcher(&rules)?)
        };
        Ok(Self { matcher, responses })
    }

    /// Go `StaticHosts.lookup`: match lowercased, propagate response-code
    /// errors, unwrap a sole alias up to `depth` hops, filter by family.
    fn lookup(&self, name: &str, options: QueryOptions, depth: usize) -> super::Result<HostLookup> {
        let Some(matcher) = &self.matcher else {
            return Ok(HostLookup::NotFound);
        };
        let indices = matcher.matching_rules(&name.to_lowercase());
        if indices.is_empty() {
            return Ok(HostLookup::NotFound);
        }
        let mut values: Vec<HostResponse> = Vec::new();
        for index in indices {
            let response = &self.responses[usize::try_from(index).expect("domain rule index")];
            for value in response {
                if let HostResponse::ResponseCode(code) = value {
                    return Err(if *code == 0 {
                        DnsError::EmptyResponse
                    } else {
                        DnsError::ResponseCode(*code)
                    });
                }
            }
            values.extend(response.iter().cloned());
        }
        if let [HostResponse::Alias(alias)] = values.as_slice() {
            if depth > 0 {
                let unwrapped = self.lookup(alias, options, depth - 1)?;
                if unwrapped != HostLookup::NotFound {
                    return Ok(unwrapped);
                }
            }
            return Ok(HostLookup::Alias(alias.clone()));
        }
        Ok(HostLookup::Addresses(
            values
                .into_iter()
                .filter_map(|value| match value {
                    HostResponse::Ip(ip)
                        if (ip.is_ipv4() && options.ipv4) || (ip.is_ipv6() && options.ipv6) =>
                    {
                        Some(ip)
                    }
                    _ => None,
                })
                .collect(),
        ))
    }
}

fn compile_host_response(value: &HostValue) -> Result<Vec<HostResponse>> {
    let values: &[String] = match value {
        HostValue::Address(value) => std::slice::from_ref(value),
        HostValue::Addresses(values) => values,
    };
    let mut ips = Vec::new();
    for value in values {
        if let Ok(ip) = value.parse::<IpAddr>() {
            ips.push(HostResponse::Ip(canonical_ip(ip)));
            continue;
        }
        // Source picks the first domain/rcode in an array and discards IPs.
        if let Some(code) = value.strip_prefix('#') {
            let code = code
                .parse::<u16>()
                .context("invalid static-host response code")?;
            ensure!(code <= 0xfff, "static-host response code exceeds 4095");
            return Ok(vec![HostResponse::ResponseCode(code)]);
        }
        wire::fqdn(value).context("invalid static-host alias domain")?;
        return Ok(vec![HostResponse::Alias(value.clone())]);
    }
    Ok(ips)
}

// ---------------------------------------------------------------------------
// DNS app (app/dns/dns.go)
// ---------------------------------------------------------------------------

/// Result of an app-level lookup, mirroring Go `LookupIP`'s return.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DnsResult {
    pub ips: Vec<IpAddr>,
    pub ttl: u32,
}

struct DnsClient {
    network: super::app_network::NetworkSlot,
    name: String,
    fake: bool,
    tag: String,
    resolver: Option<Resolver>,
    check_system: bool,
    policy_id: u32,
    cache_enabled: bool,
    timeout: Duration,
    skip_fallback: bool,
    final_query: bool,
    /// Per-server query strategy override, already intersected with the
    /// global strategy at build time (Go's `ResolveIpOptionOverride`).
    query_options: QueryOptions,
    domains: Option<DomainSelector>,
    expected: Option<IpSelector>,
    unexpected: Option<IpSelector>,
    act_prior: bool,
    act_unprior: bool,
}

impl DnsClient {
    async fn query_ip(&self, name: &str, options: QueryOptions) -> super::Result<DnsResult> {
        let cancel = self
            .network
            .get()
            .map(|network| network.cancellation())
            .unwrap_or_default();
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(DnsError::Io(std::io::Error::new(std::io::ErrorKind::Interrupted, "DNS runtime stopped"))),
            result = tokio::time::timeout(self.timeout, self.query_ip_inner(name, options)) => result.unwrap_or(Err(DnsError::Timeout)),
        }
    }

    async fn query_ip_inner(&self, name: &str, options: QueryOptions) -> super::Result<DnsResult> {
        let options = intersect(
            options,
            if self.check_system {
                super::system::route_families()
            } else {
                self.query_options
            },
        );
        if !has_family(options) {
            return Err(DnsError::EmptyResponse);
        }
        let mut answer = if let Some(resolver) = &self.resolver {
            let answer = resolver.lookup_ip(name, options).await?;
            DnsResult {
                ips: answer.ips,
                ttl: answer.ttl,
            }
        } else {
            let addresses = tokio::net::lookup_host((name, 0)).await?;
            let mut ips = Vec::new();
            for address in addresses {
                let ip = canonical_ip(address.ip());
                if !ips.contains(&ip) {
                    ips.push(ip);
                }
            }
            DnsResult {
                ips,
                ttl: super::DEFAULT_TTL,
            }
        };
        answer
            .ips
            .retain(|ip| (ip.is_ipv4() && options.ipv4) || (ip.is_ipv6() && options.ipv6));
        if !self.apply_ip_policy(&mut answer.ips) {
            return Err(DnsError::EmptyResponse);
        }
        Ok(DnsResult {
            ips: answer.ips,
            ttl: answer.ttl,
        })
    }
    fn matches_domain(&self, domain: &str) -> bool {
        self.domains
            .as_ref()
            .is_some_and(|matcher| matcher.match_host(domain))
    }

    /// Go `Client.QueryIP` expected/unexpected IP filtering. Returns false
    /// when the strict filters leave no address (Go returns ErrEmptyResponse).
    fn apply_ip_policy(&self, ips: &mut Vec<IpAddr>) -> bool {
        if let Some(expected) = &self.expected
            && !self.act_prior
        {
            *ips = expected.filter_ips(ips).0;
            if ips.is_empty() {
                return false;
            }
        }
        if let Some(unexpected) = &self.unexpected
            && !self.act_unprior
        {
            *ips = unexpected.filter_ips(ips).1;
            if ips.is_empty() {
                return false;
            }
        }
        if let Some(expected) = &self.expected
            && self.act_prior
        {
            let preferred = expected.filter_ips(ips).0;
            if !preferred.is_empty() {
                *ips = preferred;
            }
        }
        if let Some(unexpected) = &self.unexpected
            && self.act_unprior
        {
            let preferred = unexpected.filter_ips(ips).1;
            if !preferred.is_empty() {
                *ips = preferred;
            }
        }
        !ips.is_empty()
    }
}

/// Ported Go DNS app: hosts mapping plus per-server cached clients with the
/// source's selection, fallback and query-strategy policy.
pub struct DnsApp {
    geodata_generation: Option<(Arc<GeoDataRegistry>, AtomicU64)>,
    network: super::app_network::NetworkSlot,
    /// The FakeDNS engine backing `fakedns` nameservers, when configured.
    fake_dns: Option<std::sync::Arc<super::fakedns::FakeDnsEngine>>,
    clients: Vec<Arc<DnsClient>>,
    hosts: StaticHosts,
    /// Global query strategy option (Go `s.ipOption`).
    query_options: QueryOptions,
    check_system: bool,
    disable_fallback: bool,
    disable_fallback_if_match: bool,
    parallel: bool,
    tag: String,
}

/// Which configuration pipeline built this DNS app.
///
/// Go runs its configure-file post-processing stages only for JSON input:
/// `conf.Config.Build` calls `PostProcessConfigureFile` (`infra/conf/xray.go:546`),
/// while `core.LoadConfig("protobuf", …)` hands the decoded `core.Config`
/// straight to `core.New`. The only registered stage is
/// `FakeDNSPostProcessingStage` (`infra/conf/init.go:4`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FakeDnsPostProcessing {
    /// JSON input: `FakeDNSPostProcessingStage` (`infra/conf/fakedns.go:73`)
    /// synthesises the default pools for a `fakedns` nameserver.
    Json,
    /// Wire input: no stage runs, so a `fakedns` nameserver without an engine is
    /// the unresolved `FakeDNSEngine` dependency that makes Go's `core.New`
    /// fail with `not all dependencies are resolved.`
    WireOrigin,
}

impl DnsApp {
    /// Install the runtime transport after its dispatcher is constructed.
    pub fn attach_network(&self, network: Arc<dyn super::app_network::AppNetwork>) -> Result<()> {
        self.network
            .set(network)
            .map_err(|_| anyhow::anyhow!("DNS application network is already attached"))
    }
    /// The domain leased to a fake address, if the engine knows it.
    pub fn fake_dns_domain(&self, ip: IpAddr) -> Option<String> {
        self.fake_dns.as_ref()?.domain_from_ip(ip)
    }

    /// Single JSON entry point: parse the Xray `dns` object and build the
    /// app. `fake_dns` is the root `fakeDns` engine; `None` uses Go's
    /// post-processing defaults when a `fakedns` nameserver is configured.
    pub fn from_value(value: &serde_json::Value) -> Result<Self> {
        Self::from_value_with_fake_dns(value, None)
    }

    pub fn from_value_with_fake_dns(
        value: &serde_json::Value,
        fake_dns: Option<std::sync::Arc<super::fakedns::FakeDnsEngine>>,
    ) -> Result<Self> {
        let config = serde_json::from_value::<DnsAppConfig>(value.clone())
            .context("DNS app configuration")?;
        let geodata = GeoDataStore::from_env().context("geodata store for the DNS app")?;
        Self::from_config_with_fake_dns(&config, &geodata, fake_dns)
    }

    pub fn from_config(config: &DnsAppConfig, geodata: &GeoDataStore) -> Result<Self> {
        Self::from_config_with_fake_dns(config, geodata, None)
    }

    pub fn from_config_with_fake_dns(
        config: &DnsAppConfig,
        geodata: &GeoDataStore,
        fake_dns: Option<std::sync::Arc<super::fakedns::FakeDnsEngine>>,
    ) -> Result<Self> {
        Self::from_config_with_selectors(
            config,
            &SelectorBuilder::Snapshot(geodata),
            fake_dns,
            FakeDnsPostProcessing::Json,
            None,
        )
    }

    pub fn from_value_with_registry_and_fake_dns(
        value: &serde_json::Value,
        registry: Arc<GeoDataRegistry>,
        fake_dns: Option<Arc<super::fakedns::FakeDnsEngine>>,
        post_processing: FakeDnsPostProcessing,
    ) -> Result<Self> {
        let config = serde_json::from_value::<DnsAppConfig>(value.clone())
            .context("DNS app configuration")?;
        Self::from_config_with_registry(&config, registry, fake_dns, post_processing)
    }

    pub fn from_config_with_registry(
        config: &DnsAppConfig,
        registry: Arc<GeoDataRegistry>,
        fake_dns: Option<Arc<super::fakedns::FakeDnsEngine>>,
        post_processing: FakeDnsPostProcessing,
    ) -> Result<Self> {
        Self::from_config_with_selectors(
            config,
            &SelectorBuilder::Live(&registry),
            fake_dns,
            post_processing,
            None,
        )
    }

    /// `system_hosts` overrides the OS hosts file for tests; `None` reads it
    /// when `useSystemHosts` is set, matching `infra/conf/dns.go`
    /// `readSystemHosts`.
    fn from_config_with_selectors(
        config: &DnsAppConfig,
        geodata: &SelectorBuilder<'_>,
        mut fake_dns: Option<std::sync::Arc<super::fakedns::FakeDnsEngine>>,
        post_processing: FakeDnsPostProcessing,
        system_hosts: Option<&BTreeMap<String, HostValue>>,
    ) -> Result<Self> {
        let fakedns_nameserver = config.servers.iter().any(|server| match server {
            NameServerConfig::Address(address) => address.eq_ignore_ascii_case("fakedns"),
            NameServerConfig::Options(options) => options.address.eq_ignore_ascii_case("fakedns"),
        });
        match post_processing {
            // Go's FakeDNSPostProcessingStage: a fakedns nameserver without a
            // root object gets strategy defaults.
            FakeDnsPostProcessing::Json => {
                if fake_dns.is_none() && fakedns_nameserver {
                    let strategy = resolve_query_strategy(&config.query_strategy);
                    let (ipv4, ipv6) = match strategy {
                        QueryStrategy::UseIp4 => (true, false),
                        QueryStrategy::UseIp6 => (false, true),
                        _ => (true, true),
                    };
                    fake_dns = Some(std::sync::Arc::new(super::fakedns::FakeDnsEngine::new(
                        &super::fakedns::FakeDnsSettings::defaults(ipv4, ipv6),
                    )?));
                }
            }
            // A decoded `core.Config` never reaches Go's JSON pipeline, so no
            // stage synthesises the pool and `app/dns/nameserver.go:71-77`
            // leaves the `FakeDNSEngine` requirement unresolved: `core.New`
            // fails with "not all dependencies are resolved." Inventing an
            // engine here would silently accept a configuration the reference
            // rejects, so name the missing dependency instead.
            FakeDnsPostProcessing::WireOrigin => ensure!(
                !fakedns_nameserver || fake_dns.is_some(),
                "a \"fakedns\" DNS nameserver requires a FakeDnsPool app in a protobuf configuration: \
                 the FakeDNSEngine dependency is unresolved (Go: \"core: not all dependencies are resolved.\")"
            ),
        }
        let global_strategy = resolve_query_strategy(&config.query_strategy);
        let query_options = strategy_options(global_strategy, QueryOptions::BOTH);
        let mut host_entries = config
            .hosts
            .clone()
            .unwrap_or_default()
            .into_iter()
            .collect::<Vec<_>>();
        host_entries.extend(config.host_entries.clone());
        if config.use_system_hosts {
            // Go's `Build` appends the OS hosts after the explicit mapping.
            match system_hosts {
                Some(hosts) => {
                    host_entries.extend(
                        hosts
                            .iter()
                            .map(|(rule, value)| (rule.clone(), value.clone())),
                    );
                }
                None => host_entries.extend(super::system::read_hosts()?),
            }
        }
        let hosts =
            StaticHosts::build_entries(geodata, &host_entries).context("failed to create hosts")?;
        // Go generateRandomTag when the config tag is empty.
        let default_tag = if config.tag.is_empty() {
            format!("xray.system.{}", uuid::Uuid::new_v4())
        } else {
            config.tag.clone()
        };

        let implicit = [NameServerConfig::Address("localhost".into())];
        let servers = if config.servers.is_empty() {
            implicit.as_slice()
        } else {
            &config.servers
        };
        let mut clients = Vec::with_capacity(servers.len());
        let network = Arc::new(std::sync::OnceLock::new());
        let policy_ids = assign_policy_ids(&config.servers);
        for (index, server) in servers.iter().enumerate() {
            let options = match server {
                NameServerConfig::Address(address) => NameServerOptions {
                    address: address.clone(),
                    ..NameServerOptions::default()
                },
                NameServerConfig::Options(options) => options.clone(),
            };
            let local = options.address.eq_ignore_ascii_case("localhost");
            let upstream = if local {
                None
            } else {
                Some(
                    parse_upstream(&options.address, options.port, fake_dns.as_ref())
                        .with_context(|| format!("DNS server {index}"))?,
                )
            };
            let name = match &upstream {
                None => "localhost".to_owned(),
                Some(super::ServerLink::Classic(upstream)) => match upstream.transport {
                    super::Transport::Udp => format!("UDP://{}", upstream.address),
                    super::Transport::Tcp => format!("TCP://{}", upstream.address),
                },
                Some(super::ServerLink::Domain {
                    destination,
                    transport,
                }) => format!("{transport:?}://{destination}"),
                Some(super::ServerLink::Encrypted(client)) => match client.endpoint().protocol() {
                    super::encrypted::EncryptedProtocol::Https => {
                        format!("HTTPS://{}", client.endpoint().host())
                    }
                    super::encrypted::EncryptedProtocol::Tls => {
                        format!("TLS://{}", client.endpoint().host())
                    }
                },
                Some(super::ServerLink::Doq(client)) => {
                    format!("QUIC://{}", client.endpoint().host())
                }
                Some(super::ServerLink::FakeDns(_)) => "FAKEDNS://pool".to_owned(),
            };

            let strategy = resolve_query_strategy(&options.query_strategy);
            let client_options = strategy_options(strategy, query_options);
            ensure!(
                has_family(client_options),
                "no QueryStrategy available for {}",
                options.address
            );

            let mut domain_rules = options.domains.clone();
            if local && !config.servers.is_empty() {
                domain_rules.extend(
                    [
                        "regexp:^[^.]+$",
                        "domain:local",
                        "domain:localdomain",
                        "domain:localhost",
                        "domain:lan",
                        "domain:home.arpa",
                        "domain:example",
                        "domain:invalid",
                        "domain:test",
                    ]
                    .map(str::to_owned),
                );
            }
            let domains = if domain_rules.is_empty() {
                None
            } else {
                Some(
                    geodata
                        .build_domain_matcher(
                            &geodata
                                .parse_domain_rules(&domain_rules, geodata::domain::Type::Substr)
                                .with_context(|| format!("DNS server {index} domain rules"))?,
                        )
                        .with_context(|| format!("DNS server {index} domain rules"))?,
                )
            };
            let expected_ips = if options.expected_ips.is_empty() {
                &options.expect_ips
            } else {
                &options.expected_ips
            };
            let (expected, act_prior) = compile_ip_filter(geodata, expected_ips)
                .with_context(|| format!("DNS server {index}"))?;
            let (unexpected, act_unprior) = compile_ip_filter(geodata, &options.unexpected_ips)
                .with_context(|| format!("DNS server {index}"))?;

            let cache = CacheConfig {
                enabled: !options.disable_cache.unwrap_or(config.disable_cache),
                serve_stale: options.serve_stale.unwrap_or(config.serve_stale),
                max_stale: Duration::from_secs(u64::from(
                    options
                        .serve_expired_ttl
                        .unwrap_or(config.serve_expired_ttl),
                )),
                ..CacheConfig::default()
            };
            let timeout = Duration::from_millis(if options.timeout_ms == 0 {
                4000
            } else {
                options.timeout_ms
            });
            ensure!(
                Instant::now().checked_add(timeout).is_some(),
                "DNS server {index} timeoutMs exceeds the platform timer range"
            );
            let cache_enabled = cache.enabled && !local;
            let tag = if options.tag.is_empty() {
                default_tag.clone()
            } else {
                options.tag.clone()
            };
            let resolver = upstream
                .map(|upstream| {
                    Resolver::new(ResolverConfig {
                        servers: vec![upstream],
                        timeout,
                        cache,
                        client_ip: options.client_ip.or(config.client_ip),
                        ..ResolverConfig::default()
                    })
                })
                .transpose()
                .with_context(|| format!("failed to create DNS client {index}"))?;
            if let Some(resolver) = &resolver {
                resolver.bind_application(super::app_network::NetworkBinding {
                    slot: network.clone(),
                    tag: tag.clone(),
                    local: options
                        .address
                        .split_once("://")
                        .is_some_and(|(scheme, _)| scheme.ends_with("+local")),
                });
            }
            clients.push(Arc::new(DnsClient {
                network: network.clone(),
                name,
                fake: options.address.eq_ignore_ascii_case("fakedns"),
                tag,
                resolver,
                policy_id: policy_ids.get(index).copied().unwrap_or(0),
                check_system: strategy == QueryStrategy::UseSys,
                cache_enabled,
                timeout,
                skip_fallback: options.skip_fallback,
                final_query: options.final_query,
                query_options: client_options,
                domains,
                expected,
                unexpected,
                act_prior,
                act_unprior,
            }));
        }

        Ok(Self {
            geodata_generation: match geodata {
                SelectorBuilder::Live(registry) => {
                    Some(((*registry).clone(), AtomicU64::new(registry.generation())))
                }
                SelectorBuilder::Snapshot(_) => None,
            },
            network,
            clients,
            hosts,
            query_options,
            check_system: global_strategy == QueryStrategy::UseSys,
            disable_fallback: config.disable_fallback,
            disable_fallback_if_match: config.disable_fallback_if_match,
            parallel: config.enable_parallel_query,
            tag: default_tag,
            fake_dns,
        })
    }

    /// The app's inbound tag (Go `IsOwnLink` compares it against inbound tags).
    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// Total cached records across all per-server clients.
    pub fn cache_len(&self) -> usize {
        self.clients
            .iter()
            .map(|client| client.resolver.as_ref().map_or(0, Resolver::cache_len))
            .sum()
    }

    pub fn clear_cache(&self) {
        for client in &self.clients {
            if let Some(resolver) = &client.resolver {
                resolver.clear_cache();
            }
        }
    }

    /// Go `sortClients`: domain-rule matched clients in configuration order
    /// first, then unused non-`skipFallback` fallbacks, honoring `finalQuery`
    /// cutoffs; an empty selection falls back to the first configured client.
    fn sort_clients(&self, domain: &str) -> Vec<usize> {
        let mut used = vec![false; self.clients.len()];
        let mut result = Vec::new();
        let mut has_match = false;
        for (index, client) in self.clients.iter().enumerate() {
            if client.matches_domain(domain) {
                has_match = true;
                used[index] = true;
                result.push(index);
                if client.final_query {
                    return result;
                }
            }
        }
        if !(self.disable_fallback || self.disable_fallback_if_match && has_match) {
            for (index, client) in self.clients.iter().enumerate() {
                if used[index] || client.skip_fallback {
                    continue;
                }
                used[index] = true;
                result.push(index);
                if client.final_query {
                    return result;
                }
            }
        }
        if result.is_empty()
            && let Some(first) = self.clients.first()
        {
            tracing::warn!(
                domain,
                server = %first.name,
                "no DNS client selected; the domain will use the first configured DNS server"
            );
            result.push(0);
        }
        result
    }

    /// Go `DNS.LookupIP`: normalize, intersect families with the global
    /// strategy, resolve static hosts (TTL 10), then query the selected
    /// clients serially, falling through on every error or empty answer.
    pub async fn lookup_ip(&self, domain: &str, opts: QueryOptions) -> Result<DnsResult> {
        self.lookup_ip_inner(domain, opts, true).await
    }

    /// Routing's DNS context uses FakeEnable=false in Go. Fake pools are
    /// destinations for interception, never answers to routing IP conditions.
    pub async fn lookup_real_ip(&self, domain: &str, opts: QueryOptions) -> Result<DnsResult> {
        self.lookup_ip_inner(domain, opts, false).await
    }

    async fn lookup_ip_inner(
        &self,
        domain: &str,
        opts: QueryOptions,
        fake: bool,
    ) -> Result<DnsResult> {
        if let Some((registry, seen)) = &self.geodata_generation {
            let generation = registry.generation();
            if seen.fetch_max(generation, Ordering::AcqRel) < generation {
                self.clear_cache();
            }
        }
        let mut name = normalize_domain(domain)?;
        let options = intersect(
            opts,
            if self.check_system {
                super::system::route_families()
            } else {
                self.query_options
            },
        );
        if !has_family(options) {
            return Err(DnsError::EmptyResponse.into());
        }
        match self.hosts.lookup(&name, options, 5)? {
            HostLookup::NotFound => {}
            HostLookup::Alias(alias) => name = alias,
            HostLookup::Addresses(ips) if ips.is_empty() => {
                return Err(DnsError::EmptyResponse.into());
            }
            HostLookup::Addresses(ips) => {
                return Ok(DnsResult {
                    ips,
                    ttl: HOSTS_TTL,
                });
            }
        }
        if self.parallel {
            return self.parallel_query(&name, options, fake).await;
        }
        let mut errors: Vec<DnsError> = Vec::new();
        for index in self.sort_clients(&name) {
            let client = &self.clients[index];
            if client.fake && !fake {
                continue;
            }
            // Box this boundary: the per-client query composes the resolver,
            // the DoH/DoT/DoQ exchange and the routed dial into one future, and
            // inlining it into the serial loop's state machine made a single
            // poll frame large enough to overflow a 2 MiB tokio worker stack on
            // a routed DoH query. Boxing keeps that future on the heap.
            let answer = match Box::pin(client.query_ip(&name, options)).await {
                Ok(answer) => answer,
                Err(error) => {
                    tracing::debug!(
                        domain = %name,
                        server = %client.name,
                        %error,
                        "failed to lookup ip in serial query mode"
                    );
                    errors.push(error);
                    continue;
                }
            };
            return Ok(answer);
        }
        let merged = merge_query_errors(&name, errors);
        if matches!(merged, DnsError::EmptyResponse) {
            return Err(merged.into());
        }
        Err(anyhow::Error::new(merged).context(format!("returning nil for domain {name}")))
    }

    /// Launch all selected clients concurrently, race only adjacent clients
    /// with identical policy IDs, and hold later groups' answers until every
    /// earlier group fails. Cached clients finish after an early return to
    /// warm their cache, just as Go's context.WithoutCancel query goroutines.
    async fn parallel_query(
        &self,
        name: &str,
        options: QueryOptions,
        fake: bool,
    ) -> Result<DnsResult> {
        let clients = self.sort_clients(name);
        let mut groups = Vec::<std::ops::Range<usize>>::new();
        for (position, index) in clients.iter().enumerate() {
            if position == 0
                || self.clients[clients[position - 1]].policy_id != self.clients[*index].policy_id
            {
                groups.push(position..position + 1);
            } else {
                groups.last_mut().unwrap().end = position + 1;
            }
        }
        let (sender, mut receiver) = tokio::sync::mpsc::channel(clients.len().max(1));
        for (position, index) in clients.iter().enumerate() {
            let client = Arc::clone(&self.clients[*index]);
            let sender = sender.clone();
            let name = name.to_owned();
            // Detached tasks own their client and a bounded query budget.
            // Sending a result after the winner returns remains harmless.
            tokio::spawn(async move {
                let result = if client.fake && !fake {
                    Err(DnsError::EmptyResponse)
                } else {
                    let budget = if client.cache_enabled {
                        client.timeout.saturating_mul(2)
                    } else {
                        client.timeout
                    };
                    tokio::time::timeout(budget, Box::pin(client.query_ip(&name, options)))
                        .await
                        .unwrap_or(Err(DnsError::Timeout))
                };
                let _ = sender.send((position, result)).await;
            });
        }
        drop(sender);
        let mut results: Vec<Option<super::Result<DnsResult>>> = std::iter::repeat_with(|| None)
            .take(clients.len())
            .collect();
        let mut next_group = 0;
        let mut errors = Vec::new();
        while let Some((position, result)) = receiver.recv().await {
            results[position] = Some(result);
            while let Some(group) = groups.get(next_group) {
                if let Some(winner) = group
                    .clone()
                    .find(|position| results[*position].as_ref().is_some_and(Result::is_ok))
                {
                    return Ok(results[winner].take().unwrap().unwrap());
                }
                if group.clone().any(|position| results[position].is_none()) {
                    break;
                }
                for position in group.clone() {
                    errors.push(results[position].take().unwrap().unwrap_err());
                }
                next_group += 1;
            }
        }
        let merged = merge_query_errors(name, errors);
        if matches!(merged, DnsError::EmptyResponse) {
            return Err(merged.into());
        }
        Err(anyhow::Error::new(merged).context(format!("returning nil for domain {name}")))
    }
}

/// Go's `*` marker turns an IP filter into a preference; the remaining rules
/// build the matcher (Go strips `*` in `infra/conf/dns.go` Build).
fn compile_ip_filter(
    geodata: &SelectorBuilder<'_>,
    values: &[String],
) -> Result<(Option<IpSelector>, bool)> {
    let prefer = values.iter().any(|value| value == "*");
    let rules: Vec<String> = values
        .iter()
        .filter(|value| value.as_str() != "*")
        .cloned()
        .collect();
    let matcher = if rules.is_empty() {
        None
    } else {
        Some(geodata.build_ip_matcher(&geodata.parse_ip_rules(&rules)?)?)
    };
    Ok((matcher, prefer))
}

/// Go `mergeQueryErrors` flattened onto the native error kinds: no errors or
/// only empty responses yield `ErrEmptyResponse`, a uniform response code is
/// kept, anything else is reported as all servers failed.
fn merge_query_errors(domain: &str, mut errors: Vec<DnsError>) -> DnsError {
    if errors.is_empty()
        || errors
            .iter()
            .all(|error| matches!(error, DnsError::EmptyResponse))
    {
        return DnsError::EmptyResponse;
    }
    if errors.len() == 1 {
        return errors.remove(0);
    }
    if let Some(DnsError::ResponseCode(code)) = errors.first()
        && errors
            .iter()
            .all(|error| matches!(error, DnsError::ResponseCode(other) if other == code))
    {
        return DnsError::ResponseCode(*code);
    }
    tracing::debug!(domain, "all selected DNS servers failed");
    DnsError::AllServersFailed(errors.into_iter().map(|error| error.to_string()).collect())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use tokio::{
        net::{TcpListener, UdpSocket},
        task::JoinHandle,
        time::timeout,
    };

    use super::super::{
        RecordType,
        encrypted::{EncryptedConfig, EncryptedEndpoint},
        wire,
    };
    use super::*;

    fn ip(value: &str) -> IpAddr {
        value.parse().unwrap()
    }

    #[test]
    fn encrypted_nameserver_parsing_follows_the_go_surface() {
        // +local, numeric hosts and #bootstrap fragments build clients.
        for address in [
            "https+local://127.0.0.1/dns-query",
            "https://dns.example/dns-query#127.0.0.1",
            "tls+local://127.0.0.1:853",
            "tls://tls.example#127.0.0.1,127.0.0.2",
        ] {
            let link = parse_upstream(address, 0, None)
                .unwrap_or_else(|error| panic!("{address}: {error:#}"));
            assert!(
                matches!(link, super::super::ServerLink::Encrypted(_)),
                "{address} did not build an encrypted client"
            );
        }
        // Remote mode stays remote, including numeric and bootstrap endpoints.
        for address in [
            "https://dns.example/dns-query",
            "https://127.0.0.1/dns-query",
            "https://dns.example/dns-query#127.0.0.1",
            "https://[::1]/dns-query",
        ] {
            let super::super::ServerLink::Encrypted(client) =
                parse_upstream(address, 0, None).unwrap()
            else {
                panic!()
            };
            assert_eq!(
                client.endpoint().mode(),
                super::super::encrypted::DialMode::Routed
            );
        }
        // QUIC is not implemented yet. H2c preserves source routed/local modes.
        assert!(parse_upstream("quic://dns.example", 0, None).is_err());
        for (url, mode) in [
            (
                "h2c://dns.example",
                super::super::encrypted::DialMode::Routed,
            ),
            (
                "h2c+local://dns.example",
                super::super::encrypted::DialMode::Local,
            ),
        ] {
            let super::super::ServerLink::Encrypted(client) =
                parse_upstream(url, 53, None).unwrap()
            else {
                panic!()
            };
            assert!(client.endpoint().is_h2c());
            assert_eq!(client.endpoint().mode(), mode);
            assert_eq!(client.endpoint().port(), 443);
        }
        // URL endpoints use their URL port, ignoring the outer port field.
        assert!(parse_upstream("https+local://127.0.0.1/dns-query", 53, None).is_ok());
    }

    /// An in-process DoH fixture: one TLS+h2 connection answering every
    /// query with `answers`, recording each received question name.
    async fn doh_fixture(
        answers: Vec<IpAddr>,
    ) -> (
        crate::transport::tls::TlsSettings,
        u16,
        Arc<Mutex<Vec<String>>>,
        JoinHandle<()>,
    ) {
        let (server_tls, client_tls) = encrypted_tls_pair("h2");
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let log = Arc::new(Mutex::new(Vec::new()));
        let logger = log.clone();
        let task = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let acceptor =
                tokio_rustls::TlsAcceptor::from(server_tls.build_server_config().unwrap());
            let Ok(stream) = acceptor.accept(stream).await else {
                return;
            };
            let Ok(mut connection) = h2::server::handshake(stream).await else {
                return;
            };
            // The accept loop is the connection's driver; every request is
            // answered and the loop keeps flushing frames until the client
            // disconnects.
            while let Some(Ok((request, mut respond))) = connection.accept().await {
                let (_parts, mut body) = request.into_parts();
                let mut query = Vec::new();
                while let Some(chunk) = body.data().await {
                    let chunk = chunk.unwrap();
                    query.extend_from_slice(&chunk);
                    body.flow_control().release_capacity(chunk.len()).unwrap();
                }
                eprintln!("DNSPROBE fixture got a {}-byte DoH query", query.len());
                let request = wire::decode(&query).unwrap();
                let question = request.questions[0].clone();
                logger.lock().unwrap().push(question.name.clone());
                let ips: Vec<IpAddr> = answers
                    .iter()
                    .copied()
                    .filter(|ip| (question.record_type == RecordType::A) == ip.is_ipv4())
                    .collect();
                let payload =
                    wire::encode_response(request.header.id, &question, &ips, 120, 0, None, 512)
                        .unwrap();
                if let Ok(mut send) = respond.send_response(
                    http::Response::builder()
                        .status(200)
                        .header("content-type", "application/dns-message")
                        .header("content-length", payload.len())
                        .body(())
                        .unwrap(),
                    false,
                ) {
                    let _ = send.send_data(bytes::Bytes::from(payload), true);
                }
            }
        });
        (client_tls, port, log, task)
    }

    #[tokio::test]
    async fn fakedns_nameserver_leases_and_reverse_maps() {
        timeout(std::time::Duration::from_secs(10), async {
            let app = DnsApp::from_value_with_fake_dns(
                &serde_json::json!({"servers": ["fakedns"]}),
                None,
            )
            .unwrap();
            let first = app
                .lookup_ip("origin.example", super::QueryOptions::default())
                .await
                .unwrap();
            assert_eq!(first.ips.len(), 2, "both default families lease");
            // The lease is stable across lookups.
            let second = app
                .lookup_ip("origin.example", super::QueryOptions::default())
                .await
                .unwrap();
            assert_eq!(first.ips, second.ips);
            assert!(
                app.lookup_real_ip("origin.example", super::QueryOptions::BOTH)
                    .await
                    .is_err(),
                "routing must not reuse cached fake DNS leases"
            );
            // The engine reverse-maps the fake addresses back to the domain.
            for ip in first.ips {
                assert_eq!(app.fake_dns_domain(ip), Some("origin.example".to_owned()));
            }
        })
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn encrypted_resolver_link_resolves_and_caches_through_doh() {
        timeout(std::time::Duration::from_secs(10), async {
            let (client_tls, port, log, server) = doh_fixture(vec![ip("192.0.2.7")]).await;
            // The URL names the certificate's host; the bootstrap addresses
            // pin the dial to the fixture's loopback address with the native
            // explicit-bootstrap extension.
            let endpoint = EncryptedEndpoint::parse(&format!(
                "https+local://resolver.example:{port}/dns-query"
            ))
            .unwrap();
            let mut config = EncryptedConfig::new(endpoint);
            config.bootstrap = vec![ip("127.0.0.1")];
            config.tls = client_tls;
            config.timeout = std::time::Duration::from_secs(2);
            let client = Arc::new(super::super::encrypted::EncryptedClient::new(config).unwrap());
            let resolver = Resolver::new(ResolverConfig {
                servers: vec![super::super::ServerLink::Encrypted(client)],
                ..ResolverConfig::default()
            })
            .unwrap();
            // DoH IDs are zero on the wire and restored per exchange.
            let answer = resolver
                .query("service.example", RecordType::A)
                .await
                .unwrap();
            assert_eq!(answer.ips, vec![ip("192.0.2.7")]);
            // The cached second lookup must not reach the fixture again.
            let cached = resolver
                .query("service.example", RecordType::A)
                .await
                .unwrap();
            assert!(cached.from_cache);
            assert_eq!(log.lock().unwrap().len(), 1);
            server.abort();
        })
        .await
        .unwrap();
    }

    type RoutedRequests = Arc<Mutex<Vec<(String, crate::address::Destination, &'static str)>>>;
    struct RoutedFixture {
        endpoint: SocketAddr,
        requests: RoutedRequests,
    }

    struct ActiveQuery(Arc<std::sync::atomic::AtomicUsize>);
    impl Drop for ActiveQuery {
        fn drop(&mut self) {
            self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    struct PendingNetwork {
        cancel: tokio_util::sync::CancellationToken,
        active: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl super::super::app_network::AppNetwork for PendingNetwork {
        fn cancellation(&self) -> tokio_util::sync::CancellationToken {
            self.cancel.clone()
        }
        fn connect_tcp<'a>(
            &'a self,
            _tag: &'a str,
            _target: &'a crate::address::Destination,
            _protocol: &'static str,
        ) -> super::super::app_network::NetworkFuture<'a, crate::transport::BoxStream> {
            Box::pin(async { panic!("UDP fixture") })
        }
        fn exchange_udp<'a>(
            &'a self,
            _tag: &'a str,
            target: &'a crate::address::Destination,
            query: &'a [u8],
        ) -> super::super::app_network::NetworkFuture<'a, Vec<u8>> {
            Box::pin(async move {
                self.active
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _active = ActiveQuery(self.active.clone());
                if target.port == 53 {
                    std::future::pending::<()>().await;
                    unreachable!()
                }
                // Ensure the other cached query is in flight before winning.
                while self.active.load(std::sync::atomic::Ordering::SeqCst) < 2 {
                    tokio::task::yield_now().await;
                }
                let request = wire::decode(query).unwrap();
                Ok(wire::encode_response(
                    request.header.id,
                    &request.questions[0],
                    &[ip("192.0.2.12")],
                    60,
                    0,
                    None,
                    512,
                )
                .unwrap())
            })
        }
    }
    #[tokio::test]
    async fn runtime_shutdown_cancels_detached_parallel_cache_fill() {
        let app = app(
            serde_json::json!({"enableParallelQuery":true,"queryStrategy":"UseIPv4","servers":[{"address":"127.0.0.1","port":53,"timeoutMs":30000},{"address":"127.0.0.1","port":54,"timeoutMs":30000}]}),
        );
        let cancel = tokio_util::sync::CancellationToken::new();
        let active = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        app.attach_network(Arc::new(PendingNetwork {
            cancel: cancel.clone(),
            active: active.clone(),
        }))
        .unwrap();
        assert_eq!(
            timeout(
                Duration::from_secs(2),
                app.lookup_ip("pending.test", QueryOptions::IPV4)
            )
            .await
            .unwrap()
            .unwrap()
            .ips,
            [ip("192.0.2.12")]
        );
        assert_eq!(
            active.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the losing query warms its cache"
        );
        cancel.cancel();
        timeout(Duration::from_millis(200), async {
            while active.load(std::sync::atomic::Ordering::SeqCst) != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("runtime cancellation must terminate detached DNS exchange");
    }

    impl super::super::app_network::AppNetwork for RoutedFixture {
        fn connect_tcp<'a>(
            &'a self,
            tag: &'a str,
            target: &'a crate::address::Destination,
            protocol: &'static str,
        ) -> super::super::app_network::NetworkFuture<'a, crate::transport::BoxStream> {
            Box::pin(async move {
                self.requests
                    .lock()
                    .unwrap()
                    .push((tag.into(), target.clone(), protocol));
                Ok(
                    Box::new(tokio::net::TcpStream::connect(self.endpoint).await?)
                        as crate::transport::BoxStream,
                )
            })
        }
        fn exchange_udp<'a>(
            &'a self,
            _tag: &'a str,
            _target: &'a crate::address::Destination,
            _query: &'a [u8],
        ) -> super::super::app_network::NetworkFuture<'a, Vec<u8>> {
            Box::pin(async { panic!("encrypted DNS must use TCP") })
        }
    }

    #[tokio::test]
    async fn routed_doh_preserves_client_tag_domain_protocol_and_tls_identity() {
        let (client_tls, port, log, server) = doh_fixture(vec![ip("192.0.2.23")]).await;
        let endpoint =
            EncryptedEndpoint::parse(&format!("https://resolver.example:{port}/dns-query"))
                .unwrap();
        let mut config = EncryptedConfig::new(endpoint);
        config.tls = client_tls;
        let resolver = Resolver::new(ResolverConfig {
            servers: vec![super::super::ServerLink::Encrypted(Arc::new(
                super::super::encrypted::EncryptedClient::new(config).unwrap(),
            ))],
            ..Default::default()
        })
        .unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let slot = Arc::new(std::sync::OnceLock::new());
        let network: Arc<dyn super::super::app_network::AppNetwork> = Arc::new(RoutedFixture {
            endpoint: SocketAddr::from(([127, 0, 0, 1], port)),
            requests: requests.clone(),
        });
        assert!(slot.set(network).is_ok());
        resolver.bind_application(super::super::app_network::NetworkBinding {
            slot,
            tag: "dns-private".into(),
            local: false,
        });
        let answer = timeout(
            Duration::from_secs(3),
            resolver.lookup_ip("service.test", QueryOptions::IPV4),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(answer.ips, [ip("192.0.2.23")]);
        assert_eq!(log.lock().unwrap().len(), 1);
        assert_eq!(
            *requests.lock().unwrap(),
            [(
                "dns-private".into(),
                crate::address::Destination::new("resolver.example", port).unwrap(),
                "https"
            )]
        );
        assert!(
            resolver
                .query("service.test", RecordType::A)
                .await
                .unwrap()
                .from_cache
        );
        assert!(
            resolver
                .query("resolver.example", RecordType::A)
                .await
                .unwrap_err()
                .to_string()
                .contains("resolve itself")
        );
        assert_eq!(
            requests.lock().unwrap().len(),
            1,
            "self-bootstrap must stop before routing"
        );
        server.abort();
    }

    fn encrypted_tls_pair(
        alpn: &str,
    ) -> (
        crate::transport::tls::TlsSettings,
        crate::transport::tls::TlsSettings,
    ) {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["resolver.example".into()]).unwrap();
        let certificate: Vec<_> = cert.pem().lines().map(str::to_owned).collect();
        let server = crate::transport::tls::TlsSettings {
            alpn: vec![alpn.into()],
            certificates: vec![crate::transport::tls::TlsCertificate {
                certificate: certificate.clone(),
                key: signing_key
                    .serialize_pem()
                    .lines()
                    .map(str::to_owned)
                    .collect(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let client = crate::transport::tls::TlsSettings {
            disable_system_root: true,
            certificates: vec![crate::transport::tls::TlsCertificate {
                certificate,
                usage: "verify".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        (server, client)
    }

    /// Local UDP DNS fixture: answers every query with `answers` filtered to
    /// the queried family, recording (name, record type) per received query.
    struct UdpFixture {
        address: SocketAddr,
        log: Arc<Mutex<Vec<(String, u16)>>>,
        task: JoinHandle<()>,
    }

    impl UdpFixture {
        async fn start(answers: Vec<IpAddr>, ttl: u32, code: u16) -> Self {
            Self::start_delayed(answers, ttl, code, Duration::ZERO).await
        }

        async fn start_delayed(answers: Vec<IpAddr>, ttl: u32, code: u16, delay: Duration) -> Self {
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
                        .filter(|ip| (question.record_type == RecordType::A) == ip.is_ipv4())
                        .collect();
                    logger
                        .lock()
                        .unwrap()
                        .push((question.name.clone(), question.record_type.0));
                    tokio::time::sleep(delay).await;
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

        fn count(&self) -> usize {
            self.log.lock().unwrap().len()
        }

        fn names(&self) -> Vec<String> {
            self.log
                .lock()
                .unwrap()
                .iter()
                .map(|(name, _)| name.clone())
                .collect()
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

    #[tokio::test]
    async fn live_geodata_reload_updates_hosts_server_selection_and_cached_ip_filters() {
        use prost::Message;
        use xray_proto::xray::common::geodata::{
            Cidr, Domain, GeoIp, GeoIpList, GeoSite, GeoSiteList,
        };
        let directory =
            std::env::temp_dir().join(format!("xray-dns-live-geodata-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&directory).unwrap();
        let publish = |suffix: &str, octets: [u8; 4]| {
            let sites = GeoSiteList {
                entry: vec![
                    GeoSite {
                        code: "HOST".into(),
                        domain: vec![Domain {
                            r#type: geodata::domain::Type::Full as i32,
                            value: format!("{suffix}-host.test"),
                            ..Default::default()
                        }],
                    },
                    GeoSite {
                        code: "ROUTE".into(),
                        domain: vec![Domain {
                            r#type: geodata::domain::Type::Full as i32,
                            value: format!("{suffix}-route.test"),
                            ..Default::default()
                        }],
                    },
                ],
            };
            let ips = GeoIpList {
                entry: vec![GeoIp {
                    code: "DNS".into(),
                    cidr: vec![Cidr {
                        ip: octets.to_vec(),
                        prefix: 24,
                    }],
                    reverse_match: false,
                }],
            };
            std::fs::write(directory.join("geosite.dat"), sites.encode_to_vec()).unwrap();
            std::fs::write(directory.join("geoip.dat"), ips.encode_to_vec()).unwrap();
        };
        publish("old", [192, 0, 2, 0]);
        let registry = Arc::new(GeoDataRegistry::new(GeoDataStore::new(&directory)));
        let routed = UdpFixture::start(vec![ip("192.0.2.10"), ip("203.0.113.10")], 60, 0).await;
        let fallback = UdpFixture::start(vec![ip("198.51.100.10")], 60, 0).await;
        let app = DnsApp::from_value_with_registry_and_fake_dns(&serde_json::json!({
            "hosts":{"geosite:host":"192.0.2.99"},
            "servers":[
                {"address":"127.0.0.1","port":routed.address.port(),"domains":["geosite:route","full:cache.test"],"expectedIPs":["geoip:dns"],"skipFallback":true},
                {"address":"127.0.0.1","port":fallback.address.port()}
            ]
        }), registry.clone(), None, FakeDnsPostProcessing::Json).unwrap();
        assert_eq!(
            app.lookup_ip("old-host.test", QueryOptions::IPV4)
                .await
                .unwrap()
                .ips,
            [ip("192.0.2.99")]
        );
        assert_eq!(
            app.lookup_ip("old-route.test", QueryOptions::IPV4)
                .await
                .unwrap()
                .ips,
            [ip("192.0.2.10")]
        );
        for _ in 0..2 {
            assert_eq!(
                app.lookup_ip("cache.test", QueryOptions::IPV4)
                    .await
                    .unwrap()
                    .ips,
                [ip("192.0.2.10")]
            );
        }
        assert_eq!(routed.count(), 2);
        publish("new", [203, 0, 113, 0]);
        registry.reload().unwrap();
        assert_eq!(
            app.lookup_ip("new-host.test", QueryOptions::IPV4)
                .await
                .unwrap()
                .ips,
            [ip("192.0.2.99")]
        );
        assert_eq!(
            app.lookup_ip("old-host.test", QueryOptions::IPV4)
                .await
                .unwrap()
                .ips,
            [ip("198.51.100.10")]
        );
        assert_eq!(
            app.lookup_ip("old-route.test", QueryOptions::IPV4)
                .await
                .unwrap()
                .ips,
            [ip("198.51.100.10")]
        );
        assert_eq!(
            app.lookup_ip("new-route.test", QueryOptions::IPV4)
                .await
                .unwrap()
                .ips,
            [ip("203.0.113.10")]
        );
        assert_eq!(
            app.lookup_ip("cache.test", QueryOptions::IPV4)
                .await
                .unwrap()
                .ips,
            [ip("203.0.113.10")]
        );
        assert_eq!(
            routed.count(),
            4,
            "new generation must retire previously cached resolver answers"
        );
        assert_eq!(fallback.count(), 2);
        std::fs::remove_file(directory.join("geosite.dat")).unwrap();
        std::fs::remove_file(directory.join("geoip.dat")).unwrap();
        std::fs::remove_dir(directory).unwrap();
    }

    impl Drop for UdpFixture {
        fn drop(&mut self) {
            self.task.abort();
        }
    }

    fn app(value: serde_json::Value) -> DnsApp {
        DnsApp::from_value(&value).unwrap()
    }

    #[test]
    fn policy_identity_matches_go_raw_rules_and_preserves_wire_ids() {
        let config: DnsAppConfig = serde_json::from_value(serde_json::json!({"servers":[
            {"address":"192.0.2.1","domains":[" A.TEST ","b.test"],"queryStrategy":" UseIPv4 ","tag":" DNS "},
            {"address":"192.0.2.2","domains":["b.test","a.test"],"queryStrategy":"useipv4","tag":"dns","disableCache":true,"timeoutMs":20},
            {"address":"192.0.2.3","domains":["a.test","b.test"],"queryStrategy":"use_ip4","tag":"dns"},
            {"address":"192.0.2.4","_policyID":0},
            {"address":"192.0.2.5","_policyID":42}
        ]})).unwrap();
        assert_eq!(assign_policy_ids(&config.servers), [1, 1, 2, 0, 42]);
    }

    #[tokio::test]
    async fn parallel_equivalent_clients_race_and_losers_warm_cache() {
        let slow =
            UdpFixture::start_delayed(vec![ip("192.0.2.1")], 60, 0, Duration::from_millis(100))
                .await;
        let fast = UdpFixture::start(vec![ip("192.0.2.2")], 90, 0).await;
        let plan = app(
            serde_json::json!({"enableParallelQuery":true,"queryStrategy":"UseIPv4","servers":[
                {"address":"127.0.0.1","port":slow.address.port()},
                {"address":"127.0.0.1","port":fast.address.port()}
            ]}),
        );
        assert_eq!(plan.clients[0].policy_id, plan.clients[1].policy_id);
        let answer = plan
            .lookup_ip("race.test", QueryOptions::BOTH)
            .await
            .unwrap();
        assert_eq!(answer.ips, [ip("192.0.2.2")]);
        assert_eq!(answer.ttl, 90);
        timeout(Duration::from_secs(2), async {
            while plan.clients[0].resolver.as_ref().unwrap().cache_len() == 0 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let cached = plan.clients[0]
            .query_ip("race.test", QueryOptions::IPV4)
            .await
            .unwrap();
        assert_eq!(cached.ips, [ip("192.0.2.1")]);
        assert_eq!(
            slow.count(),
            1,
            "early winner must not cancel the other cache fill"
        );
    }

    #[tokio::test]
    async fn parallel_later_group_answers_wait_for_earlier_policy() {
        for code in [0, 3] {
            let first = UdpFixture::start_delayed(
                vec![ip("192.0.2.1")],
                60,
                code,
                Duration::from_millis(80),
            )
            .await;
            let later = UdpFixture::start(vec![ip("192.0.2.2")], 90, 0).await;
            let plan = app(
                serde_json::json!({"enableParallelQuery":true,"queryStrategy":"UseIPv4","servers":[
                    {"address":"127.0.0.1","port":first.address.port(),"tag":"priority"},
                    {"address":"127.0.0.1","port":later.address.port(),"tag":"fallback"}
                ]}),
            );
            let answer = plan
                .lookup_ip("groups.test", QueryOptions::BOTH)
                .await
                .unwrap();
            assert_eq!(
                answer.ips,
                [if code == 0 {
                    ip("192.0.2.1")
                } else {
                    ip("192.0.2.2")
                }]
            );
            assert_eq!(
                later.count(),
                1,
                "later groups launch immediately despite answer holdback"
            );
        }
    }

    #[tokio::test]
    async fn parallel_group_identity_merges_only_adjacent_servers() {
        let first = UdpFixture::start_delayed(vec![], 60, 3, Duration::from_millis(20)).await;
        let middle =
            UdpFixture::start_delayed(vec![ip("192.0.2.2")], 60, 0, Duration::from_millis(70))
                .await;
        let last = UdpFixture::start(vec![ip("192.0.2.3")], 60, 0).await;
        let plan = app(
            serde_json::json!({"enableParallelQuery":true,"queryStrategy":"UseIPv4","servers":[
                {"address":"127.0.0.1","port":first.address.port(),"_policyID":7},
                {"address":"127.0.0.1","port":middle.address.port(),"_policyID":8},
                {"address":"127.0.0.1","port":last.address.port(),"_policyID":7}
            ]}),
        );
        assert_eq!(
            plan.lookup_ip("adjacent.test", QueryOptions::BOTH)
                .await
                .unwrap()
                .ips,
            [ip("192.0.2.2")]
        );
    }

    #[tokio::test]
    async fn parallel_final_query_prevents_later_clients_from_starting() {
        let first = UdpFixture::start(vec![ip("192.0.2.1")], 60, 0).await;
        let later = UdpFixture::start(vec![ip("192.0.2.2")], 60, 0).await;
        let plan = app(
            serde_json::json!({"enableParallelQuery":true,"queryStrategy":"UseIPv4","servers":[
                {"address":"127.0.0.1","port":first.address.port(),"domains":["full:cutoff.test"],"finalQuery":true},
                {"address":"127.0.0.1","port":later.address.port()}
            ]}),
        );
        assert_eq!(
            plan.lookup_ip("cutoff.test", QueryOptions::BOTH)
                .await
                .unwrap()
                .ips,
            [ip("192.0.2.1")]
        );
        assert_eq!(later.count(), 0);
    }

    #[tokio::test]
    async fn default_and_explicit_system_dns_resolve_localhost_with_source_ttl() {
        for value in [
            serde_json::json!({}),
            serde_json::json!({"servers":["localhost"]}),
        ] {
            let plan = app(value);
            let answer = timeout(
                Duration::from_secs(3),
                plan.lookup_ip("localhost", QueryOptions::IPV4),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(!answer.ips.is_empty());
            assert!(answer.ips.iter().all(|ip| ip.is_loopback() && ip.is_ipv4()));
            assert_eq!(answer.ttl, super::super::DEFAULT_TTL);
            assert_eq!(plan.cache_len(), 0, "OS resolver owns its own cache");
        }
        let plan = app(serde_json::json!({"servers":["192.0.2.53","localhost"]}));
        assert_eq!(plan.sort_clients("intranet")[0], 1);
        assert_eq!(plan.sort_clients("service.home.arpa")[0], 1);
    }

    /// Build the app with an explicit system-hosts mapping: the OS file read is
    /// I/O, the mapping behaviour is what `useSystemHosts` promises.
    fn app_with_system_hosts(
        value: serde_json::Value,
        system_hosts: BTreeMap<String, HostValue>,
    ) -> DnsApp {
        let config: DnsAppConfig = serde_json::from_value(value).unwrap();
        let geodata = GeoDataStore::from_env().unwrap();
        DnsApp::from_config_with_selectors(
            &config,
            &SelectorBuilder::Snapshot(&geodata),
            None,
            FakeDnsPostProcessing::Json,
            Some(&system_hosts),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn use_system_hosts_answers_from_the_os_hosts_before_any_nameserver() {
        let fixture = UdpFixture::start(vec![ip("192.0.2.9")], 60, 0).await;
        let mut system_hosts = BTreeMap::new();
        system_hosts.insert(
            "intranet.test".to_owned(),
            HostValue::Address("192.0.2.77".to_owned()),
        );
        let plan = app_with_system_hosts(
            serde_json::json!({"useSystemHosts":true,"servers":[
                {"address":"127.0.0.1","port":fixture.address.port()}
            ]}),
            system_hosts,
        );
        let answer = plan
            .lookup_ip("intranet.test", QueryOptions::IPV4)
            .await
            .unwrap();
        assert_eq!(answer.ips, [ip("192.0.2.77")]);
        assert_eq!(answer.ttl, HOSTS_TTL, "Go's hosts TTL is 10");
        assert_eq!(
            fixture.count(),
            0,
            "a hosts mapping must answer without contacting a nameserver"
        );

        // Without the flag the mapping is not consulted and the fixture answers.
        let plan = app(serde_json::json!({"servers":[
            {"address":"127.0.0.1","port":fixture.address.port()}
        ]}));
        assert_eq!(
            plan.lookup_ip("intranet.test", QueryOptions::IPV4)
                .await
                .unwrap()
                .ips,
            [ip("192.0.2.9")]
        );
        assert_eq!(fixture.count(), 1);
    }

    /// The runtime path (`Config::compile` -> `ValidatedConfig.dns`) proves the
    /// config gates are gone *and* the app receives the flags: with
    /// `enableParallelQuery` later policy groups are queried concurrently while
    /// the earlier group's answer is held back, and a config with no `servers`
    /// resolves a localhost-style name through the implicit system client.
    #[tokio::test]
    async fn runtime_config_enables_parallel_groups_and_the_implicit_localhost_client() {
        let slow =
            UdpFixture::start_delayed(vec![ip("192.0.2.1")], 60, 0, Duration::from_millis(150))
                .await;
        let fast = UdpFixture::start(vec![ip("192.0.2.2")], 60, 0).await;
        let text = serde_json::json!({
            "dns": {"enableParallelQuery":true,"queryStrategy":"UseIPv4","servers":[
                {"address":"127.0.0.1","port":slow.address.port(),"tag":"first"},
                {"address":"127.0.0.1","port":fast.address.port(),"tag":"second"}
            ]},
            "outbounds":[{"protocol":"freedom"}]
        })
        .to_string();
        let config = crate::config::Config::from_json(&text).unwrap();
        let dns = config
            .compile()
            .expect("the runtime config compiles")
            .dns
            .expect("the runtime builds the DNS app");
        let answer = dns
            .lookup_ip("parallel.groups.test", QueryOptions::IPV4)
            .await
            .unwrap();
        // Go's parallelQuery holds later groups back until the earlier policy
        // has answered, so the earlier group's success decides the answer.
        assert_eq!(answer.ips, [ip("192.0.2.1")]);
        assert_eq!(slow.count(), 1);
        assert_eq!(
            fast.count(),
            1,
            "the later policy group must be launched concurrently, not after the answer"
        );

        // No `servers` at all: Go appends the implicit localhost client.
        let text = serde_json::json!({
            "dns": {},
            "outbounds":[{"protocol":"freedom"}]
        })
        .to_string();
        let config = crate::config::Config::from_json(&text).unwrap();
        let dns = config
            .compile()
            .expect("an empty DNS object compiles")
            .dns
            .expect("the implicit localhost client builds a DNS app");
        let answer = timeout(
            Duration::from_secs(3),
            dns.lookup_ip("localhost", QueryOptions::IPV4),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(!answer.ips.is_empty());
        assert!(
            answer
                .ips
                .iter()
                .all(|value| value.is_loopback() && value.is_ipv4())
        );
    }

    #[tokio::test]
    async fn system_route_strategy_filters_global_static_host_families() {
        let options = super::super::system::route_families();
        let plan = app(
            serde_json::json!({"queryStrategy":"UseSystem","hosts":{"routes.test":["192.0.2.1","2001:db8::1"]}}),
        );
        let answer = plan.lookup_ip("routes.test", QueryOptions::BOTH).await;
        if options.ipv4 || options.ipv6 {
            let expected: Vec<_> = [ip("192.0.2.1"), ip("2001:db8::1")]
                .into_iter()
                .filter(|ip| {
                    if ip.is_ipv4() {
                        options.ipv4
                    } else {
                        options.ipv6
                    }
                })
                .collect();
            assert_eq!(answer.unwrap().ips, expected);
        } else {
            assert!(matches!(
                answer.unwrap_err().downcast_ref::<DnsError>(),
                Some(DnsError::EmptyResponse)
            ));
        }
    }

    #[tokio::test]
    async fn projected_duplicate_hosts_union_ips_and_discard_mixed_aliases() {
        let plan = app(serde_json::json!({"_hostEntries":[
            ["full:duplicate.test",["192.0.2.1"]],
            ["full:duplicate.test","alias.test"],
            ["full:duplicate.test",["2001:db8::1"]]
        ]}));
        assert_eq!(
            plan.lookup_ip("duplicate.test", QueryOptions::BOTH)
                .await
                .unwrap()
                .ips,
            [ip("192.0.2.1"), ip("2001:db8::1")]
        );
    }

    #[test]
    fn selection_orders_domain_matches_first_then_fallbacks() {
        let servers = serde_json::json!([
            {"address": "192.0.2.10"},
            {"address": "192.0.2.11", "domains": ["domain:example.com"]},
            {"address": "192.0.2.12", "domains": ["keyword:example", "domain:other.test"], "skipFallback": true},
            {"address": "192.0.2.13", "domains": ["full:match.test"], "finalQuery": true}
        ]);
        let plan = app(serde_json::json!({"servers": servers}));
        // Matched servers in config order (a skipFallback server still runs
        // when its own domain rule matches), then non-skip fallbacks.
        assert_eq!(plan.sort_clients("www.example.com"), [1, 2, 0, 3]);
        assert_eq!(plan.sort_clients("unrelated.test"), [0, 1, 3]);
        // finalQuery on the only matching server truncates the list.
        assert_eq!(plan.sort_clients("match.test"), [3]);
        assert_eq!(plan.sort_clients("sub.other.test"), [2, 0, 1, 3]);
        // disableFallbackIfMatch keeps only the matched servers.
        let plan = app(serde_json::json!({"disableFallbackIfMatch": true, "servers": servers}));
        assert_eq!(plan.sort_clients("www.example.com"), [1, 2]);
        assert_eq!(plan.sort_clients("unrelated.test"), [0, 1, 3]);
        assert_eq!(plan.sort_clients("match.test"), [3]);
        // Empty selection falls back to the first configured server (Go appends
        // s.clients[0] even when it sets skipFallback).
        let plan = app(serde_json::json!({
            "disableFallback": true,
            "servers": [{"address": "192.0.2.10", "skipFallback": true}, {"address": "192.0.2.11"}]
        }));
        assert_eq!(plan.sort_clients("any.test"), [0]);
    }

    #[tokio::test]
    async fn suffix_routed_queries_hit_the_matching_server() {
        let fallback = UdpFixture::start(vec![ip("192.0.2.1")], 60, 0).await;
        let routed = UdpFixture::start(vec![ip("198.51.100.2")], 60, 0).await;
        let plan = app(serde_json::json!({
            "queryStrategy": "UseIPv4",
            "servers": [
                {"address": "127.0.0.1", "port": fallback.address.port(), "timeoutMs": 500},
                {"address": "127.0.0.1", "port": routed.address.port(), "domains": ["domain:routed.test"], "timeoutMs": 500}
            ]
        }));
        let answer = plan
            .lookup_ip("www.routed.test", QueryOptions::BOTH)
            .await
            .unwrap();
        assert_eq!(answer.ips, [ip("198.51.100.2")]);
        assert_eq!(answer.ttl, 60);
        assert_eq!(fallback.count(), 0);
        assert_eq!(routed.names(), ["www.routed.test."]);
        let answer = plan
            .lookup_ip("plain.test", QueryOptions::BOTH)
            .await
            .unwrap();
        assert_eq!(answer.ips, [ip("192.0.2.1")]);
        assert_eq!(fallback.names(), ["plain.test."]);
        assert_eq!(routed.count(), 1);
    }

    #[tokio::test]
    async fn skip_fallback_skips_fallback_servers_after_match_failure() {
        let nxdomain = UdpFixture::start(vec![], 60, 3).await;
        let flaky = UdpFixture::start(vec![ip("192.0.2.7")], 60, 0).await;
        // The matched server answers NXDOMAIN; the skipFallback server is not
        // consulted, so the merged error is the response code itself.
        let plan = app(serde_json::json!({
            "queryStrategy": "UseIPv4",
            "servers": [
                {"address": "127.0.0.1", "port": flaky.address.port(), "skipFallback": true, "timeoutMs": 500},
                {"address": "127.0.0.1", "port": nxdomain.address.port(), "domains": ["full:skip.test"], "timeoutMs": 500}
            ]
        }));
        let error = plan
            .lookup_ip("skip.test", QueryOptions::BOTH)
            .await
            .unwrap_err();
        assert!(
            matches!(
                error.downcast_ref::<DnsError>(),
                Some(DnsError::ResponseCode(3))
            ),
            "{error}"
        );
        assert_eq!(flaky.count(), 0);
        // Without skipFallback the next client answers after the NXDOMAIN,
        // as in Go's serial query mode.
        let plan = app(serde_json::json!({
            "queryStrategy": "UseIPv4",
            "servers": [
                {"address": "127.0.0.1", "port": flaky.address.port(), "timeoutMs": 500},
                {"address": "127.0.0.1", "port": nxdomain.address.port(), "domains": ["full:skip.test"], "timeoutMs": 500}
            ]
        }));
        let answer = plan
            .lookup_ip("skip.test", QueryOptions::BOTH)
            .await
            .unwrap();
        assert_eq!(answer.ips, [ip("192.0.2.7")]);
        assert_eq!(flaky.count(), 1);
    }

    #[tokio::test]
    async fn hosts_entries_win_with_ttl_ten_and_family_filtering() {
        let fixture = UdpFixture::start(vec![ip("203.0.113.1"), ip("2001:db8::1")], 60, 0).await;
        let plan = app(serde_json::json!({
            "servers": [{"address": "127.0.0.1", "port": fixture.address.port(), "timeoutMs": 500}],
            "hosts": {
                "host.test": ["192.0.2.99", "2001:db8::99"],
                "domain:internal.test": "198.51.100.3",
                "alias.test": "target.test",
                "v4only.test": "192.0.2.98",
                "nx.test": "#3",
                "empty.test": []
            }
        }));
        let answer = plan
            .lookup_ip("HOST.TEST.", QueryOptions::BOTH)
            .await
            .unwrap();
        assert_eq!(answer.ips, [ip("192.0.2.99"), ip("2001:db8::99")]);
        assert_eq!(answer.ttl, HOSTS_TTL);
        assert_eq!(fixture.count(), 0);
        let answer = plan
            .lookup_ip("host.test", QueryOptions::IPV4)
            .await
            .unwrap();
        assert_eq!(answer.ips, [ip("192.0.2.99")]);
        // Recorded hosts with no address of the requested family, recorded
        // empty mappings and host response codes never reach the nameservers.
        for (domain, code) in [
            ("v4only.test", None),
            ("empty.test", None),
            ("nx.test", Some(3_u16)),
        ] {
            let error = plan
                .lookup_ip(domain, QueryOptions::IPV6)
                .await
                .unwrap_err();
            match code {
                None => assert!(
                    matches!(
                        error.downcast_ref::<DnsError>(),
                        Some(DnsError::EmptyResponse)
                    ),
                    "{domain}: {error}"
                ),
                Some(code) => assert!(
                    matches!(error.downcast_ref::<DnsError>(), Some(DnsError::ResponseCode(other)) if *other == code),
                    "{domain}: {error}"
                ),
            }
        }
        // Suffix rule in a hosts key.
        let answer = plan
            .lookup_ip("deep.internal.test", QueryOptions::BOTH)
            .await
            .unwrap();
        assert_eq!(answer.ips, [ip("198.51.100.3")]);
        // Alias rewires the query to the target domain (both families).
        let answer = plan
            .lookup_ip("alias.test", QueryOptions::BOTH)
            .await
            .unwrap();
        assert_eq!(answer.ips, [ip("203.0.113.1"), ip("2001:db8::1")]);
        assert_eq!(fixture.names(), ["target.test.", "target.test."]);
        assert_eq!(fixture.count(), 2);
    }

    #[tokio::test]
    async fn second_query_hits_the_cache_and_disable_cache_bypasses_it() {
        let fixture = UdpFixture::start(vec![ip("192.0.2.55")], 120, 0).await;
        let plan = app(serde_json::json!({
            "queryStrategy": "UseIPv4",
            "servers": [{"address": "127.0.0.1", "port": fixture.address.port(), "timeoutMs": 500}]
        }));
        let first = plan
            .lookup_ip("cached.test", QueryOptions::BOTH)
            .await
            .unwrap();
        let second = plan
            .lookup_ip("cached.test", QueryOptions::BOTH)
            .await
            .unwrap();
        assert_eq!(first.ips, second.ips);
        // Go getIPs rounds the remaining TTL upward, so the age only shaves
        // whole seconds off the original 120.
        assert!((110..=120).contains(&second.ttl), "ttl {}", second.ttl);
        assert_eq!(fixture.count(), 1);
        assert_eq!(plan.cache_len(), 1);
        plan.clear_cache();
        assert_eq!(plan.cache_len(), 0);

        // Global disableCache, re-enabled per server.
        let fixture = UdpFixture::start(vec![ip("192.0.2.56")], 120, 0).await;
        let plan = app(serde_json::json!({
            "queryStrategy": "UseIPv4",
            "disableCache": true,
            "servers": [{"address": "127.0.0.1", "port": fixture.address.port(), "disableCache": false, "timeoutMs": 500}]
        }));
        plan.lookup_ip("cached.test", QueryOptions::BOTH)
            .await
            .unwrap();
        plan.lookup_ip("cached.test", QueryOptions::BOTH)
            .await
            .unwrap();
        assert_eq!(fixture.count(), 1);
        assert_eq!(plan.cache_len(), 1);

        let fixture = UdpFixture::start(vec![ip("192.0.2.57")], 120, 0).await;
        let plan = app(serde_json::json!({
            "queryStrategy": "UseIPv4",
            "disableCache": true,
            "servers": [{"address": "127.0.0.1", "port": fixture.address.port(), "timeoutMs": 500}]
        }));
        plan.lookup_ip("cached.test", QueryOptions::BOTH)
            .await
            .unwrap();
        plan.lookup_ip("cached.test", QueryOptions::BOTH)
            .await
            .unwrap();
        assert_eq!(fixture.count(), 2);
        assert_eq!(plan.cache_len(), 0);
    }

    #[tokio::test]
    async fn query_strategy_filters_families_globally_and_per_server() {
        let fixture = UdpFixture::start(vec![ip("192.0.2.3"), ip("2001:db8::3")], 60, 0).await;
        let plan = app(serde_json::json!({
            "servers": [{"address": "127.0.0.1", "port": fixture.address.port(), "queryStrategy": "UseIPv6", "timeoutMs": 500}]
        }));
        let answer = plan
            .lookup_ip("families.test", QueryOptions::BOTH)
            .await
            .unwrap();
        assert_eq!(answer.ips, [ip("2001:db8::3")]);
        assert_eq!(fixture.types(), [28]);

        let fixture = UdpFixture::start(vec![ip("192.0.2.4"), ip("2001:db8::4")], 60, 0).await;
        let plan = app(serde_json::json!({
            "queryStrategy": "UseIPv4",
            "servers": [{"address": "127.0.0.1", "port": fixture.address.port(), "timeoutMs": 500}]
        }));
        let answer = plan
            .lookup_ip("families.test", QueryOptions::BOTH)
            .await
            .unwrap();
        assert_eq!(answer.ips, [ip("192.0.2.4")]);
        assert_eq!(fixture.types(), [1]);
        // The caller's family intersects the global strategy: none left.
        let error = plan
            .lookup_ip("families.test", QueryOptions::IPV6)
            .await
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<DnsError>(),
            Some(DnsError::EmptyResponse)
        ));
        // A per-server strategy that empties the global one is a build error
        // (Go: "no QueryStrategy available for <address>").
        let fixture = UdpFixture::start(vec![], 60, 0).await;
        let result = DnsApp::from_value(&serde_json::json!({
            "queryStrategy": "UseIPv4",
            "servers": [{"address": "127.0.0.1", "port": fixture.address.port(), "queryStrategy": "UseIPv6"}]
        }));
        let Err(error) = result else {
            panic!("conflicting per-server queryStrategy was accepted");
        };
        assert!(
            error.to_string().contains("no QueryStrategy available"),
            "{error}"
        );
    }

    #[tokio::test]
    async fn expected_ips_filter_answers_and_drive_fallback() {
        let strict = UdpFixture::start(vec![ip("192.0.2.1"), ip("198.51.100.5")], 60, 0).await;
        let backup = UdpFixture::start(vec![ip("203.0.113.7")], 60, 0).await;
        let plan = app(serde_json::json!({
            "queryStrategy": "UseIPv4",
            "servers": [
                {"address": "127.0.0.1", "port": strict.address.port(), "expectIPs": "198.51.100.0/24", "timeoutMs": 500},
                {"address": "127.0.0.1", "port": backup.address.port(), "timeoutMs": 500}
            ]
        }));
        let answer = plan
            .lookup_ip("filtered.test", QueryOptions::BOTH)
            .await
            .unwrap();
        assert_eq!(answer.ips, [ip("198.51.100.5")]);
        assert_eq!(backup.count(), 0);

        // Every answer filtered out -> ErrEmptyResponse at the client ->
        // the next fallback server answers.
        let all_unexpected = UdpFixture::start(vec![ip("192.0.2.9")], 60, 0).await;
        let plan = app(serde_json::json!({
            "queryStrategy": "UseIPv4",
            "servers": [
                {"address": "127.0.0.1", "port": all_unexpected.address.port(), "expectIPs": ["198.51.100.0/24"], "timeoutMs": 500},
                {"address": "127.0.0.1", "port": backup.address.port(), "timeoutMs": 500}
            ]
        }));
        let answer = plan
            .lookup_ip("filtered.test", QueryOptions::BOTH)
            .await
            .unwrap();
        assert_eq!(answer.ips, [ip("203.0.113.7")]);
        assert_eq!(backup.count(), 1);

        // "*" turns the filter into a preference: unmatched answers survive.
        let preferred = UdpFixture::start(vec![ip("192.0.2.9")], 60, 0).await;
        let plan = app(serde_json::json!({
            "queryStrategy": "UseIPv4",
            "servers": [{"address": "127.0.0.1", "port": preferred.address.port(), "expectedIPs": ["*", "198.51.100.0/24"], "timeoutMs": 500}]
        }));
        let answer = plan
            .lookup_ip("filtered.test", QueryOptions::BOTH)
            .await
            .unwrap();
        assert_eq!(answer.ips, [ip("192.0.2.9")]);
    }

    #[test]
    fn unsupported_options_and_malformed_config_are_rejected() {
        for bad in [
            serde_json::json!({"servers": ["192.0.2.1"], "typo": true}),
            serde_json::json!({"servers": ["quic://192.0.2.1"]}),
            serde_json::json!({"servers": ["192.0.2.1"], "hosts": {"bad.test": "#4096"}}),
            serde_json::json!({"servers": ["192.0.2.1"], "hosts": {"bad.test": "not a domain!"}}),
            serde_json::json!({"servers": ["192.0.2.1"], "clientIp": "dns.example"}),
            serde_json::json!({"servers": [{"address": "192.0.2.1", "skipFallbak": true}]}),
            serde_json::json!({"servers": [{"address": "192.0.2.1", "domains": ["regexp:["]}]}),
        ] {
            assert!(DnsApp::from_value(&bad).is_err(), "accepted {bad}");
        }
        // The classic forms and alias strategies all build.
        for good in [
            serde_json::json!({"servers": ["https://dns.example/dns-query"]}),
            serde_json::json!({"servers": ["h2c://192.0.2.1/dns-query"]}),
            serde_json::json!({"servers": ["dns.example"]}),
            serde_json::json!({"servers": ["tcp://dns.example:53"]}),
            serde_json::json!({}),
            serde_json::json!({"servers": [], "hosts": {}}),
            serde_json::json!({"servers": ["192.0.2.1"], "enableParallelQuery": true}),
            serde_json::json!({"servers": ["192.0.2.1"], "useSystemHosts": true}),
            serde_json::json!({"servers": ["192.0.2.1"], "queryStrategy": "UseSystem"}),
            serde_json::json!({"servers": [{"address": "192.0.2.1", "queryStrategy": "UseSystem"}]}),
            serde_json::json!({"servers": ["localhost"]}),
            serde_json::json!({"servers": [{"address": "tcp://192.0.2.1", "port": 5353}]}),
            serde_json::json!({"servers": ["192.0.2.1"]}),
            serde_json::json!({"servers": ["udp://192.0.2.1:5353", "tcp://192.0.2.2:53", "tcp+local://[2001:db8::1]:53", "2001:db8::2"]}),
            serde_json::json!({"servers": [{"address": "192.0.2.1", "port": 5353}], "queryStrategy": "UseIP", "tag": "dns-tag", "clientIp": "203.0.113.8", "hosts": {"a.test": "b.test"}}),
            serde_json::json!({"servers": ["quic+local://192.0.2.1"]}),
            serde_json::json!({"servers": ["quic+local://resolver.example:8853/#127.0.0.1"]}),
        ] {
            assert!(DnsApp::from_value(&good).is_ok(), "rejected {good}");
        }
    }

    #[tokio::test]
    async fn lookup_rejects_empty_domain_and_disabled_families() {
        let plan = app(serde_json::json!({"servers": ["192.0.2.1"]}));
        for domain in ["", "."] {
            let error = plan
                .lookup_ip(domain, QueryOptions::BOTH)
                .await
                .unwrap_err();
            assert!(error.to_string().contains("empty domain name"), "{error}");
        }
        let error = plan
            .lookup_ip(
                "example.com",
                QueryOptions {
                    ipv4: false,
                    ipv6: false,
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(
            error.downcast_ref::<DnsError>(),
            Some(DnsError::EmptyResponse)
        ));
    }
}
