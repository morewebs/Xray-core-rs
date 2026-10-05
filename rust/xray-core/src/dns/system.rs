//! OS DNS support and the exact route-family probes used by Go UseSystem.

use std::{
    collections::BTreeMap,
    net::{IpAddr, UdpSocket},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};

use super::{QueryOptions, app::HostValue};

pub(crate) fn read_hosts() -> Result<BTreeMap<String, HostValue>> {
    #[cfg(windows)]
    let path = std::path::PathBuf::from(
        std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into()),
    )
    .join("System32")
    .join("drivers")
    .join("etc")
    .join("hosts");
    #[cfg(not(windows))]
    let path = std::path::PathBuf::from("/etc/hosts");
    let bytes = std::fs::read(&path)
        .with_context(|| format!("failed to read system hosts {}", path.display()))?;
    // Go's scanner works on raw bytes; preserve valid ASCII entries even when
    // comments contain a legacy Windows code-page encoding.
    Ok(parse_hosts(&String::from_utf8_lossy(&bytes)))
}

pub(crate) fn parse_hosts(text: &str) -> BTreeMap<String, HostValue> {
    let mut hosts = BTreeMap::<String, Vec<String>>::new();
    for line in text.lines() {
        let mut fields = line.split('#').next().unwrap_or("").split_whitespace();
        let Some(ip) = fields.next().and_then(|value| value.parse::<IpAddr>().ok()) else {
            continue;
        };
        let ip = match ip {
            IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or(IpAddr::V6(ip), IpAddr::V4),
            ip => ip,
        };
        for name in fields {
            let name = name.strip_suffix('.').unwrap_or(name).to_lowercase();
            hosts.entry(name).or_default().push(ip.to_string());
        }
    }
    hosts
        .into_iter()
        .map(|(name, values)| (name, HostValue::Addresses(values)))
        .collect()
}

pub(crate) fn route_families() -> QueryOptions {
    static CACHE: OnceLock<Mutex<Option<(Instant, QueryOptions)>>> = OnceLock::new();
    let mut cached = CACHE
        .get_or_init(|| Mutex::new(None))
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    let gui = cfg!(any(
        target_os = "windows",
        target_os = "macos",
        target_os = "ios",
        target_os = "android"
    )) || matches!(
        std::env::var("XDG_SESSION_TYPE").as_deref(),
        Ok("x11" | "wayland")
    ) || std::env::var_os("DISPLAY").is_some_and(|value| !value.is_empty())
        || std::env::var_os("WAYLAND_DISPLAY").is_some_and(|value| !value.is_empty());
    if let Some((created, result)) = *cached
        && (!gui || created.elapsed() < Duration::from_millis(100))
    {
        return result;
    }
    // UDP connect only asks the OS for a route; no packet is transmitted.
    let ipv4 =
        UdpSocket::bind("0.0.0.0:0").is_ok_and(|socket| socket.connect("192.33.4.12:53").is_ok());
    let ipv6 =
        UdpSocket::bind("[::]:0").is_ok_and(|socket| socket.connect("[2001:500:2::c]:53").is_ok());
    let result = QueryOptions { ipv4, ipv6 };
    *cached = Some((Instant::now(), result));
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_preserve_aliases_multiple_addresses_and_source_rule_syntax() {
        let hosts = parse_hosts(
            "# header\n127.0.0.1 LOCALHOST. alias # comment\n::1 localhost\ninvalid bad\n192.0.2.4 domain:Test\n::ffff:192.0.2.5 alias\n",
        );
        let HostValue::Addresses(local) = &hosts["localhost"] else {
            panic!()
        };
        assert_eq!(local, &["127.0.0.1", "::1"]);
        let HostValue::Addresses(alias) = &hosts["alias"] else {
            panic!()
        };
        assert_eq!(alias, &["127.0.0.1", "192.0.2.5"]);
        assert!(hosts.contains_key("domain:test"));
        assert!(!hosts.contains_key("bad"));
    }
}
