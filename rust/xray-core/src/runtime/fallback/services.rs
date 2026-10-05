//! Decimal port parsing and conventional services-file lookup for direct fallback.
//! The Windows custom Winsock namespace-provider path is intentionally outside
//! this safe, file-based resolver. No system files or service registrations change.
use std::{collections::BTreeMap, io, sync::OnceLock};
type Services = BTreeMap<(String, String), u32>;

fn numeric(service: &str) -> Option<i64> {
    let (negative, digits) = match service.as_bytes().first() {
        Some(b'+') => (false, &service[1..]),
        Some(b'-') => (true, &service[1..]),
        _ => (false, service),
    };
    let mut n = 0u32;
    for digit in digits.chars() {
        if !digit.is_ascii_digit() {
            return None;
        }
        if n >= 1 << 30 {
            n = u32::MAX;
            break;
        }
        n = n.wrapping_mul(10);
        let next = n.wrapping_add(digit as u32 - '0' as u32);
        if next < n {
            n = u32::MAX;
            break;
        }
        n = next;
    }
    let result = if !negative && n >= 1 << 30 {
        (1 << 30) - 1
    } else if negative && n > 1 << 30 {
        1 << 30
    } else {
        i64::from(n)
    };
    Some(if negative { -result } else { result })
}
fn builtins() -> Services {
    let mut result = Services::new();
    for (name, port) in [
        ("ftp", 21),
        ("ftps", 990),
        ("gopher", 70),
        ("http", 80),
        ("https", 443),
        ("imap2", 143),
        ("imap3", 220),
        ("imaps", 993),
        ("pop3", 110),
        ("pop3s", 995),
        ("smtp", 25),
        ("submissions", 465),
        ("ssh", 22),
        ("telnet", 23),
    ] {
        result.insert(("tcp".into(), name.into()), port);
    }
    result.insert(("udp".into(), "domain".into()), 53);
    result
}
fn merge_file(services: &mut Services, text: &str, windows: bool) {
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or_default();
        let fields = line
            .split(|c: char| c.is_ascii_whitespace())
            .filter(|f| !f.is_empty())
            .collect::<Vec<_>>();
        if fields.len() < 2 {
            continue;
        }
        let Some((port, network)) = fields[1].split_once('/') else {
            continue;
        };
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let Ok(port) = port.parse::<u32>() else {
            continue;
        };
        // Go net.dtoi rejects at big=0xFFFFFF before readServices inserts
        // a record; malformed duplicate aliases must not replace earlier ones.
        if port == 0 || port >= 0x00ff_ffff {
            continue;
        }
        for (index, name) in fields.iter().enumerate() {
            if index == 1 {
                continue;
            }
            let key = if windows {
                (network.to_ascii_lowercase(), name.to_ascii_lowercase())
            } else {
                (network.into(), (*name).into())
            };
            services.insert(key, port);
        }
    }
}
fn platform_services() -> &'static Services {
    static TABLE: OnceLock<Services> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut table = builtins();
        let path = if cfg!(windows) {
            std::env::var_os("SystemRoot")
                .map(std::path::PathBuf::from)
                .map(|root| root.join("System32/drivers/etc/services"))
        } else {
            Some(std::path::PathBuf::from("/etc/services"))
        };
        if let Some(path) = path
            && let Ok(text) = std::fs::read_to_string(path)
        {
            merge_file(&mut table, &text, cfg!(windows));
        }
        table
    })
}
fn prefer_go() -> bool {
    // Go netdns selects the last spelling in GODEBUG; netdns=go+N also selects it.
    std::env::var("GODEBUG")
        .ok()
        .and_then(|debug| {
            debug
                .split(',')
                .filter_map(|item| item.strip_prefix("netdns="))
                .next_back()
                .map(|value| value.split('+').next() == Some("go"))
        })
        .unwrap_or(false)
}
fn lookup_in(
    network: &str,
    service: &str,
    services: &Services,
    limit_name: bool,
) -> io::Result<u16> {
    let port = if let Some(port) = numeric(service) {
        port
    } else {
        let network = match network {
            "tcp" | "tcp4" | "tcp6" => "tcp",
            "udp" | "udp4" | "udp6" => "udp",
            _ => {
                return Err(io::Error::other(format!(
                    "lookup {network}/{service}: unknown network"
                )));
            }
        };
        if (limit_name && service.len() > 25) || service.contains('\0') {
            return Err(io::Error::other(format!(
                "lookup {network}/{service}: unknown port"
            )));
        }
        i64::from(
            *services
                .get(&(network.into(), service.to_ascii_lowercase()))
                .ok_or_else(|| {
                    io::Error::other(format!("lookup {network}/{service}: unknown port"))
                })?,
        )
    };
    u16::try_from(port).map_err(|_| io::Error::other(format!("address {service}: invalid port")))
}
pub(super) fn lookup(network: &str, service: &str) -> io::Result<u16> {
    if cfg!(windows) && prefer_go() {
        lookup_in(network, service, &builtins(), true)
    } else {
        lookup_in(network, service, platform_services(), !cfg!(windows))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn decimal_forms_match_go_port_parser() {
        let table = builtins();
        for (text, expected) in [
            ("", 0),
            ("+", 0),
            ("-", 0),
            ("+80", 80),
            ("-0", 0),
            ("00080", 80),
            ("65535", 65535),
            ("4294967300", 4),
            ("4294967301", 5),
        ] {
            assert_eq!(lookup_in("tcp", text, &table, true).unwrap(), expected);
        }
        for text in ["-1", "65536", "10737418240x", "99999999999999999999999"] {
            assert!(
                lookup_in("tcp", text, &table, true)
                    .unwrap_err()
                    .to_string()
                    .contains("invalid port")
            );
        }
        for text in ["80x", " 80", "８０", "http\0"] {
            assert!(
                lookup_in("tcp", text, &table, true)
                    .unwrap_err()
                    .to_string()
                    .contains("unknown port")
            );
        }
        assert_eq!(lookup_in("bad-network", "+80", &table, true).unwrap(), 80);
    }
    #[test]
    fn file_aliases_comments_order_and_resolver_names_match_source() {
        let mut table = builtins();
        merge_file(
            &mut table,
            "echo 7/tcp alias # comment\nother 91/tcp alias\nUpper 92/tcp UPPER\nbad 0/tcp zero\nhuge 65536/tcp huge\n",
            false,
        );
        assert_eq!(lookup_in("tcp4", "ALIAS", &table, true).unwrap(), 91);
        assert!(lookup_in("tcp", "Upper", &table, true).is_err());
        assert!(
            lookup_in("tcp", "huge", &table, true)
                .unwrap_err()
                .to_string()
                .contains("invalid port")
        );
        assert!(lookup_in("tcp", "zero", &table, true).is_err());
        merge_file(
            &mut table,
            "valid 1234/tcp retained\nmalformed 16777215/tcp retained\n",
            false,
        );
        assert_eq!(lookup_in("tcp", "retained", &table, true).unwrap(), 1234);
        assert!(lookup_in("tcp", "malformed", &table, true).is_err());
        merge_file(&mut table, "Upper 92/TCP UPPER\n", true);
        assert_eq!(lookup_in("tcp6", "UPPER", &table, false).unwrap(), 92);
    }
    #[test]
    fn builtins_and_service_name_length_match_source() {
        let mut table = builtins();
        assert_eq!(lookup_in("tcp6", "HTTP", &table, true).unwrap(), 80);
        assert_eq!(lookup_in("tcp", "imap2", &table, true).unwrap(), 143);
        assert!(lookup_in("tcp", "www", &table, true).is_err());
        table.insert(("tcp".into(), "a".repeat(26)), 123);
        assert!(lookup_in("tcp", &"a".repeat(26), &table, true).is_err());
        assert_eq!(
            lookup_in("tcp", &"a".repeat(26), &table, false).unwrap(),
            123
        );
    }
    #[test]
    fn actual_conventional_file_and_builtin_services_resolve() {
        assert_eq!(lookup("tcp", "http").unwrap(), 80);
        if cfg!(windows) {
            assert_eq!(
                lookup_in("tcp", "WWW-HTTP", platform_services(), false).unwrap(),
                80
            );
        }
    }
}
