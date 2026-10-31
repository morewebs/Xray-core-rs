//! MASQUE congestion-value parity with the Go reference.
//!
//! Go validates `finalmask.quicParams` for every stream config
//! (`infra/conf/transport_internet.go`, `StreamConfig.Build`: the accepted
//! spellings are "", "reno", "bbr", "brutal" and "force-brutal" - the last one
//! requires `up`). Its MASQUE QUIC dialer then maps the value as
//! (`transport/internet/masque/dialer.go` L111-120):
//!
//! ```text
//! switch quicParams.Congestion {
//! case "reno":                                    // quic-go default Reno
//! case "", "bbr", "brutal": UseBBR(profile)       // note: "brutal" is BBR here
//! case "force-brutal":      UseBrutal(up, disableLossCompensation)
//! default:                  error "unknown congestion control: <value>"
//! }
//! ```
//!
//! The Rust MASQUE transport implements only the HTTP/2 branch
//! (`transport/masque.rs`), where Go never consults the congestion value
//! either; the HTTP/3 branch - the only place that mapping would run - is a
//! named rejection, never a silent HTTP/2 downgrade. So a MASQUE outbound must
//! accept exactly the shared five-spelling set, including "reno" and
//! "force-brutal", and reject everything else by name at config compile.

use serde_json::json;
use xray_core::Config;

/// A MASQUE outbound carrying one `finalmask.quicParams` object.
fn masque(quic: serde_json::Value) -> serde_json::Value {
    json!({
        "outbounds": [{
            "tag": "masque-out", "protocol": "masque",
            "settings": {"address": "127.0.0.1", "port": 443},
            "streamSettings": {
                "network": "masque", "security": "tls",
                "tlsSettings": {"serverName": "masque.test", "alpn": ["h2"]},
                "finalmask": {"quicParams": quic}
            }
        }]
    })
}

fn error(config: &serde_json::Value) -> Option<String> {
    Config::from_json(&config.to_string())
        .and_then(|config| config.validate())
        .err()
        .map(|error| format!("{error:#}"))
}

#[test]
fn masque_accepts_every_go_congestion_spelling() {
    for quic in [
        json!({}),
        json!({"congestion": ""}),
        json!({"congestion": "reno"}),
        json!({"congestion": "bbr"}),
        json!({"congestion": "brutal"}),
        json!({"congestion": "bbr", "bbrProfile": "aggressive"}),
        json!({"congestion": "force-brutal", "brutalUp": "1mbps"}),
    ] {
        assert_eq!(
            error(&masque(quic.clone())),
            None,
            "Go accepts {quic} for MASQUE"
        );
    }
}

#[test]
fn masque_rejects_unknown_congestion_values_by_name() {
    let rejected = |quic: serde_json::Value, needle: &str| {
        let message = error(&masque(quic)).expect("the shape must be rejected");
        assert!(
            message.contains(needle),
            "expected {needle:?} in {message:?}"
        );
    };
    rejected(
        json!({"congestion": "cubic"}),
        "unknown congestion control: cubic, valid values: reno, bbr, brutal, force-brutal",
    );
    rejected(
        json!({"congestion": "turbo"}),
        "unknown congestion control: turbo",
    );
    rejected(
        json!({"congestion": "force-brutal"}),
        "force-brutal requires up",
    );
    rejected(
        json!({"congestion": "bbr", "bbrProfile": "turbo"}),
        "unknown bbr profile",
    );
}

/// Go's MASQUE congestion mapping runs on the QUIC (h3) branch, and this port
/// now serves that branch, so an h3 ALPN list must validate rather than being
/// refused. (Before h3 support it was a named `h2-only ALPN` rejection; this
/// pins the new contract so the rejection cannot reappear silently.)
#[test]
fn masque_http3_branch_accepts_the_go_alpn_shape() {
    let mut config = masque(json!({"congestion": "bbr"}));
    config["outbounds"][0]["streamSettings"]["tlsSettings"]["alpn"] = json!(["h3"]);
    assert_eq!(
        error(&config),
        None,
        "an h3 ALPN list selects Go's QUIC branch and must compile"
    );
}
