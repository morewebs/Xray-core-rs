//! Go's `downloadSettings`: the nested stream configuration a client uses for
//! server-to-client data.
//!
//! Source: `infra/conf/transport_internet.go` (`StreamConfig` JSON,
//! `address`/`port`/`network`/`security`/`tlsSettings`/...), its `Build`, and
//! `transport/internet/splithttp/dialer.go` (a second memory stream config and
//! therefore a second `XmuxManager` for the downlink).
//!
//! The nested message normally names its own server and TLS, which Go dials
//! through a second dialer. The native facade receives one `Connector` for its
//! outbound stream settings, so only the XHTTP layer can differ here: path,
//! host, mode, headers, padding and session placement. Every field that would
//! need a second dialer is refused by name rather than accepted and ignored.

use std::io;

use serde_json::Value;

use super::{Config, invalid, unsupported};

pub fn settings(value: Option<&Value>) -> io::Result<Option<Box<Config>>> {
    let Some(value) = value.filter(|value| !value.is_null()) else {
        return Ok(None);
    };
    let object = value
        .as_object()
        .ok_or_else(|| invalid("XHTTP downloadSettings must be an object"))?;
    let network = object
        .get("network")
        .or_else(|| object.get("method"))
        .map(|value| {
            value
                .as_str()
                .ok_or_else(|| invalid("XHTTP downloadSettings network must be a string"))
        })
        .transpose()?
        .unwrap_or("");
    // Go's StreamConfig.Build defaults the protocol to "tcp", and its download
    // dialer then asserts the protocol settings are an splithttp.Config, so a
    // downlink without the xhttp network is unusable in the source as well.
    if !matches!(network, "xhttp" | "splithttp") {
        return Err(invalid(
            "XHTTP downloadSettings must select the xhttp network",
        ));
    }
    match object
        .get("security")
        .filter(|value| !value.is_null())
        .map(|value| value.as_str().unwrap_or(""))
        .unwrap_or("")
    {
        "" | "none" => {}
        security => {
            return Err(unsupported(format!(
                "XHTTP downloadSettings security {security:?} cannot be honoured: the native facade dials the downlink through the same connector"
            )));
        }
    }
    for key in object.keys() {
        match key.as_str() {
            "network" | "method" | "security" | "xhttpSettings" | "splithttpSettings" => {}
            other => {
                return Err(unsupported(format!(
                    "XHTTP downloadSettings {other} cannot be honoured: the native facade dials the downlink through the same connector (its own address, port, TLS, socket or mask needs a second dialer)"
                )));
            }
        }
    }
    let settings = object
        .get("xhttpSettings")
        .or_else(|| object.get("splithttpSettings"));
    let settings = settings
        .cloned()
        .unwrap_or_else(|| Value::Object(serde_json::Map::new()));
    Ok(Some(Box::new(Config::from_json(&settings)?)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn nested_xhttp_settings_parse_as_their_own_config() {
        let settings = settings(Some(&json!({
            "network": "xhttp",
            "security": "none",
            "xhttpSettings": {"mode":"packet-up", "path":"/down?token=1", "host":"down.example.test"},
        })))
        .unwrap()
        .unwrap();
        assert_eq!(settings.mode(), super::super::Mode::PacketUp);
        assert_eq!(settings.host, "down.example.test");
        assert_eq!(settings.path, "/down/");
        assert_eq!(settings.query, [("token".into(), "1".into())]);
    }

    #[test]
    fn absent_xhttp_settings_use_xhttp_defaults() {
        let settings = settings(Some(&json!({"network":"xhttp"})))
            .unwrap()
            .unwrap();
        assert_eq!(settings.mode(), super::super::Mode::Auto);
        assert_eq!(settings.path, "/");
    }

    #[test]
    fn splithttp_alias_and_method_alias_are_accepted() {
        for value in [
            json!({"method":"splithttp", "splithttpSettings":{"path":"/alias"}}),
            json!({"network":"splithttp", "xhttpSettings":{"path":"/alias"}}),
        ] {
            assert_eq!(
                settings(Some(&value)).unwrap().unwrap().path,
                "/alias/".to_owned()
            );
        }
    }

    #[test]
    fn fields_needing_a_second_dialer_are_refused_by_name() {
        for (key, value) in [
            ("address", json!("down.example.test")),
            ("port", json!(443)),
            ("tlsSettings", json!({"serverName":"down.example.test"})),
            ("realitySettings", json!({})),
            ("sockopt", json!({"mark":1})),
            ("finalmask", json!({})),
        ] {
            let mut download = json!({"network":"xhttp"});
            download[key] = value;
            let error = settings(Some(&download)).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Unsupported, "{key}");
            assert!(
                error.to_string().contains(key),
                "{key} must be named: {error}"
            );
        }
    }

    #[test]
    fn tls_security_is_refused_with_its_own_name() {
        let error = settings(Some(&json!({
            "network":"xhttp", "security":"tls", "xhttpSettings":{"path":"/down"},
        })))
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(error.to_string().contains("\"tls\""));
    }

    #[test]
    fn non_xhttp_networks_are_refused() {
        for value in [json!({}), json!({"network":"tcp"}), json!({"network":"ws"})] {
            let error = settings(Some(&value)).unwrap_err();
            assert_eq!(
                error.to_string(),
                "XHTTP downloadSettings must select the xhttp network"
            );
        }
    }
}
