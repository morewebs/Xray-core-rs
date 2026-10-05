//! Go common/xudp process identity and exact environment flag semantics.
use anyhow::{Result, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use rand::RngCore;
use std::sync::OnceLock;

static PROCESS_KEY: OnceLock<[u8; 32]> = OnceLock::new();

pub(super) struct XudpIdentity {
    key: [u8; 32],
    pub cone: bool,
}

fn environment(primary: &str, alternate: &str) -> Option<String> {
    std::env::var(primary)
        .ok()
        .or_else(|| std::env::var(alternate).ok())
}

impl XudpIdentity {
    pub(super) fn from_environment() -> Result<Self> {
        let override_ =
            environment("xray.xudp.basekey", "XRAY_XUDP_BASEKEY").filter(|value| !value.is_empty());
        let key = if let Some(value) = override_ {
            let bytes = URL_SAFE_NO_PAD
                .decode(value)
                .map_err(|_| anyhow::anyhow!("invalid XUDP base key encoding"))?;
            match bytes.try_into() {
                Ok(key) => key,
                Err(_) => bail!("XUDP base key must contain 32 bytes"),
            }
        } else {
            *PROCESS_KEY.get_or_init(|| {
                let mut key = [0; 32];
                rand::rngs::OsRng.fill_bytes(&mut key);
                key
            })
        };
        Ok(Self {
            key,
            cone: environment("xray.cone.disabled", "XRAY_CONE_DISABLED").as_deref()
                != Some("true"),
        })
    }

    pub(super) fn global_id(
        &self,
        source: std::net::SocketAddr,
        inbound_protocol: &str,
    ) -> crate::mux::GlobalId {
        crate::mux::xudp_global_id(
            &self.key,
            self.cone,
            inbound_protocol,
            &crate::mux::Target::from_destination(crate::mux::Network::Udp, &source.into()),
        )
    }
}
