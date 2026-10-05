//! Apply config environment values in a native child without unsafe global mutation.
use std::{
    collections::BTreeMap,
    ffi::OsString,
    io::{Read, Write},
    process::{Child, ChildStdin, Command, ExitStatus, Output, Stdio},
};

use anyhow::{Context, Result, ensure};
use tokio::sync::oneshot;

use crate::config_loader::LoadedConfig;

const MAGIC: &[u8; 8] = b"XRAYENV1";

fn validate(environment: &BTreeMap<String, String>) -> Result<()> {
    for (name, value) in environment {
        ensure!(
            !name.is_empty() && !name.contains(['=', '\0']) && !value.contains('\0'),
            "failed to apply environment configuration: invalid environment variable {name:?}"
        );
    }
    Ok(())
}

pub struct BootstrapChild {
    child: Option<Child>,
    // The pipe remains open while the parent lives. EOF shuts down the child
    // even when Windows terminates the parent without running Rust destructors.
    input: Option<ChildStdin>,
}

impl BootstrapChild {
    pub fn wait(mut self) -> Result<ExitStatus> {
        self.child
            .as_mut()
            .unwrap()
            .wait()
            .context("native environment child failed")
    }

    pub fn output(mut self) -> Result<Output> {
        self.child
            .take()
            .unwrap()
            .wait_with_output()
            .context("native environment child failed")
    }
}

impl Drop for BootstrapChild {
    fn drop(&mut self) {
        self.input.take();
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub fn reexecute(
    loaded: &LoadedConfig,
    args: &[OsString],
    capture_stdout: bool,
) -> Result<Option<BootstrapChild>> {
    let Some(environment) = loaded.environment().filter(|entries| !entries.is_empty()) else {
        return Ok(None);
    };
    validate(environment)?;
    let (format, bytes) = loaded.child_payload()?;
    let mut command =
        Command::new(std::env::current_exe().context("cannot locate native executable")?);
    command
        .args(args)
        .envs(environment)
        .stdin(Stdio::piped())
        .stderr(Stdio::inherit());
    command.stdout(if capture_stdout {
        Stdio::piped()
    } else {
        Stdio::inherit()
    });
    let mut child = BootstrapChild {
        child: Some(
            command
                .spawn()
                .context("cannot start native environment child")?,
        ),
        input: None,
    };
    child.input = child.child.as_mut().unwrap().stdin.take();
    let input = child
        .input
        .as_mut()
        .context("native environment child has no stdin pipe")?;
    input.write_all(MAGIC)?;
    input.write_all(&[format])?;
    input.write_all(&(u64::try_from(bytes.len())?).to_le_bytes())?;
    input.write_all(&bytes)?;
    input.flush()?;
    Ok(Some(child))
}

fn read_payload(input: &mut impl Read) -> Result<LoadedConfig> {
    let mut magic = [0; 8];
    input.read_exact(&mut magic)?;
    ensure!(
        &magic == MAGIC,
        "invalid native environment bootstrap header"
    );
    let mut format = [0];
    input.read_exact(&mut format)?;
    let mut length = [0; 8];
    input.read_exact(&mut length)?;
    let length = usize::try_from(u64::from_le_bytes(length))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .context("native environment bootstrap payload is too large")?;
    bytes.resize(length, 0);
    input.read_exact(&mut bytes)?;
    LoadedConfig::from_child_payload(format[0], &bytes)
}

pub fn receive(terminate_on_parent_death: bool) -> Result<(LoadedConfig, oneshot::Receiver<()>)> {
    let loaded = read_payload(&mut std::io::stdin().lock())?;
    let (sender, receiver) = oneshot::channel();
    std::thread::spawn(move || {
        // No payload follows the frame: one read blocks until the parent closes
        // its pipe, and avoids a Tokio blocking-task that could stall shutdown.
        let _ = std::io::stdin().read(&mut [0]);
        if terminate_on_parent_death {
            std::process::exit(23);
        }
        let _ = sender.send(());
    });
    Ok((loaded, receiver))
}

pub async fn parent_disconnected(receiver: Option<oneshot::Receiver<()>>) {
    match receiver {
        Some(receiver) => {
            let _ = receiver.await;
        }
        None => std::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_environment_validation_rejects_invalid_os_names_and_values() {
        for (name, value) in [("", "a"), ("a=b", "c"), ("a\0", "b"), ("a", "b\0")] {
            assert!(validate(&BTreeMap::from([(name.into(), value.into())])).is_err());
        }
        validate(&BTreeMap::from([("XRAY_LOCATION_ASSET".into(), "".into())])).unwrap();
    }

    #[test]
    fn bootstrap_frame_is_bounded_by_its_declared_payload_and_consumes_no_lifetime_byte() {
        let bytes = br#"{"outbounds":[{"protocol":"freedom"}]}"#;
        let mut frame = MAGIC.to_vec();
        frame.push(0);
        frame.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        frame.extend_from_slice(bytes);
        frame.push(99);
        let mut cursor = std::io::Cursor::new(frame);
        let config = read_payload(&mut cursor).unwrap().into_config().unwrap();
        assert_eq!(config.outbounds[0].protocol, "freedom");
        let mut trailing = [0];
        cursor.read_exact(&mut trailing).unwrap();
        assert_eq!(trailing, [99]);
    }

    #[test]
    fn binary_bootstrap_keeps_direct_wire_sniffing_and_http_identity_origin() {
        use prost::Message;
        use xray_proto::xray::{self as p, common::serial::TypedMessage};
        let mut wire =
            p::core::Config::decode(include_bytes!("../../fixtures/protobuf/basic.pb").as_slice())
                .unwrap();
        let mut receiver: p::app::proxyman::ReceiverConfig = wire.inbound[0]
            .receiver_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        receiver.sniffing_settings = Some(p::app::proxyman::SniffingConfig {
            destination_override: vec!["fakedns+others".into()],
            ..Default::default()
        });
        receiver.stream_settings = Some(p::transport::internet::StreamConfig {
            protocol_name: "tcp".into(),
            transport_settings: vec![p::transport::internet::TransportConfig {
                protocol_name: "tcp".into(),
                settings: Some(TypedMessage::pack(&p::transport::internet::tcp::Config {
                    header_settings: Some(TypedMessage::pack(
                        &p::transport::internet::headers::http::Config::default(),
                    )),
                    ..Default::default()
                })),
            }],
            ..Default::default()
        });
        wire.inbound[0].receiver_settings = Some(TypedMessage::pack(&receiver));
        let bytes = wire.encode_to_vec();
        let mut frame = MAGIC.to_vec();
        frame.push(1);
        frame.extend_from_slice(&(bytes.len() as u64).to_le_bytes());
        frame.extend_from_slice(&bytes);
        let loaded = read_payload(&mut std::io::Cursor::new(frame)).unwrap();
        let (format, bytes) = loaded.child_payload().unwrap();
        assert_eq!(format, 1);
        let wire = p::core::Config::decode(bytes.as_slice()).unwrap();
        let receiver: p::app::proxyman::ReceiverConfig = wire.inbound[0]
            .receiver_settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        assert_eq!(
            receiver.sniffing_settings.unwrap().destination_override,
            ["fakedns+others"]
        );
        let stream = receiver.stream_settings.unwrap();
        let tcp: p::transport::internet::tcp::Config = stream.transport_settings[0]
            .settings
            .as_ref()
            .unwrap()
            .unpack()
            .unwrap();
        let http: p::transport::internet::headers::http::Config =
            tcp.header_settings.unwrap().unpack().unwrap();
        assert!(http.request.is_none() && http.response.is_none());
    }
}
