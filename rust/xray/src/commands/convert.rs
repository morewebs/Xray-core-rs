//! The `convert` CLI: TypedMessage ↔ JSON tools, from
//! `main/commands/all/convert`.
//!
//! `convert json` decodes one TypedMessage (`{"type": "...", "value": "<base64>"}`
//! — the form the api add-commands print) into reflection JSON: proto field
//! names in their JSON spellings, bytes as base64, with the
//! `_TypedMessage_` type annotation when `-type` is set. `convert pb` (JSON
//! configs merged into a core.Config protobuf) uses the native encoder.
//! Settings outside its coverage fail explicitly instead of losing fields.

use anyhow::{Context, Result, bail};
use base64::Engine as _;
use clap::{Args, Subcommand};
use prost_reflect::{DescriptorPool, DynamicMessage, FieldDescriptor, Kind, MessageDescriptor};
use serde_json::Value;
use std::{
    io::Read as _,
    path::{Path, PathBuf},
};

/// The pool built once from the full descriptor set the proto crate embeds.
fn pool() -> Result<DescriptorPool> {
    static POOL: std::sync::OnceLock<Result<DescriptorPool, String>> = std::sync::OnceLock::new();
    POOL.get_or_init(|| {
        DescriptorPool::decode(xray_proto::FILE_DESCRIPTOR_SET)
            .map_err(|error| format!("decode the descriptor set: {error}"))
    })
    .clone()
    .map_err(anyhow::Error::msg)
    .context("build the protobuf descriptor pool")
}

#[derive(Clone, Debug, Args)]
pub struct ConvertArgs {
    #[command(subcommand)]
    pub command: ConvertCommand,
}

#[derive(Clone, Debug, Subcommand)]
pub enum ConvertCommand {
    /// Convert one TypedMessage file to reflection JSON.
    Json {
        /// Insert the `_TypedMessage_` type annotation into the output.
        #[arg(short = 't', long)]
        r#type: bool,
        /// The TypedMessage file (JSON: {"type", "value"}); absent is Go's
        /// "empty input list" error.
        input: Option<String>,
    },
    /// Merge JSON configs and encode a core.Config protobuf.
    #[command(name = "pb")]
    Protobuf {
        #[arg(long, hide = true)]
        merged_config_stdin: bool,
        /// The protobuf output file.
        #[arg(short = 'o', long = "outpbfile")]
        out_pb_file: Option<String>,
        /// Show the merged config as JSON (debugging only).
        #[arg(short = 'd', long)]
        debug: bool,
        /// Inject type information into the debug output.
        #[arg(short = 't', long)]
        r#type: bool,
        /// The JSON config files to merge.
        configs: Vec<String>,
    },
}

/// Go's `json.Encoder` with `SetIndent("", "    ")` followed by `Println`.
fn pretty4(value: &Value) -> Result<String> {
    let pretty = serde_json::to_string_pretty(value)?;
    let mut output = String::new();
    for line in pretty.lines() {
        let spaces = line.bytes().take_while(|byte| *byte == b' ').count();
        output.extend(std::iter::repeat_n(' ', spaces));
        output.push_str(line);
        output.push('\n');
    }
    Ok(output
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029"))
}

#[cfg(test)]
pub fn execute(command: ConvertCommand) -> Result<String> {
    let mut out = Vec::new();
    execute_to(&command, &mut out)?;
    String::from_utf8(out).context("convert output is not valid UTF-8")
}

pub fn execute_to(command: &ConvertCommand, out: &mut impl std::io::Write) -> Result<()> {
    match command {
        ConvertCommand::Json { r#type, input } => {
            let input = input.as_deref().context("empty input list")?;
            let raw = read_input(input)?;
            let typed: TypedMessageFile = serde_json::from_str(&raw)
                .with_context(|| format!("failed to unmarshal the TypedMessage from {input}"))?;
            let json = typed_message_to_json(&typed, *r#type)?;
            out.write_all(pretty4(&json)?.as_bytes())?;
            Ok(())
        }
        ConvertCommand::Protobuf {
            merged_config_stdin,
            out_pb_file,
            debug,
            r#type,
            configs,
        } => {
            // Go prints this line before loading anything, and rejects an
            // output path whose extension is a configuration format.
            let out_pb_file = out_pb_file.as_deref().filter(|file| !file.is_empty());
            if let Some(file) = out_pb_file {
                match Path::new(file).extension().and_then(|ext| ext.to_str()) {
                    None | Some("pb" | "protobuf") => {
                        // The re-executed child prints its own copy.
                        if !*merged_config_stdin {
                            writeln!(out, "Output ProtoBuf file is  {file}")?;
                        }
                    }
                    Some(_) => bail!("-outpbfile followed by a possible original config."),
                }
            } else if !*debug {
                bail!("-outpbfile not specified");
            }
            if configs.is_empty() && !merged_config_stdin {
                bail!("invalid config list length: 0");
            }
            // Load and merge: later files merge over earlier, inbounds and
            // outbounds matched by tag (the loader's merge, Go's
            // core.LoadConfig).
            let loaded = if *merged_config_stdin {
                crate::config_environment::receive(true)?.0
            } else {
                crate::config_loader::load_runtime(&crate::config_loader::LoadOptions {
                    configs: configs.iter().map(PathBuf::from).collect(),
                    confdir: None,
                    format: "auto".into(),
                })
                .context("failed to load config")?
            };
            let mut child_args: Vec<std::ffi::OsString> = vec![
                "convert".into(),
                "pb".into(),
                "--merged-config-stdin".into(),
            ];
            if let Some(path) = out_pb_file {
                child_args.extend(["--outpbfile".into(), path.into()]);
            }
            if *debug {
                child_args.push("--debug".into());
            }
            if let Some(child) = crate::config_environment::reexecute(&loaded, &child_args, true)? {
                let output = child.output()?;
                anyhow::ensure!(
                    output.status.success(),
                    "native environment child failed: {}",
                    output.status
                );
                out.write_all(&output.stdout)?;
                return Ok(());
            }
            let merged = loaded
                .into_config()
                .context("failed to decode the merged configuration")?;
            // The Build-time failures surface here, exactly like Go's
            // serial decode before the proto marshal.
            merged
                .validate()
                .context("failed to load config: build-time validation")?;
            let bytes = xray_core::config::protobuf_encode::to_bytes(&merged)
                .context("failed to marshal the config to protobuf")?;
            if *debug {
                // Go's creflect.MarshalToJson over the marshaled message:
                // decode the bytes back through the descriptor pool and
                // print the proto JSON, with `_TypedMessage_` annotations
                // when -type is set.
                let pool = pool()?;
                let descriptor = pool
                    .get_message_by_name("xray.core.Config")
                    .context("the descriptor set carries xray.core.Config")?;
                let message = DynamicMessage::decode(descriptor.clone(), bytes.as_slice())
                    .context("decode the marshaled config for debug output")?;
                let mut value = serde_json::to_value(&message)?;
                if *r#type {
                    annotate_typed_messages(&mut value, &descriptor, &pool)?;
                }
                out.write_all(pretty4(&value)?.as_bytes())?;
                return Ok(());
            }
            let file = out_pb_file.expect("checked above");
            std::fs::write(file, &bytes)
                .with_context(|| format!("failed to create proto file {file}"))?;
            Ok(())
        }
    }
}

/// The TypedMessage wire form Go's api commands print and consume.
#[derive(serde::Deserialize)]
struct TypedMessageFile {
    r#type: String,
    value: String,
}

fn read_input(input: &str) -> Result<String> {
    if input == "stdin:" || input == "-" {
        let mut buffer = String::new();
        std::io::stdin()
            .read_to_string(&mut buffer)
            .map_err(|error| {
                anyhow::anyhow!(
                    "failed to load config: {}",
                    super::go_os_error(Path::new("stdin:"), &error)
                )
            })?;
        return Ok(buffer);
    }
    std::fs::read_to_string(input).map_err(|error| {
        anyhow::anyhow!(
            "failed to load config: {}",
            super::go_os_error(Path::new(input), &error)
        )
    })
}

/// Decode one TypedMessage into reflection JSON via the descriptor pool
/// (Go's `reflect.MarshalToJson`): the message's descriptor-driven fields
/// in their proto-JSON spellings, with the type annotation when requested.
fn typed_message_to_json(typed: &TypedMessageFile, insert_type: bool) -> Result<Value> {
    let pool = pool()?;
    let full_name = typed
        .r#type
        .trim_start_matches("type.googleapis.com/")
        .to_owned();
    let descriptor = pool
        .get_message_by_name(&full_name)
        .with_context(|| format!("the protobuf type {full_name:?} is not in the descriptor set"))?;
    let value = base64::engine::general_purpose::STANDARD
        .decode(typed.value.as_bytes())
        .context("decode the TypedMessage's base64 value")?;
    let message = DynamicMessage::decode(descriptor, value.as_slice())
        .with_context(|| format!("decode the {full_name} message"))?;
    let mut json = serde_json::to_value(&message)
        .with_context(|| format!("marshal the {full_name} message to JSON"))?;
    if let Value::Object(map) = &mut json
        && insert_type
    {
        map.insert("_TypedMessage_".into(), Value::String(typed.r#type.clone()));
    }
    Ok(json)
}

/// Go's `marshalTypedMessage` with `insertTypeInfo`: each typed-message field
/// is replaced by the decoded inner message plus its `_TypedMessage_` type.
fn annotate_typed_messages(
    value: &mut Value,
    descriptor: &MessageDescriptor,
    pool: &DescriptorPool,
) -> Result<()> {
    let Some(object) = value.as_object_mut() else {
        return Ok(());
    };
    for field in descriptor.fields() {
        let Some(child) = object.get_mut(field.json_name()) else {
            continue;
        };
        if field.is_list() {
            if let Some(items) = child.as_array_mut() {
                for item in items {
                    rewrite_field(item, &field, pool)?;
                }
            }
        } else if field.is_map() {
            // Typed messages never live in map values of the core config; a
            // map's JSON object keeps its scalar entries untouched.
            continue;
        } else {
            rewrite_field(child, &field, pool)?;
        }
    }
    Ok(())
}

fn rewrite_field(value: &mut Value, field: &FieldDescriptor, pool: &DescriptorPool) -> Result<()> {
    let Kind::Message(message) = field.kind() else {
        return Ok(());
    };
    if message.full_name() == "xray.common.serial.TypedMessage" {
        let Some(object) = value.as_object_mut() else {
            return Ok(());
        };
        let type_name = object
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let encoded = object
            .get("value")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(encoded.as_bytes())
            .context("decode a TypedMessage value for -type output")?;
        let short = type_name.trim_start_matches("type.googleapis.com/");
        let inner_descriptor = pool
            .get_message_by_name(short)
            .with_context(|| format!("the protobuf type {short:?} is not in the descriptor set"))?;
        let inner = DynamicMessage::decode(inner_descriptor.clone(), bytes.as_slice())
            .with_context(|| format!("decode the {short} TypedMessage"))?;
        let mut inner_value = serde_json::to_value(&inner)?;
        annotate_typed_messages(&mut inner_value, &inner_descriptor, pool)?;
        if let Value::Object(map) = &mut inner_value {
            map.insert("_TypedMessage_".into(), Value::String(type_name));
        }
        *value = inner_value;
        return Ok(());
    }
    annotate_typed_messages(value, &message, pool)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::STANDARD};

    #[test]
    fn typed_messages_decode_through_the_descriptor_pool() {
        // A socks ServerConfig: the type resolves in the embedded descriptor
        // set and the payload decodes to reflection JSON.
        let socks = xray_proto::xray::proxy::socks::ServerConfig::default();
        let typed = TypedMessageFile {
            r#type: "type.googleapis.com/xray.proxy.socks.ServerConfig".into(),
            value: STANDARD.encode(prost::Message::encode_to_vec(&socks)),
        };
        let json = typed_message_to_json(&typed, false).unwrap();
        assert!(json.is_object());

        // Unknown type names fail with the descriptor error, not a panic.
        let typed = TypedMessageFile {
            r#type: "type.googleapis.com/not.a.RealMessage".into(),
            value: STANDARD.encode([]),
        };
        assert!(typed_message_to_json(&typed, false).is_err());

        // Malformed base64 fails at the value decode.
        let typed = TypedMessageFile {
            r#type: "type.googleapis.com/xray.proxy.socks.ServerConfig".into(),
            value: "!!not base64!!".into(),
        };
        assert!(typed_message_to_json(&typed, false).is_err());
    }

    #[test]
    fn convert_pb_round_trips_through_the_loader() {
        // One config with load-bearing fields the encoder carries: encode to
        // .pb, then load the .pb through the protobuf loader and validate
        // (Go's `xray convert pb` output runs back through `xray run -c
        // mix.pb --test`).
        let config = serde_json::json!({
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "listen": "127.0.0.1", "port": 10808, "tag": "socks-in", "protocol": "socks",
                "settings": {"auth": "password", "accounts": [{"user": "u", "pass": "p"}], "udp": true},
                "sniffing": {"enabled": true, "destOverride": ["http", "tls"], "metadataOnly": false, "routeOnly": true}
            }, {
                "listen": "127.0.0.1", "port": 10809, "tag": "fallback-in", "protocol": "vless",
                "settings": {"decryption": "none", "clients": [{"id": "mux-user"}], "fallbacks": [{"dest": 80}]}
            }],
            "outbounds": [{
                "tag": "direct", "protocol": "freedom",
                "settings": {"domainStrategy": "UseIPv4", "finalRules": [
                    {"action": "allow", "network": "tcp,udp", "ip": ["127.0.0.1/32"], "port": 80}
                ]}
            }]
        })
        .to_string();
        let dir = std::env::temp_dir().join(format!(
            "xray-convert-pb-{}-{}.json",
            std::process::id(),
            line!()
        ));
        std::fs::write(&dir, &config).unwrap();

        let output =
            std::env::temp_dir().join(format!("xray-convert-pb-{}.pb", std::process::id()));
        let result = execute(ConvertCommand::Protobuf {
            merged_config_stdin: false,
            out_pb_file: Some(output.to_string_lossy().into_owned()),
            debug: false,
            r#type: false,
            configs: vec![dir.to_string_lossy().into_owned()],
        })
        .unwrap();
        assert!(
            result.starts_with(&format!("Output ProtoBuf file is  {}", output.display())),
            "{result}"
        );
        assert!(output.exists(), "the .pb file must be written");

        // The loader decodes the .pb back into a validated configuration.
        let raw = crate::config_loader::load(&crate::config_loader::LoadOptions {
            configs: vec![output.clone()],
            confdir: None,
            format: "pb".into(),
        })
        .unwrap();
        let decoded: xray_core::Config = serde_json::from_value(raw).unwrap();
        decoded.validate().expect("the .pb re-validates");
        assert_eq!(decoded.inbounds[0].tag, "socks-in");
        assert_eq!(decoded.inbounds[1].tag, "fallback-in");
        assert_eq!(
            decoded.inbounds[1].settings["fallbacks"][0]["dest"],
            "localhost:80"
        );
        assert_eq!(decoded.inbounds[1].settings["fallbacks"][0]["type"], "tcp");
        assert_eq!(decoded.outbounds[0].tag, "direct");
        let _ = std::fs::remove_file(&dir);
        let _ = std::fs::remove_file(&output);
    }

    #[test]
    fn convert_pb_flags_match_go_and_rejections_name_themselves() {
        // -outpbfile or -debug is required.
        let error = execute(ConvertCommand::Protobuf {
            merged_config_stdin: false,
            out_pb_file: None,
            debug: false,
            r#type: false,
            configs: vec!["nonexistent.json".into()],
        })
        .unwrap_err();
        assert!(error.to_string().contains("-outpbfile not specified"));

        // An output path with a config extension is refused before loading.
        let error = execute(ConvertCommand::Protobuf {
            merged_config_stdin: false,
            out_pb_file: Some("out.json".into()),
            debug: false,
            r#type: false,
            configs: vec!["nonexistent.json".into()],
        })
        .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("-outpbfile followed by a possible original config."),
            "{error}"
        );

        // At least one config input is required.
        let error = execute(ConvertCommand::Protobuf {
            merged_config_stdin: false,
            out_pb_file: Some("out.pb".into()),
            debug: false,
            r#type: false,
            configs: Vec::new(),
        })
        .unwrap_err();
        assert!(error.to_string().contains("invalid config list length"));

        // An unsupported config fails with the feature named —
        // never a lossy .pb file.
        let config = serde_json::json!({
            "inbounds": [{
                "listen": "127.0.0.1", "port": 10808, "protocol": "http",
                "settings": {"allowTransparent": true}
            }],
            "outbounds": [{"protocol": "freedom"}]
        })
        .to_string();
        let dir = std::env::temp_dir().join(format!(
            "xray-convert-pb-reject-{}.json",
            std::process::id()
        ));
        std::fs::write(&dir, &config).unwrap();
        let out =
            std::env::temp_dir().join(format!("xray-convert-pb-reject-{}.pb", std::process::id()));
        let error = execute(ConvertCommand::Protobuf {
            merged_config_stdin: false,
            out_pb_file: Some(out.to_string_lossy().into_owned()),
            debug: false,
            r#type: false,
            configs: vec![dir.to_string_lossy().into_owned()],
        })
        .unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("transparent HTTP"),
            "the rejection must name the feature: {message}"
        );
        assert!(
            !out.exists(),
            "a rejected config must not produce a .pb file"
        );
        let _ = std::fs::remove_file(&dir);
        let _ = std::fs::remove_file(&out);
    }

    #[test]
    fn convert_json_requires_an_input_like_go() {
        let error = execute(ConvertCommand::Json {
            r#type: false,
            input: None,
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "empty input list");
    }

    #[test]
    fn convert_json_debug_type_annotations_decode_nested_typed_messages() {
        // The debug -type output replaces each TypedMessage with its decoded
        // inner message plus the source type name.
        let pool = pool().unwrap();
        let descriptor = pool.get_message_by_name("xray.core.Config").unwrap();
        let socks = xray_proto::xray::proxy::socks::ServerConfig::default();
        let typed = xray_proto::xray::common::serial::TypedMessage {
            r#type: "type.googleapis.com/xray.proxy.socks.ServerConfig".into(),
            value: prost::Message::encode_to_vec(&socks),
        };
        let message = DynamicMessage::decode(
            descriptor.clone(),
            prost::Message::encode_to_vec(&xray_proto::xray::core::Config {
                inbound: vec![xray_proto::xray::core::InboundHandlerConfig {
                    tag: "in".into(),
                    receiver_settings: None,
                    proxy_settings: Some(typed),
                }],
                ..Default::default()
            })
            .as_slice(),
        )
        .unwrap();
        let mut value = serde_json::to_value(&message).unwrap();
        annotate_typed_messages(&mut value, &descriptor, &pool).unwrap();
        let proxy = &value["inbound"][0]["proxySettings"];
        assert_eq!(
            proxy["_TypedMessage_"],
            "type.googleapis.com/xray.proxy.socks.ServerConfig"
        );
        assert!(proxy.get("type").is_none());
    }
}
