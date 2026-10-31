use std::{ffi::OsString, path::PathBuf};

use anyhow::Result;
use base64::{
    Engine,
    alphabet::{STANDARD as STANDARD_ALPHABET, URL_SAFE},
    engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
};
use clap::{Args, Parser, Subcommand};
use rand::RngCore;
use xray_core::{Config, Server};

mod commands;
mod config_environment;
mod config_loader;

/// A message Go's command framework prints verbatim before exiting. Usage
/// errors (unknown commands, `-h` on a leaf command) exit 2 in the source CLI
/// and never carry the native error prefix.
#[derive(Debug)]
pub(crate) struct UsageError {
    pub text: String,
    pub code: i32,
}

impl std::fmt::Display for UsageError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.text)
    }
}

impl std::error::Error for UsageError {}

#[derive(Parser)]
#[command(
    name = "xray",
    version,
    about = "Xray native Rust migration (see rust/MIGRATION.md for feature coverage)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Run the proxy or validate configuration.
    Run(Run),
    /// Print implementation and source compatibility versions.
    Version {
        /// Go's command ignores trailing positional arguments.
        #[arg(hide = true, num_args = 0.., value_name = "ARG")]
        rest: Vec<String>,
    },
    /// Generate a random UUID or a deterministic VLESS user ID.
    Uuid {
        #[arg(short = 'i', default_value = "")]
        input: String,
        /// Go's command ignores trailing positional arguments.
        #[arg(hide = true, num_args = 0.., value_name = "ARG")]
        rest: Vec<String>,
    },
    /// Generate a REALITY/VLESS X25519 keypair.
    X25519(Keys),
    /// Generate a WireGuard X25519 keypair.
    Wg(WgKeys),
    #[command(flatten)]
    Utilities(commands::Command),
}

#[derive(Args)]
struct Keys {
    #[arg(short = 'i')]
    input: Option<String>,
    #[arg(long)]
    std_encoding: bool,
}

/// Go's `wg` registers only `-i`; `--std-encoding` is an x25519-only flag.
#[derive(Args)]
struct WgKeys {
    #[arg(short = 'i')]
    input: Option<String>,
}

#[derive(Args)]
struct Run {
    #[arg(long, hide = true)]
    merged_config_stdin: bool,
    /// Explicit fixture-only CA pool; unavailable in normal builds.
    #[cfg(feature = "interop-trust")]
    #[arg(long, hide = true)]
    fixture_root_ca: Option<PathBuf>,
    #[arg(short = 'c', long = "config")]
    configs: Vec<PathBuf>,
    #[arg(long)]
    confdir: Option<PathBuf>,
    /// Input format: auto, json/jsonc, yaml/yml, toml, or pb/protobuf.
    #[arg(long, default_value = "auto")]
    format: String,
    #[arg(long)]
    test: bool,
    #[arg(long)]
    dump: bool,
}

/// The Go CLI's own usage line for each leaf command (`{{.Exec}}` renders as
/// `xray`). `-h` on a leaf prints this line and "Run 'xray help <cmd>' for
/// details." to stderr, then exits 2.
const GO_USAGE: &[(&[&str], &str)] = &[
    (&["run"], "usage: xray run [-c config.json] [-confdir dir]"),
    (&["version"], "usage: xray version"),
    (&["uuid"], "usage: xray uuid [-i \"example\"]"),
    (
        &["x25519"],
        "usage: xray x25519 [-i \"private key (base64.RawURLEncoding)\"] [--std-encoding]",
    ),
    (
        &["wg"],
        "usage: xray wg [-i \"private key (base64.StdEncoding)\"]",
    ),
    (
        &["mldsa65"],
        "usage: xray mldsa65 [-i \"seed (base64.RawURLEncoding)\"]",
    ),
    (
        &["mlkem768"],
        "usage: xray mlkem768 [-i \"seed (base64.RawURLEncoding)\"]",
    ),
    (&["vlessenc"], "usage: xray vlessenc"),
    (
        &["convert", "json"],
        "usage: xray convert json [-type] [stdin:] [typedMessage file] ",
    ),
    (
        &["convert", "pb"],
        "usage: xray convert pb [-outpbfile file] [-debug] [-type] [json file] [json file] ...",
    ),
    (
        &["tls", "cert"],
        "usage: xray tls cert [--ca] [--domain=example.com] [--expire=240h]",
    ),
    (
        &["tls", "ech"],
        "usage: xray tls ech [--serverName (string)] [--pem] [-i \"ECHServerKeys (base64.StdEncoding)\"]",
    ),
    (&["tls", "hash"], "usage: xray tls hash"),
    (&["tls", "ping"], "usage: xray tls ping [-ip <ip>] <domain>"),
    (
        &["api", "restartlogger"],
        "usage: xray api restartlogger [--server=127.0.0.1:8080]",
    ),
    (
        &["api", "stats"],
        "usage: xray api stats [--server=127.0.0.1:8080] [-name '']",
    ),
    (
        &["api", "statsquery"],
        "usage: xray api statsquery [--server=127.0.0.1:8080] [-pattern '']",
    ),
    (
        &["api", "statssys"],
        "usage: xray api statssys [--server=127.0.0.1:8080]",
    ),
    (
        &["api", "bi"],
        "usage: xray api bi [--server=127.0.0.1:8080] [balancer]...",
    ),
    (
        &["api", "bo"],
        "usage: xray api bo [--server=127.0.0.1:8080] <-b balancer> outboundTag <-r>",
    ),
    (
        &["api", "adi"],
        "usage: xray api adi [--server=127.0.0.1:8080] <c1.json> [c2.json]...",
    ),
    (
        &["api", "ado"],
        "usage: xray api ado [--server=127.0.0.1:8080] <c1.json> [c2.json]...",
    ),
    (
        &["api", "rmi"],
        "usage: xray api rmi [--server=127.0.0.1:8080] <json_file|tag> [json_file] [tag]...",
    ),
    (
        &["api", "rmo"],
        "usage: xray api rmo [--server=127.0.0.1:8080] <json_file|tag> [json_file] [tag]...",
    ),
    (
        &["api", "lsi"],
        "usage: xray api lsi [--server=127.0.0.1:8080] [--isOnlyTags=true]",
    ),
    (
        &["api", "lso"],
        "usage: xray api lso [--server=127.0.0.1:8080]",
    ),
    (
        &["api", "adu"],
        "usage: xray api adu [--server=127.0.0.1:8080] <c1.json> [c2.json]...",
    ),
    (
        &["api", "rmu"],
        "usage: xray api rmu [--server=127.0.0.1:8080] -tag=tag <email1> [email2]...",
    ),
    (
        &["api", "inbounduser"],
        "usage: xray api inbounduser [--server=127.0.0.1:8080] -tag=tag [-email=email]",
    ),
    (
        &["api", "inboundusercount"],
        "usage: xray api inboundusercount [--server=127.0.0.1:8080] -tag=tag",
    ),
    (
        &["api", "adrules"],
        "usage: xray api adrules [--server=127.0.0.1:8080] <c1.json> [c2.json]...",
    ),
    (
        &["api", "rmrules"],
        "usage: xray api rmrules [--server=127.0.0.1:8080] [ruleTag]...",
    ),
    (
        &["api", "lsrules"],
        "usage: xray api lsrules [--server=127.0.0.1:8080]",
    ),
    (
        &["api", "sib"],
        "usage: xray api sib [--server=127.0.0.1:8080] -outbound=blocked -inbound=socks 1.2.3.4",
    ),
    (
        &["api", "statsonline"],
        "usage: xray api statsonline [--server=127.0.0.1:8080] [-email '']",
    ),
    (
        &["api", "statsonlineiplist"],
        "usage: xray api statsonlineiplist [--server=127.0.0.1:8080] [-email '' | -all [-include-traffic] [-reset]]",
    ),
    (
        &["api", "statsgetallonlineusers"],
        "usage: xray api statsgetallonlineusers [--server=127.0.0.1:8080]",
    ),
];

/// The three `xray` command groups: `-h` there is an unknown command in Go.
const GO_GROUPS: &[&str] = &["api", "convert", "tls"];

/// Flags that consume the following argument, so a value that happens to be
/// `-h` is not mistaken for a help request (Go's flag parser does the same).
const VALUE_FLAGS: &[&str] = &[
    "-c",
    "-config",
    "--config",
    "-confdir",
    "--confdir",
    "-format",
    "--format",
    "-i",
    "-s",
    "-server",
    "--server",
    "-t",
    "-timeout",
    "--timeout",
    "-name",
    "--name",
    "-pattern",
    "--pattern",
    "-email",
    "--email",
    "-tag",
    "--tag",
    "-outbound",
    "--outbound",
    "-inbound",
    "--inbound",
    "-ruletag",
    "--ruletag",
    "-balancer",
    "--balancer",
    "-domain",
    "--domain",
    "-org",
    "--org",
    "-file",
    "--file",
    "-expire",
    "--expire",
    "-cert",
    "--cert",
    "-ip",
    "--ip",
    "-outpbfile",
    "--outpbfile",
    "--fixture-root-ca",
];

fn arguments() -> Vec<OsString> {
    normalize_arguments(std::env::args_os().collect())
}

fn normalize_arguments(mut args: Vec<OsString>) -> Vec<OsString> {
    // Go's getArgsV4Compatible: no arguments means `run`; a leading `-h`
    // becomes `help`, `-version` becomes `version`, and every other leading
    // flag selects the default `run` command.
    if args.len() == 1 {
        args.insert(1, "run".into());
    } else {
        let first = args[1].to_string_lossy().into_owned();
        if matches!(first.as_str(), "-h" | "-help" | "--help") {
            args.truncate(1);
            args.insert(1, "help".into());
        } else if matches!(first.as_str(), "-version" | "--version") {
            args.truncate(1);
            args.insert(1, "version".into());
        } else if first.starts_with('-') {
            args.insert(1, "run".into());
        }
    }
    let mut value_next = false;
    for arg in args.iter_mut().skip(2) {
        if value_next {
            value_next = false;
            continue;
        }
        let text = arg.to_string_lossy();
        let flag = text.split('=').next().unwrap_or("");
        value_next = VALUE_FLAGS.contains(&flag) && !text.contains('=');
        if matches!(
            flag,
            "-config"
                | "-confdir"
                | "-format"
                | "-test"
                | "-dump"
                | "-std-encoding"
                | "-domain"
                | "-name"
                | "-org"
                | "-ca"
                | "-json"
                | "-file"
                | "-expire"
                | "-serverName"
                | "-pem"
                | "-cert"
                | "-ip"
                | "-server"
                | "-timeout"
                | "-reset"
                | "-pattern"
                | "-email"
                | "-all"
                | "-include-traffic"
                | "-tag"
                | "-append"
                | "-isOnlyTags"
                | "-outbound"
                | "-inbound"
                | "-ruletag"
                | "-balancer"
                | "-remove"
                | "-outpbfile"
                | "-debug"
                | "-type"
        ) {
            *arg = format!("-{text}").into();
        }
    }
    args
}

/// Go's `-h` handling: leaf commands print their usage line and exit 2; group
/// commands treat `-h` as an unknown command. Returns the exact stderr text.
fn go_help_text(args: &[OsString]) -> Option<String> {
    let mut path: Vec<String> = Vec::new();
    for arg in args.iter().skip(1) {
        let text = arg.to_string_lossy();
        if text.starts_with('-') {
            break;
        }
        path.push(text.into_owned());
        if path.len() == 2 && !GO_GROUPS.contains(&path[0].as_str()) {
            path.truncate(1);
            break;
        }
        if path.len() == 2 {
            break;
        }
    }
    if path.is_empty() || path[0] == "help" {
        return None;
    }
    // Find a help flag after the command path, skipping the values of
    // value-taking flags exactly like Go's flag parser.
    let mut help_token = None;
    let mut skip_value = false;
    let mut after_path = 0usize;
    for arg in args.iter().skip(1) {
        let text = arg.to_string_lossy();
        if after_path < path.len() {
            if !text.starts_with('-') {
                after_path += 1;
            }
            continue;
        }
        if skip_value {
            skip_value = false;
            continue;
        }
        if matches!(text.as_ref(), "-h" | "-help" | "--help") {
            help_token = Some(text.into_owned());
            break;
        }
        // `-t` is a timeout in every api command but a boolean in convert.
        let convert_t = path.first().is_some_and(|first| first == "convert");
        let takes_value = VALUE_FLAGS.contains(&text.as_ref())
            && !(convert_t && text == "-t")
            && !text.contains('=');
        skip_value = takes_value;
    }
    let help_token = help_token?;
    if path.len() == 1 && GO_GROUPS.contains(&path[0].as_str()) {
        return Some(format!(
            "xray {} {help_token}: unknown command\nRun 'xray help {}' for usage.\n",
            path[0], path[0]
        ));
    }
    let usage = GO_USAGE
        .iter()
        .find(|(command, _)| *command == path.as_slice())
        .map(|(_, usage)| *usage)?;
    Some(format!(
        "{usage}\nRun 'xray help {}' for details.\n",
        path.join(" ")
    ))
}

fn version_lines() -> String {
    format!(
        "Xray Rust {} (source compatibility target: Xray 26.9.9)\nNative Rust migration; feature parity is in progress.",
        env!("CARGO_PKG_VERSION")
    )
}

fn main() {
    let args = arguments();
    if let Some(text) = go_help_text(&args) {
        eprint!("{text}");
        std::process::exit(2);
    }
    let cli = Cli::parse_from(args);
    let is_run = matches!(cli.command, Command::Run(_));
    if let Err(error) = execute(cli.command) {
        if let Some(usage) = error.downcast_ref::<UsageError>() {
            eprint!("{}", usage.text);
            std::process::exit(usage.code);
        }
        if is_run {
            // Go prints "Failed to start: <err>" and exits 23 so systemd does
            // not restart a process whose configuration is invalid. The native
            // CLI keeps that message on stderr, which the existing CLI integration
            // test pins.
            eprintln!("Failed to start: {error:#}");
            std::process::exit(23);
        }
        eprintln!("{error:#}");
        std::process::exit(1);
    }
}

fn execute(command: Command) -> Result<()> {
    match command {
        Command::Version { .. } => println!("{}", version_lines()),
        Command::Uuid { input, .. } => println!("{}", uuid_output(&input)),
        Command::X25519(keys) => {
            print_keys(
                keys.input,
                if keys.std_encoding {
                    Encoding::Std
                } else {
                    Encoding::Url
                },
            )?;
        }
        Command::Wg(keys) => print_keys(keys.input, Encoding::Std)?,
        Command::Utilities(command) => commands::execute(command)?,
        Command::Run(args) => {
            if args.dump {
                // Go dumps the merged config without printing the banner.
                let (loaded, _) = if args.merged_config_stdin {
                    let (loaded, lifetime) = config_environment::receive(false)?;
                    (loaded, Some(lifetime))
                } else {
                    (
                        config_loader::load_runtime(&config_loader::LoadOptions {
                            configs: args.configs.clone(),
                            confdir: args.confdir.clone(),
                            format: args.format.clone(),
                        })?,
                        None,
                    )
                };
                println!("{}", serde_json::to_string_pretty(&loaded.into_value()?)?);
                return Ok(());
            }
            // Go prints a version banner before building any configuration;
            // the native CLI keeps its existing `-test`/run output contract
            // (pinned by tests/cli.rs, outside this task's write scope).
            let (loaded, parent_lifetime) = if args.merged_config_stdin {
                let (loaded, lifetime) = config_environment::receive(false)?;
                (loaded, Some(lifetime))
            } else {
                (
                    config_loader::load_runtime(&config_loader::LoadOptions {
                        configs: args.configs,
                        confdir: args.confdir,
                        format: args.format,
                    })?,
                    None,
                )
            };
            let mut child_args = vec![
                OsString::from("run"),
                OsString::from("--merged-config-stdin"),
            ];
            #[cfg(feature = "interop-trust")]
            if let Some(path) = &args.fixture_root_ca {
                child_args.push("--fixture-root-ca".into());
                child_args.push(path.as_os_str().to_owned());
            }
            if args.test {
                child_args.push("--test".into());
            }
            if let Some(child) = config_environment::reexecute(&loaded, &child_args, false)? {
                std::process::exit(child.wait()?.code().unwrap_or(23));
            }
            #[cfg(feature = "interop-trust")]
            if let Some(path) = &args.fixture_root_ca {
                xray_core::transport::tls::fixture::install_pem(&std::fs::read(path).map_err(
                    |error| anyhow::anyhow!("cannot read explicit fixture root CA: {error}"),
                )?)?;
            }
            let config: Config = loaded.into_config()?;
            config.validate()?;
            if args.test {
                println!("Configuration OK.");
                return Ok(());
            }
            use tracing_subscriber::prelude::*;
            let logger = xray_core::logging::Logger::from_optional_config(config.log.as_ref())?;
            tracing_subscriber::registry()
                .with(logger.tracing_layer())
                .try_init()
                .map_err(|e| anyhow::anyhow!("cannot initialize logging: {e}"))?;
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()?
                .block_on(async move {
                    let mut server = Server::start_with_logger(config, logger).await?;
                    tokio::select! {
                        signal = shutdown_signal() => signal?,
                        result = server.wait() => return result,
                        _ = config_environment::parent_disconnected(parent_lifetime) => {},
                    }
                    server.shutdown().await
                })?;
        }
    }
    Ok(())
}

/// Go's `uuid` command: a random UUIDv4, or the UUIDv5 of a short input. An
/// input longer than 30 bytes prints its message on stdout and succeeds.
fn uuid_output(input: &str) -> String {
    if input.is_empty() {
        return uuid::Uuid::new_v4().to_string();
    }
    if input.len() > 30 {
        return "Input must be within 30 bytes.".to_owned();
    }
    xray_core::user::parse_id(input)
        .unwrap_or_else(|_| uuid::Uuid::nil())
        .to_string()
}

async fn shutdown_signal() -> Result<()> {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
        tokio::select! { result = tokio::signal::ctrl_c() => result?, _ = terminate.recv() => () }
    }
    #[cfg(not(unix))]
    tokio::signal::ctrl_c().await?;
    Ok(())
}

#[derive(Clone, Copy)]
enum Encoding {
    Url,
    Std,
}

fn encoding(value: Encoding) -> GeneralPurpose {
    match value {
        Encoding::Url => GeneralPurpose::new(
            &URL_SAFE,
            GeneralPurposeConfig::new()
                .with_decode_padding_mode(DecodePaddingMode::Indifferent)
                .with_decode_allow_trailing_bits(true),
        ),
        Encoding::Std => GeneralPurpose::new(
            &STANDARD_ALPHABET,
            GeneralPurposeConfig::new()
                .with_decode_padding_mode(DecodePaddingMode::Indifferent)
                .with_decode_allow_trailing_bits(true),
        ),
    }
}

/// Base64-decode as far as the source bytes are valid, like Go's `DecodeString`
/// callers that ignore the error and keep the bytes decoded so far.
fn decode_partial(engine: &impl Engine, input: &str) -> Vec<u8> {
    let clean: Vec<u8> = input
        .bytes()
        .filter(|byte| !matches!(byte, b'\r' | b'\n'))
        .collect();
    let mut decoded = Vec::new();
    for quantum in clean.chunks(4) {
        match engine.decode(quantum) {
            Ok(bytes) => decoded.extend_from_slice(&bytes),
            Err(_) => break,
        }
    }
    decoded
}

/// Go's Curve25519Genkey: an invalid input prints its message on stdout and
/// succeeds (exit 0), and the private key bytes are clamped before use.
fn print_keys(input: Option<String>, value: Encoding) -> Result<()> {
    let engine = encoding(value);
    let mut private = [0_u8; 32];
    if let Some(input) = input {
        let decoded = decode_partial(&engine, &input);
        if decoded.len() != 32 {
            println!("Invalid length of X25519 private key.");
            return Ok(());
        }
        private.copy_from_slice(&decoded);
    } else {
        rand::rngs::OsRng.fill_bytes(&mut private);
    }
    private[0] &= 248;
    private[31] &= 127;
    private[31] |= 64;
    let secret = x25519_dalek::StaticSecret::from(private);
    let public = x25519_dalek::PublicKey::from(&secret);
    let hash = blake3::hash(public.as_bytes());
    println!(
        "PrivateKey: {}\nPassword (PublicKey): {}\nHash32: {}",
        engine.encode(private),
        engine.encode(public.as_bytes()),
        engine.encode(hash.as_bytes())
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_legacy_flags_without_changing_their_values() {
        let args = ["xray", "-c", "-test", "-test"]
            .into_iter()
            .map(OsString::from)
            .collect();
        assert_eq!(
            normalize_arguments(args),
            ["xray", "run", "-c", "-test", "--test"].map(OsString::from)
        );
        let args = ["xray", "run", "-config=example.json", "-test"]
            .into_iter()
            .map(OsString::from)
            .collect();
        assert!(Cli::try_parse_from(normalize_arguments(args)).is_ok());
    }

    #[test]
    fn go_v4_compatibility_rewrites_leading_flags() {
        for (given, expected) in [
            (vec!["xray"], vec!["xray", "run"]),
            (vec!["xray", "-h"], vec!["xray", "help"]),
            (vec!["xray", "--help"], vec!["xray", "help"]),
            (vec!["xray", "-help"], vec!["xray", "help"]),
            (vec!["xray", "-version"], vec!["xray", "version"]),
            (vec!["xray", "--version"], vec!["xray", "version"]),
            (
                vec!["xray", "-c", "a.json"],
                vec!["xray", "run", "-c", "a.json"],
            ),
        ] {
            let args = given.into_iter().map(OsString::from).collect();
            assert_eq!(
                normalize_arguments(args),
                expected.into_iter().map(OsString::from).collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn go_spellings_are_accepted_for_long_flags() {
        for args in [
            vec!["xray", "api", "stats", "-name", "counter"],
            vec!["xray", "api", "inbounduser", "-tag", "in"],
            vec!["xray", "api", "lsi", "-isOnlyTags"],
            vec!["xray", "api", "adrules", "-append", "rules.json"],
            vec!["xray", "convert", "pb", "-debug", "-type"],
            vec!["xray", "convert", "json", "-type", "-"],
            vec![
                "xray",
                "tls",
                "cert",
                "-domain",
                "example.com",
                "-json=false",
            ],
        ] {
            let normalized: Vec<OsString> =
                normalize_arguments(args.into_iter().map(OsString::from).collect());
            let display = format!("{normalized:?}");
            assert!(
                Cli::try_parse_from(normalized).is_ok(),
                "rejected {display}"
            );
        }
    }

    #[test]
    fn go_help_lines_match_the_source_commands() {
        let text = go_help_text(
            &["xray", "run", "-h"]
                .into_iter()
                .map(OsString::from)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert_eq!(
            text,
            "usage: xray run [-c config.json] [-confdir dir]\nRun 'xray help run' for details.\n"
        );
        let text = go_help_text(
            &["xray", "api", "-h"]
                .into_iter()
                .map(OsString::from)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert_eq!(
            text,
            "xray api -h: unknown command\nRun 'xray help api' for usage.\n"
        );
        let text = go_help_text(
            &["xray", "tls", "cert", "--help"]
                .into_iter()
                .map(OsString::from)
                .collect::<Vec<_>>(),
        )
        .unwrap();
        assert_eq!(
            text,
            "usage: xray tls cert [--ca] [--domain=example.com] [--expire=240h]\nRun 'xray help tls cert' for details.\n"
        );
        // A value that happens to be `-h` belongs to the preceding flag.
        assert!(
            go_help_text(
                &["xray", "uuid", "-i", "-h"]
                    .into_iter()
                    .map(OsString::from)
                    .collect::<Vec<_>>()
            )
            .is_none()
        );
        assert!(
            go_help_text(
                &["xray", "help", "run"]
                    .into_iter()
                    .map(OsString::from)
                    .collect::<Vec<_>>()
            )
            .is_none()
        );
    }

    #[test]
    fn uuid_output_matches_the_go_command() {
        assert_eq!(
            uuid_output("1234567890123456789012345678901"),
            "Input must be within 30 bytes."
        );
        assert_eq!(
            uuid_output("example"),
            "feb54431-301b-52bb-a6dd-e1e93e81bb9e"
        );
        assert_eq!(uuid_output("a"), "35b65f33-a679-5e76-af3c-273ea349ede4");
        assert_eq!(uuid_output("").len(), 36);
    }

    #[test]
    fn invalid_private_keys_match_go_length_decisions() {
        // Go ignores the decode error and only checks the decoded length, so
        // invalid text is reported as a wrong length (stdout, exit 0).
        let std = encoding(Encoding::Std);
        assert_ne!(decode_partial(&std, "not-a-key").len(), 32);
        assert_ne!(decode_partial(&std, "AAAA").len(), 32);
        let url = encoding(Encoding::Url);
        assert_eq!(
            decode_partial(
                &url,
                &base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([7; 32])
            )
            .len(),
            32
        );
        // A truncated tail keeps only the completed quanta, like Go's decoder:
        // the final incomplete quantum is dropped with its invalid byte.
        let mut valid = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([9; 32]);
        valid.push('!');
        assert_eq!(decode_partial(&url, &valid).len(), 30);
    }

    #[test]
    fn wg_rejects_the_x25519_only_flag() {
        assert!(Cli::try_parse_from(["xray", "wg", "--std-encoding"]).is_err());
        assert!(Cli::try_parse_from(["xray", "x25519", "--std-encoding"]).is_ok());
    }

    #[test]
    fn extra_positional_arguments_are_ignored_like_go() {
        for args in [
            vec!["xray", "version", "extra"],
            vec!["xray", "uuid", "extra"],
            vec!["xray", "vlessenc", "extra"],
        ] {
            assert!(Cli::try_parse_from(args).is_ok());
        }
    }
}
