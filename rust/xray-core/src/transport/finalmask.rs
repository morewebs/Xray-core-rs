//! Native finalmask wire transforms and connection helpers.
//!
//! These modules implement individual masks; installing a mask chain on a
//! transport, configuration conversion, and UDP socket ownership belong to the
//! caller. The Go mask manager's maximum UDP wire packet is 4096 bytes.

pub mod chain;
pub mod custom;
pub mod fragment;
pub mod noise;
pub mod salamander;

use std::io;

use rand::{CryptoRng, Rng, RngCore};

pub const UDP_SIZE: usize = 4096;

/// A nonnegative Go `crypto.RandBetween` range: upper-exclusive unless both
/// endpoints are equal. Reversed endpoints are normalized, as in Go.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SampleRange {
    pub min: u64,
    pub max: u64,
}

impl SampleRange {
    pub const fn fixed(value: u64) -> Self {
        Self {
            min: value,
            max: value,
        }
    }

    pub fn sample<R: Rng + CryptoRng + ?Sized>(self, rng: &mut R) -> u64 {
        let (lo, hi) = (self.min.min(self.max), self.min.max(self.max));
        if hi - lo <= 1 {
            lo
        } else {
            rng.gen_range(lo..hi)
        }
    }

    pub(crate) fn lower(self) -> u64 {
        self.min.min(self.max)
    }
    pub(crate) fn upper(self) -> u64 {
        self.min.max(self.max)
    }
}

/// Matches Go `RandBytesBetween`: inclusive endpoints and byte-modulo mapping.
pub(crate) fn random_bytes<R: RngCore + CryptoRng + ?Sized>(
    out: &mut [u8],
    min: u8,
    max: u8,
    rng: &mut R,
) {
    rng.fill_bytes(out);
    let (lo, hi) = (min.min(max), min.max(max));
    let width = u16::from(hi) - u16::from(lo) + 1;
    if width < 256 {
        for byte in out {
            *byte = lo + (u16::from(*byte) % width) as u8;
        }
    }
}

pub(crate) fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

// ---------------------------------------------------------------------------
// The streamSettings JSON surface (infra/conf/transport_finalmask.go +
// transport_internet.go's quicParams checks)
// ---------------------------------------------------------------------------

use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use serde::Deserialize;
use serde_json::Value;

/// Go's `Bandwidth` (infra/conf/transport_method.go): a number with an
/// optional decimal-unit suffix, converted to whole bytes per second. Bits
/// become bytes with the same integer division Go's `Bps()` performs.
pub fn parse_bandwidth(value: &str) -> Result<u64> {
    let text = value.trim().to_ascii_lowercase();
    if text.is_empty() {
        return Ok(0);
    }
    let split = text
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(text.len());
    let (number, unit) = text.split_at(split);
    let unit = unit.trim();
    let value: f64 = number
        .parse()
        .with_context(|| format!("invalid bandwidth {value:?}"))?;
    let multiplier = match unit {
        "" | "b" | "bps" => 1u64,
        "k" | "kb" | "kbps" => 1_000,
        "m" | "mb" | "mbps" => 1_000_000,
        "g" | "gb" | "gbps" => 1_000_000_000,
        "t" | "tb" | "tbps" => 1_000_000_000_000,
        other => bail!("unsupported unit: {other}"),
    };
    Ok((value * multiplier as f64) as u64 / 8)
}

/// Go's `QuicParamsConfig`: every JSON key with Go's exact spellings. Raw
/// values; `compile()` validates with `StreamConfig.Build`'s rules.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct QuicParamsSettings {
    pub congestion: String,
    pub debug: bool,
    pub bbr_profile: String,
    pub brutal_up: String,
    pub brutal_down: String,
    pub brutal_disable_loss_compensation: bool,
    pub init_stream_receive_window: u64,
    pub max_stream_receive_window: u64,
    pub init_connection_receive_window: u64,
    pub max_connection_receive_window: u64,
    pub max_idle_timeout: i64,
    pub keep_alive_period: i64,
    #[serde(rename = "disablePathMTUDiscovery")]
    pub disable_path_mtu_discovery: bool,
    pub disable_chrome_parrot: bool,
    #[serde(rename = "disableGSO")]
    pub disable_gso: bool,
    pub max_incoming_streams: i64,
    pub disable_stateless_reset: bool,
}

impl QuicParamsSettings {
    pub fn from_value(value: &Value) -> Result<Self> {
        serde_json::from_value(value.clone()).context("invalid quicParams")
    }

    /// Go `StreamConfig.Build`'s quicParams checks, verbatim, plus the named
    /// rejections for the knobs quinn cannot reproduce.
    pub fn validate(&self) -> Result<&Self> {
        match self.bbr_profile.to_ascii_lowercase().as_str() {
            "" | "conservative" | "standard" | "aggressive" => (),
            _ => bail!("unknown bbr profile"),
        }
        let up = parse_bandwidth(&self.brutal_up)?;
        let down = parse_bandwidth(&self.brutal_down)?;
        if up > 0 && up < 65_536 {
            bail!("BrutalUp must be at least 65536 bytes per second");
        }
        if down > 0 && down < 65_536 {
            bail!("BrutalDown must be at least 65536 bytes per second");
        }
        match self.congestion.to_ascii_lowercase().as_str() {
            "" | "brutal" | "reno" | "bbr" => (),
            "force-brutal" => {
                if up == 0 {
                    bail!("force-brutal requires up");
                }
            }
            congestion => bail!(
                "unknown congestion control: {congestion}, valid values: reno, bbr, brutal, force-brutal"
            ),
        }
        for (name, value) in [
            ("InitStreamReceiveWindow", self.init_stream_receive_window),
            ("MaxStreamReceiveWindow", self.max_stream_receive_window),
            (
                "InitConnectionReceiveWindow",
                self.init_connection_receive_window,
            ),
            (
                "MaxConnectionReceiveWindow",
                self.max_connection_receive_window,
            ),
        ] {
            if value > 0 && value < 16_384 {
                bail!("{name} must be at least 16384");
            }
        }
        if self.max_idle_timeout != 0 && !(4..=120).contains(&self.max_idle_timeout) {
            bail!("MaxIdleTimeout must be between 4 and 120");
        }
        if self.keep_alive_period != 0 && !(2..=60).contains(&self.keep_alive_period) {
            bail!("KeepAlivePeriod must be between 2 and 60");
        }
        if self.max_incoming_streams != 0 && self.max_incoming_streams < 8 {
            bail!("MaxIncomingStreams must be at least 8");
        }
        // Knobs whose pinned behavior quinn cannot reproduce fail by name;
        // their defaults stay as the documented deviations (PARITY_AUDIT.md):
        // quinn never sends stateless resets, always applies GSO where the
        // platform supports it, and never parrots Chrome's QUIC fingerprint.
        // Go's Debug flag only sets HYSTERIA_BBR_DEBUG/HYSTERIA_BRUTAL_DEBUG
        // (infra/conf/transport_internet.go), which the pinned controllers read
        // to emit internal traces. The native controllers implement none of
        // that trace surface, so the flag stays a named rejection rather than a
        // silent acceptance that would produce no debug output at all.
        ensure!(
            !self.debug,
            "quicParams debug requires the HYSTERIA_BBR_DEBUG/HYSTERIA_BRUTAL_DEBUG trace hooks, which the native congestion controllers do not implement"
        );
        ensure!(
            !self.disable_gso,
            "disableGSO cannot be honored: quinn-udp applies GSO automatically"
        );
        ensure!(
            !self.disable_stateless_reset,
            "disableStatelessReset cannot be honored: quinn never sends stateless resets"
        );
        Ok(self)
    }

    /// Apply Go's zero-value defaults and produce the compiled form.
    pub fn compile(&self) -> Result<QuicParams> {
        self.validate()?;
        // quinn exposes one stream and one connection window; Go's separate
        // init/max values must agree or the distinction is lost. Zero keeps
        // the other value; both zero keep Go's default.
        let window = |name: &str, init: u64, max: u64, default: u64| -> Result<u64> {
            match (init, max) {
                (0, 0) => Ok(default),
                (init, max) if init == max => Ok(init.max(16_384)),
                (value, 0) | (0, value) => Ok(value.max(16_384)),
                _ => bail!(
                    "quinn exposes one {name} receive window; \
                     the init and max values must match"
                ),
            }
        };
        Ok(QuicParams {
            congestion: self.congestion.to_ascii_lowercase(),
            bbr_profile: match self.bbr_profile.to_ascii_lowercase().as_str() {
                "" => "standard".to_owned(),
                profile => profile.to_owned(),
            },
            brutal_up_bps: parse_bandwidth(&self.brutal_up)?,
            brutal_down_bps: parse_bandwidth(&self.brutal_down)?,
            brutal_disable_loss_compensation: self.brutal_disable_loss_compensation,
            stream_receive_window: window(
                "stream",
                self.init_stream_receive_window,
                self.max_stream_receive_window,
                8_388_608,
            )?,
            connection_receive_window: window(
                "connection",
                self.init_connection_receive_window,
                self.max_connection_receive_window,
                8_388_608 * 5 / 2,
            )?,
            max_idle_timeout: if self.max_idle_timeout == 0 {
                Duration::from_secs(30)
            } else {
                Duration::from_secs(self.max_idle_timeout as u64)
            },
            keep_alive_period: if self.keep_alive_period == 0 {
                None
            } else {
                Some(Duration::from_secs(self.keep_alive_period as u64))
            },
            disable_path_mtu_discovery: self.disable_path_mtu_discovery,
            // Accepted as a no-op: quinn never parrots the Chrome QUIC
            // fingerprint, which is exactly what this flag asks for.
            disable_chrome_parrot: self.disable_chrome_parrot,
            max_incoming_streams: if self.max_incoming_streams == 0 {
                1_024
            } else {
                self.max_incoming_streams
            },
        })
    }
}

/// The compiled QUIC parameters one transport binds or dials with.
#[derive(Clone, Debug)]
pub struct QuicParams {
    pub congestion: String,
    pub bbr_profile: String,
    pub brutal_up_bps: u64,
    pub brutal_down_bps: u64,
    pub brutal_disable_loss_compensation: bool,
    pub stream_receive_window: u64,
    pub connection_receive_window: u64,
    pub max_idle_timeout: Duration,
    pub keep_alive_period: Option<Duration>,
    pub disable_path_mtu_discovery: bool,
    pub disable_chrome_parrot: bool,
    pub max_incoming_streams: i64,
}

impl Default for QuicParams {
    /// Go's `quicParams == nil` defaults: BBR-standard congestion with the
    /// hub/dialer window, timeout and stream-count defaults.
    fn default() -> Self {
        Self {
            congestion: String::new(),
            bbr_profile: "standard".to_owned(),
            brutal_up_bps: 0,
            brutal_down_bps: 0,
            brutal_disable_loss_compensation: false,
            stream_receive_window: 8_388_608,
            connection_receive_window: 8_388_608 * 5 / 2,
            max_idle_timeout: Duration::from_secs(30),
            keep_alive_period: None,
            disable_path_mtu_discovery: false,
            disable_chrome_parrot: false,
            max_incoming_streams: 1_024,
        }
    }
}

/// Go's `FinalMask` (the streamSettings `finalmask` object): the `quicParams`
/// surface plus the TCP/UDP wire-mask chains. The chains compile into the
/// installed forms defined in [`chain`]; unsupported Go mask types or knobs
/// fail by name instead of running the transport unmasked.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
pub struct FinalMaskSettings {
    pub tcp: Vec<Value>,
    pub udp: Vec<Value>,
    pub quic_params: Option<QuicParamsSettings>,
}

/// Go's `Int32Range` (`infra/conf/common.go`): an integer or a `from-to`
/// string, normalized so `from <= to`. Zero value is `0-0`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Int32Range {
    pub from: i64,
    pub to: i64,
}

impl Int32Range {
    pub fn fixed(value: i64) -> Self {
        Self {
            from: value,
            to: value,
        }
    }

    /// `1`, `"1-2"`, `"-114-514"` and `"5-1"` all parse like Go's
    /// `Int32Range.UnmarshalJSON` (`ParseRangeString` + `ensureOrder`).
    pub fn parse(value: &Value) -> Result<Self> {
        let (from, to) = match value {
            Value::Null => (0, 0),
            Value::Number(number) => {
                let number = number
                    .as_i64()
                    .context("range value is not a 32-bit integer")?;
                (number, number)
            }
            Value::String(text) => parse_range_string(text)?,
            other => bail!("invalid range value: {other}"),
        };
        Ok(Self {
            from: from.min(to),
            to: from.max(to),
        })
    }

    pub fn parse_optional(value: &Option<Value>, default: Self) -> Result<Self> {
        match value {
            Some(value) => Self::parse(value),
            None => Ok(default),
        }
    }

    pub(crate) fn sample(self) -> SampleRange {
        SampleRange {
            min: u64::try_from(self.from).unwrap_or(0),
            max: u64::try_from(self.to).unwrap_or(0),
        }
    }
}

/// Go's `ParseRangeString`: `"1-2"`, negative endpoints (`"-114-514"`,
/// `"-1919--810"`) and a bare integer.
fn parse_range_string(text: &str) -> Result<(i64, i64)> {
    if let Ok(value) = text.trim().parse::<i64>() {
        return Ok((value, value));
    }
    let text = text.trim();
    let start = usize::from(text.starts_with('-'));
    let Some(split) = text[start..].find('-').map(|index| index + start) else {
        bail!("invalid range {text:?}");
    };
    let (left, right) = (&text[..split], &text[split + 1..]);
    let from: i64 = left
        .parse()
        .with_context(|| format!("invalid range {text:?}"))?;
    let to: i64 = right
        .parse()
        .with_context(|| format!("invalid range {text:?}"))?;
    Ok((from, to))
}

/// One `finalmask.tcp`/`finalmask.udp` entry: Go's JSON mask loader reads
/// `{"type": ..., "settings": ...}` (`NewJSONConfigLoader`).
struct MaskEntry {
    kind: String,
    settings: Value,
}

impl MaskEntry {
    fn parse(value: &Value) -> Result<Self> {
        let object = value.as_object().context("mask entry is not an object")?;
        let kind = object
            .get("type")
            .and_then(Value::as_str)
            .context("mask entry has no \"type\"")?;
        let settings = object
            .get("settings")
            .cloned()
            .unwrap_or_else(|| Value::Object(Default::default()));
        Ok(Self {
            kind: kind.to_ascii_lowercase(),
            settings,
        })
    }
}

/// Go's `PraseByteSlice` (`infra/conf/transport_finalmask.go`): the `packet`
/// field decodes by its companion `type` spelling.
fn parse_byte_slice(data: &Value, kind: &str) -> Result<Vec<u8>> {
    match kind.to_ascii_lowercase().as_str() {
        "" | "array" => match data {
            Value::Null => Ok(Vec::new()),
            // Go unmarshals a JSON string into `[]byte` as standard base64, so
            // `"packet": "QUJD"` without a `type` is Go's base64 spelling too.
            Value::String(text) => {
                use base64::Engine as _;
                base64::engine::general_purpose::STANDARD
                    .decode(text)
                    .context("invalid base64 packet")
            }
            Value::Array(values) => values
                .iter()
                .map(|value| {
                    value
                        .as_u64()
                        .and_then(|byte| u8::try_from(byte).ok())
                        .context("packet is not a byte array")
                })
                .collect(),
            other => bail!("invalid packet array: {other}"),
        },
        "str" => Ok(data
            .as_str()
            .context("packet is not a string")?
            .as_bytes()
            .to_vec()),
        "hex" => {
            let text = data.as_str().context("packet is not a hex string")?;
            let mut out = Vec::with_capacity(text.len() / 2);
            let mut chars = text.chars();
            while let Some(high) = chars.next() {
                let low = chars.next().context("odd-length hex packet")?;
                let high = high.to_digit(16).context("invalid hex packet")?;
                let low = low.to_digit(16).context("invalid hex packet")?;
                out.push((high << 4 | low) as u8);
            }
            Ok(out)
        }
        "base64" => {
            let text = data.as_str().context("packet is not a base64 string")?;
            use base64::Engine as _;
            base64::engine::general_purpose::STANDARD
                .decode(text)
                .context("invalid base64 packet")
        }
        _ => bail!("unknown packet type"),
    }
}

/// Go's `FragmentMask` (`infra/conf/transport_finalmask.go`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct FragmentMask {
    packets: String,
    length: Option<Value>,
    delay: Option<Value>,
    lengths: Vec<Value>,
    delays: Vec<Value>,
    max_split: Option<Value>,
}

impl FragmentMask {
    /// `FragmentMask.Build`: `packets` selection, length/delay lists and the
    /// last-entry minimum check, verbatim.
    fn compile(&self) -> Result<fragment::Config> {
        let (packets_from, packets_to) = match self.packets.to_ascii_lowercase().as_str() {
            "tlshello" => (0, 1),
            "" => (0, 0),
            other => {
                let (from, to) = parse_range_string(other).context("Invalid PacketsFrom")?;
                if from == 0 {
                    bail!("PacketsFrom can't be 0");
                }
                (
                    u64::try_from(from).context("Invalid PacketsFrom")?,
                    u64::try_from(to).context("Invalid PacketsFrom")?,
                )
            }
        };
        let lengths = if self.lengths.is_empty() {
            vec![Int32Range::parse_optional(&self.length, Int32Range::default())?.sample()]
        } else {
            self.lengths
                .iter()
                .map(Int32Range::parse)
                .map(|range| range.map(Int32Range::sample))
                .collect::<Result<Vec<_>>>()?
        };
        if lengths.last().is_none_or(|range| range.lower() == 0) {
            bail!("last lengths entry min can't be 0");
        }
        let delays_ms = if self.delays.is_empty() {
            vec![Int32Range::parse_optional(&self.delay, Int32Range::default())?.sample()]
        } else {
            self.delays
                .iter()
                .map(Int32Range::parse)
                .map(|range| range.map(Int32Range::sample))
                .collect::<Result<Vec<_>>>()?
        };
        let max_split =
            Int32Range::parse_optional(&self.max_split, Int32Range::default())?.sample();
        Ok(fragment::Config {
            packets_from,
            packets_to,
            lengths,
            delays_ms,
            max_split,
        })
    }
}

/// Go's `NoiseItem`/`NoiseMask` (`infra/conf/transport_finalmask.go`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct NoiseItemMask {
    rand: Option<Value>,
    rand_range: Option<Value>,
    #[serde(rename = "type")]
    kind: String,
    packet: Option<Value>,
    delay: Option<Value>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct NoiseMask {
    reset: Option<Value>,
    noise: Vec<NoiseItemMask>,
}

impl NoiseMask {
    fn compile(&self) -> Result<(Vec<noise::Item>, SampleRange)> {
        let mut items = Vec::with_capacity(self.noise.len());
        for item in &self.noise {
            let rand = Int32Range::parse_optional(&item.rand, Int32Range::default())?;
            let packet =
                parse_byte_slice(item.packet.as_ref().unwrap_or(&Value::Null), &item.kind)?;
            // Go: `len(item.Packet) > 0 && item.Rand.To > 0`.
            if !packet.is_empty() && rand.to > 0 {
                bail!("len(item.Packet) > 0 && item.Rand.To > 0");
            }
            let rand_range = Int32Range::parse_optional(&item.rand_range, Int32Range::fixed(255))?;
            if rand_range.from < 0 || rand_range.to > 255 {
                bail!("invalid randRange");
            }
            let delay = Int32Range::parse_optional(&item.delay, Int32Range::default())?;
            let payload = if rand.to > 0 {
                noise::Payload::Random {
                    length: rand.sample(),
                    byte_min: rand_range.from as u8,
                    byte_max: rand_range.to as u8,
                }
            } else {
                noise::Payload::Packet(packet)
            };
            items.push(noise::Item {
                payload,
                delay_ms: delay.sample(),
            });
        }
        let reset = Int32Range::parse_optional(&self.reset, Int32Range::default())?;
        Ok((items, reset.sample()))
    }
}

/// Go's `Salamander` mask config (`infra/conf/transport_finalmask.go`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct SalamanderMask {
    password: String,
    packet_size: Option<Value>,
}

impl SalamanderMask {
    fn compile(&self) -> Result<salamander::Salamander> {
        let packet_size = Int32Range::parse_optional(&self.packet_size, Int32Range::default())?;
        if packet_size.to > 0 {
            bail!(
                "gecko packetSize framing is not installed natively; remove packetSize to use the plain Salamander mask"
            );
        }
        salamander::Salamander::new(self.password.as_bytes()).context("salamander password")
    }
}

// ---------------------------------------------------------------------------
// header-custom (`transport/internet/finalmask/header/custom` +
// `infra/conf/transport_finalmask.go`)
// ---------------------------------------------------------------------------

/// One `CustomTransform` expression node of an item's `transform`.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct CustomTransform {
    op: String,
    args: Vec<CustomTransformArg>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct CustomTransformArg {
    #[serde(rename = "type")]
    r#type: String,
    bytes: Option<Value>,
    u64: Option<u64>,
    reuse: String,
    metadata: String,
    transform: Option<CustomTransform>,
}

/// One `TCPItem` of a header-custom sequence.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct HeaderCustomItem {
    #[serde(rename = "type")]
    r#type: String,
    delay: Option<Value>,
    rand: Option<Value>,
    rand_range: Option<Value>,
    capture: String,
    reuse: String,
    transform: Option<CustomTransform>,
    packet: Option<Value>,
}

/// A UDP item: Go's `UDPItem` carries no `delay`, so the key is refused by name.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct HeaderCustomUdpItem {
    #[serde(rename = "type")]
    r#type: String,
    rand: Option<Value>,
    rand_range: Option<Value>,
    capture: String,
    reuse: String,
    transform: Option<CustomTransform>,
    packet: Option<Value>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct HeaderCustomTcp {
    clients: Vec<Vec<HeaderCustomItem>>,
    servers: Vec<Vec<HeaderCustomItem>>,
    errors: Vec<Vec<HeaderCustomItem>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "camelCase", deny_unknown_fields)]
struct HeaderCustomUdp {
    mode: String,
    client: Vec<HeaderCustomUdpItem>,
    server: Vec<HeaderCustomUdpItem>,
}

/// Go's `customVarNamePattern` (`^[A-Za-z_][A-Za-z0-9_]*$`).
fn validate_custom_var_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Ok(());
    }
    let mut chars = name.chars();
    let head = chars
        .next()
        .is_some_and(|value| value.is_ascii_alphabetic() || value == '_');
    ensure!(
        head && chars.all(|value| value.is_ascii_alphanumeric() || value == '_'),
        "invalid variable name"
    );
    Ok(())
}

/// Go's `validateCustomItemSpec`: a capture must accompany exactly one kind.
fn validate_custom_item_spec(
    capture: &str,
    packet: &Option<Value>,
    rand: i64,
    reuse: &str,
    transform: Option<&CustomTransform>,
) -> Result<()> {
    validate_custom_var_name(capture)?;
    validate_custom_var_name(reuse)?;
    let mut kinds = 0;
    if packet.is_some() {
        kinds += 1;
    }
    if rand > 0 {
        kinds += 1;
    }
    if !reuse.is_empty() {
        kinds += 1;
    }
    if transform.is_some() {
        kinds += 1;
    }
    ensure!(kinds <= 1, "exactly one item kind must be set");
    ensure!(
        kinds != 0 || capture.is_empty(),
        "exactly one item kind must be set"
    );
    Ok(())
}

fn build_custom_transform(transform: &CustomTransform) -> Result<custom::Expr> {
    ensure!(!transform.op.is_empty(), "transform op is required");
    ensure!(!transform.args.is_empty(), "transform args are required");
    let op = custom::Op::parse(&transform.op).map_err(anyhow::Error::from)?;
    let args = transform
        .args
        .iter()
        .map(build_custom_transform_arg)
        .collect::<Result<Vec<_>>>()?;
    Ok(custom::Expr::Call(op, args))
}

fn build_custom_transform_arg(arg: &CustomTransformArg) -> Result<custom::Expr> {
    let mut kinds = 0;
    if arg.bytes.is_some() {
        kinds += 1;
    }
    if arg.u64.is_some() {
        kinds += 1;
    }
    if !arg.reuse.is_empty() {
        kinds += 1;
    }
    if !arg.metadata.is_empty() {
        kinds += 1;
    }
    if arg.transform.is_some() {
        kinds += 1;
    }
    ensure!(kinds == 1, "transform arg must set exactly one value");
    if let Some(bytes) = &arg.bytes {
        return Ok(custom::Expr::Bytes(parse_byte_slice(bytes, &arg.r#type)?));
    }
    if let Some(value) = arg.u64 {
        return Ok(custom::Expr::U64(value));
    }
    if !arg.reuse.is_empty() {
        validate_custom_var_name(&arg.reuse)?;
        return Ok(custom::Expr::Variable(arg.reuse.clone()));
    }
    if !arg.metadata.is_empty() {
        return Ok(custom::Expr::Metadata(arg.metadata.clone()));
    }
    build_custom_transform(arg.transform.as_ref().expect("one kind is set"))
}

/// Go's `Rand int32`: a plain integer, not a range.
fn custom_rand(value: &Option<Value>) -> Result<i64> {
    match value {
        None | Some(Value::Null) => Ok(0),
        Some(Value::Number(number)) => number.as_i64().context("rand is not an integer"),
        Some(other) => bail!("invalid rand value: {other}"),
    }
}

struct CustomItemSpec<'a> {
    kind: &'a str,
    rand: &'a Option<Value>,
    rand_range: &'a Option<Value>,
    capture: &'a str,
    reuse: &'a str,
    packet: &'a Option<Value>,
    transform: Option<&'a CustomTransform>,
    /// TCP only; `None` for a UDP item.
    delay: Option<&'a Value>,
}

/// Go's `Build` item loop: exactly one source kind, an optional `capture` that
/// names the saved segment, and (TCP) an optional `delay` range.
fn build_custom_item(spec: CustomItemSpec<'_>) -> Result<custom::Item> {
    let rand = custom_rand(spec.rand)?;
    validate_custom_item_spec(spec.capture, spec.packet, rand, spec.reuse, spec.transform)?;
    // `randRange` defaults to 0-255 and must stay inside a byte (`Build`).
    let rand_range = Int32Range::parse_optional(spec.rand_range, Int32Range { from: 0, to: 255 })?;
    ensure!(
        rand_range.from >= 0 && rand_range.to <= 255,
        "invalid randRange"
    );
    let packet = parse_byte_slice(spec.packet.as_ref().unwrap_or(&Value::Null), spec.kind)?;
    let source = if rand > 0 {
        custom::Source::Random {
            length: usize::try_from(rand).context("rand length is too large")?,
            min: rand_range.from as u8,
            max: rand_range.to as u8,
        }
    } else if !packet.is_empty() {
        custom::Source::Packet(packet)
    } else if !spec.reuse.is_empty() {
        custom::Source::Variable(spec.reuse.to_owned())
    } else if let Some(transform) = spec.transform {
        custom::Source::Expression(build_custom_transform(transform)?)
    } else {
        custom::Source::Empty
    };
    let mut item = custom::Item::new(source);
    if !spec.capture.is_empty() {
        item.save = Some(spec.capture.to_owned());
    }
    if let Some(delay) = spec.delay {
        item.delay_ms = Int32Range::parse(delay)?.sample();
    }
    Ok(item)
}

impl HeaderCustomTcp {
    /// Go validates every item of `clients`, `servers` and `errors` before it
    /// parses any of them, so a bad spec wins over a bad `packet` spelling.
    fn validate_specs(&self) -> Result<()> {
        for sequence in self.clients.iter().chain(&self.servers).chain(&self.errors) {
            for item in sequence {
                validate_custom_item_spec(
                    &item.capture,
                    &item.packet,
                    custom_rand(&item.rand)?,
                    &item.reuse,
                    item.transform.as_ref(),
                )?;
            }
        }
        Ok(())
    }

    fn compile(&self) -> Result<custom::TcpConfig> {
        self.validate_specs()?;
        let compile = |sequence: &[HeaderCustomItem]| -> Result<Vec<custom::Item>> {
            sequence
                .iter()
                .map(|item| {
                    build_custom_item(CustomItemSpec {
                        kind: &item.r#type,
                        rand: &item.rand,
                        rand_range: &item.rand_range,
                        capture: &item.capture,
                        reuse: &item.reuse,
                        packet: &item.packet,
                        transform: item.transform.as_ref(),
                        delay: item.delay.as_ref(),
                    })
                })
                .collect()
        };
        Ok(custom::TcpConfig {
            clients: self
                .clients
                .iter()
                .map(|value| compile(value))
                .collect::<Result<_>>()?,
            servers: self
                .servers
                .iter()
                .map(|value| compile(value))
                .collect::<Result<_>>()?,
            errors: self
                .errors
                .iter()
                .map(|value| compile(value))
                .collect::<Result<_>>()?,
        })
    }
}

impl HeaderCustomUdp {
    fn compile(&self) -> Result<(Vec<custom::Item>, Vec<custom::Item>, bool)> {
        // Go's `HeaderCustomUDP.Build`: "", "prefix" and "standalone". The
        // standalone handshake/queue protocol is implemented by
        // `custom::UdpStandalone`; `true` selects it.
        let standalone = match self.mode.as_str() {
            "" | "prefix" => false,
            "standalone" => true,
            other => bail!("unknown udp mode {other:?}"),
        };
        let compile = |sequence: &[HeaderCustomUdpItem]| -> Result<Vec<custom::Item>> {
            sequence
                .iter()
                .map(|item| {
                    build_custom_item(CustomItemSpec {
                        kind: &item.r#type,
                        rand: &item.rand,
                        rand_range: &item.rand_range,
                        capture: &item.capture,
                        reuse: &item.reuse,
                        packet: &item.packet,
                        transform: item.transform.as_ref(),
                        delay: None,
                    })
                })
                .collect()
        };
        Ok((compile(&self.client)?, compile(&self.server)?, standalone))
    }
}

impl FinalMaskSettings {
    pub fn from_value(value: &Value) -> Result<Self> {
        serde_json::from_value(value.clone()).context("invalid finalmask")
    }

    /// Compile the TCP mask chain (declaration order: the first mask is the
    /// outermost transform, matching Go's `NewFinalMask` reversal + wrap).
    fn compile_tcp(&self) -> Result<Vec<chain::TcpMask>> {
        let mut masks = Vec::with_capacity(self.tcp.len());
        for entry in &self.tcp {
            let entry = MaskEntry::parse(entry)?;
            match entry.kind.as_str() {
                "fragment" => {
                    let raw: FragmentMask = serde_json::from_value(entry.settings.clone())
                        .context("fragment mask settings")?;
                    masks.push(chain::TcpMask::Fragment(raw.compile()?));
                }
                "header-custom" => {
                    let raw: HeaderCustomTcp = serde_json::from_value(entry.settings)
                        .context("header-custom mask settings")?;
                    // Direction-typed like Go's WrapConnClient/WrapConnServer:
                    // installed through FinalMaskChain::wrap_tcp_client /
                    // wrap_tcp_server, which the dial and accept paths use.
                    masks.push(chain::TcpMask::HeaderCustom(raw.compile()?));
                }
                other => bail!("finalmask tcp mask type {other:?} is not implemented natively"),
            }
        }
        Ok(masks)
    }

    /// Compile the UDP mask chain in declaration order.
    fn compile_udp(&self) -> Result<Vec<chain::UdpMask>> {
        let mut masks = Vec::with_capacity(self.udp.len());
        for entry in &self.udp {
            let entry = MaskEntry::parse(entry)?;
            match entry.kind.as_str() {
                "salamander" => {
                    let raw: SalamanderMask = serde_json::from_value(entry.settings.clone())
                        .context("salamander mask settings")?;
                    masks.push(chain::UdpMask::Salamander(raw.compile()?));
                }
                "noise" => {
                    let raw: NoiseMask = serde_json::from_value(entry.settings.clone())
                        .context("noise mask settings")?;
                    let (items, reset) = raw.compile()?;
                    masks.push(chain::UdpMask::Noise { items, reset });
                }
                "header-custom" => {
                    let raw: HeaderCustomUdp = serde_json::from_value(entry.settings)
                        .context("header-custom mask settings")?;
                    let (client, server, standalone) = raw.compile()?;
                    // Installed through MaskedUdpSocket::wrap_client /
                    // wrap_server, which the UDP dial and listener paths use.
                    masks.push(if standalone {
                        chain::UdpMask::HeaderCustomStandalone { client, server }
                    } else {
                        chain::UdpMask::HeaderCustom { client, server }
                    });
                }
                other => bail!("finalmask udp mask type {other:?} is not implemented natively"),
            }
        }
        Ok(masks)
    }

    pub fn validate(&self) -> Result<&Self> {
        self.compile_masks()?;
        if let Some(quic) = &self.quic_params {
            quic.validate().context("finalmask quicParams")?;
        }
        Ok(self)
    }

    fn compile_masks(&self) -> Result<chain::FinalMaskChain> {
        let tcp = self.compile_tcp()?;
        let udp = self.compile_udp()?;
        Ok(chain::FinalMaskChain { tcp, udp })
    }

    /// The compiled quicParams, or Go's nil-quicParams defaults.
    pub fn compile(&self) -> Result<QuicParams> {
        self.compile_masks()?;
        match &self.quic_params {
            Some(quic) => quic.compile(),
            None => Ok(QuicParams::default()),
        }
    }

    /// The compiled wire-mask chain; `None` when both lists are empty (Go's
    /// nil `FinalMask` fast paths stay unmasked).
    pub fn compile_chain(&self) -> Result<Option<chain::FinalMaskChain>> {
        self.validate()?;
        let chain = self.compile_masks()?;
        Ok((!chain.is_empty()).then_some(chain))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{SeedableRng, rngs::StdRng};

    #[test]
    fn integer_ranges_are_upper_exclusive_and_bytes_are_inclusive() {
        let mut rng = StdRng::seed_from_u64(42);
        assert_eq!(SampleRange { min: 1, max: 2 }.sample(&mut rng), 1);
        assert_eq!(SampleRange { min: 2, max: 1 }.sample(&mut rng), 1);
        for _ in 0..100 {
            assert!(SampleRange { min: 3, max: 7 }.sample(&mut rng) < 7);
        }
        let mut bytes = [0; 32];
        random_bytes(&mut bytes, 0x2a, 0x2a, &mut rng);
        assert_eq!(bytes, [0x2a; 32]);
    }

    #[test]
    fn bandwidth_parses_go_spellings() {
        assert_eq!(parse_bandwidth("").unwrap(), 0);
        assert_eq!(parse_bandwidth("100").unwrap(), 12); // 100/8, integer division
        assert_eq!(parse_bandwidth(" 1 MBPS ").unwrap(), 125_000);
        assert_eq!(parse_bandwidth("512kbps").unwrap(), 64_000);
        assert_eq!(parse_bandwidth("1.5mbps").unwrap(), 187_500);
        assert_eq!(parse_bandwidth("2gbps").unwrap(), 250_000_000);
        assert!(parse_bandwidth("1pbps").is_err());
        assert!(parse_bandwidth("fast").is_err());
    }

    #[test]
    fn quic_params_validate_go_rules() {
        // Every congestion spelling and the profile set survive compile.
        for congestion in ["", "brutal", "reno", "bbr"] {
            let compiled = QuicParamsSettings::from_value(&serde_json::json!({
                "congestion": congestion, "bbrProfile": "Aggressive"
            }))
            .unwrap()
            .compile()
            .unwrap();
            assert_eq!(compiled.bbr_profile, "aggressive");
            assert_eq!(compiled.congestion, congestion);
        }
        // force-brutal requires up; unknown spellings fail.
        assert!(
            QuicParamsSettings::from_value(&serde_json::json!({"congestion": "force-brutal"}))
                .unwrap()
                .compile()
                .is_err()
        );
        assert!(
            QuicParamsSettings::from_value(&serde_json::json!({
                "congestion": "force-brutal", "brutalUp": "1mbps"
            }))
            .unwrap()
            .compile()
            .is_ok()
        );
        for bad in [
            serde_json::json!({"congestion": "turbo"}),
            serde_json::json!({"bbrProfile": "turbo"}),
            serde_json::json!({"brutalUp": "8 kbps"}),
            serde_json::json!({"initStreamReceiveWindow": 8192}),
            serde_json::json!({"maxIdleTimeout": 2}),
            serde_json::json!({"keepAlivePeriod": 61}),
            serde_json::json!({"maxIncomingStreams": 4}),
            serde_json::json!({"debug": true}),
            serde_json::json!({"disableGSO": true}),
            serde_json::json!({"disableStatelessReset": true}),
        ] {
            assert!(
                QuicParamsSettings::from_value(&bad)
                    .unwrap()
                    .validate()
                    .is_err(),
                "{bad} must fail validation"
            );
        }
    }

    #[test]
    fn quic_params_windows_and_defaults() {
        // Matching init/max windows compile to the single quinn window.
        let compiled = QuicParamsSettings::from_value(&serde_json::json!({
            "initStreamReceiveWindow": 16384,
            "maxStreamReceiveWindow": 16384,
            "initConnectionReceiveWindow": 32768,
            "maxConnectionReceiveWindow": 32768,
            "maxIdleTimeout": 60,
            "keepAlivePeriod": 10,
            "maxIncomingStreams": 16,
            "disablePathMTUDiscovery": true,
            "disableChromeParrot": true
        }))
        .unwrap()
        .compile()
        .unwrap();
        assert_eq!(compiled.stream_receive_window, 16_384);
        assert_eq!(compiled.connection_receive_window, 32_768);
        assert_eq!(compiled.max_idle_timeout, Duration::from_secs(60));
        assert_eq!(compiled.keep_alive_period, Some(Duration::from_secs(10)));
        assert_eq!(compiled.max_incoming_streams, 16);
        assert!(compiled.disable_path_mtu_discovery);
        assert!(compiled.disable_chrome_parrot);
        // Divergent init/max fails by name; one-sided values carry over.
        assert!(
            QuicParamsSettings::from_value(&serde_json::json!({
                "initStreamReceiveWindow": 16384, "maxStreamReceiveWindow": 32768
            }))
            .unwrap()
            .compile()
            .is_err()
        );
        let one_sided = QuicParamsSettings::from_value(&serde_json::json!({
            "maxStreamReceiveWindow": 16384, "maxConnectionReceiveWindow": 65536
        }))
        .unwrap()
        .compile()
        .unwrap();
        assert_eq!(one_sided.stream_receive_window, 16_384);
        assert_eq!(one_sided.connection_receive_window, 65_536);
        // The nil-quicParams defaults Go applies.
        let defaults = QuicParams::default();
        assert_eq!(defaults.bbr_profile, "standard");
        assert_eq!(defaults.stream_receive_window, 8_388_608);
        assert_eq!(defaults.connection_receive_window, 8_388_608 * 5 / 2);
        assert_eq!(defaults.max_idle_timeout, Duration::from_secs(30));
        assert_eq!(defaults.max_incoming_streams, 1_024);
    }

    #[test]
    fn finalmask_compiles_go_mask_chains_and_rejects_unknown_types() {
        // A realistic pair: TLS-hello fragmentation on TCP, salamander + noise
        // on UDP, with Go's range spellings.
        let settings = FinalMaskSettings::from_value(&serde_json::json!({
            "tcp": [{"type": "fragment", "settings": {
                "packets": "tlshello", "length": "2-3", "delay": "1-2", "maxSplit": 8
            }}],
            "udp": [
                {"type": "salamander", "settings": {"password": "password"}},
                {"type": "noise", "settings": {
                    "reset": "5-10",
                    "noise": [{"rand": "1-4", "randRange": "42-42", "delay": 1}]
                }}
            ],
            "quicParams": {"congestion": "reno"}
        }))
        .unwrap();
        let compiled = settings.compile_chain().unwrap().unwrap();
        assert!(compiled.has_tcp());
        assert!(compiled.has_udp());
        assert_eq!(settings.compile().unwrap().congestion, "reno");
        // Empty lists keep Go's nil-FinalMask unmasked fast path.
        let empty = FinalMaskSettings::from_value(&serde_json::json!({
            "tcp": [], "udp": []
        }))
        .unwrap();
        assert!(empty.compile_chain().unwrap().is_none());

        // Go's failure texts and the named rejections for unwired types.
        for bad in [
            serde_json::json!({"tcp": [{"type": "sudoku", "settings": {}}]}),
            serde_json::json!({"udp": [{"type": "xdns", "settings": {}}]}),
            serde_json::json!({"tcp": [{"type": "fragment", "settings": {"packets": "0-3"}}]}),
            serde_json::json!({"tcp": [{"type": "fragment", "settings": {"length": 0}}]}),
            serde_json::json!({"tcp": [{"type": "fragment", "settings": {"lengths": [2, 0]}}]}),
            serde_json::json!({"udp": [{"type": "noise", "settings": {"noise": [{"packet": [1], "rand": 2}]}}]}),
            serde_json::json!({"udp": [{"type": "noise", "settings": {"noise": [{"randRange": "256-300"}]}}]}),
            serde_json::json!({"udp": [{"type": "salamander", "settings": {"password": "abc"}}]}),
            serde_json::json!({"udp": [{"type": "salamander", "settings": {"password": "password", "packetSize": "512-1200"}}]}),
        ] {
            assert!(
                FinalMaskSettings::from_value(&bad)
                    .unwrap()
                    .validate()
                    .is_err(),
                "{bad} must fail validation"
            );
        }

        // An empty `header-custom` spec is a no-op sequence, not a rejection:
        // Go's builder accepts empty `clients`/`servers`/`errors` lists, and the
        // mask is installed once the direction reaches the chain.
        for empty in [
            serde_json::json!({"tcp": [{"type": "header-custom", "settings": {}}]}),
            serde_json::json!({"udp": [{"type": "header-custom", "settings": {}}]}),
        ] {
            let chain = FinalMaskSettings::from_value(&empty)
                .unwrap()
                .validate()
                .unwrap()
                .compile_chain()
                .unwrap()
                .expect("an empty header-custom chain still installs");
            assert!(chain.has_tcp() || chain.has_udp());
        }
    }

    #[test]
    fn finalmask_range_spellings_match_go() {
        for (text, from, to) in [
            ("12", 12, 12),
            ("1-2", 1, 2),
            ("5-1", 1, 5),
            ("-114-514", -114, 514),
            ("-1919--810", -1919, -810),
        ] {
            let range = Int32Range::parse(&serde_json::json!(text)).unwrap();
            assert_eq!((range.from, range.to), (from, to), "{text}");
        }
        assert_eq!(
            Int32Range::parse(&serde_json::json!(7)).unwrap(),
            Int32Range::fixed(7)
        );
        assert!(Int32Range::parse(&serde_json::json!("1-")).is_err());
        assert!(Int32Range::parse(&serde_json::json!(true)).is_err());
    }

    #[test]
    fn finalmask_quic_params_survive_alongside_chains() {
        let plain = FinalMaskSettings::from_value(&serde_json::json!({
            "quicParams": {"congestion": "reno"}
        }))
        .unwrap();
        assert_eq!(plain.compile().unwrap().congestion, "reno");
        assert!(plain.compile_chain().unwrap().is_none());
        let empty = FinalMaskSettings::from_value(&serde_json::json!({})).unwrap();
        assert_eq!(
            empty.compile().unwrap().bbr_profile,
            QuicParams::default().bbr_profile
        );
        assert!(FinalMaskSettings::from_value(&serde_json::json!({"unknown": 1})).is_err());
    }

    #[test]
    fn header_custom_parses_go_item_kinds_defaults_and_transforms() {
        let raw: HeaderCustomTcp = serde_json::from_value(serde_json::json!({
            "clients": [[
                {"packet": "X-", "type": "str", "capture": "greet", "delay": "1-2"},
                {"reuse": "greet"},
                {"rand": 4, "randRange": "1-3"},
                {"packet": "4142", "type": "hex"},
                {"packet": "QUI=", "type": "base64"},
                {"transform": {"op": "concat", "args": [
                    {"bytes": [65], "type": "array"},
                    {"u64": 66, "type": "be16"}
                ]}, "capture": "expr"}
            ]],
            "servers": [[{"transform": {"op": "concat", "args": [
                {"bytes": "ACK:", "type": "str"}, {"reuse": "greet"}
            ]}}]],
            "errors": [[{"packet": [69]}]]
        }))
        .unwrap();
        let config = raw.compile().unwrap();
        let items = &config.clients[0];
        assert_eq!(items.len(), 6);
        assert!(matches!(&items[0].source, custom::Source::Packet(bytes) if bytes == b"X-"));
        assert_eq!(items[0].save.as_deref(), Some("greet"));
        assert_eq!(items[0].delay_ms, SampleRange { min: 1, max: 2 });
        assert!(matches!(&items[1].source, custom::Source::Variable(name) if name == "greet"));
        assert_eq!(items[1].delay_ms, SampleRange::fixed(0));
        assert!(matches!(
            &items[2].source,
            custom::Source::Random {
                length: 4,
                min: 1,
                max: 3
            }
        ));
        assert!(
            matches!(&items[3].source, custom::Source::Packet(bytes) if bytes == &[0x41, 0x42])
        );
        assert!(matches!(&items[4].source, custom::Source::Packet(bytes) if bytes == b"AB"));
        assert!(matches!(&items[5].source, custom::Source::Expression(_)));
        assert_eq!(items[5].save.as_deref(), Some("expr"));
        assert!(matches!(
            &config.servers[0][0].source,
            custom::Source::Expression(_)
        ));
        assert!(
            matches!(&config.errors[0][0].source, custom::Source::Packet(bytes) if bytes == b"E")
        );
    }

    #[test]
    fn header_custom_rejections_use_go_error_texts() {
        let error = |value: serde_json::Value| -> String {
            match serde_json::from_value::<HeaderCustomTcp>(value) {
                Ok(raw) => format!("{:#}", raw.compile().unwrap_err()),
                Err(error) => error.to_string(),
            }
        };
        for (value, expected) in [
            (
                serde_json::json!({"clients": [[{"packet": "A", "rand": 2}]]}),
                "exactly one item kind must be set",
            ),
            (
                serde_json::json!({"clients": [[{"capture": "only"}]]}),
                "exactly one item kind must be set",
            ),
            (
                serde_json::json!({"clients": [[{"packet": "A", "capture": "1bad"}]]}),
                "invalid variable name",
            ),
            (
                serde_json::json!({"clients": [[{"rand": 2, "randRange": "0-300"}]]}),
                "invalid randRange",
            ),
            (
                serde_json::json!({"clients": [[{"transform": {"args": [{"u64": 1}]}}]]}),
                "transform op is required",
            ),
            (
                serde_json::json!({"clients": [[{"transform": {"op": "concat", "args": []}}]]}),
                "transform args are required",
            ),
            (
                serde_json::json!({"clients": [[{"transform": {"op": "concat", "args": [
                    {"u64": 1, "metadata": "src_port_u16"}
                ]}}]]}),
                "transform arg must set exactly one value",
            ),
            (
                serde_json::json!({"clients": [[{"transform": {"op": "nope", "args": [{"u64": 1}]}}]]}),
                "unsupported custom-header expression",
            ),
            (
                serde_json::json!({"clients": [[{"packet": "A", "type": "weird"}]]}),
                "unknown packet type",
            ),
        ] {
            let message = error(value);
            assert!(message.contains(expected), "{expected:?} in {message:?}");
        }
    }

    #[test]
    fn header_custom_udp_modes_and_delay_rejection() {
        for mode in ["", "prefix"] {
            let raw: HeaderCustomUdp = serde_json::from_value(serde_json::json!({
                "mode": mode,
                "client": [{"packet": [81]}],
                "server": [{"reuse": "saved"}]
            }))
            .unwrap();
            let (client, server, standalone) = raw.compile().unwrap();
            assert_eq!(client.len(), 1);
            assert_eq!(server.len(), 1);
            assert!(!standalone, "{mode:?} is the prefix mode");
        }
        // Go's `UDPStandaloneConfig`: the same two sequences, selected by mode.
        let standalone: HeaderCustomUdp = serde_json::from_value(serde_json::json!({
            "mode": "standalone",
            "client": [{"packet": [81]}],
            "server": [{"reuse": "saved"}]
        }))
        .unwrap();
        let (client, server, is_standalone) = standalone.compile().unwrap();
        assert_eq!(client.len(), 1);
        assert_eq!(server.len(), 1);
        assert!(
            is_standalone,
            "mode \"standalone\" selects the handshake protocol"
        );
        let unknown: HeaderCustomUdp =
            serde_json::from_value(serde_json::json!({"mode": "nope"})).unwrap();
        assert!(
            unknown
                .compile()
                .unwrap_err()
                .to_string()
                .contains("unknown udp mode")
        );
        // A UDP item has no `delay` in Go's schema: refused by name, not ignored.
        let error = serde_json::from_value::<HeaderCustomUdp>(
            serde_json::json!({"client": [{"packet": "Q", "delay": 5}]}),
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("delay"), "{error}");
    }

    #[test]
    fn header_custom_compiles_into_a_direction_typed_mask() {
        // Both loaders now accept the mask; the direction is supplied by the
        // install point (`wrap_tcp_client`/`wrap_tcp_server`,
        // `MaskedUdpSocket::wrap_client`/`wrap_server`), exactly like Go's
        // WrapConnClient/WrapConnServer split.
        let chain = FinalMaskSettings::from_value(&serde_json::json!({
            "tcp": [{"type": "header-custom", "settings": {"clients": [[{"packet": [65]}]]}}]
        }))
        .unwrap()
        .validate()
        .unwrap()
        .compile_chain()
        .unwrap()
        .expect("the tcp chain compiles");
        assert!(chain.has_tcp());
        let udp = FinalMaskSettings::from_value(&serde_json::json!({
            "udp": [{"type": "header-custom", "settings": {"client": [{"packet": [65]}]}}]
        }))
        .unwrap()
        .validate()
        .unwrap()
        .compile_chain()
        .unwrap()
        .expect("the udp chain compiles");
        assert!(udp.has_udp());
        // A malformed shape still fails with the source parser error.
        let error = format!(
            "{:#}",
            FinalMaskSettings::from_value(&serde_json::json!({"tcp": [{"type": "header-custom",
                "settings": {"clients": [[{"packet": [65], "rand": 1}]]}}]}))
            .unwrap()
            .validate()
            .unwrap_err()
        );
        assert!(
            error.contains("exactly one item kind must be set"),
            "{error}"
        );
    }
}
