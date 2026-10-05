// Native port of Xray-core revision b032f4c645a97f3b0fd02d5946cddbe99e65cab3.
// SPDX-License-Identifier: MPL-2.0
// Original source paths and hashes are recorded in SOURCE-PROVENANCE.json.
//! Source BBR state engine, including the three pinned profile configurations.
//! An event receives the unbiased source Int31n(10000) draw only when probing;
//! the transport supplies entropy, while differential traces inject Go's draw.
use super::{
    pacer::{Pacer, PacingFault},
    sampler::{INF_BW, Packet, Sampler, SendState, bandwidth},
    window_filter::WindowFilter,
};
const GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Profile {
    Conservative,
    Standard,
    Aggressive,
}
impl Profile {
    pub fn parse(value: &str) -> Result<Self, &'static str> {
        match value.to_ascii_lowercase().as_str() {
            "" | "standard" => Ok(Self::Standard),
            "conservative" => Ok(Self::Conservative),
            "aggressive" => Ok(Self::Aggressive),
            _ => Err("unknown BBR profile"),
        }
    }
}
#[derive(Clone, Debug)]
pub struct Bbr {
    pub mode: u8,
    pacer: Pacer,
    sampler: Sampler,
    round: u64,
    last_sent: i64,
    round_end: i64,
    loss_events: u64,
    lost_in_round: i64,
    max_bandwidth: WindowFilter<u64>,
    min_rtt: i64,
    min_rtt_timestamp: i64,
    provider_min_rtt: i64,
    cwnd: i64,
    initial_cwnd: i64,
    max_cwnd: i64,
    min_cwnd: i64,
    high_gain: f64,
    high_cwnd_gain: f64,
    drain_gain: f64,
    pacing_rate: u64,
    pacing_gain: f64,
    cwnd_gain: f64,
    cwnd_gain_constant: f64,
    startup_rtts: i64,
    pub cycle_offset: usize,
    last_cycle_start: i64,
    full_bw: bool,
    rounds_without_gain: i64,
    bw_at_last_round: u64,
    exiting_quiescence: bool,
    exit_probe_rtt: i64,
    probe_round_passed: bool,
    last_sample_app_limited: bool,
    has_non_app_sample: bool,
    recovery: u8,
    end_recovery: i64,
    recovery_window: i64,
    ack_aggregation_startup: bool,
    expire_aggregation_startup: bool,
    drain_to_target: bool,
    detect_overshooting: bool,
    lost_overshooting: i64,
    loss_multiplier: u8,
    cwnd_min_pacing: i64,
    max_mtu: i64,
    inflight: i64,
}
impl Bbr {
    pub fn new(profile: Profile, mtu: i64, _now: i64) -> Self {
        let (high_gain, high_cwnd_gain, target, startup_rtts) = match profile {
            Profile::Conservative => (2.25, 1.75, 1.75, 2),
            Profile::Standard => (2.885, 2.0, 2.0, 3),
            Profile::Aggressive => (3.0, 2.25, 2.5, 4),
        };
        let mut sampler = Sampler::new(10);
        if profile == Profile::Conservative {
            sampler.enable_overestimate_avoidance();
            sampler.reduce_extra_acked_on_bw_increase(true);
        }
        Self {
            mode: 0,
            pacer: Pacer::new(),
            sampler,
            round: 0,
            last_sent: -1,
            round_end: -1,
            loss_events: 0,
            lost_in_round: 0,
            max_bandwidth: WindowFilter::new(10, |a, b| a.cmp(&b)),
            min_rtt: 0,
            min_rtt_timestamp: 0,
            provider_min_rtt: 0,
            cwnd: 32 * mtu,
            initial_cwnd: 32 * mtu,
            max_cwnd: 20000 * mtu,
            min_cwnd: 4 * mtu,
            high_gain,
            high_cwnd_gain,
            drain_gain: 1.0 / high_gain,
            pacing_rate: 0,
            pacing_gain: high_gain,
            cwnd_gain: high_cwnd_gain,
            cwnd_gain_constant: target,
            startup_rtts,
            cycle_offset: 0,
            last_cycle_start: 0,
            full_bw: false,
            rounds_without_gain: 0,
            bw_at_last_round: 0,
            exiting_quiescence: false,
            exit_probe_rtt: 0,
            probe_round_passed: false,
            last_sample_app_limited: false,
            has_non_app_sample: false,
            recovery: 0,
            end_recovery: -1,
            recovery_window: 20000 * mtu,
            ack_aggregation_startup: profile == Profile::Aggressive,
            expire_aggregation_startup: profile == Profile::Aggressive,
            drain_to_target: profile == Profile::Conservative,
            detect_overshooting: profile == Profile::Conservative,
            lost_overshooting: 0,
            loss_multiplier: if profile == Profile::Conservative {
                1
            } else {
                2
            },
            cwnd_min_pacing: 32 * mtu,
            max_mtu: mtu,
            inflight: 0,
        }
    }
    pub fn set_min_rtt_provider(&mut self, rtt: i64) {
        self.provider_min_rtt = rtt;
    }
    fn min_rtt(&self) -> i64 {
        if self.min_rtt != 0 {
            self.min_rtt
        } else if self.provider_min_rtt != 0 {
            self.provider_min_rtt
        } else {
            100_000_000
        }
    }
    pub fn pacing_rate(&self) -> u64 {
        if self.pacing_rate == 0 {
            (self.high_gain * bandwidth(self.initial_cwnd, self.min_rtt()) as f64) as u64
        } else {
            self.pacing_rate
        }
    }
    fn rate_bytes(&self) -> i64 {
        ((self.pacing_rate() as f64 / 8.0) as i64).max(65536)
    }
    pub fn budget(&self, now: i64) -> i64 {
        self.pacer.budget(now, self.rate_bytes())
    }
    pub fn has_budget(&self, now: i64) -> bool {
        self.budget(now) >= self.max_mtu
    }
    pub fn deadline(&self) -> Result<Option<i64>, PacingFault> {
        self.pacer.deadline(self.rate_bytes())
    }
    pub fn window(&self) -> i64 {
        if self.mode == 3 {
            self.min_cwnd
        } else if self.recovery != 0 {
            self.cwnd.min(self.recovery_window)
        } else {
            self.cwnd
        }
    }
    pub fn can_send(&self, inflight: i64) -> bool {
        inflight < self.window()
    }
    pub fn bandwidth_estimate(&self) -> u64 {
        self.max_bandwidth.best()
    }
    pub fn maximum_datagram_size(&self) -> i64 {
        self.max_mtu
    }
    pub fn trace_state(&self) -> serde_json::Value {
        serde_json::json!({"round":self.round,"recovery":self.recovery,"min_rtt":self.min_rtt,"full_bw":self.full_bw,"cwnd":self.cwnd,"recovery_window":self.recovery_window,"app_limited":self.last_sample_app_limited,"acked":self.sampler.acked,"lost":self.sampler.lost,"max_ack_height":self.sampler.max_ack_height()})
    }
    pub fn set_mtu(&mut self, mtu: i64) -> Result<(), &'static str> {
        if mtu < self.max_mtu {
            return Err("source BBR rejects decreased maximum datagram size");
        }
        let old_min = self.min_cwnd;
        let old_initial = self.initial_cwnd;
        let old_mtu = self.max_mtu;
        let scale =
            |window: i64| ((window as u64).wrapping_mul(mtu as u64) / (old_mtu as u64)) as i64;
        self.initial_cwnd = scale(self.initial_cwnd);
        self.max_cwnd = scale(self.max_cwnd);
        self.min_cwnd = 4 * mtu;
        self.cwnd_min_pacing = scale(self.cwnd_min_pacing);
        self.max_mtu = mtu;
        self.cwnd = if self.cwnd == old_min {
            self.min_cwnd
        } else if self.cwnd == old_initial {
            self.initial_cwnd
        } else {
            self.cwnd.max(self.min_cwnd).min(self.max_cwnd)
        };
        self.recovery_window = self.recovery_window.max(self.min_cwnd).min(self.max_cwnd);
        self.pacer.set_max_datagram(mtu);
        Ok(())
    }
    pub fn sent(
        &mut self,
        time: i64,
        inflight: i64,
        number: i64,
        bytes: i64,
        retransmittable: bool,
    ) {
        self.pacer.sent(time, bytes, self.rate_bytes());
        self.last_sent = number;
        self.inflight = inflight;
        if inflight == 0 {
            self.exiting_quiescence = true;
        }
        self.sampler
            .on_sent(time, number, bytes, inflight, retransmittable);
    }
    fn target_window(&self, gain: f64) -> i64 {
        let bdp = self
            .min_rtt()
            .wrapping_mul(self.bandwidth_estimate() as i64)
            / 8
            / 1_000_000_000;
        let mut window = (gain * bdp as f64) as i64;
        if window == 0 {
            window = (gain * self.initial_cwnd as f64) as i64;
        }
        window.max(self.min_cwnd)
    }
    fn round_start(&mut self, last_acked: i64) -> bool {
        if self.round_end == -1 || last_acked > self.round_end {
            self.round = self.round.wrapping_add(1);
            self.round_end = self.last_sent;
            true
        } else {
            false
        }
    }
    fn recovery_state(&mut self, last_acked: i64, loss: bool, round_start: bool) {
        if !self.full_bw {
            return;
        }
        if loss {
            self.end_recovery = self.last_sent;
        }
        match self.recovery {
            0 => {
                if loss {
                    self.recovery = 1;
                    self.recovery_window = 0;
                    self.round_end = self.last_sent;
                }
            }
            1 | 2 => {
                if self.recovery == 1 && round_start {
                    self.recovery = 2;
                }
                if !loss && last_acked > self.end_recovery {
                    self.recovery = 0;
                }
            }
            _ => unreachable!(),
        }
    }
    fn enter_probe_bw(&mut self, now: i64, draw: u32) {
        self.mode = 2;
        self.cwnd_gain = self.cwnd_gain_constant;
        self.cycle_offset = draw as usize % 7;
        if self.cycle_offset >= 1 {
            self.cycle_offset += 1;
        }
        self.last_cycle_start = now;
        self.pacing_gain = GAINS[self.cycle_offset];
    }
    fn update_gain_cycle(&mut self, now: i64, prior: i64, loss: bool) {
        let mut advance = now > self.last_cycle_start + self.min_rtt();
        if self.pacing_gain > 1.0 && !loss && prior < self.target_window(self.pacing_gain) {
            advance = false;
        }
        if self.pacing_gain < 1.0 && self.inflight <= self.target_window(1.0) {
            advance = true;
        }
        if advance {
            self.cycle_offset = (self.cycle_offset + 1) % 8;
            self.last_cycle_start = now;
            if self.drain_to_target
                && self.pacing_gain < 1.0
                && GAINS[self.cycle_offset] == 1.0
                && self.inflight > self.target_window(1.0)
            {
                return;
            }
            self.pacing_gain = GAINS[self.cycle_offset];
        }
    }
    fn startup_loss(&self, last: &SendState) -> bool {
        self.loss_events >= 8
            && last.valid
            && last.inflight > 0
            && self.lost_in_round > 0
            && self.lost_in_round > (last.inflight as f64 * 0.02) as i64
    }
    fn check_full_bw(&mut self, last: &SendState) {
        if self.last_sample_app_limited {
            return;
        }
        let target = (self.bw_at_last_round as f64 * 1.25) as u64;
        if self.bandwidth_estimate() >= target {
            self.bw_at_last_round = self.bandwidth_estimate();
            self.rounds_without_gain = 0;
            if self.expire_aggregation_startup {
                self.sampler.reset_max_ack_height(0, self.round);
            }
            return;
        }
        self.rounds_without_gain += 1;
        if self.rounds_without_gain >= self.startup_rtts || self.startup_loss(last) {
            self.full_bw = true;
        }
    }
    fn maybe_startup_drain(&mut self, now: i64, draw: u32) {
        if self.mode == 0 && self.full_bw {
            self.mode = 1;
            self.pacing_gain = self.drain_gain;
            self.cwnd_gain = self.high_cwnd_gain;
        }
        if self.mode == 1 && self.inflight <= self.target_window(1.0) {
            self.enter_probe_bw(now, draw);
        }
    }
    fn maybe_probe_rtt(&mut self, now: i64, round_start: bool, expired: bool, draw: u32) {
        if expired && !self.exiting_quiescence && self.mode != 3 {
            self.mode = 3;
            self.pacing_gain = 1.0;
            self.exit_probe_rtt = 0;
        }
        if self.mode == 3 {
            self.sampler.on_app_limited();
            if self.exit_probe_rtt == 0 {
                if self.inflight < self.min_cwnd + 1452 {
                    self.exit_probe_rtt = now + 200_000_000;
                    self.probe_round_passed = false;
                }
            } else {
                if round_start {
                    self.probe_round_passed = true;
                }
                if now >= self.exit_probe_rtt && self.probe_round_passed {
                    self.min_rtt_timestamp = now;
                    if !self.full_bw {
                        self.mode = 0;
                        self.pacing_gain = self.high_gain;
                        self.cwnd_gain = self.high_cwnd_gain;
                    } else {
                        self.enter_probe_bw(now, draw);
                    }
                }
            }
        }
        self.exiting_quiescence = false;
    }
    fn calculate_rate(&mut self, lost: i64) {
        if self.bandwidth_estimate() == 0 {
            return;
        }
        let target = (self.pacing_gain * self.bandwidth_estimate() as f64) as u64;
        if self.full_bw {
            self.pacing_rate = target;
            return;
        }
        if self.pacing_rate == 0 && self.provider_min_rtt != 0 {
            self.pacing_rate = bandwidth(self.initial_cwnd, self.provider_min_rtt);
            return;
        }
        if self.detect_overshooting {
            self.lost_overshooting = self.lost_overshooting.wrapping_add(lost);
            if self.pacing_rate > target
                && self.lost_overshooting > 0
                && (self.has_non_app_sample
                    || self
                        .lost_overshooting
                        .wrapping_mul(self.loss_multiplier as i64)
                        > self.initial_cwnd)
            {
                self.pacing_rate =
                    target.max(bandwidth(self.cwnd_min_pacing, self.provider_min_rtt));
                self.lost_overshooting = 0;
                self.detect_overshooting = false;
            }
        }
        self.pacing_rate = self.pacing_rate.max(target);
    }
    fn calculate_window(&mut self, acked: i64, excess: i64) {
        if self.mode == 3 {
            return;
        }
        let mut target = self.target_window(self.cwnd_gain);
        if self.full_bw {
            target = target.wrapping_add(self.sampler.max_ack_height());
        } else if self.ack_aggregation_startup {
            target = target.wrapping_add(excess);
        }
        if self.full_bw {
            self.cwnd = target.min(self.cwnd.wrapping_add(acked));
        } else if self.cwnd < target || self.sampler.acked < self.initial_cwnd {
            self.cwnd = self.cwnd.wrapping_add(acked);
        }
        self.cwnd = self.cwnd.max(self.min_cwnd).min(self.max_cwnd);
    }
    fn calculate_recovery(&mut self, acked: i64, lost: i64) {
        if self.recovery == 0 {
            return;
        }
        if self.recovery_window == 0 {
            self.recovery_window = self.inflight.wrapping_add(acked).max(self.min_cwnd);
            return;
        }
        self.recovery_window = if self.recovery_window >= lost {
            self.recovery_window.wrapping_sub(lost)
        } else {
            self.max_mtu
        };
        if self.recovery == 2 {
            self.recovery_window = self.recovery_window.wrapping_add(acked);
        }
        self.recovery_window = self
            .recovery_window
            .max(self.inflight.wrapping_add(acked))
            .max(self.min_cwnd);
    }
    pub fn event(
        &mut self,
        now: i64,
        prior: i64,
        acked: &[Packet],
        lost: &[Packet],
        random_draw: u32,
    ) {
        assert!(
            !acked.is_empty() || !lost.is_empty(),
            "source event requires acknowledged or lost packets"
        );
        let before_acked = self.sampler.acked;
        let before_lost = self.sampler.lost;
        if prior < self.target_window(1.0) {
            self.sampler.on_app_limited();
        }
        self.inflight = prior;
        for packet in acked {
            self.inflight = self.inflight.wrapping_sub(packet.bytes);
        }
        for packet in lost {
            self.inflight = self.inflight.wrapping_sub(packet.bytes);
        }
        let mut round_start = false;
        if let Some(last) = acked.last() {
            round_start = self.round_start(last.number);
            self.recovery_state(last.number, !lost.is_empty(), round_start);
        }
        let sample = self.sampler.on_event(
            now,
            acked,
            lost,
            self.bandwidth_estimate(),
            INF_BW,
            self.round,
        );
        if sample.last.valid {
            self.last_sample_app_limited = sample.last.app_limited;
            self.has_non_app_sample |= !self.last_sample_app_limited;
        }
        if before_acked != self.sampler.acked
            && (!sample.app_limited || sample.bandwidth > self.bandwidth_estimate())
        {
            self.max_bandwidth.update(sample.bandwidth, self.round);
        }
        let mut expired = false;
        if sample.rtt != i64::MAX {
            expired = self.min_rtt != 0 && now > self.min_rtt_timestamp + 10_000_000_000;
            if expired || sample.rtt < self.min_rtt || self.min_rtt == 0 {
                self.min_rtt = sample.rtt;
                self.min_rtt_timestamp = now;
            }
        }
        let bytes_lost = self.sampler.lost.wrapping_sub(before_lost);
        if !lost.is_empty() {
            self.loss_events = self.loss_events.wrapping_add(1);
            self.lost_in_round = self.lost_in_round.wrapping_add(bytes_lost);
        }
        if self.mode == 2 {
            self.update_gain_cycle(now, prior, !lost.is_empty());
        }
        if round_start && !self.full_bw {
            self.check_full_bw(&sample.last);
        }
        self.maybe_startup_drain(now, random_draw);
        self.maybe_probe_rtt(now, round_start, expired, random_draw);
        let bytes_acked = self.sampler.acked.wrapping_sub(before_acked);
        self.calculate_rate(bytes_lost);
        self.calculate_window(bytes_acked, sample.extra_acked);
        self.calculate_recovery(bytes_acked, bytes_lost);
        let least = if let Some(last) = acked.last() {
            last.number - 2
        } else {
            lost.last().unwrap().number + 1
        };
        self.sampler.remove_obsolete(least);
        if round_start {
            self.loss_events = 0;
            self.lost_in_round = 0;
        }
    }
}
