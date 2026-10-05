// Source-derived Reno/hybrid slow start/pacer from apernet/quic-go pinned
// v0.61.1-0.20260806010916-184d081eef3e. Original MIT license and source
// hashes are retained alongside this separate staging package.
use serde::Serialize;

const MAX_BYTES: i64 = (1i64 << 62) - 1;

#[derive(Clone, Debug)]
pub struct SourceRtt {
    measured: bool,
    pub min: i64,
    pub latest: i64,
    pub smoothed: i64,
    pub deviation: i64,
}
impl Default for SourceRtt {
    fn default() -> Self {
        Self {
            measured: false,
            min: 100_000_000,
            latest: 100_000_000,
            smoothed: 100_000_000,
            deviation: 0,
        }
    }
}
impl SourceRtt {
    pub fn update(&mut self, delta: i64, delay: i64) {
        if delta <= 0 {
            return;
        }
        if !self.measured || self.min > delta {
            self.min = delta;
        }
        let sample = if delta - self.min >= delay {
            delta - delay
        } else {
            delta
        };
        self.latest = sample;
        if !self.measured {
            self.measured = true;
            self.smoothed = sample;
            self.deviation = sample / 2;
        } else {
            self.deviation = ((self.deviation / 1000) as f32 * 0.75
                + ((self.smoothed - sample).abs() / 1000) as f32 * 0.25)
                as i64
                * 1000;
            self.smoothed = ((self.smoothed / 1000) as f32 * 0.875 + (sample / 1000) as f32 * 0.125)
                as i64
                * 1000;
        }
    }
    pub fn set_initial(&mut self, rtt: i64) {
        if !self.measured {
            self.smoothed = rtt;
            self.latest = rtt;
        }
    }
}

#[derive(Clone, Debug, Default)]
struct Hybrid {
    end: i64,
    last_sent: i64,
    started: bool,
    min: i64,
    samples: u32,
    found: bool,
}
impl Hybrid {
    fn should_exit(&mut self, latest: i64, minimum: i64, window_packets: i64) -> bool {
        if !self.started {
            self.end = self.last_sent;
            self.min = 0;
            self.samples = 0;
            self.started = true;
        }
        if self.found {
            return true;
        }
        self.samples = self.samples.wrapping_add(1);
        if self.samples <= 8 && (self.min == 0 || self.min > latest) {
            self.min = latest;
        }
        if self.samples == 8 {
            let threshold = ((minimum / 1000) >> 3).clamp(4000, 16000) * 1000;
            if self.min > minimum + threshold {
                self.found = true;
            }
        }
        window_packets >= 16 && self.found
    }
    fn acked(&mut self, packet: i64) {
        if self.end < packet {
            self.started = false;
        }
    }
    fn restart(&mut self) {
        self.started = false;
        self.found = false;
    }
}

#[derive(Clone, Debug)]
struct Pacer {
    budget: i64,
    mtu: i64,
    last: i64,
}
impl Pacer {
    fn scaled(&self, ns: u64, bandwidth: u64) -> i64 {
        if bandwidth == 0 {
            return 0;
        }
        if ns > u64::MAX / bandwidth {
            10 * self.mtu
        } else {
            (bandwidth * ns / 1_000_000_000) as i64
        }
    }
    fn burst(&self, rate: u64) -> i64 {
        self.scaled(2_000_000, rate).max(10 * self.mtu)
    }
    fn available(&self, now: i64, rate: u64) -> i64 {
        if self.last == 0 {
            return self.burst(rate);
        }
        let delta = now.wrapping_sub(self.last);
        let added = if delta > 0 {
            self.scaled(delta as u64, rate)
        } else {
            0
        };
        let mut budget = self.budget.wrapping_add(added);
        if added > 0 && budget < self.budget {
            budget = MAX_BYTES;
        }
        self.burst(rate).min(budget)
    }
    fn sent(&mut self, now: i64, bytes: i64, rate: u64) {
        let budget = self.available(now, rate);
        self.budget = if bytes >= budget { 0 } else { budget - bytes };
        self.last = now;
    }
    fn deadline(&self, rate: u64) -> i64 {
        if self.budget >= self.mtu {
            return 0;
        }
        let diff = 1_000_000_000u64.wrapping_mul((self.mtu - self.budget) as u64);
        assert!(rate != 0, "source pacing bandwidth is zero");
        let delay = diff / rate + u64::from(!diff.is_multiple_of(rate));
        self.last.wrapping_add((delay as i64).max(1_000_000))
    }
}

#[derive(Clone, Debug)]
pub struct Reno {
    hybrid: Hybrid,
    pub rtt: SourceRtt,
    pacer: Pacer,
    largest_sent: i64,
    largest_acked: i64,
    cutback: i64,
    window: i64,
    ssthresh: i64,
    acked_count: u64,
    initial_window: i64,
    initial_maximum: i64,
    mtu: i64,
    lost_packets: u64,
    lost_bytes: u64,
}
impl Reno {
    pub fn new(mtu: i64) -> Self {
        let mut engine = Self {
            hybrid: Hybrid::default(),
            rtt: SourceRtt::default(),
            pacer: Pacer {
                budget: 0,
                mtu: 1280,
                last: 0,
            },
            largest_sent: -1,
            largest_acked: -1,
            cutback: -1,
            window: 32 * mtu,
            ssthresh: MAX_BYTES,
            acked_count: 0,
            initial_window: 32 * mtu,
            initial_maximum: 20_000 * mtu,
            mtu,
            lost_packets: 0,
            lost_bytes: 0,
        };
        engine.pacer.budget = engine.pacer.burst(engine.pacing_rate());
        engine
    }
    pub fn window(&self) -> i64 {
        self.window
    }
    pub fn slow_start(&self) -> bool {
        self.window < self.ssthresh
    }
    pub fn recovery(&self) -> bool {
        self.largest_acked != -1 && self.largest_acked <= self.cutback
    }
    pub fn can_send(&self, in_flight: i64) -> bool {
        in_flight < self.window
    }
    pub fn bandwidth(&self) -> u64 {
        let rtt = if self.rtt.smoothed == 0 {
            1_000_000
        } else {
            self.rtt.smoothed
        };
        (self.window as u64)
            .wrapping_mul(1_000_000_000)
            .wrapping_div(rtt as u64)
            .wrapping_mul(8)
    }
    pub fn pacing_rate(&self) -> u64 {
        (self.bandwidth() / 8).wrapping_mul(5) / 4
    }
    pub fn has_budget(&self, now: i64) -> bool {
        self.pacer.available(now, self.pacing_rate()) >= self.mtu
    }
    pub fn deadline(&self) -> i64 {
        self.pacer.deadline(self.pacing_rate())
    }
    pub fn sent(&mut self, now: i64, number: i64, bytes: i64, retransmittable: bool) {
        self.pacer.sent(now, bytes, self.pacing_rate());
        if retransmittable {
            self.largest_sent = number;
            self.hybrid.last_sent = number;
        }
    }
    pub fn maybe_exit_slow_start(&mut self) {
        if self.slow_start()
            && self
                .hybrid
                .should_exit(self.rtt.latest, self.rtt.min, self.window / self.mtu)
        {
            self.ssthresh = self.window;
        }
    }
    pub fn lost(&mut self, number: i64, bytes: i64) {
        self.lost_packets = self.lost_packets.wrapping_add(1);
        self.lost_bytes = self.lost_bytes.wrapping_add(bytes as u64);
        if number <= self.cutback {
            return;
        }
        self.window = ((self.window as f64 * 0.7) as i64).max(2 * self.mtu);
        self.ssthresh = self.window;
        self.cutback = self.largest_sent;
        self.acked_count = 0;
    }
    pub fn acked(&mut self, number: i64, in_flight: i64) {
        self.largest_acked = self.largest_acked.max(number);
        if self.recovery() {
            return;
        }
        let limited = in_flight >= self.window
            || (self.slow_start() && in_flight > self.window / 2)
            || self.window - in_flight <= 3 * self.mtu;
        if limited && self.window < 20_000 * self.mtu {
            if self.slow_start() {
                self.window += self.mtu;
            } else {
                self.acked_count = self.acked_count.wrapping_add(1);
                if self.acked_count >= (self.window / self.mtu) as u64 {
                    self.window += self.mtu;
                    self.acked_count = 0;
                }
            }
        }
        if self.slow_start() {
            self.hybrid.acked(number);
        }
    }
    pub fn set_mtu(&mut self, mtu: i64) -> Result<(), &'static str> {
        if mtu < self.mtu {
            return Err("source maximum datagram size cannot decrease");
        }
        let minimum = self.window == 2 * self.mtu;
        self.mtu = mtu;
        if minimum {
            self.window = 2 * mtu;
        }
        self.pacer.mtu = mtu;
        Ok(())
    }
    pub fn timeout(&mut self, retransmitted: bool) {
        self.cutback = -1;
        if !retransmitted {
            return;
        }
        self.hybrid.restart();
        self.ssthresh = self.window / 2;
        self.window = 2 * self.mtu;
    }
    pub fn migrate(&mut self) {
        self.hybrid.restart();
        self.largest_sent = -1;
        self.largest_acked = -1;
        self.cutback = -1;
        self.acked_count = 0;
        self.window = self.initial_window;
        self.ssthresh = self.initial_maximum;
    }
    pub fn snapshot(&self, now: i64, in_flight: i64) -> Snapshot {
        Snapshot {
            window: self.window(),
            slow_start: self.slow_start(),
            recovery: self.recovery(),
            can_send: self.can_send(in_flight),
            has_budget: self.has_budget(now),
            deadline: self.deadline(),
            bandwidth: self.bandwidth(),
            largest_sent: self.largest_sent,
            largest_acked: self.largest_acked,
            cutback: self.cutback,
            ssthresh: self.ssthresh,
            acked_count: self.acked_count,
            mtu: self.mtu,
            hystart_started: self.hybrid.started,
            hystart_found: self.hybrid.found,
            hystart_end: self.hybrid.end,
            hystart_last_sent: self.hybrid.last_sent,
            hystart_min: self.hybrid.min,
            hystart_samples: self.hybrid.samples,
            pacer_budget: self.pacer.budget,
            pacer_last: self.pacer.last,
            pacer_mtu: self.pacer.mtu,
            rtt_latest: self.rtt.latest,
            rtt_min: self.rtt.min,
            rtt_smoothed: self.rtt.smoothed,
            rtt_deviation: self.rtt.deviation,
            lost_packets: self.lost_packets,
            lost_bytes: self.lost_bytes,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Snapshot {
    window: i64,
    slow_start: bool,
    recovery: bool,
    can_send: bool,
    has_budget: bool,
    deadline: i64,
    bandwidth: u64,
    largest_sent: i64,
    largest_acked: i64,
    cutback: i64,
    ssthresh: i64,
    acked_count: u64,
    mtu: i64,
    hystart_started: bool,
    hystart_found: bool,
    hystart_end: i64,
    hystart_last_sent: i64,
    hystart_min: i64,
    hystart_samples: u32,
    pacer_budget: i64,
    pacer_last: i64,
    pacer_mtu: i64,
    rtt_latest: i64,
    rtt_min: i64,
    rtt_smoothed: i64,
    rtt_deviation: i64,
    lost_packets: u64,
    lost_bytes: u64,
}
