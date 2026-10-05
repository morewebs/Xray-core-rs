// Native port of Xray-core revision b032f4c645a97f3b0fd02d5946cddbe99e65cab3.
// SPDX-License-Identifier: MPL-2.0
// Original source paths and hashes are recorded in SOURCE-PROVENANCE.json.
//! Source Brutal: ACK/loss packet counts, independent pacing and RTT window.
use super::pacer::{Pacer, PacingFault};
// Pinned Go/amd64 float-to-int conversion returns MIN on overflow; Rust's
// saturating `as` differs. Preserve source arithmetic at malformed-rate edges.
fn source_i64(value: f64) -> i64 {
    if !value.is_finite()
        || value >= 9_223_372_036_854_775_808.0
        || value <= -9_223_372_036_854_775_808.0
    {
        i64::MIN
    } else {
        value as i64
    }
}
#[derive(Clone, Copy, Debug, Default)]
struct Slot {
    timestamp: i64,
    ack: u64,
    loss: u64,
}
#[derive(Clone, Debug)]
pub struct Brutal {
    bps: i64,
    max_datagram: i64,
    pacer: Pacer,
    slots: [Slot; 5],
    ack_rate: f64,
    disable_loss_compensation: bool,
    smoothed_rtt: i64,
}
impl Brutal {
    pub fn new(bps: u64, disable_loss_compensation: bool) -> Self {
        Self {
            bps: bps as i64,
            max_datagram: 1280,
            pacer: Pacer::new(),
            slots: [Slot::default(); 5],
            ack_rate: 1.0,
            disable_loss_compensation,
            smoothed_rtt: 0,
        }
    }
    pub fn set_rtt(&mut self, rtt: i64) {
        self.smoothed_rtt = rtt;
    }
    pub fn set_max_datagram(&mut self, size: i64) {
        self.max_datagram = size;
        self.pacer.set_max_datagram(size);
    }
    pub fn ack_rate(&self) -> f64 {
        self.ack_rate
    }
    pub fn rate(&self) -> i64 {
        source_i64(self.bps as f64 / self.ack_rate)
    }
    pub fn window(&self) -> i64 {
        if self.smoothed_rtt <= 0 {
            return 10240;
        }
        let window = source_i64(
            self.bps as f64 * (self.smoothed_rtt as f64 / 1_000_000_000.0) * 2.0 / self.ack_rate,
        );
        window.max(self.max_datagram)
    }
    pub fn can_send(&self, in_flight: i64) -> bool {
        in_flight <= self.window()
    }
    pub fn budget(&self, now: i64) -> i64 {
        self.pacer.budget(now, self.rate())
    }
    pub fn has_budget(&self, now: i64) -> bool {
        self.budget(now) >= self.max_datagram
    }
    pub fn deadline(&self) -> Result<Option<i64>, PacingFault> {
        self.pacer.deadline(self.rate())
    }
    pub fn sent(&mut self, now: i64, size: i64) {
        self.pacer.sent(now, size, self.rate());
    }
    pub fn event(&mut self, now: i64, acked_count: u64, lost_count: u64) {
        let timestamp = now / 1_000_000_000;
        assert!(timestamp >= 0, "monotonic clock precedes native epoch");
        let slot = &mut self.slots[(timestamp % 5) as usize];
        if slot.timestamp == timestamp {
            slot.ack = slot.ack.wrapping_add(acked_count);
            slot.loss = slot.loss.wrapping_add(lost_count);
        } else {
            *slot = Slot {
                timestamp,
                ack: acked_count,
                loss: lost_count,
            };
        }
        if self.disable_loss_compensation {
            self.ack_rate = 1.0;
            return;
        }
        let mut ack = 0u64;
        let mut loss = 0u64;
        for slot in self.slots {
            if slot.timestamp < timestamp - 5 {
                continue;
            }
            ack = ack.wrapping_add(slot.ack);
            loss = loss.wrapping_add(slot.loss);
        }
        self.ack_rate = if ack.wrapping_add(loss) < 50 {
            1.0
        } else {
            (ack as f64 / ack.wrapping_add(loss) as f64).max(0.8)
        };
    }
}
