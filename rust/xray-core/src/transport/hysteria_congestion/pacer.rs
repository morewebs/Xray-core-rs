// Native port of Xray-core revision b032f4c645a97f3b0fd02d5946cddbe99e65cab3.
// SPDX-License-Identifier: MPL-2.0
// Original source paths and hashes are recorded in SOURCE-PROVENANCE.json.
//! Integer source pacer from pinned Xray common/pacer.go. Relative monotonic ns.
#[derive(Clone, Debug)]
pub struct Pacer {
    budget_at_last_sent: i64,
    max_datagram: i64,
    last_sent: i64,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacingFault {
    ZeroRate,
}
impl Pacer {
    pub fn new() -> Self {
        Self {
            budget_at_last_sent: 10 * 1280,
            max_datagram: 1280,
            last_sent: 0,
        }
    }
    pub fn set_max_datagram(&mut self, size: i64) {
        self.max_datagram = size;
    }
    fn max_burst(&self, rate: i64) -> i64 {
        (4_000_000i64.wrapping_mul(rate) / 1_000_000_000).max(10i64.wrapping_mul(self.max_datagram))
    }
    pub fn budget(&self, now: i64, rate: i64) -> i64 {
        if self.last_sent == 0 {
            return self.max_burst(rate);
        }
        let mut budget = self
            .budget_at_last_sent
            .wrapping_add(rate.wrapping_mul(now.wrapping_sub(self.last_sent)) / 1_000_000_000);
        if budget < 0 {
            budget = (1i64 << 62) - 1;
        }
        self.max_burst(rate).min(budget)
    }
    pub fn sent(&mut self, now: i64, size: i64, rate: i64) {
        let budget = self.budget(now, rate);
        self.budget_at_last_sent = if size > budget { 0 } else { budget - size };
        self.last_sent = now;
    }
    pub fn deadline(&self, rate: i64) -> Result<Option<i64>, PacingFault> {
        if self.budget_at_last_sent >= self.max_datagram {
            return Ok(None);
        }
        let diff =
            1_000_000_000u64.wrapping_mul((self.max_datagram - self.budget_at_last_sent) as u64);
        let rate = rate as u64;
        if rate == 0 {
            return Err(PacingFault::ZeroRate);
        }
        let mut delay = diff / rate;
        #[allow(clippy::manual_is_multiple_of)]
        // Signed Go ceil arithmetic; keep MSRV compatibility.
        if diff % rate != 0 {
            delay = delay.wrapping_add(1);
        }
        Ok(Some(
            self.last_sent.wrapping_add((delay as i64).max(1_000_000)),
        ))
    }
}
impl Default for Pacer {
    fn default() -> Self {
        Self::new()
    }
}
