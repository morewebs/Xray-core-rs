// Native port of Xray-core revision b032f4c645a97f3b0fd02d5946cddbe99e65cab3.
// SPDX-License-Identifier: MPL-2.0
// Original source paths and hashes are recorded in SOURCE-PROVENANCE.json.
//! Pinned BBR bandwidth and ACK-height sampler. Byte counts preserve signed Go
//! arithmetic; bandwidth is bits/s. The packet map avoids sparse-PN allocation.
use super::window_filter::WindowFilter;
use serde::Deserialize;
use std::collections::{BTreeMap, VecDeque};
pub const INF_BW: u64 = u64::MAX;
pub fn bandwidth(bytes: i64, delta: i64) -> u64 {
    ((bytes as u64).wrapping_mul(1_000_000_000) / (delta as u64)).wrapping_mul(8)
}
pub fn bytes_from_bw(bandwidth: u64, delta: i64) -> i64 {
    (bandwidth as i64).wrapping_mul(delta) / 8_000_000_000
}
#[derive(Clone, Copy, Debug, Default, Deserialize)]
pub struct Packet {
    pub number: i64,
    pub bytes: i64,
}
#[derive(Clone, Copy, Debug, Default)]
pub struct SendState {
    pub valid: bool,
    pub app_limited: bool,
    pub sent: i64,
    pub acked: i64,
    pub lost: i64,
    pub inflight: i64,
}
#[derive(Clone, Copy, Debug, Default)]
struct AckPoint {
    time: i64,
    acked: i64,
}
#[derive(Clone, Copy, Debug, Default)]
struct SentState {
    time: i64,
    size: i64,
    sent_at_last_acked: i64,
    last_acked_sent: i64,
    last_acked_ack: i64,
    state: SendState,
}
#[derive(Clone, Copy, Debug, Default)]
struct ExtraAcked {
    extra: i64,
    acked: i64,
    delta: i64,
    round: u64,
}
#[derive(Clone, Debug)]
struct AckHeight {
    filter: WindowFilter<ExtraAcked>,
    epoch_start: i64,
    epoch_bytes: i64,
    last_sent_before_epoch: i64,
    epochs: u64,
    threshold: f64,
    new_epoch_after_round: bool,
    reduce_on_bw_increase: bool,
}
impl AckHeight {
    fn new(window: u64) -> Self {
        Self {
            filter: WindowFilter::new(window, |a, b| a.extra.cmp(&b.extra)),
            epoch_start: 0,
            epoch_bytes: 0,
            last_sent_before_epoch: -1,
            epochs: 0,
            threshold: 1.0,
            new_epoch_after_round: false,
            reduce_on_bw_increase: false,
        }
    }
    #[allow(clippy::too_many_arguments)] // Preserve the pinned ACK-height event boundary.
    fn update(
        &mut self,
        bw: u64,
        new_max: bool,
        round: u64,
        last_sent: i64,
        last_acked: i64,
        time: i64,
        acked: i64,
    ) -> i64 {
        if self.reduce_on_bw_increase && new_max {
            let entries = [
                self.filter.best(),
                self.filter.second(),
                self.filter.third(),
            ];
            self.filter.clear();
            for mut entry in entries {
                let expected = bytes_from_bw(bw, entry.delta);
                if expected < entry.acked {
                    entry.extra = entry.acked - expected;
                    self.filter.update(entry, entry.round);
                }
            }
        }
        let force = self.new_epoch_after_round
            && self.last_sent_before_epoch != -1
            && last_acked != -1
            && last_acked > self.last_sent_before_epoch;
        if self.epoch_start == 0 || force {
            self.epoch_bytes = acked;
            self.epoch_start = time;
            self.last_sent_before_epoch = last_sent;
            self.epochs = self.epochs.wrapping_add(1);
            return 0;
        }
        let delta = time - self.epoch_start;
        let expected = bytes_from_bw(bw, delta);
        if self.epoch_bytes <= (self.threshold * expected as f64) as i64 {
            self.epoch_bytes = acked;
            self.epoch_start = time;
            self.last_sent_before_epoch = last_sent;
            self.epochs = self.epochs.wrapping_add(1);
            return 0;
        }
        self.epoch_bytes = self.epoch_bytes.wrapping_add(acked);
        let extra = self.epoch_bytes.wrapping_sub(expected);
        // The source leaves event.round at its zero value for ordinary updates.
        self.filter.update(
            ExtraAcked {
                extra,
                acked: self.epoch_bytes,
                delta,
                round: 0,
            },
            round,
        );
        extra
    }
}
#[derive(Clone, Copy, Debug)]
pub struct EventSample {
    pub bandwidth: u64,
    pub app_limited: bool,
    pub rtt: i64,
    pub max_inflight: i64,
    pub last: SendState,
    pub extra_acked: i64,
}
impl Default for EventSample {
    fn default() -> Self {
        Self {
            bandwidth: 0,
            app_limited: false,
            rtt: i64::MAX,
            max_inflight: 0,
            last: SendState::default(),
            extra_acked: 0,
        }
    }
}
#[derive(Clone, Copy, Debug)]
struct PacketSample {
    bw: u64,
    rtt: i64,
    send_rate: u64,
    state: SendState,
}
impl Default for PacketSample {
    fn default() -> Self {
        Self {
            bw: 0,
            rtt: 0,
            send_rate: INF_BW,
            state: SendState::default(),
        }
    }
}
#[derive(Clone, Debug)]
pub struct Sampler {
    pub sent: i64,
    pub acked: i64,
    pub lost: i64,
    pub neutered: i64,
    sent_at_last_acked: i64,
    last_acked_sent: i64,
    last_acked_ack: i64,
    last_sent: i64,
    last_acked: i64,
    pub app_limited: bool,
    end_app_limited: i64,
    packets: BTreeMap<i64, SentState>,
    last_inserted: i64,
    recent: [AckPoint; 2],
    candidates: VecDeque<AckPoint>,
    height: AckHeight,
    acked_after_last_event: i64,
    overestimate: bool,
    limit_height_by_send_rate: bool,
}
impl Sampler {
    pub fn new(window: u64) -> Self {
        Self {
            sent: 0,
            acked: 0,
            lost: 0,
            neutered: 0,
            sent_at_last_acked: 0,
            last_acked_sent: 0,
            last_acked_ack: 0,
            last_sent: -1,
            last_acked: -1,
            app_limited: false,
            end_app_limited: -1,
            packets: BTreeMap::new(),
            last_inserted: -1,
            recent: [AckPoint::default(); 2],
            candidates: VecDeque::new(),
            height: AckHeight::new(window),
            acked_after_last_event: 0,
            overestimate: false,
            limit_height_by_send_rate: false,
        }
    }
    pub fn max_ack_height(&self) -> i64 {
        self.height.filter.best().extra
    }
    pub fn enable_overestimate_avoidance(&mut self) {
        if !self.overestimate {
            self.overestimate = true;
            self.height.threshold = 2.0;
        }
    }
    pub fn reduce_extra_acked_on_bw_increase(&mut self, value: bool) {
        self.height.reduce_on_bw_increase = value;
    }
    pub fn reset_max_ack_height(&mut self, height: i64, round: u64) {
        self.height.filter.reset(
            ExtraAcked {
                extra: height,
                round,
                ..Default::default()
            },
            round,
        );
    }
    pub fn on_app_limited(&mut self) {
        self.app_limited = true;
        self.end_app_limited = self.last_sent;
    }
    fn update_recent(&mut self, time: i64, acked: i64) {
        if time < self.recent[1].time {
            self.recent[1].time = time;
        } else if time > self.recent[1].time {
            self.recent[0] = self.recent[1];
            self.recent[1].time = time;
        }
        self.recent[1].acked = acked;
    }
    pub fn on_sent(
        &mut self,
        time: i64,
        number: i64,
        bytes: i64,
        inflight: i64,
        retransmittable: bool,
    ) {
        self.last_sent = number;
        if !retransmittable {
            return;
        }
        self.sent = self.sent.wrapping_add(bytes);
        if inflight == 0 {
            self.last_acked_ack = time;
            if self.overestimate {
                self.recent = [AckPoint::default(); 2];
                self.update_recent(time, self.acked);
                self.candidates.clear();
                self.candidates.push_back(self.recent[1]);
            }
            self.sent_at_last_acked = self.sent;
            self.last_acked_sent = time;
        }
        let packet = SentState {
            time,
            size: bytes,
            sent_at_last_acked: self.sent_at_last_acked,
            last_acked_sent: self.last_acked_sent,
            last_acked_ack: self.last_acked_ack,
            state: SendState {
                valid: false,
                app_limited: self.app_limited,
                sent: self.sent,
                acked: self.acked,
                lost: self.lost,
                inflight: inflight.wrapping_add(bytes),
            },
        };
        if number != -1 && (self.packets.is_empty() || number > self.last_inserted) {
            self.packets.insert(number, packet);
            self.last_inserted = number;
        }
    }
    pub fn remove_obsolete(&mut self, least: i64) {
        self.packets.retain(|number, _| *number >= least);
        if self.packets.is_empty() {
            self.last_inserted = -1;
        }
    }
    fn choose_a0(&mut self, acked: i64) -> Option<AckPoint> {
        if self.candidates.is_empty() {
            return None;
        }
        if self.candidates.len() == 1 {
            return self.candidates.front().copied();
        }
        for i in 1..self.candidates.len() {
            if self.candidates[i].acked > acked {
                let chosen = self.candidates[i - 1];
                if i > 1 {
                    for _ in 0..i - 1 {
                        self.candidates.pop_front();
                    }
                }
                return Some(chosen);
            }
        }
        let chosen = *self.candidates.back().unwrap();
        // Source loop recomputes Len() while popping, so it removes only half of
        // the candidates here. Preserve that behavior rather than clearing all.
        let mut k = 0;
        while k < self.candidates.len() - 1 {
            self.candidates.pop_front();
            k += 1;
        }
        Some(chosen)
    }
    fn ack_packet(&mut self, time: i64, number: i64) -> PacketSample {
        let mut sample = PacketSample::default();
        self.last_acked = number;
        let Some(packet) = self.packets.get(&number).copied() else {
            return sample;
        };
        self.acked = self.acked.wrapping_add(packet.size);
        self.sent_at_last_acked = packet.state.sent;
        self.last_acked_sent = packet.time;
        self.last_acked_ack = time;
        if self.overestimate {
            self.update_recent(time, self.acked);
        }
        if self.app_limited && (self.end_app_limited == -1 || number > self.end_app_limited) {
            self.app_limited = false;
        }
        if packet.last_acked_sent == 0 {
            return sample;
        }
        let send_rate = if packet.time > packet.last_acked_sent {
            bandwidth(
                packet.state.sent.wrapping_sub(packet.sent_at_last_acked),
                packet.time - packet.last_acked_sent,
            )
        } else {
            INF_BW
        };
        let point = if self.overestimate {
            self.choose_a0(packet.state.acked)
        } else {
            None
        }
        .unwrap_or(AckPoint {
            time: packet.last_acked_ack,
            acked: packet.state.acked,
        });
        if time - point.time <= 0 {
            return sample;
        }
        let ack_rate = bandwidth(self.acked.wrapping_sub(point.acked), time - point.time);
        sample.bw = send_rate.min(ack_rate);
        sample.rtt = time - packet.time;
        sample.send_rate = send_rate;
        sample.state = packet.state;
        sample.state.valid = true;
        sample
    }
    pub fn on_event(
        &mut self,
        time: i64,
        acked: &[Packet],
        lost: &[Packet],
        mut max_bw: u64,
        upper: u64,
        round: u64,
    ) -> EventSample {
        let mut event = EventSample::default();
        let mut last_lost = SendState::default();
        for packet in lost {
            self.lost = self.lost.wrapping_add(packet.bytes);
            if let Some(entry) = self.packets.get(&packet.number) {
                last_lost = entry.state;
                last_lost.valid = true;
            }
        }
        if acked.is_empty() {
            event.last = last_lost;
            return event;
        }
        let mut last_acked = SendState::default();
        let mut max_send = 0;
        for packet in acked {
            let sample = self.ack_packet(time, packet.number);
            if !sample.state.valid {
                continue;
            }
            last_acked = sample.state;
            if sample.rtt != 0 {
                event.rtt = event.rtt.min(sample.rtt);
            }
            if sample.bw > event.bandwidth {
                event.bandwidth = sample.bw;
                event.app_limited = sample.state.app_limited;
            }
            if sample.send_rate != INF_BW {
                max_send = max_send.max(sample.send_rate);
            }
            let inflight = self.acked.wrapping_sub(last_acked.acked);
            if inflight > event.max_inflight {
                event.max_inflight = inflight;
            }
        }
        event.last = if !last_lost.valid {
            last_acked
        } else if !last_acked.valid || lost.last().unwrap().number > acked.last().unwrap().number {
            last_lost
        } else {
            last_acked
        };
        let new_max = event.bandwidth > max_bw;
        max_bw = max_bw.max(event.bandwidth);
        if self.limit_height_by_send_rate {
            max_bw = max_bw.max(max_send);
        }
        let newly_acked = self.acked.wrapping_sub(self.acked_after_last_event);
        if newly_acked != 0 {
            self.acked_after_last_event = self.acked;
            event.extra_acked = self.height.update(
                upper.min(max_bw),
                new_max,
                round,
                self.last_sent,
                self.last_acked,
                self.last_acked_ack,
                newly_acked,
            );
            if self.overestimate && event.extra_acked == 0 {
                self.candidates.push_back(if self.recent[0].acked != 0 {
                    self.recent[0]
                } else {
                    self.recent[1]
                });
            }
        }
        event
    }
}
