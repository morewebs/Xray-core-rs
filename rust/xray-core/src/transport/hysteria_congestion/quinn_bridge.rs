// Native port of Xray-core revision b032f4c645a97f3b0fd02d5946cddbe99e65cab3.
// SPDX-License-Identifier: MPL-2.0
// Original source paths and hashes are recorded in SOURCE-PROVENANCE.json.
//! Adapter for the additive staged Quinn hooks. Existing aggregate ACK/loss
//! callbacks are deliberately no-ops so an event is consumed exactly once.
use super::brutal::Brutal;
use super::{
    bbr::{Bbr, Profile},
    sampler::Packet,
};
use quinn_proto::{
    RttEstimator,
    congestion::{Controller, ControllerFactory, ControllerMetrics, PacingDecision, PacketInfo},
};
use rand::Rng;
use std::{
    any::Any,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};
static MONOTIME_EPOCH: OnceLock<Instant> = OnceLock::new();

fn timestamp(epoch: Instant, now: Instant) -> i64 {
    now.saturating_duration_since(epoch)
        .as_nanos()
        .saturating_add(3_600_000_000_000)
        .min(i64::MAX as u128) as i64
}

#[derive(Debug)]
pub struct BbrFactory {
    profile: Profile,
}
impl BbrFactory {
    pub fn new(profile: &str) -> Result<Arc<Self>, &'static str> {
        Ok(Arc::new(Self {
            profile: Profile::parse(profile)?,
        }))
    }
}
impl ControllerFactory for BbrFactory {
    fn build(self: Arc<Self>, now: Instant, _current_mtu: u16) -> Box<dyn Controller> {
        let epoch = *MONOTIME_EPOCH.get_or_init(|| now);
        Box::new(BbrController {
            epoch,
            engine: Bbr::new(self.profile, 1280, timestamp(epoch, now)),
        })
    }
}
#[derive(Clone, Debug)]
pub struct BbrController {
    epoch: Instant,
    engine: Bbr,
}
impl BbrController {
    fn rtt(&mut self, rtt: &RttEstimator) {
        self.engine
            .set_min_rtt_provider(rtt.min().as_nanos().min(i64::MAX as u128) as i64);
    }
}
impl Controller for BbrController {
    fn detailed_events(&self) -> bool {
        true
    }
    fn custom_can_send(
        &mut self,
        _now: Instant,
        in_flight: u64,
        _bytes: u64,
        rtt: &RttEstimator,
    ) -> Option<bool> {
        self.rtt(rtt);
        Some(self.engine.can_send(in_flight.min(i64::MAX as u64) as i64))
    }
    fn custom_pacing(
        &mut self,
        now: Instant,
        _in_flight: u64,
        rtt: &RttEstimator,
    ) -> Option<PacingDecision> {
        self.rtt(rtt);
        let current = timestamp(self.epoch, now);
        Some(if self.engine.has_budget(current) {
            PacingDecision::SendNow
        } else {
            let deadline = self
                .engine
                .deadline()
                .expect("BBR rate has a nonzero floor")
                .expect("empty pacing budget has deadline");
            PacingDecision::WaitUntil(
                now + Duration::from_nanos(deadline.saturating_sub(current).max(0) as u64),
            )
        })
    }
    fn on_packet_sent(&mut self, packet: PacketInfo, in_flight: u64, retransmittable: bool) {
        self.engine.sent(
            timestamp(self.epoch, packet.sent),
            in_flight.min(i64::MAX as u64) as i64,
            packet.number as i64,
            packet.bytes.min(i64::MAX as u64) as i64,
            retransmittable,
        );
    }
    fn on_packet_event(
        &mut self,
        now: Instant,
        in_flight: u64,
        acked: &[PacketInfo],
        lost: &[PacketInfo],
        rtt: &RttEstimator,
    ) {
        if acked.is_empty() && lost.is_empty() {
            return;
        }
        self.rtt(rtt);
        let convert = |p: &PacketInfo| Packet {
            number: p.number as i64,
            bytes: p.bytes.min(i64::MAX as u64) as i64,
        };
        let acked: Vec<_> = acked.iter().map(convert).collect();
        let lost: Vec<_> = lost.iter().map(convert).collect();
        // Source Int31n(10000) followed by modulo seven is intentionally biased.
        // It is not equivalent to choosing one of the seven phases uniformly.
        let draw = rand::thread_rng().gen_range(0..10000);
        self.engine.event(
            timestamp(self.epoch, now),
            in_flight.min(i64::MAX as u64) as i64,
            &acked,
            &lost,
            draw,
        );
    }
    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _persistent: bool,
        _lost_bytes: u64,
    ) {
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        // Pinned connection.go reports a datagram size only when its payload
        // estimate grows. Quinn also reports black-hole decreases: retain the
        // source high-water mark until a new path/controller is constructed.
        if i64::from(mtu) < self.engine.maximum_datagram_size() {
            return;
        }
        self.engine
            .set_mtu(i64::from(mtu))
            .expect("source maximum datagram high-water mark only increases");
    }
    fn window(&self) -> u64 {
        self.engine.window().max(0) as u64
    }
    fn initial_window(&self) -> u64 {
        32 * 1280
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some(self.engine.pacing_rate());
        metrics
    }
}

#[derive(Debug)]
pub struct BrutalFactory {
    bps: u64,
    disable_loss_compensation: bool,
}
impl BrutalFactory {
    pub fn new(bps: u64, disable_loss_compensation: bool) -> Result<Arc<Self>, &'static str> {
        if bps == 0 {
            return Err("Brutal pacing requires a nonzero transmit rate");
        }
        Ok(Arc::new(Self {
            bps,
            disable_loss_compensation,
        }))
    }
}
impl ControllerFactory for BrutalFactory {
    fn build(self: Arc<Self>, now: Instant, _current_mtu: u16) -> Box<dyn Controller> {
        Box::new(BrutalController {
            epoch: *MONOTIME_EPOCH.get_or_init(|| now),
            engine: Brutal::new(self.bps, self.disable_loss_compensation),
        })
    }
}
#[derive(Clone, Debug)]
pub struct BrutalController {
    epoch: Instant,
    engine: Brutal,
}
impl BrutalController {
    fn timestamp(&self, now: Instant) -> i64 {
        // Match a process-wide source monotonic epoch with its one-hour bias.
        let value = now
            .saturating_duration_since(self.epoch)
            .as_nanos()
            .saturating_add(3_600_000_000_000);
        value.min(i64::MAX as u128) as i64
    }
    fn rtt(&mut self, rtt: &RttEstimator) {
        self.engine
            .set_rtt(rtt.get().as_nanos().min(i64::MAX as u128) as i64);
    }
}
impl Controller for BrutalController {
    fn detailed_events(&self) -> bool {
        true
    }
    fn custom_can_send(
        &mut self,
        _now: Instant,
        in_flight: u64,
        _bytes: u64,
        rtt: &RttEstimator,
    ) -> Option<bool> {
        self.rtt(rtt);
        Some(self.engine.can_send(in_flight.min(i64::MAX as u64) as i64))
    }
    fn custom_pacing(
        &mut self,
        now: Instant,
        _in_flight: u64,
        rtt: &RttEstimator,
    ) -> Option<PacingDecision> {
        self.rtt(rtt);
        let timestamp = self.timestamp(now);
        Some(if self.engine.has_budget(timestamp) {
            PacingDecision::SendNow
        } else {
            let deadline = self
                .engine
                .deadline()
                .expect("factory validates nonzero rate")
                .expect("empty pacing budget has deadline");
            PacingDecision::WaitUntil(
                now + Duration::from_nanos(deadline.saturating_sub(timestamp).max(0) as u64),
            )
        })
    }
    fn on_packet_sent(&mut self, packet: PacketInfo, _in_flight: u64, _retransmittable: bool) {
        self.engine.sent(
            self.timestamp(packet.sent),
            packet.bytes.min(i64::MAX as u64) as i64,
        );
    }
    fn on_packet_event(
        &mut self,
        now: Instant,
        _in_flight: u64,
        acked: &[PacketInfo],
        lost: &[PacketInfo],
        rtt: &RttEstimator,
    ) {
        self.rtt(rtt);
        self.engine
            .event(self.timestamp(now), acked.len() as u64, lost.len() as u64);
    }
    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _persistent: bool,
        _lost_bytes: u64,
    ) {
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.engine.set_max_datagram(i64::from(mtu));
    }
    fn window(&self) -> u64 {
        self.engine.window().max(0) as u64
    }
    fn initial_window(&self) -> u64 {
        10240
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some((self.engine.rate().max(0) as u64).saturating_mul(8));
        metrics
    }
}
