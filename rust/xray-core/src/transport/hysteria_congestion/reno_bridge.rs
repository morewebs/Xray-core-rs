//! Reno-specific source event ordering. BBR/Brutal keep their existing callbacks.
use super::reno::Reno;
use quinn_proto::{
    RttEstimator,
    congestion::{Controller, ControllerFactory, ControllerMetrics, PacingDecision, PacketInfo},
};
use std::{
    any::Any,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

static EPOCH: OnceLock<Instant> = OnceLock::new();

#[derive(Debug)]
pub struct RenoFactory;
impl RenoFactory {
    pub fn new() -> Arc<Self> {
        Arc::new(Self)
    }
}
impl ControllerFactory for RenoFactory {
    fn build(self: Arc<Self>, now: Instant, _current_mtu: u16) -> Box<dyn Controller> {
        Box::new(RenoController {
            epoch: *EPOCH.get_or_init(|| now),
            engine: Reno::new(1280),
            pending: None,
            last_rtt_sent: None,
        })
    }
}

#[derive(Clone, Debug)]
struct PendingAck {
    flight: i64,
    acked: Vec<PacketInfo>,
    lost: Vec<PacketInfo>,
    ecn: Option<u64>,
}
#[derive(Clone, Debug)]
pub struct RenoController {
    epoch: Instant,
    engine: Reno,
    pending: Option<PendingAck>,
    last_rtt_sent: Option<Instant>,
}
impl RenoController {
    fn stamp(&self, now: Instant) -> i64 {
        now.saturating_duration_since(self.epoch)
            .as_nanos()
            .saturating_add(3_600_000_000_000)
            .min(i64::MAX as u128) as i64
    }
    fn loss_ack(
        &mut self,
        flight: i64,
        ecn: Option<u64>,
        acked: &[PacketInfo],
        lost: &[PacketInfo],
    ) {
        if let Some(number) = ecn {
            self.engine.lost(number as i64, 0);
        }
        for packet in lost {
            self.engine.lost(
                packet.number as i64,
                packet.bytes.min(i64::MAX as u64) as i64,
            );
        }
        for packet in acked {
            self.engine.acked(packet.number as i64, flight);
        }
    }
}
impl Controller for RenoController {
    fn detailed_events(&self) -> bool {
        true
    }
    fn on_ack_frame_begin(&mut self, _now: Instant, prior: u64) {
        assert!(
            self.pending.is_none(),
            "ACK controller frame cannot be nested"
        );
        self.pending = Some(PendingAck {
            flight: prior.min(i64::MAX as u64) as i64,
            acked: Vec::new(),
            lost: Vec::new(),
            ecn: None,
        });
    }
    fn on_rtt_sample(&mut self, _now: Instant, sent: Instant, delta: Duration, delay: Duration) {
        if self.last_rtt_sent.is_none_or(|previous| sent >= previous) {
            self.engine.rtt.update(
                delta.as_nanos().min(i64::MAX as u128) as i64,
                delay.as_nanos().min(i64::MAX as u128) as i64,
            );
            self.last_rtt_sent = Some(sent);
        }
        // Source calls MaybeExitSlowStart even when a reordered send-time
        // prevents RTTStats from updating for this eligible ACK frame.
        self.engine.maybe_exit_slow_start();
    }
    fn on_ecn_packet(&mut self, _now: Instant, number: u64) -> bool {
        if let Some(pending) = &mut self.pending {
            pending.ecn = Some(number);
            return true;
        }
        false
    }
    fn on_ack_frame_end(&mut self, _now: Instant) {
        if let Some(pending) = self.pending.take() {
            self.loss_ack(pending.flight, pending.ecn, &pending.acked, &pending.lost);
        }
    }
    fn on_packet_sent(&mut self, packet: PacketInfo, _flight: u64, retransmittable: bool) {
        self.engine.sent(
            self.stamp(packet.sent),
            packet.number as i64,
            packet.bytes.min(i64::MAX as u64) as i64,
            retransmittable,
        );
    }
    fn on_packet_event(
        &mut self,
        _now: Instant,
        flight: u64,
        acked: &[PacketInfo],
        lost: &[PacketInfo],
        _rtt: &RttEstimator,
    ) {
        if let Some(pending) = &mut self.pending {
            pending.acked.extend_from_slice(acked);
            pending.lost.extend_from_slice(lost);
        } else {
            self.loss_ack(flight.min(i64::MAX as u64) as i64, None, acked, lost);
        }
    }
    fn custom_can_send(
        &mut self,
        _now: Instant,
        flight: u64,
        _bytes: u64,
        _rtt: &RttEstimator,
    ) -> Option<bool> {
        Some(self.engine.can_send(flight.min(i64::MAX as u64) as i64))
    }
    fn custom_pacing(
        &mut self,
        now: Instant,
        _flight: u64,
        _rtt: &RttEstimator,
    ) -> Option<PacingDecision> {
        let stamp = self.stamp(now);
        Some(if self.engine.has_budget(stamp) {
            PacingDecision::SendNow
        } else {
            PacingDecision::WaitUntil(
                now + Duration::from_nanos(
                    self.engine.deadline().saturating_sub(stamp).max(0) as u64
                ),
            )
        })
    }
    fn on_congestion_event(
        &mut self,
        _now: Instant,
        _sent: Instant,
        _persistent: bool,
        _bytes: u64,
    ) {
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        let _ = self.engine.set_mtu(i64::from(mtu));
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
        metrics.pacing_rate = Some(self.engine.pacing_rate().saturating_mul(8));
        metrics
    }
}
