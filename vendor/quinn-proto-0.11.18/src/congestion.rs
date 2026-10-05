//! Logic for controlling the rate at which data is sent

use crate::Instant;
use crate::connection::RttEstimator;
use std::any::Any;
use std::sync::Arc;

mod bbr;
mod cubic;
mod new_reno;

pub use bbr::{Bbr, BbrConfig};
pub use cubic::{Cubic, CubicConfig};
pub use new_reno::{NewReno, NewRenoConfig};

/// Identity and accounting of one encoded QUIC packet. This is independent
/// from coalesced UDP datagrams and GSO batches.
#[derive(Clone, Copy, Debug)]
pub struct PacketInfo {
    /// Initial=0, Handshake=1, application data=2.
    pub space: u8,
    /// Packet number within this packet-number space.
    pub number: u64,
    /// Monotonic transmission time.
    pub sent: Instant,
    /// Full encoded packet size, including headers and authentication tag.
    pub bytes: u64,
}
/// A controller-supplied pacer replaces the connection's cwnd/RTT pacer.
#[derive(Clone, Copy, Debug)]
pub enum PacingDecision {
    /// The controller has a packet pacing budget now.
    SendNow,
    /// Retry at this monotonic deadline.
    WaitUntil(Instant),
}

/// Common interface for different congestion controllers
pub trait Controller: Send + Sync {
    /// Whether detailed packet accounting is needed. Built-in controllers
    /// keep their existing allocation behavior when this returns false.
    fn detailed_events(&self) -> bool {
        false
    }

    /// Optional native send admission. None retains Quinn's existing window
    /// check. The RTT estimate is current and excludes transport scheduling.
    #[allow(unused_variables)]
    fn custom_can_send(
        &mut self,
        now: Instant,
        in_flight: u64,
        bytes_to_send: u64,
        rtt: &RttEstimator,
    ) -> Option<bool> {
        None
    }
    /// Optional independent pacing. None retains Quinn's existing pacer.
    #[allow(unused_variables)]
    fn custom_pacing(
        &mut self,
        now: Instant,
        in_flight: u64,
        rtt: &RttEstimator,
    ) -> Option<PacingDecision> {
        None
    }
    /// Per-packet send with inflight including this retransmittable packet. Existing
    /// aggregate on_sent callbacks remain unchanged for existing controllers.
    #[allow(unused_variables)]
    fn on_packet_sent(&mut self, packet: PacketInfo, in_flight: u64, retransmittable: bool) {}
    /// One ACK+loss event after RTT update and loss detection, with inflight
    /// captured before either operation. Timeout loss is delivered alone.
    #[allow(unused_variables)]
    fn on_packet_event(
        &mut self,
        now: Instant,
        in_flight: u64,
        acked: &[PacketInfo],
        lost: &[PacketInfo],
        rtt: &RttEstimator,
    ) {
    }

    /// Optional ACK-frame boundary hooks. Source Reno uses these to keep ECN
    /// cutback before individual losses/ACKs without altering existing engines.
    #[allow(unused_variables)]
    fn on_ack_frame_begin(&mut self, now: Instant, prior_in_flight: u64) {}
    /// Raw eligible RTT sample, before aggregate packet loss/delivery events.
    #[allow(unused_variables)]
    fn on_rtt_sample(
        &mut self,
        now: Instant,
        sent: Instant,
        delta: std::time::Duration,
        delay: std::time::Duration,
    ) {
    }
    /// Return true when a controller consumes the packet-number ECN notification.
    #[allow(unused_variables)]
    fn on_ecn_packet(&mut self, now: Instant, largest_acked: u64) -> bool {
        false
    }
    /// Finish an ACK frame after all per-packet loss and delivery callbacks.
    #[allow(unused_variables)]
    fn on_ack_frame_end(&mut self, now: Instant) {}

    /// One or more packets were just sent
    #[allow(unused_variables)]
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {}

    /// Packet deliveries were confirmed
    ///
    /// `app_limited` indicates whether the connection was blocked on outgoing
    /// application data prior to receiving these acknowledgements.
    #[allow(unused_variables)]
    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
    }

    /// Packets are acked in batches, all with the same `now` argument. This indicates one of those batches has completed.
    #[allow(unused_variables)]
    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
    }

    /// Packets were deemed lost or marked congested
    ///
    /// `in_persistent_congestion` indicates whether all packets sent within the persistent
    /// congestion threshold period ending when the most recent packet in this batch was sent were
    /// lost.
    /// `lost_bytes` indicates how many bytes were lost. This value will be 0 for ECN triggers.
    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    );

    /// The known MTU for the current network path has been updated
    fn on_mtu_update(&mut self, new_mtu: u16);

    /// Number of ack-eliciting bytes that may be in flight
    fn window(&self) -> u64;

    /// Retrieve implementation-specific metrics used to populate `qlog` traces when they are enabled
    fn metrics(&self) -> ControllerMetrics {
        ControllerMetrics {
            congestion_window: self.window(),
            ssthresh: None,
            pacing_rate: None,
        }
    }

    /// Duplicate the controller's state
    fn clone_box(&self) -> Box<dyn Controller>;

    /// Initial congestion window
    fn initial_window(&self) -> u64;

    /// Returns Self for use in down-casting to extract implementation details
    fn into_any(self: Box<Self>) -> Box<dyn Any>;
}

/// Common congestion controller metrics
#[derive(Default)]
#[non_exhaustive]
pub struct ControllerMetrics {
    /// Congestion window (bytes)
    pub congestion_window: u64,
    /// Slow start threshold (bytes)
    pub ssthresh: Option<u64>,
    /// Pacing rate (bits/s)
    pub pacing_rate: Option<u64>,
}

/// Constructs controllers on demand
pub trait ControllerFactory {
    /// Construct a fresh `Controller`
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller>;
}

const BASE_DATAGRAM_SIZE: u64 = 1200;
