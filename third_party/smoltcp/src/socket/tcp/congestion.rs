use crate::time::Instant;

use super::RttEstimator;

pub(super) mod no_control;

#[cfg(feature = "socket-tcp-cubic")]
pub(super) mod cubic;

#[cfg(feature = "socket-tcp-reno")]
pub(super) mod reno;

#[allow(unused_variables)]
pub(super) trait Controller {
    /// Returns the number of bytes that can be sent.
    fn window(&self) -> usize;

    /// Set the remote window size.
    fn set_remote_window(&mut self, remote_window: usize) {}

    /// Fired on each ACK that isn't a duplicate, except partial ACKs during fast recovery.
    /// The first ACK of new data after `on_loss` is the full ACK that ends fast recovery.
    fn on_ack(&mut self, now: Instant, len: usize, in_flight: usize, rtt: &RttEstimator) {}

    /// Fired instead of `on_ack` for a partial ACK during fast recovery: one that acknowledges
    /// `len` new bytes but not everything that was outstanding when `on_loss` was called
    /// (RFC 6582). The socket stays in fast recovery and retransmits the next segment; the
    /// window must not be reduced again.
    fn on_partial_ack(&mut self, now: Instant, len: usize, in_flight: usize) {}

    /// Fired on each duplicate ack received. On the third, which starts fast recovery, this is
    /// called before `on_loss`.
    fn on_dup_ack(&mut self, now: Instant, len: usize, in_flight: usize) {}

    /// Fired on a retransmission timeout.
    fn on_rto(&mut self, now: Instant, in_flight: usize) {}

    /// Fired after an inferred loss via three duplicate acks, once per fast recovery.
    fn on_loss(&mut self, now: Instant, in_flight: usize) {}

    fn pre_transmit(&mut self, now: Instant) {}

    fn post_transmit(&mut self, now: Instant, len: usize) {}

    /// Set the maximum segment size.
    fn set_mss(&mut self, mss: usize) {}
}

/// RFC 6582 (3.2) step 3: on a partial ACK of `acked` bytes, deflate the fast recovery `cwnd` by
/// the amount acknowledged, and add back one `mss` if at least that much was acknowledged, so
/// about `ssthresh` bytes stay in flight as recovery proceeds.
#[cfg(any(feature = "socket-tcp-reno", feature = "socket-tcp-cubic"))]
fn deflate_for_partial_ack(cwnd: usize, acked: usize, mss: usize) -> usize {
    let add_back = if acked >= mss { mss } else { 0 };
    cwnd.saturating_sub(acked).saturating_add(add_back).max(mss)
}

#[derive(Debug)]
#[cfg_attr(feature = "defmt", derive(defmt::Format))]
pub(super) enum AnyController {
    None(no_control::NoControl),

    #[cfg(feature = "socket-tcp-reno")]
    Reno(reno::Reno),

    #[cfg(feature = "socket-tcp-cubic")]
    Cubic(cubic::Cubic),
}

impl AnyController {
    /// Create a new congestion controller.
    /// `AnyController::new()` selects the best congestion controller based on the features.
    ///
    /// - If `socket-tcp-cubic` feature is enabled, it will use `Cubic`.
    /// - If `socket-tcp-reno` feature is enabled, it will use `Reno`.
    /// - If both `socket-tcp-cubic` and `socket-tcp-reno` features are enabled, it will use `Cubic`.
    ///    - `Cubic` is more efficient regarding throughput.
    ///    - `Reno` is more conservative and is suitable for low-power devices.
    /// - If no congestion controller is available, it will use `NoControl`.
    ///
    /// Users can also select a congestion controller manually by [`super::Socket::set_congestion_control()`]
    /// method at run-time.
    #[allow(unreachable_code)]
    #[inline]
    pub fn new() -> Self {
        #[cfg(feature = "socket-tcp-cubic")]
        {
            return AnyController::Cubic(cubic::Cubic::new());
        }

        #[cfg(feature = "socket-tcp-reno")]
        {
            return AnyController::Reno(reno::Reno::new());
        }

        AnyController::None(no_control::NoControl)
    }

    /// Set the congestion window directly, for socket tests. `NoControl` has no window to set.
    #[cfg(test)]
    pub(crate) fn set_window_for_test(&mut self, cwnd: usize) {
        match self {
            AnyController::None(_) => {
                let _ = cwnd;
            }

            #[cfg(feature = "socket-tcp-reno")]
            AnyController::Reno(r) => r.set_window_for_test(cwnd),

            #[cfg(feature = "socket-tcp-cubic")]
            AnyController::Cubic(c) => c.set_window_for_test(cwnd),
        }
    }

    #[inline]
    pub fn inner_mut(&mut self) -> &mut dyn Controller {
        match self {
            AnyController::None(n) => n,

            #[cfg(feature = "socket-tcp-reno")]
            AnyController::Reno(r) => r,

            #[cfg(feature = "socket-tcp-cubic")]
            AnyController::Cubic(c) => c,
        }
    }

    #[inline]
    pub fn inner(&self) -> &dyn Controller {
        match self {
            AnyController::None(n) => n,

            #[cfg(feature = "socket-tcp-reno")]
            AnyController::Reno(r) => r,

            #[cfg(feature = "socket-tcp-cubic")]
            AnyController::Cubic(c) => c,
        }
    }
}
