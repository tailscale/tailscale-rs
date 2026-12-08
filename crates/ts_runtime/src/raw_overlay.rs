//! Synthetic overlay transports for benchmarks.
//!
//! These bypass the netstack so the dataplane and underlay I/O can be measured on their own. They
//! are an internal benchmarking aid, not a supported API.

use ts_dataplane::async_tokio::{FromOverlay, Rx, ToOverlay, Tx};
use ts_packet::PacketMut;
use ts_transport::OverlayTransportId;

/// A synthetic overlay transport attached to the dataplane.
///
/// Create one with [`crate::AttachRawOverlay`], then [`split`](Self::split) it into a sender
/// and a receiver.
pub struct RawOverlay {
    pub(crate) id: OverlayTransportId,
    pub(crate) tx: Tx<FromOverlay>,
    pub(crate) rx: Rx<ToOverlay>,
}

impl RawOverlay {
    /// Split this transport into a cloneable sender and a receiver.
    pub fn split(self) -> (RawOverlaySender, RawOverlayReceiver) {
        (
            RawOverlaySender {
                id: self.id,
                tx: self.tx,
            },
            RawOverlayReceiver { rx: self.rx },
        )
    }
}

/// Sends IP packets into the dataplane, as if they came from a netstack.
#[derive(Clone)]
pub struct RawOverlaySender {
    id: OverlayTransportId,
    tx: Tx<FromOverlay>,
}

impl RawOverlaySender {
    /// Queue a batch of IP packets for the dataplane.
    ///
    /// The queue is unbounded: callers must limit how much they send themselves. Returns `false`
    /// if the dataplane has stopped.
    pub fn send(&self, packets: Vec<PacketMut>) -> bool {
        self.tx.send((self.id, packets)).is_ok()
    }
}

/// Receives IP packets the dataplane routed to this transport.
///
/// The dataplane panics if it routes packets to a transport whose receiver has been dropped, so
/// keep this alive (and keep draining it) for as long as the runtime runs.
pub struct RawOverlayReceiver {
    rx: Rx<ToOverlay>,
}

impl RawOverlayReceiver {
    /// Wait for the next batch of packets. Returns `None` if the dataplane has stopped.
    pub async fn recv(&mut self) -> Option<Vec<PacketMut>> {
        self.rx.recv().await
    }
}
