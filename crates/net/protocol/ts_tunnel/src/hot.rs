//! The fast path: transport data encryption and decryption without `&mut Endpoint`.
//!
//! [`Endpoint`](crate::Endpoint) remains the complete reference implementation and owns every
//! decision about sessions. It publishes the keys of established sessions, and [`HotPath`] lets
//! other threads use them through `&self`:
//!
//! - Receive: [`HotPath::lookup_recv`] a [`RecvKey`] by the packet's receiver ID, then
//!   [`HotPath::open_chunk`]. Packets whose session isn't published (handshakes, or data for a
//!   tentative responder session) go to [`Endpoint::recv`](crate::Endpoint::recv).
//! - Send: [`HotPath::peer`] gives a peer's [`PeerHot`], and [`HotPath::seal_chunk`] encrypts
//!   with its current [`SendKey`]. On [`SealError`], use
//!   [`Endpoint::send`](crate::Endpoint::send), which queues and handshakes.
//!
//! Where the slow path would update timers (keepalives on receive, rotation on send), the fast
//! path rings a per-peer doorbell instead. Each bell sends at most one notification until control
//! resets it; [`Endpoint::process_doorbells`](crate::Endpoint::process_doorbells) runs the
//! corresponding control logic.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering, fence},
        mpsc,
    },
    time::Instant,
};

use arc_swap::{ArcSwap, ArcSwapOption};
use ts_packet::PacketMut;
use zerocopy::TryFromBytes;

use crate::{
    PeerId,
    ids::Sessions,
    keys::{OpenResult, RecvKey, SealError, SendKey},
    messages::{SessionId, TransportDataHeader},
    stats::{EndpointStats, StatsSlot},
};

/// A notification from the fast path that control has work to do for a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Doorbell {
    /// Data was received: keepalive bookkeeping, and maybe a rotation handshake.
    Rx(PeerId),
    /// The current send key is due for rotation.
    Tx(PeerId),
}

/// Per-peer state that the fast path writes and control reads.
#[doc(hidden)]
pub struct PeerHot {
    peer: PeerId,
    /// The current send key, swapped by control on session activation and expiry.
    send: ArcSwapOption<SendKey>,
    /// Set by the fast path when it delivers data and control hasn't yet accounted for it.
    rx_doorbell: AtomicBool,
    /// Set by the fast path when the send key is due for rotation.
    tx_doorbell: AtomicBool,
    bells: DoorbellSender,
}

/// A function the fast path calls after queueing a doorbell, so whoever runs
/// [`Endpoint::process_doorbells`](crate::Endpoint::process_doorbells) can wake up. See
/// [`Endpoint::set_doorbell_waker`](crate::Endpoint::set_doorbell_waker).
pub(crate) type DoorbellWaker = Box<dyn Fn() + Send + Sync>;

/// The fast path's end of the doorbell channel, plus the endpoint's waker.
#[derive(Clone)]
pub(crate) struct DoorbellSender {
    tx: mpsc::Sender<Doorbell>,
    /// Shared by every peer of one endpoint, so setting it reaches peers created earlier.
    waker: Arc<ArcSwapOption<DoorbellWaker>>,
}

impl DoorbellSender {
    pub(crate) fn new(tx: mpsc::Sender<Doorbell>) -> Self {
        Self {
            tx,
            waker: Arc::default(),
        }
    }

    /// Replace the waker called after each notification.
    pub(crate) fn set_waker(&self, waker: Option<DoorbellWaker>) {
        self.waker.store(waker.map(Arc::new));
    }

    fn send(&self, msg: Doorbell) {
        // Control dropped the receiver: the endpoint is gone, and nobody cares.
        if self.tx.send(msg).is_ok()
            && let Some(waker) = &*self.waker.load()
        {
            waker();
        }
    }
}

impl core::fmt::Debug for PeerHot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PeerHot")
            .field("peer", &self.peer)
            .field("rx_doorbell", &self.rx_doorbell)
            .field("tx_doorbell", &self.tx_doorbell)
            .finish_non_exhaustive()
    }
}

impl PeerHot {
    pub(crate) fn new(peer: PeerId, bells: DoorbellSender) -> Self {
        Self {
            peer,
            send: ArcSwapOption::empty(),
            rx_doorbell: AtomicBool::new(false),
            tx_doorbell: AtomicBool::new(false),
            bells,
        }
    }

    /// A `PeerHot` whose doorbells go nowhere, for tests that don't have an endpoint.
    #[cfg(test)]
    pub(crate) fn detached(peer: PeerId) -> Arc<Self> {
        Arc::new(Self::new(peer, DoorbellSender::new(mpsc::channel().0)))
    }

    /// The peer this state belongs to.
    pub fn peer(&self) -> PeerId {
        self.peer
    }

    /// The peer's current send key, if it has an established session.
    pub fn send_key(&self) -> Option<Arc<SendKey>> {
        self.send.load_full()
    }

    /// Make `key` the peer's current send key, and reset the rotation doorbell for it.
    pub(crate) fn install_send(&self, key: Arc<SendKey>) {
        self.send.store(Some(key));
        self.tx_doorbell.store(false, Ordering::Release);
    }

    /// Remove `key` as the current send key, if it still is.
    ///
    /// Only control writes the slot, so checking and then storing doesn't race.
    pub(crate) fn uninstall_send(&self, key: &Arc<SendKey>) {
        if self
            .send
            .load()
            .as_ref()
            .is_some_and(|cur| Arc::ptr_eq(cur, key))
        {
            self.send.store(None);
        }
    }

    /// Ring `bell`, notifying control unless it was already rung.
    fn ring(&self, bell: &AtomicBool, msg: Doorbell) {
        // Load first, so a bell that's already rung costs a shared read rather than a write.
        if bell.load(Ordering::Relaxed) || bell.swap(true, Ordering::AcqRel) {
            return;
        }
        self.bells.send(msg);
    }

    /// Tell control data was received from this peer.
    pub fn ring_rx(&self) {
        self.ring(&self.rx_doorbell, Doorbell::Rx(self.peer));
    }

    /// Tell control the send key is due for rotation.
    pub fn ring_tx(&self) {
        self.ring(&self.tx_doorbell, Doorbell::Tx(self.peer));
    }

    /// Set the receive bell to `rung`. Only control calls this.
    pub(crate) fn set_rx_doorbell(&self, rung: bool) {
        self.rx_doorbell.store(rung, Ordering::Release);
    }

    /// Reset the send bell. Only control calls this.
    pub(crate) fn clear_tx_doorbell(&self) {
        self.tx_doorbell.store(false, Ordering::Release);
    }
}

/// State an [`Endpoint`](crate::Endpoint) shares with its [`HotPath`]s.
pub(crate) struct HotShared {
    sessions: Arc<Sessions>,
    peers: ArcSwap<HashMap<PeerId, Arc<PeerHot>>>,
    /// One slot per live [`HotPath`]. Locked only to add a slot and to take stats.
    stats: Mutex<Vec<Arc<StatsSlot>>>,
}

impl HotShared {
    pub(crate) fn new(sessions: Arc<Sessions>) -> Self {
        Self {
            sessions,
            peers: ArcSwap::default(),
            stats: Mutex::default(),
        }
    }

    /// Publish (`Some`) or unpublish (`None`) a peer's hot state.
    pub(crate) fn set_peer(&self, id: PeerId, hot: Option<Arc<PeerHot>>) {
        let mut peers = HashMap::clone(&self.peers.load());
        match hot {
            Some(hot) => peers.insert(id, hot),
            None => peers.remove(&id),
        };
        self.peers.store(Arc::new(peers));
    }

    /// Drain the stats of every [`HotPath`] into `out`, and forget slots of dropped handles.
    pub(crate) fn take_stats(&self, out: &mut EndpointStats) {
        let mut slots = self.stats.lock().unwrap_or_else(PoisonError::into_inner);
        slots.retain(|slot| {
            // Check liveness before draining: once no handle holds the slot, nobody can add to
            // it, so draining after seeing that gets everything.
            let alive = Arc::strong_count(slot) > 1;
            if !alive {
                // Pairs with the release decrement when the last handle dropped, so its final
                // counts are visible below.
                fence(Ordering::Acquire);
            }
            out.merge(slot.take());
            alive
        });
    }
}

/// A handle to an endpoint's fast path. See the [module docs](self).
///
/// Every clone counts stats in its own slot, so give each worker thread its own clone. Sharing
/// one by reference across threads works, but they'll contend on its counters.
#[doc(hidden)]
pub struct HotPath {
    shared: Arc<HotShared>,
    stats: Arc<StatsSlot>,
}

impl core::fmt::Debug for HotPath {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HotPath").finish_non_exhaustive()
    }
}

impl Clone for HotPath {
    fn clone(&self) -> Self {
        Self::new(self.shared.clone())
    }
}

impl HotPath {
    pub(crate) fn new(shared: Arc<HotShared>) -> Self {
        let stats = Arc::new(StatsSlot::default());
        shared
            .stats
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(stats.clone());
        Self { shared, stats }
    }

    /// Return the published receive key for `id`.
    ///
    /// `None` means the packet belongs on the slow path: the session is unknown, or tentative
    /// (not yet confirmed by the initiator).
    pub fn lookup_recv(&self, id: SessionId) -> Option<Arc<RecvKey>> {
        self.shared.sessions.lookup(id)
    }

    /// Return the published receive key for a transport data packet.
    ///
    /// `None` if the packet isn't transport data or its session isn't published; either way it
    /// belongs on the slow path.
    pub fn lookup_packet(&self, packet: &[u8]) -> Option<Arc<RecvKey>> {
        let (header, _) = TransportDataHeader::try_ref_from_prefix(packet).ok()?;
        self.lookup_recv(header.receiver_id)
    }

    /// Return a peer's hot state.
    pub fn peer(&self, id: PeerId) -> Option<Arc<PeerHot>> {
        self.shared.peers.load().get(&id).cloned()
    }

    /// Decrypt a chunk with [`RecvKey::open_chunk`], count the outcome, and ring the peer's
    /// receive doorbell if anything decrypted.
    pub fn open_chunk(
        &self,
        key: &RecvKey,
        now: Instant,
        packets: &mut [PacketMut],
    ) -> Vec<OpenResult> {
        let mut stats = EndpointStats::default();
        let results = key.open_chunk(now, packets, &mut stats);
        self.stats.add(stats);
        if results.iter().any(Result::is_ok) {
            key.peer_hot().ring_rx();
        }
        results
    }

    /// Encrypt a chunk with `peer`'s current send key, count it, and ring the peer's send
    /// doorbell if the key is due for rotation.
    ///
    /// On error, no packet was modified, and the caller should hand them to
    /// [`Endpoint::send`](crate::Endpoint::send).
    pub fn seal_chunk(
        &self,
        peer: &PeerHot,
        now: Instant,
        packets: &mut [PacketMut],
    ) -> Result<(), SealError> {
        let key = peer.send.load();
        let key = key.as_ref().ok_or(SealError::NoSession)?;
        key.seal_chunk(now, packets)?;
        if key.needs_rotation(now) {
            peer.ring_tx();
        }
        let mut stats = EndpointStats::default();
        stats.record_encrypted(packets);
        self.stats.add(stats);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
