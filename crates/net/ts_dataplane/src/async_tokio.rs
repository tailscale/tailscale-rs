//! The packet processing dataplane, as a tokio task.

use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    ops::DerefMut,
    sync::{
        Arc,
        atomic::{AtomicU32, AtomicUsize, Ordering},
    },
};

use tokio::sync::{Mutex, mpsc, watch};
use ts_metrics::registry::Registered;
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, OverlayTransportId, PeerId, UnderlayTransportId};
use ts_tunnel::NodeKeyPair;

use crate::{InboundResult, OutboundResult, underlay_router};

// NOTE(npry): this used to have unique types for each queue, but the names got confusing due to
// having to think about the cartesian product of PacketType x QueueDirection x Network
// (this is a "sender handle for receive packets on the overlay", vs. "receive handle for sender
// packets on the overlay", etc.). It wasn't always clear to distinguish what referred to the
// channel direction (sender/receiver) and what referred to the actual traffic kind (packets
// received _from_ the underlay are different from packets sent _to_ the underlay). So now we name
// the packet type here (to/from overlay/underlay) and use separate helper types to make the channel
// directions easier to name.

/// Packet batches sent to an overlay.
pub type ToOverlay = Vec<PacketMut>;
/// Packet batches received from an overlay.
pub type FromOverlay = (OverlayTransportId, Vec<PacketMut>);

/// Packet batches sent to an underlay.
pub type ToUnderlay = (DynEndpoint, Vec<PacketMut>);
/// Packet batches received from an underlay.
pub type FromUnderlay = (UnderlayTransportId, DynEndpoint, Vec<PacketMut>);

/// A batch of disco packets received from an underlay transport.
pub type DiscoBatch = (UnderlayTransportId, DynEndpoint, Vec<PacketMut>);
/// A batch of stun packets received from an underlay transport.
pub type StunBatch = (UnderlayTransportId, DynEndpoint, Vec<PacketMut>);

/// Hashset where membership indicates that a peer has had activity recently and we should run
/// path discovery.
pub type ActivePeers = Arc<HashSet<PeerId>>;

/// Shorthand for a sender channel.
pub type Tx<T> = mpsc::UnboundedSender<T>;

/// Shorthand for a receiver channel.
pub type Rx<T> = mpsc::UnboundedReceiver<T>;

/// The default for [`DataPlane::set_underlay_ingress_limit`], in packets.
///
/// That's about 75 MB of 9000-byte packets, or 10 MB of 1280-byte ones. Enough to absorb bursts
/// from several peers, without letting an overloaded dataplane buffer seconds of traffic.
pub const DEFAULT_UNDERLAY_INGRESS_LIMIT: usize = 8192;

/// Packet accounting shared by every [`UnderlayTx`] and the dataplane.
#[derive(Debug)]
struct IngressState {
    /// Packets sent by underlays and not yet taken by the dataplane.
    queued: AtomicUsize,
    /// The most packets that may be queued.
    limit: AtomicUsize,
    /// Packets dropped because the queue was full, not yet added to the dataplane's metrics.
    dropped: AtomicUsize,
}

impl IngressState {
    /// Reserve room for up to `n` packets, returning how many fit.
    fn reserve(&self, n: usize) -> usize {
        let limit = self.limit.load(Ordering::Relaxed);
        let mut fit = 0;
        // Can't fail: the closure always returns `Some`.
        let _ = self
            .queued
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |queued| {
                fit = n.min(limit.saturating_sub(queued));
                Some(queued + fit)
            });
        fit
    }

    /// Mark `n` packets as taken by the dataplane.
    fn release(&self, n: usize) {
        self.queued.fetch_sub(n, Ordering::Relaxed);
    }
}

/// Send handle for packets entering the dataplane from an underlay transport.
///
/// Unlike a plain channel, this is bounded: once the dataplane has
/// [`DataPlane::set_underlay_ingress_limit`] packets queued from all underlays, further packets
/// are dropped and counted in the `drop_ingress_full` metric, like a full NIC ring. Without the
/// bound, a dataplane that can't keep up buffers without limit, and everything behind the backlog
/// (including disco and the control traffic of anything using the tunnel) stalls.
#[derive(Debug, Clone)]
pub struct UnderlayTx {
    tx: Tx<FromUnderlay>,
    state: Arc<IngressState>,
}

impl UnderlayTx {
    /// Queue a batch of packets for the dataplane, dropping what doesn't fit.
    ///
    /// Fails only if the dataplane has gone away; dropped packets are not an error.
    pub fn send(&self, msg: FromUnderlay) -> Result<(), mpsc::error::SendError<FromUnderlay>> {
        let (id, ep, mut pkts) = msg;
        let fit = self.state.reserve(pkts.len());
        if fit < pkts.len() {
            self.state
                .dropped
                .fetch_add(pkts.len() - fit, Ordering::Relaxed);
            pkts.truncate(fit);
        }
        if pkts.is_empty() {
            return if self.tx.is_closed() {
                Err(mpsc::error::SendError((id, ep, pkts)))
            } else {
                Ok(())
            };
        }

        self.tx
            .send((id, ep, pkts))
            .inspect_err(|_| self.state.release(fit))
    }
}

/// Transforms packets to make tailscale happen.
pub struct DataPlane {
    core_state: Mutex<CoreState>,
    poll_state: Mutex<PollState>,

    transports_changed: tokio::sync::Notify,

    // These are the senders handed out in new_*_transport, just held here so we can clone them, we
    // never send to them.
    underlay_down: UnderlayTx,

    /// Accounting for packets from underlays, shared with every [`UnderlayTx`]. Outside the
    /// mutexes, since `poll_state` is held while waiting for packets.
    ingress: Arc<IngressState>,
    overlay_up: Tx<FromOverlay>,

    next_underlay_transport: AtomicU32,
    next_overlay_transport: AtomicU32,
}

struct CoreState {
    /// The synchronous core of the data plane.
    sync: crate::DataPlane,

    /// Queues to write packets to overlay transports.
    overlay_transports: HashMap<OverlayTransportId, Tx<ToOverlay>>,
    /// Queues to write packets to underlay transports.
    underlay_transports: HashMap<UnderlayTransportId, Tx<ToUnderlay>>,

    /// Send handle for disco packets received from underlays.
    disco_out: Tx<DiscoBatch>,
    /// Send handle for stun packets received from underlays.
    stun_out: Tx<StunBatch>,

    /// Send handle for peer activity changes.
    peer_activity_out: watch::Sender<ActivePeers>,
}

/// State that must be held during async polling.
struct PollState {
    /// Queue for packets entering the data plane ("coming down") from overlay transports.
    from_overlay: Rx<FromOverlay>,
    /// Queue for packets entering the data plane ("coming up") from underlay transports.
    from_underlay: Rx<FromUnderlay>,
}

impl DataPlane {
    /// Create a new data plane for a wireguard node key.
    ///
    /// The caller must configure overlay/underlay output queues for the data plane to be useful,
    /// otherwise all it can do is drop packets.
    ///
    /// The second and third elements of the return tuple are output queues for disco and
    /// STUN messages, respectively. The fourth element represents the set of peers with recent
    /// outgoing traffic, as tracked by the dataplane.
    pub fn new(
        my_key: NodeKeyPair,
        metrics: Registered<crate::DataplaneMetrics>,
    ) -> (
        Self,
        Rx<DiscoBatch>,
        Rx<StunBatch>,
        watch::Receiver<ActivePeers>,
    ) {
        let (overlay_up, overlay_down) = mpsc::unbounded_channel();
        let (underlay_tx, underlay_up) = mpsc::unbounded_channel();
        let ingress = Arc::new(IngressState {
            queued: AtomicUsize::new(0),
            limit: AtomicUsize::new(DEFAULT_UNDERLAY_INGRESS_LIMIT),
            dropped: AtomicUsize::new(0),
        });
        let underlay_down = UnderlayTx {
            tx: underlay_tx,
            state: ingress.clone(),
        };

        let (disco_tx, disco_rx) = mpsc::unbounded_channel();
        let (stun_tx, stun_rx) = mpsc::unbounded_channel();
        let (peer_tx, peer_rx) = watch::channel(Default::default());

        let sync = crate::DataPlane::new(my_key, metrics);

        let dp = Self {
            underlay_down,
            ingress,
            overlay_up,

            next_overlay_transport: Default::default(),
            next_underlay_transport: Default::default(),

            transports_changed: tokio::sync::Notify::new(),

            core_state: Mutex::new(CoreState {
                sync,
                stun_out: stun_tx,
                disco_out: disco_tx,
                peer_activity_out: peer_tx,
                overlay_transports: Default::default(),
                underlay_transports: Default::default(),
            }),

            poll_state: Mutex::new(PollState {
                from_overlay: overlay_down,
                from_underlay: underlay_up,
            }),
        };

        (dp, disco_rx, stun_rx, peer_rx)
    }

    /// Allocate a new underlay transport.
    ///
    /// The channels handed back are for an underlay to receive messages from the dataplane
    /// (`ToUnderlay`) and send messages to the dataplane (`FromUnderlay`).
    pub async fn new_underlay_transport(
        &self,
    ) -> (UnderlayTransportId, Rx<ToUnderlay>, UnderlayTx) {
        let id = self
            .next_underlay_transport
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .into();

        let (tx, rx) = mpsc::unbounded_channel();

        {
            let mut rest = self.core_state.lock().await;
            rest.underlay_transports.insert(id, tx);
        }

        self.transports_changed.notify_waiters();

        (id, rx, self.underlay_down.clone())
    }

    /// Allocate a new overlay transport.
    ///
    /// The channels handed back are for an overlay to send messages to the dataplane
    /// (`FromOverlay`) and receive messages from the dataplane (`ToOverlay`).
    pub async fn new_overlay_transport(
        &self,
    ) -> (OverlayTransportId, Tx<FromOverlay>, Rx<ToOverlay>) {
        let id = self
            .next_overlay_transport
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .into();

        let (tx, rx) = mpsc::unbounded_channel();

        {
            let mut rest = self.core_state.lock().await;
            rest.overlay_transports.insert(id, tx);
        }

        self.transports_changed.notify_waiters();

        (id, self.overlay_up.clone(), rx)
    }

    /// Set the most packets that may wait for the dataplane from all underlay transports combined.
    /// Beyond that, incoming packets are dropped. See [`UnderlayTx`].
    ///
    /// Takes effect for new packets; anything already queued stays queued.
    pub fn set_underlay_ingress_limit(&self, packets: usize) {
        self.ingress.limit.store(packets, Ordering::Relaxed);
    }

    /// Send packets directly to an underlay transport by id.
    ///
    /// This is typically used to bypass the routing layer in order to directly send e.g. disco
    /// packets.
    pub async fn send_underlay(
        &self,
        underlay_transport_id: UnderlayTransportId,
        ep: DynEndpoint,
        buf: Vec<PacketMut>,
    ) -> bool {
        let state = self.core_state.lock().await;
        let Some(transport) = state.underlay_transports.get(&underlay_transport_id) else {
            return false;
        };

        transport.send((ep, buf)).is_ok()
    }

    /// Run the data plane forever, moving packets from the input queues to output queues.
    pub async fn run(&self) -> Infallible {
        loop {
            self.step().await;
        }
    }

    /// Run the data plane for a single step.
    #[tracing::instrument(skip_all)]
    pub async fn step(&self) {
        enum SelectResult {
            OverlayDown(FromOverlay),
            UnderlayUp(FromUnderlay),
            TransportsChanged,
            Event,
        }

        // process in two phases:
        //
        // - SELECT: wait for underlying i/o or timer to make progress: don't lock the
        //      user-modifiable (core) state. self.transports_changed is used to break out of this
        //      state if the caller changes the underlying transports
        // - UPDATE: lock the user-modifiable state and actually write out the packets produced
        //      in the SELECT phase (if any)
        //
        // designed this way to ensure that users can add and remove transports at any time without
        // having to wait for the network or a timer to make progress (which may never happen)

        let select_result = {
            let next_event = {
                let state = self.core_state.lock().await;
                state.sync.next_event()
            };

            let mut poll_state = self.poll_state.lock().await;

            let PollState {
                from_overlay: overlay_down,
                from_underlay: underlay_up,
            } = &mut *poll_state;

            tokio::select! {
                overlay_pkts = overlay_down.recv() => {
                    let (overlay_id, overlay_pkts) = overlay_pkts.unwrap();
                    tracing::trace!(n_overlay_pkts = overlay_pkts.len());

                    SelectResult::OverlayDown((overlay_id, overlay_pkts))
                }

                underlay_pkts = underlay_up.recv() => {
                    let (id, ep, underlay_pkts) = underlay_pkts.unwrap();
                    self.ingress.release(underlay_pkts.len());
                    tracing::trace!(underlay_id = ?id, from_ep = ?ep, n_underlay_pkts = underlay_pkts.len());

                    SelectResult::UnderlayUp((id, ep, underlay_pkts))
                }

                _ = self.transports_changed.notified() => {
                    tracing::trace!("transports changed");

                    SelectResult::TransportsChanged
                }

                _ = option_sleep_until(next_event.map(Into::into)) => {
                    tracing::trace!("event");

                    SelectResult::Event
                }
            }
        };

        let mut core = self.core_state.lock().await;

        // Drops happen in the underlays' tasks, which can't reach the metrics; collect them here.
        let dropped = self.ingress.dropped.swap(0, Ordering::Relaxed);
        if dropped > 0 {
            core.sync.metrics.drop_ingress_full.add(dropped);
        }

        // To avoid cloning the active peer map repeatedly to compare it against the last state,
        // compare the length before and after processing packets. It can only grow unless a GC ran
        // (in process_events), so in all other cases no length change means no change at all.
        let active_peer_count = core.sync.active_peers.len();
        let mut possible_gc = false;

        let (to_peers, to_local) = match select_result {
            SelectResult::OverlayDown((_overlay_id, overlay_down)) => {
                let OutboundResult { to_peers, loopback } =
                    core.sync.process_outbound(overlay_down);

                (Some(to_peers), Some(loopback))
            }
            SelectResult::UnderlayUp((underlay_id, ep, pkts)) => {
                let InboundResult {
                    to_local,
                    to_peers,
                    disco,
                    stun,
                } = core.sync.process_inbound_from(&ep, pkts);

                if !disco.is_empty()
                    && core
                        .disco_out
                        .send((underlay_id, ep.clone(), disco))
                        .is_err()
                {
                    tracing::warn!("disco packets dropped: no receiver");
                }

                if !stun.is_empty() && core.stun_out.send((underlay_id, ep, stun)).is_err() {
                    tracing::warn!("stun packets dropped: no receiver");
                }

                (Some(to_peers), Some(to_local))
            }
            SelectResult::Event => {
                let to_peers = core.sync.process_events();
                possible_gc = true;

                (Some(to_peers), None)
            }
            SelectResult::TransportsChanged => (None, None),
        };

        if possible_gc || core.sync.active_peers.len() != active_peer_count {
            // only consider membership in the map for whether the peer should be considered
            // active, time-based expiration is only enforced by gc.
            let new_active_peers = core
                .sync
                .active_peers
                .keys()
                .copied()
                .collect::<HashSet<_>>();

            core.peer_activity_out.send_if_modified(|cur| {
                if &new_active_peers == cur.as_ref() {
                    tracing::trace!("no active peers change");
                    return false;
                }

                tracing::trace!("active peers updated");

                *cur = Arc::new(new_active_peers);
                true
            });
        }

        if let Some(to_peers) = to_peers {
            write_to_underlay(&mut core, to_peers).await;
        }

        if let Some(to_local) = to_local {
            write_to_overlay(&mut core, to_local).await;
        }
    }

    /// Get a mutable reference to the inner [`crate::DataPlane`].
    ///
    /// Primarily intended for mutating the routing tables.
    ///
    /// The returned value is a mutex guard, so limit how long it's held.
    pub async fn inner(&self) -> impl DerefMut<Target = crate::DataPlane> {
        let core = self.core_state.lock().await;
        tokio::sync::MutexGuard::map(core, |x| &mut x.sync)
    }
}

// A transport whose receiver has gone away (e.g. its owning actor stopped) is removed, so its
// packets are dropped like those for any other unknown transport rather than killing the data
// plane.

async fn write_to_overlay(
    slf: &mut CoreState,
    packets: HashMap<OverlayTransportId, Vec<PacketMut>>,
) {
    for (id, packets) in packets {
        if let Some(queue) = slf.overlay_transports.get(&id) {
            tracing::trace!(overlay_id = ?id, n_packets = packets.len(), "overlay packets");

            if queue.send(packets).is_err() {
                tracing::warn!(overlay_id = ?id, "overlay transport closed, removing");
                slf.overlay_transports.remove(&id);
            }
        }
    }
}

async fn write_to_underlay(slf: &mut CoreState, packets: underlay_router::outbound::Result) {
    for ((tid, endpoint), packets) in packets {
        tracing::trace!(underlay_id = ?tid, ?endpoint, n_packets = packets.len(), "underlay data packets");

        if let Some(queue) = slf.underlay_transports.get(&tid)
            && queue.send((endpoint, packets)).is_err()
        {
            tracing::warn!(underlay_id = ?tid, "underlay transport closed, removing");
            slf.underlay_transports.remove(&tid);
        }
    }
}

async fn option_sleep_until(deadline: Option<tokio::time::Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => core::future::pending().await,
    }
}

#[cfg(test)]
mod tests {
    use ts_metrics::registry::MetricsRegistry;

    use super::*;

    fn block_on<F: Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap()
            .block_on(f)
    }

    fn drops(registry: &MetricsRegistry) -> u64 {
        registry
            .snapshot()
            .points()
            .iter()
            .find(|p| registry.get_metric_name(p.id) == Some("tsrs_network_drop_ingress_full"))
            .map_or(0, |p| p.value)
    }

    #[test]
    fn underlay_ingress_is_bounded() {
        block_on(async {
            let registry = MetricsRegistry::default();
            let (dp, _disco, _stun, _active) =
                DataPlane::new(NodeKeyPair::random(), registry.register());
            dp.set_underlay_ingress_limit(4);
            let (id, _to_underlay, tx) = dp.new_underlay_transport().await;

            let ep = DynEndpoint::udp("192.0.2.1:41641".parse().unwrap());
            let batch = |n: usize| {
                let pkts = (0..n).map(|_| PacketMut::from(vec![0u8; 32])).collect();
                (id, ep.clone(), pkts)
            };
            let queued = || dp.ingress.queued.load(Ordering::Relaxed);

            tx.send(batch(3)).unwrap();
            // One of these fits; the rest, and all of the next batch, are dropped.
            tx.send(batch(3)).unwrap();
            tx.send(batch(2)).unwrap();
            assert_eq!(queued(), 4);

            // The dataplane takes the first batch, freeing its room, and records the drops.
            dp.step().await;
            assert_eq!(queued(), 1);
            assert_eq!(drops(&registry), 4);

            tx.send(batch(3)).unwrap();
            assert_eq!(queued(), 4);
            assert_eq!(dp.ingress.dropped.load(Ordering::Relaxed), 0);

            // Once the dataplane is gone, sending fails even if nothing would fit.
            drop(dp);
            assert!(tx.send(batch(1)).is_err());
            assert!(tx.send(batch(0)).is_err());
        });
    }
}
