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

use tokio::{
    sync::{Mutex, mpsc, watch},
    time::Instant,
};
use ts_metrics::{
    metric_set,
    metrics::{Counter, Gauge},
    registry::Registered,
};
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

/// The default for [`DataPlane::set_underlay_egress_limit`], in packets per underlay transport.
pub const DEFAULT_UNDERLAY_EGRESS_LIMIT: usize = 8192;

metric_set! {
    /// Depths of the dataplane's queues. Each is also exported with a `_peak` suffix; see
    /// [`Gauge`].
    pub struct QueueMetrics: "queue" {
        /// Batches from overlay transports waiting for the dataplane, read from the channel at the
        /// start of each step. (The netstack sends one packet per batch.)
        pub overlay_down_batches: Gauge,
        /// Packets from underlay transports waiting for the dataplane: the ingress budget's count.
        /// See [`UnderlayTx`].
        pub underlay_ingress_pkts: Gauge,
        /// Packets waiting to be taken by underlay transports, over all of them: the sum of the
        /// egress budgets' counts. See [`UnderlayRx`].
        pub underlay_egress_pkts: Gauge,
    }
}

metric_set! {
    /// Where [`DataPlane::step`] spends its time, for finding whether it's the bottleneck.
    ///
    /// Each step's wall time is split into consecutive phases, so the `_ns` phase counters sum to
    /// `step_ns`. Time spent descheduled (say, waiting for a worker thread) lands in whichever
    /// phase it interrupts. Packets per step for a direction is its `_pkts` counter divided by the
    /// matching `steps_` counter.
    pub struct StepMetrics: "dataplane" {
        /// Steps run.
        pub steps: Counter,
        /// Steps that processed a batch from an overlay transport.
        pub steps_overlay_down: Counter,
        /// Steps that processed a batch from an underlay transport.
        pub steps_underlay_up: Counter,
        /// Steps woken by a timer event.
        pub steps_event: Counter,
        /// Steps woken by a change of transports.
        pub steps_transports_changed: Counter,
        /// Packets in the overlay batches processed.
        pub overlay_down_pkts: Counter,
        /// Packets in the underlay batches processed.
        pub underlay_up_pkts: Counter,

        /// Total wall time in steps; the sum of the phases below.
        pub step_ns: Counter,
        /// Waiting in `select!` for a batch, a timer or a transport change: idle.
        pub idle_ns: Counter,
        /// Waiting to lock the core state, twice per step.
        pub lock_core_ns: Counter,
        /// Waiting to lock the poll state.
        pub lock_poll_ns: Counter,
        /// Processing: routing, WireGuard, filters, peer activity.
        pub process_ns: Counter,
        /// Queueing packets for underlay transports.
        pub write_underlay_ns: Counter,
        /// Queueing packets for overlay transports.
        pub write_overlay_ns: Counter,
    }
}

/// Splits a span of time into consecutive phases.
struct Laps(Instant);

impl Laps {
    /// End the current phase, adding its duration to `into`, and start the next.
    fn lap(&mut self, into: &Counter) {
        let now = Instant::now();
        into.add(now.duration_since(self.0).as_nanos() as usize);
        self.0 = now;
    }
}

/// Counts the packets waiting in a queue, so that it can be bounded by packets rather than by
/// batches (which range from one packet to dozens).
struct PacketBudget {
    /// Packets sent and not yet received.
    queued: AtomicUsize,
    /// The most packets that may be queued. Shared by every queue with the same limit.
    limit: Arc<AtomicUsize>,
    /// Packets dropped because the queue was full, not yet added to the dataplane's metrics.
    dropped: AtomicUsize,
    /// Mirrors `queued` for export. Shared by every queue of the same kind, so it's their sum.
    depth: Gauge,
}

impl core::fmt::Debug for PacketBudget {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PacketBudget")
            .field("queued", &self.queued)
            .field("limit", &self.limit)
            .field("dropped", &self.dropped)
            .finish_non_exhaustive()
    }
}

impl PacketBudget {
    fn new(limit: Arc<AtomicUsize>, depth: Gauge) -> Arc<Self> {
        Arc::new(Self {
            queued: AtomicUsize::new(0),
            limit,
            dropped: AtomicUsize::new(0),
            depth,
        })
    }

    /// Make room for `pkts`, truncating it to what fits. Returns how many packets were dropped.
    fn admit(&self, pkts: &mut Vec<PacketMut>) -> usize {
        let limit = self.limit.load(Ordering::Relaxed);
        let mut fit = 0;
        // Can't fail: the closure always returns `Some`.
        let _ = self
            .queued
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |queued| {
                fit = pkts.len().min(limit.saturating_sub(queued));
                Some(queued + fit)
            });
        let dropped = pkts.len() - fit;
        pkts.truncate(fit);
        if fit > 0 {
            self.depth.add(fit);
        }
        dropped
    }

    /// Mark `n` packets as received.
    fn release(&self, n: usize) {
        self.queued.fetch_sub(n, Ordering::Relaxed);
        self.depth.sub(n);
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
    budget: Arc<PacketBudget>,
}

impl UnderlayTx {
    /// Queue a batch of packets for the dataplane, dropping what doesn't fit.
    ///
    /// Fails only if the dataplane has gone away; dropped packets are not an error.
    pub fn send(&self, msg: FromUnderlay) -> Result<(), mpsc::error::SendError<FromUnderlay>> {
        let (id, ep, mut pkts) = msg;
        let dropped = self.budget.admit(&mut pkts);
        if dropped > 0 {
            self.budget.dropped.fetch_add(dropped, Ordering::Relaxed);
        }
        send_counted(&self.tx, &self.budget, (id, ep, pkts), |(_, _, p)| p.len())
    }
}

/// Receive handle for packets the dataplane sends to an underlay transport.
///
/// The queue behind it is bounded: once [`DataPlane::set_underlay_egress_limit`] packets are
/// waiting for this transport, the dataplane drops further packets for it and counts them in the
/// `drop_egress_full` metric, like a full qdisc. Each transport has its own budget, so a slow
/// one (say, a congested DERP region) can't take room from the others.
#[derive(Debug)]
pub struct UnderlayRx {
    rx: Rx<ToUnderlay>,
    budget: Arc<PacketBudget>,
}

impl UnderlayRx {
    /// Receive the next batch, or `None` once the dataplane has dropped this transport.
    pub async fn recv(&mut self) -> Option<ToUnderlay> {
        let msg = self.rx.recv().await?;
        self.budget.release(msg.1.len());
        Some(msg)
    }
}

/// The dataplane's end of an underlay transport's outgoing queue; see [`UnderlayRx`].
struct UnderlayQueue {
    tx: Tx<ToUnderlay>,
    budget: Arc<PacketBudget>,
}

impl UnderlayQueue {
    /// Queue packets for the transport, dropping what doesn't fit. Returns how many were dropped,
    /// or an error if the transport has gone away.
    fn send(&self, (ep, mut pkts): ToUnderlay) -> Result<usize, ()> {
        let dropped = self.budget.admit(&mut pkts);
        send_counted(&self.tx, &self.budget, (ep, pkts), |(_, p)| p.len())
            .map(|()| dropped)
            .map_err(|_| ())
    }
}

/// Send `msg`, whose packets `budget` has already admitted, releasing them if the receiver is
/// gone. An empty batch isn't sent, but still reports a closed receiver.
fn send_counted<T>(
    tx: &Tx<T>,
    budget: &PacketBudget,
    msg: T,
    len: impl Fn(&T) -> usize,
) -> Result<(), mpsc::error::SendError<T>> {
    let n = len(&msg);
    if n == 0 {
        return if tx.is_closed() {
            Err(mpsc::error::SendError(msg))
        } else {
            Ok(())
        };
    }
    tx.send(msg).inspect_err(|_| budget.release(n))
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
    ingress: Arc<PacketBudget>,
    /// The packet limit for each underlay transport's outgoing queue, shared by their budgets.
    egress_limit: Arc<AtomicUsize>,
    overlay_up: Tx<FromOverlay>,

    /// Queue depth gauges; the budgets hold clones of the underlay ones.
    queues: Registered<QueueMetrics>,
    /// Written only by [`Self::step`], which runs in a single task.
    steps: Registered<StepMetrics>,

    next_underlay_transport: AtomicU32,
    next_overlay_transport: AtomicU32,
}

struct CoreState {
    /// The synchronous core of the data plane.
    sync: crate::DataPlane,

    /// Queues to write packets to overlay transports.
    overlay_transports: HashMap<OverlayTransportId, Tx<ToOverlay>>,
    /// Queues to write packets to underlay transports.
    underlay_transports: HashMap<UnderlayTransportId, UnderlayQueue>,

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
        let queues = metrics.registry().register::<QueueMetrics>();
        let steps = metrics.registry().register::<StepMetrics>();

        let (overlay_up, overlay_down) = mpsc::unbounded_channel();
        let (underlay_tx, underlay_up) = mpsc::unbounded_channel();
        let ingress = PacketBudget::new(
            Arc::new(DEFAULT_UNDERLAY_INGRESS_LIMIT.into()),
            queues.underlay_ingress_pkts.clone(),
        );
        let underlay_down = UnderlayTx {
            tx: underlay_tx,
            budget: ingress.clone(),
        };

        let (disco_tx, disco_rx) = mpsc::unbounded_channel();
        let (stun_tx, stun_rx) = mpsc::unbounded_channel();
        let (peer_tx, peer_rx) = watch::channel(Default::default());

        let sync = crate::DataPlane::new(my_key, metrics);

        let dp = Self {
            underlay_down,
            ingress,
            egress_limit: Arc::new(DEFAULT_UNDERLAY_EGRESS_LIMIT.into()),
            overlay_up,
            queues,
            steps,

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
    /// The handles returned are for an underlay to receive messages from the dataplane
    /// (`ToUnderlay`) and send messages to the dataplane (`FromUnderlay`). Both queues are
    /// bounded; see [`UnderlayRx`] and [`UnderlayTx`].
    pub async fn new_underlay_transport(&self) -> (UnderlayTransportId, UnderlayRx, UnderlayTx) {
        let id = self
            .next_underlay_transport
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            .into();

        let (tx, rx) = mpsc::unbounded_channel();
        let budget = PacketBudget::new(
            self.egress_limit.clone(),
            self.queues.underlay_egress_pkts.clone(),
        );

        {
            let mut rest = self.core_state.lock().await;
            let queue = UnderlayQueue {
                tx,
                budget: budget.clone(),
            };
            rest.underlay_transports.insert(id, queue);
        }

        self.transports_changed.notify_waiters();

        (id, UnderlayRx { rx, budget }, self.underlay_down.clone())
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

    /// Set the most packets that may wait to be sent by each underlay transport. Beyond that,
    /// outgoing packets for it are dropped. See [`UnderlayRx`].
    ///
    /// Applies to existing and new transports, for new packets.
    pub fn set_underlay_egress_limit(&self, packets: usize) {
        self.egress_limit.store(packets, Ordering::Relaxed);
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

        match transport.send((ep, buf)) {
            Ok(dropped) => {
                state.sync.metrics.drop_egress_full.add(dropped);
                true
            }
            Err(()) => false,
        }
    }

    /// Run the data plane forever, moving packets from the input queues to output queues.
    pub async fn run(&self) -> Infallible {
        loop {
            self.step().await;
        }
    }

    /// Run the data plane for a single step.
    #[tracing::instrument(level = "trace", skip_all)]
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

        let m = &*self.steps;
        let start = Instant::now();
        let mut laps = Laps(start);

        let select_result = {
            let next_event = {
                let state = self.core_state.lock().await;
                laps.lap(&m.lock_core_ns);
                state.sync.next_event()
            };
            laps.lap(&m.process_ns);

            let mut poll_state = self.poll_state.lock().await;
            laps.lap(&m.lock_poll_ns);

            let PollState {
                from_overlay: overlay_down,
                from_underlay: underlay_up,
            } = &mut *poll_state;

            self.queues.overlay_down_batches.set(overlay_down.len());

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
        laps.lap(&m.idle_ns);

        let mut core = self.core_state.lock().await;
        laps.lap(&m.lock_core_ns);

        m.steps.inc();
        match &select_result {
            SelectResult::OverlayDown((_, pkts)) => {
                m.steps_overlay_down.inc();
                m.overlay_down_pkts.add(pkts.len());
            }
            SelectResult::UnderlayUp((_, _, pkts)) => {
                m.steps_underlay_up.inc();
                m.underlay_up_pkts.add(pkts.len());
            }
            SelectResult::Event => m.steps_event.inc(),
            SelectResult::TransportsChanged => m.steps_transports_changed.inc(),
        }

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

        laps.lap(&m.process_ns);

        if let Some(to_peers) = to_peers {
            write_to_underlay(&mut core, to_peers).await;
        }
        laps.lap(&m.write_underlay_ns);

        if let Some(to_local) = to_local {
            write_to_overlay(&mut core, to_local).await;
        }
        laps.lap(&m.write_overlay_ns);

        m.step_ns
            .add(laps.0.duration_since(start).as_nanos() as usize);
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

        let Some(queue) = slf.underlay_transports.get(&tid) else {
            continue;
        };
        match queue.send((endpoint, packets)) {
            // Skip the atomic add in the common case: this runs for every batch.
            Ok(0) => {}
            Ok(dropped) => slf.sync.metrics.drop_egress_full.add(dropped),
            Err(()) => {
                tracing::warn!(underlay_id = ?tid, "underlay transport closed, removing");
                slf.underlay_transports.remove(&tid);
            }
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

    fn named(registry: &MetricsRegistry, name: &str) -> u64 {
        registry
            .snapshot()
            .points()
            .iter()
            .find(|p| registry.get_metric_name(p.id) == Some(name))
            .map_or(0, |p| p.value)
    }

    fn metric(registry: &MetricsRegistry, name: &str) -> u64 {
        named(registry, &format!("tsrs_network_{name}"))
    }

    /// A queue gauge's current depth and peak.
    fn depth(registry: &MetricsRegistry, queue: &str) -> (u64, u64) {
        let name = format!("tsrs_queue_{queue}");
        (
            named(registry, &name),
            named(registry, &format!("{name}_peak")),
        )
    }

    fn drops(registry: &MetricsRegistry) -> u64 {
        metric(registry, "drop_ingress_full")
    }

    fn packets(n: usize) -> Vec<PacketMut> {
        (0..n).map(|_| PacketMut::from(vec![0u8; 32])).collect()
    }

    #[test]
    fn underlay_egress_is_bounded_per_transport() {
        block_on(async {
            let registry = MetricsRegistry::default();
            let (dp, _disco, _stun, _active) =
                DataPlane::new(NodeKeyPair::random(), registry.register());
            dp.set_underlay_egress_limit(2);
            let (a, mut a_rx, _) = dp.new_underlay_transport().await;
            let (b, mut b_rx, _) = dp.new_underlay_transport().await;
            let ep = DynEndpoint::udp("192.0.2.1:41641".parse().unwrap());

            // Two of A's three packets fit. B has its own budget.
            assert!(dp.send_underlay(a, ep.clone(), packets(3)).await);
            assert!(dp.send_underlay(b, ep.clone(), packets(2)).await);
            assert_eq!(metric(&registry, "drop_egress_full"), 1);
            // The gauge sums the transports.
            assert_eq!(depth(&registry, "underlay_egress_pkts"), (4, 4));

            // A is full until its packets are received.
            assert!(dp.send_underlay(a, ep.clone(), packets(1)).await);
            assert_eq!(metric(&registry, "drop_egress_full"), 2);
            assert_eq!(a_rx.recv().await.unwrap().1.len(), 2);
            assert!(dp.send_underlay(a, ep.clone(), packets(2)).await);
            assert_eq!(a_rx.recv().await.unwrap().1.len(), 2);
            assert_eq!(b_rx.recv().await.unwrap().1.len(), 2);
            assert_eq!(metric(&registry, "drop_egress_full"), 2);
            assert_eq!(depth(&registry, "underlay_egress_pkts"), (0, 4));

            // A transport whose receiver is gone reports failure, even for a full queue.
            drop(b_rx);
            assert!(!dp.send_underlay(b, ep.clone(), packets(1)).await);
        });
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
            let batch = |n: usize| (id, ep.clone(), packets(n));
            let queued = || dp.ingress.queued.load(Ordering::Relaxed);

            tx.send(batch(3)).unwrap();
            // One of these fits; the rest, and all of the next batch, are dropped.
            tx.send(batch(3)).unwrap();
            tx.send(batch(2)).unwrap();
            assert_eq!(queued(), 4);
            assert_eq!(depth(&registry, "underlay_ingress_pkts"), (4, 4));

            // The dataplane takes the first batch, freeing its room, and records the drops.
            dp.step().await;
            assert_eq!(queued(), 1);
            assert_eq!(drops(&registry), 4);
            assert_eq!(depth(&registry, "underlay_ingress_pkts"), (1, 4));

            tx.send(batch(3)).unwrap();
            assert_eq!(queued(), 4);
            assert_eq!(dp.ingress.dropped.load(Ordering::Relaxed), 0);

            // Once the dataplane is gone, sending fails even if nothing would fit.
            drop(dp);
            assert!(tx.send(batch(1)).is_err());
            assert!(tx.send(batch(0)).is_err());
        });
    }

    /// The phases of each step add up to its wall time, and steps are counted by kind.
    #[tokio::test(start_paused = true)]
    async fn step_accounting_adds_up() {
        let registry = MetricsRegistry::default();
        let (dp, _disco, _stun, _active) =
            DataPlane::new(NodeKeyPair::random(), registry.register());
        let dp = Arc::new(dp);
        let (id, _to_underlay, tx) = dp.new_underlay_transport().await;
        let (overlay_id, overlay_tx, _to_overlay) = dp.new_overlay_transport().await;
        let ep = DynEndpoint::udp("192.0.2.1:41641".parse().unwrap());

        // One batch each way is waiting, so two steps take them without idling.
        tx.send((id, ep.clone(), packets(3))).unwrap();
        overlay_tx.send((overlay_id, packets(2))).unwrap();
        dp.step().await;
        dp.step().await;

        // This step has nothing to do until a batch arrives later.
        let idle = std::time::Duration::from_millis(50);
        let stepper = tokio::spawn({
            let dp = dp.clone();
            async move { dp.step().await }
        });
        tokio::time::sleep(idle).await;
        tx.send((id, ep, packets(1))).unwrap();
        stepper.await.unwrap();

        let m = |name: &str| named(&registry, &format!("tsrs_dataplane_{name}"));
        assert_eq!(m("steps"), 3);
        assert_eq!(m("steps_underlay_up"), 2);
        assert_eq!(m("steps_overlay_down"), 1);
        assert_eq!(m("steps_event") + m("steps_transports_changed"), 0);
        assert_eq!(m("underlay_up_pkts"), 4);
        assert_eq!(m("overlay_down_pkts"), 2);

        let phases = [
            "idle_ns",
            "lock_core_ns",
            "lock_poll_ns",
            "process_ns",
            "write_underlay_ns",
            "write_overlay_ns",
        ];
        assert_eq!(phases.map(m).iter().sum::<u64>(), m("step_ns"));
        assert!(
            m("idle_ns") >= idle.as_nanos() as u64,
            "idle {}",
            m("idle_ns")
        );

        // The overlay batch was waiting when the first step started.
        assert_eq!(depth(&registry, "overlay_down_batches"), (0, 1));
    }
}
