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
    sync::{Mutex, Notify, mpsc, watch},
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

use crate::{InboundResult, OutboundResult, WgRun, underlay_router};

mod crypto;

pub use crypto::{CryptoConfig, CryptoMetrics};

/// A way for crypto workers to send encrypted packets on an underlay transport themselves,
/// synchronously, instead of queueing them for the transport's task. See
/// [`DataPlane::set_underlay_sink`].
///
/// A transport whose task does one syscall per packet is a serial stage that every encrypted
/// packet has to pass through. With a sink, each worker sends the packets it sealed, on its own
/// thread, in whatever batches the transport can do best (such as UDP GSO).
///
/// Only workers use sinks, and only for data they encrypted on the fast path. Everything the
/// dataplane task sends (handshakes, keepalives, disco, data it encrypted itself) still goes
/// through the transport's queue, [`UnderlayRx`].
pub trait UnderlaySink: Send + Sync + 'static {
    /// A writer for one sending thread. Each worker asks for its own the first time it sends on
    /// this transport, and keeps it.
    fn writer(&self) -> Box<dyn UnderlaySinkWriter>;
}

/// One thread's handle for sending on an [`UnderlaySink`].
pub trait UnderlaySinkWriter: Send {
    /// Send `packets`, in order, to `ep`.
    ///
    /// Blocks while the transport has no room: that is how a slow transport pushes back on the
    /// workers, and through them on the dataplane (whose tx budget fills while workers are
    /// blocked) and on overlay transports. It must not drop packets for lack of room.
    ///
    /// While blocked, it should call `stop` now and then (say, every few milliseconds), and
    /// return what it hasn't sent once that returns true: the dataplane is shutting down.
    ///
    /// Returns the packets it didn't send, if it can't send them at all (not its kind of
    /// endpoint, the transport has closed, or `stop`): the caller queues them for the transport
    /// instead, as if it had no sink. Errors sending particular packets are the writer's to count
    /// and drop, as the transport's task would.
    fn send(
        &mut self,
        ep: &DynEndpoint,
        packets: Vec<PacketMut>,
        stop: &dyn Fn() -> bool,
    ) -> Result<(), Vec<PacketMut>>;
}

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
        /// How far `underlay_ingress_pkts` is past its limit, which only soft reservations
        /// ([`UnderlayTx::reserve_soft`]) can take it. The peak is the worst overshoot. Updated
        /// when packets are admitted over the limit, and as they drain while it's above zero.
        pub underlay_ingress_over_pkts: Gauge,
        /// Packets waiting to be taken by underlay transports, over all of them: the sum of the
        /// egress budgets' counts. See [`UnderlayRx`].
        pub underlay_egress_pkts: Gauge,
        /// Received packets in the crypto release ring: queued for a worker, being decrypted, or
        /// waiting for an earlier chunk before delivery. Bounded by
        /// [`CryptoConfig::ring_packets`] (plus the rest of the batch that reached it).
        pub crypto_ring_pkts: Gauge,
        /// Outbound packets queued for crypto workers to encrypt. Bounded by
        /// [`CryptoConfig::tx_packets`] (plus the rest of the batch that reached it).
        pub crypto_tx_pkts: Gauge,
        /// Jobs (chunks to encrypt or decrypt) queued for crypto workers, over all of them.
        pub crypto_jobs: Gauge,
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
        /// Steps woken by a doorbell from the crypto workers' fast path.
        pub steps_doorbell: Counter,
        /// Steps that sent packets a crypto worker handed back.
        pub steps_seal_fallback: Counter,
        /// Steps woken because the crypto ring or tx queue had room again, after being full.
        pub steps_crypto_space: Counter,
        /// Steps woken to collect the crypto workers' WireGuard counts.
        pub steps_stats_flush: Counter,
        /// Steps that began with the crypto ring full, so didn't take underlay batches.
        pub steps_ring_full: Counter,
        /// Steps that began with the crypto tx queue full, so didn't take overlay batches.
        pub steps_tx_full: Counter,
        /// Times a step had taken an underlay batch, and had to wait for a free ring slot for
        /// part of it.
        pub ring_slot_waits: Counter,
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
    /// How far `queued` is past `limit`, if this budget takes soft reservations.
    over: Option<Gauge>,
    /// Wakes [`PacketBudget::reserve`] callers when packets are released.
    room: Notify,
    /// How many callers are waiting in [`PacketBudget::reserve`], so that `release` only touches
    /// `room` when someone is waiting.
    waiters: AtomicUsize,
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
    fn new(limit: Arc<AtomicUsize>, depth: Gauge, over: Option<Gauge>) -> Arc<Self> {
        Arc::new(Self {
            queued: AtomicUsize::new(0),
            limit,
            dropped: AtomicUsize::new(0),
            depth,
            over,
            room: Notify::new(),
            waiters: AtomicUsize::new(0),
        })
    }

    /// Take up to `max` packets of room without waiting. Returns how many were taken.
    fn try_take(&self, max: usize) -> usize {
        let limit = self.limit.load(Ordering::Relaxed);
        let mut took = 0;
        // Can't fail: the closure always returns `Some`.
        let _ = self
            .queued
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |queued| {
                took = max.min(limit.saturating_sub(queued));
                Some(queued + took)
            });
        if took > 0 {
            self.depth.add(took);
        }
        took
    }

    /// Wait until there is room, then take up to `max` packets of it (at least one, unless `max`
    /// is 0). Returns how many were taken, and whether it had to wait.
    async fn reserve(&self, max: usize) -> (usize, bool) {
        if max == 0 {
            return (0, false);
        }
        let took = self.try_take(max);
        if took > 0 {
            return (took, false);
        }

        self.waiters.fetch_add(1, Ordering::SeqCst);
        let took = loop {
            let notified = self.room.notified();
            let mut notified = core::pin::pin!(notified);
            // Register before re-checking, so a release between the check and the await still
            // wakes us.
            notified.as_mut().enable();
            let took = self.try_take(max);
            if took > 0 {
                break took;
            }
            notified.await;
        };
        self.waiters.fetch_sub(1, Ordering::SeqCst);
        (took, true)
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

    /// Count `n` more packets as queued, past the limit if need be. Returns how many of them are
    /// past it.
    fn force_take(&self, n: usize) -> usize {
        if n == 0 {
            return 0;
        }
        let limit = self.limit.load(Ordering::Relaxed);
        let queued = self.queued.fetch_add(n, Ordering::SeqCst) + n;
        self.depth.add(n);
        let over = queued.saturating_sub(limit);
        if over > 0
            && let Some(gauge) = &self.over
        {
            gauge.set(over);
        }
        over.min(n)
    }

    /// Mark `n` packets as received.
    fn release(&self, n: usize) {
        if n == 0 {
            return;
        }
        let queued = self.queued.fetch_sub(n, Ordering::SeqCst) - n;
        self.depth.sub(n);
        // Racing updates can leave the gauge briefly stale, but its peak is exact, and the next
        // release corrects it.
        if let Some(gauge) = &self.over
            && gauge.get() > 0
        {
            gauge.set(queued.saturating_sub(self.limit.load(Ordering::Relaxed)));
        }
        // Every access to `queued` and `waiters` on this path and in `reserve` is SeqCst, so either
        // the waiter's re-check sees the room just made, or this load sees the waiter and wakes it.
        if self.waiters.load(Ordering::SeqCst) > 0 {
            self.room.notify_waiters();
        }
    }
}

/// Send handle for packets entering the dataplane from an underlay transport.
///
/// Unlike a plain channel, this is bounded: at most [`DataPlane::set_underlay_ingress_limit`]
/// packets may be queued from all underlays. Without the bound, a dataplane that can't keep up
/// buffers without limit, and everything behind the backlog (including disco and the control
/// traffic of anything using the tunnel) stalls.
///
/// A transport either sends with [`UnderlayTx::send`], and packets beyond the bound are dropped
/// and counted in the `drop_ingress_full` metric (like a full NIC ring), or reserves room first
/// with [`UnderlayTx::reserve`], and waits for the dataplane instead of dropping. A transport
/// that can't know how many packets a read returns until it has read them (UDP GRO) reserves
/// with [`UnderlayTx::reserve_soft`] instead, which bounds how far it can go past the limit
/// rather than holding it exactly.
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

    /// Wait until the dataplane has room for more packets, then reserve room for up to `max`.
    ///
    /// This is the backpressure counterpart of [`UnderlayTx::send`]. A transport that can leave
    /// packets where they are, such as a UDP socket with a kernel buffer, should reserve before it
    /// reads, read at most [`IngressReservation::len`] packets, and send them with
    /// [`UnderlayTx::send_reserved`]. A dataplane that falls behind then makes the transport stop
    /// reading, instead of dropping packets the transport has already read.
    ///
    /// Returns `None` if the dataplane has gone away. Any reservation left unused is returned to
    /// the budget when the [`IngressReservation`] is dropped.
    pub async fn reserve(&self, max: usize) -> Option<IngressReservation> {
        let (n, waited) = tokio::select! {
            r = self.budget.reserve(max) => r,
            () = self.tx.closed() => return None,
        };
        Some(IngressReservation {
            budget: self.budget.clone(),
            n,
            waited,
            soft: false,
            over: 0,
        })
    }

    /// [`UnderlayTx::reserve`], as a soft limit: everything later sent against the reservation
    /// is admitted, even past its room. For a transport whose reads return an unknown number of
    /// packets, such as UDP with GRO, where one message holds up to 64 datagrams.
    ///
    /// The transport should treat [`IngressReservation::len`] as how many *reads* (messages) it
    /// may make, each of which returns at least one packet, and send everything they return: none
    /// of it is dropped. As with `reserve`, a reservation is only granted while the queue is
    /// under its limit, so the queue can pass its limit by at most what the reads in flight
    /// return beyond the room they reserved: per transport task, `len()` messages of up to 64
    /// KiB (or 64 datagrams) each. Packets admitted past the limit are reported by
    /// [`IngressReservation::over_limit`] and the `underlay_ingress_over_pkts` gauge.
    pub async fn reserve_soft(&self, max: usize) -> Option<IngressReservation> {
        let mut r = self.reserve(max).await?;
        r.soft = true;
        Some(r)
    }

    /// Queue a batch of packets that `reservation` has room for.
    ///
    /// Packets beyond what is left of the reservation are dropped, as [`UnderlayTx::send`] does
    /// when the dataplane is full, unless it's a [soft](UnderlayTx::reserve_soft) reservation,
    /// which admits them. Fails only if the dataplane has gone away.
    pub fn send_reserved(
        &self,
        reservation: &mut IngressReservation,
        msg: FromUnderlay,
    ) -> Result<(), mpsc::error::SendError<FromUnderlay>> {
        let (id, ep, mut pkts) = msg;
        if pkts.len() > reservation.n {
            let extra = pkts.len() - reservation.n;
            if reservation.soft {
                reservation.over += self.budget.force_take(extra);
                reservation.n += extra;
            } else {
                pkts.truncate(reservation.n);
                self.budget.dropped.fetch_add(extra, Ordering::Relaxed);
            }
        }
        // The budget already counts these packets; hand them over to the queue.
        reservation.n -= pkts.len();
        send_counted(&self.tx, &self.budget, (id, ep, pkts), |(_, _, p)| p.len())
    }
}

/// Room in the dataplane's underlay ingress queue, taken by [`UnderlayTx::reserve`].
///
/// Unused room is returned when this is dropped.
#[derive(Debug)]
pub struct IngressReservation {
    budget: Arc<PacketBudget>,
    n: usize,
    waited: bool,
    /// Taken with [`UnderlayTx::reserve_soft`].
    soft: bool,
    /// Packets admitted past the limit.
    over: usize,
}

impl IngressReservation {
    /// How many more packets this reservation has room for.
    pub fn len(&self) -> usize {
        self.n
    }

    /// Whether [`UnderlayTx::reserve`] had to wait for the dataplane to make room.
    pub fn waited(&self) -> bool {
        self.waited
    }

    /// Whether this reservation has no room left. A [soft](UnderlayTx::reserve_soft) one still
    /// admits packets sent against it.
    pub fn is_empty(&self) -> bool {
        self.n == 0
    }

    /// Whether this is a [soft](UnderlayTx::reserve_soft) reservation.
    pub fn is_soft(&self) -> bool {
        self.soft
    }

    /// How many of the packets sent against this reservation were admitted while the queue was
    /// past its limit (only a soft reservation does that). Packets beyond the reservation's room
    /// that still fit under the limit don't count.
    pub fn over_limit(&self) -> usize {
        self.over
    }

    /// Return all but `n` packets of room to the budget, so that other transports can use it.
    pub fn shrink_to(&mut self, n: usize) {
        if n < self.n {
            self.budget.release(self.n - n);
            self.n = n;
        }
    }
}

impl Drop for IngressReservation {
    fn drop(&mut self) {
        self.budget.release(self.n);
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
#[derive(Clone)]
struct UnderlayQueue {
    tx: Tx<ToUnderlay>,
    budget: Arc<PacketBudget>,
    /// Where crypto workers send instead, if the transport registered one.
    sink: Option<Arc<dyn UnderlaySink>>,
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

    /// Rung by the WireGuard endpoint's fast path when it has doorbells to process.
    doorbell: Arc<tokio::sync::Notify>,

    /// The crypto workers, if any. Dropped (stopping them) with the dataplane.
    crypto: Option<crypto::Pool>,
}

impl Drop for DataPlane {
    fn drop(&mut self) {
        // Stop the workers before the rest goes: they hold clones of the transports' queues.
        self.crypto.take();
    }
}

/// How long the crypto workers' WireGuard counts (encrypted packets, decryption failures) may
/// wait before being added to the metrics.
const STATS_FLUSH_INTERVAL: core::time::Duration = core::time::Duration::from_millis(100);

/// The most packets a step takes from overlay transports at once, with crypto workers. The
/// netstack sends one packet per batch, so this is what gives workers chunks to work on.
const OVERLAY_COALESCE_PKTS: usize = 64;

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

    /// What the dataplane shares with its crypto workers, if it has any.
    crypto: Option<Arc<crypto::Shared>>,
    /// When the crypto workers' WireGuard counts are next due to be collected, if they've done
    /// anything since they last were.
    stats_flush_at: Option<Instant>,
    /// Reused for delivering ring slots the dataplane task completes itself.
    deliver_buf: HashMap<OverlayTransportId, Vec<PacketMut>>,
}

impl CoreState {
    /// A copy of the configuration the crypto workers need.
    fn snapshot(&self) -> crypto::Snapshot {
        crypto::Snapshot {
            src_filter_in: self.sync.src_filter_in.clone(),
            packet_filter: self.sync.packet_filter.clone(),
            or_in: self.sync.or_in.clone(),
            ur_out: self.sync.ur_out.clone(),
            overlay: self.overlay_transports.clone(),
            underlay: self.underlay_transports.clone(),
        }
    }

    /// Give the crypto workers the current configuration. Call after changing it.
    fn publish(&self) {
        if let Some(crypto) = &self.crypto {
            crypto.snapshot.store(Arc::new(self.snapshot()));
        }
    }

    /// Note that crypto workers did something whose counts need collecting.
    fn crypto_used(&mut self) {
        if self.stats_flush_at.is_none() {
            self.stats_flush_at = Some(Instant::now() + STATS_FLUSH_INTERVAL);
        }
    }
}

/// [`DataPlane::inner`]'s guard: republishes the configuration to the crypto workers when the
/// caller is done changing it.
struct InnerGuard<'a>(tokio::sync::MutexGuard<'a, CoreState>);

impl core::ops::Deref for InnerGuard<'_> {
    type Target = crate::DataPlane;

    fn deref(&self) -> &Self::Target {
        &self.0.sync
    }
}

impl DerefMut for InnerGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0.sync
    }
}

impl Drop for InnerGuard<'_> {
    fn drop(&mut self) {
        self.0.publish();
    }
}

/// State that must be held during async polling.
struct PollState {
    /// Queue for packets entering the data plane ("coming down") from overlay transports.
    from_overlay: Rx<FromOverlay>,
    /// Queue for packets entering the data plane ("coming up") from underlay transports.
    from_underlay: Rx<FromUnderlay>,
    /// Packets crypto workers couldn't encrypt, to send through the WireGuard endpoint.
    seal_fallback: Rx<crypto::Fallback>,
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
    ///
    /// Uses the default [`CryptoConfig`]; see [`Self::with_crypto`].
    pub fn new(
        my_key: NodeKeyPair,
        metrics: Registered<crate::DataplaneMetrics>,
    ) -> (
        Self,
        Rx<DiscoBatch>,
        Rx<StunBatch>,
        watch::Receiver<ActivePeers>,
    ) {
        Self::with_crypto(my_key, metrics, CryptoConfig::default())
    }

    /// [`Self::new`], with crypto workers configured by `crypto`.
    ///
    /// With workers, WireGuard data on established sessions is encrypted and decrypted on
    /// dedicated threads, so the dataplane task is no longer limited to one core's worth of
    /// cipher throughput. See [`CryptoConfig`].
    pub fn with_crypto(
        my_key: NodeKeyPair,
        metrics: Registered<crate::DataplaneMetrics>,
        crypto: CryptoConfig,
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
            Some(queues.underlay_ingress_over_pkts.clone()),
        );
        let underlay_down = UnderlayTx {
            tx: underlay_tx,
            budget: ingress.clone(),
        };

        let (disco_tx, disco_rx) = mpsc::unbounded_channel();
        let (stun_tx, stun_rx) = mpsc::unbounded_channel();
        let (peer_tx, peer_rx) = watch::channel(Default::default());

        let (fallback_tx, fallback_rx) = mpsc::unbounded_channel();
        let doorbell = Arc::new(tokio::sync::Notify::new());
        let worker_metrics = metrics.registry().clone();
        let mut sync = crate::DataPlane::new(my_key, metrics);
        // Follow tokio's clock, so tests can pause and advance it. Unpaused, it's the system's.
        sync.set_clock(|| Instant::now().into_std());
        sync.wireguard.set_doorbell_waker({
            let doorbell = doorbell.clone();
            move || doorbell.notify_one()
        });

        let mut core = CoreState {
            sync,
            stun_out: stun_tx,
            disco_out: disco_tx,
            peer_activity_out: peer_tx,
            overlay_transports: Default::default(),
            underlay_transports: Default::default(),
            crypto: None,
            stats_flush_at: None,
            deliver_buf: HashMap::new(),
        };
        let pool = (crypto.workers > 0).then(|| {
            crypto::Pool::new(
                &crypto,
                core.sync.hot(),
                core.snapshot(),
                fallback_tx,
                &worker_metrics,
                &queues,
            )
        });
        core.crypto = pool.as_ref().map(|p| p.shared.clone());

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
            doorbell,
            crypto: pool,

            core_state: Mutex::new(core),

            poll_state: Mutex::new(PollState {
                from_overlay: overlay_down,
                from_underlay: underlay_up,
                seal_fallback: fallback_rx,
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
            None,
        );

        {
            let mut rest = self.core_state.lock().await;
            let queue = UnderlayQueue {
                tx,
                budget: budget.clone(),
                sink: None,
            };
            rest.underlay_transports.insert(id, queue);
            rest.publish();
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
            rest.publish();
        }

        self.transports_changed.notify_waiters();

        (id, self.overlay_up.clone(), rx)
    }

    /// Have crypto workers send the packets they encrypt for an underlay transport through `sink`,
    /// instead of queueing them for it, or (with `None`) stop. Returns false if there's no such
    /// transport.
    ///
    /// Packets the dataplane task sends still go through the transport's queue, so the transport
    /// must keep reading its [`UnderlayRx`]. The two paths aren't ordered relative to each other.
    /// That matters only where one inner flow's packets take both, which happens at the edges of
    /// a session: packets queued during a handshake are sent by the task when it completes, while
    /// later packets of the same flows may already be going out through the sink; likewise
    /// packets a worker hands back because the session expired under it. TCP sees that as brief
    /// reordering. Within each path, every flow's packets stay in order.
    ///
    /// Without crypto workers, the sink is never used.
    pub async fn set_underlay_sink(
        &self,
        id: UnderlayTransportId,
        sink: Option<Arc<dyn UnderlaySink>>,
    ) -> bool {
        let mut core = self.core_state.lock().await;
        let Some(queue) = core.underlay_transports.get_mut(&id) else {
            return false;
        };
        queue.sink = sink;
        core.publish();
        true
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
            Doorbell,
            SealFallback(crypto::Fallback),
            CryptoSpace,
            StatsFlush,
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
        let pool = self.crypto.as_ref().map(|p| &*p.shared);

        let select_result = {
            let (next_event, stats_flush_at) = {
                let state = self.core_state.lock().await;
                laps.lap(&m.lock_core_ns);
                (state.sync.next_event(), state.stats_flush_at)
            };
            laps.lap(&m.process_ns);

            let mut poll_state = self.poll_state.lock().await;
            laps.lap(&m.lock_poll_ns);

            let PollState {
                from_overlay: overlay_down,
                from_underlay: underlay_up,
                seal_fallback,
            } = &mut *poll_state;

            self.queues.overlay_down_batches.set(overlay_down.len());

            // With crypto workers, a full ring or tx queue stops this step taking more input of
            // that kind, so it backs up into the queues (and sockets) behind them.
            let (rx_room, tx_room) = pool.map_or((true, true), crypto::Shared::rooms);
            if !rx_room {
                m.steps_ring_full.inc();
            }
            if !tx_room {
                m.steps_tx_full.inc();
            }

            tokio::select! {
                overlay_pkts = overlay_down.recv(), if tx_room => {
                    let (overlay_id, mut overlay_pkts) = overlay_pkts.unwrap();
                    // Give the workers chunks: take whatever else is already waiting.
                    if pool.is_some() {
                        while overlay_pkts.len() < OVERLAY_COALESCE_PKTS
                            && let Ok((_, more)) = overlay_down.try_recv()
                        {
                            overlay_pkts.extend(more);
                        }
                    }
                    tracing::trace!(n_overlay_pkts = overlay_pkts.len());

                    SelectResult::OverlayDown((overlay_id, overlay_pkts))
                }

                underlay_pkts = underlay_up.recv(), if rx_room => {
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

                _ = self.doorbell.notified() => {
                    tracing::trace!("doorbell");

                    SelectResult::Doorbell
                }

                Some(fallback) = seal_fallback.recv() => {
                    tracing::trace!(peer = ?fallback.0, n_packets = fallback.1.len(), "seal fallback");

                    SelectResult::SealFallback(fallback)
                }

                _ = option_notified(pool.map(|p| &p.space)), if !(rx_room && tx_room) => {
                    tracing::trace!("crypto queues have room");

                    SelectResult::CryptoSpace
                }

                _ = option_sleep_until(stats_flush_at) => SelectResult::StatsFlush,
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
            SelectResult::Doorbell => m.steps_doorbell.inc(),
            SelectResult::SealFallback(_) => m.steps_seal_fallback.inc(),
            SelectResult::CryptoSpace => m.steps_crypto_space.inc(),
            SelectResult::StatsFlush => m.steps_stats_flush.inc(),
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
            SelectResult::OverlayDown((_overlay_id, overlay_down)) => match pool {
                None => {
                    let OutboundResult { to_peers, loopback } =
                        core.sync.process_outbound(overlay_down);

                    (Some(to_peers), Some(loopback))
                }
                Some(pool) => {
                    let (OutboundResult { to_peers, loopback }, fast) =
                        core.sync.process_outbound_split(overlay_down);
                    if !fast.is_empty() {
                        pool.dispatch_seal(fast, core.sync.now());
                        core.crypto_used();
                    }

                    (Some(to_peers), Some(loopback))
                }
            },
            SelectResult::UnderlayUp((underlay_id, ep, pkts)) => {
                let (to_local, to_peers, disco, stun) = match pool {
                    None => {
                        let InboundResult {
                            to_local,
                            to_peers,
                            disco,
                            stun,
                        } = core.sync.process_inbound_from(&ep, pkts);
                        (Some(to_local), to_peers, disco, stun)
                    }
                    Some(pool) => {
                        let (to_peers, disco, stun) =
                            inbound_parallel(&mut core, pool, m, &ep, pkts).await;
                        // Delivered through the ring.
                        (None, to_peers, disco, stun)
                    }
                };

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

                (Some(to_peers), to_local)
            }
            SelectResult::Event => {
                let to_peers = core.sync.process_events();
                possible_gc = true;

                (Some(to_peers), None)
            }
            SelectResult::Doorbell => (Some(core.sync.process_doorbells()), None),
            SelectResult::SealFallback((peer, packets)) => {
                (Some(core.sync.send_fallback(peer, packets)), None)
            }
            SelectResult::TransportsChanged
            | SelectResult::CryptoSpace
            | SelectResult::StatsFlush => (None, None),
        };

        // The workers' WireGuard counts accumulate in the endpoint; collect them now and then.
        if core.stats_flush_at.is_some_and(|at| at <= Instant::now()) {
            core.stats_flush_at = None;
            core.sync.record_tunnel_stats();
        }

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
        InnerGuard(self.core_state.lock().await)
    }
}

/// Process a batch from an underlay transport with crypto workers: fast-path runs go to the
/// workers, slow-path runs are processed here, and each takes the next ring slot so data is
/// delivered in arrival order. Returns packets for underlay transports, and disco and STUN.
async fn inbound_parallel(
    core: &mut CoreState,
    pool: &crypto::Shared,
    m: &StepMetrics,
    ep: &DynEndpoint,
    packets: Vec<PacketMut>,
) -> (
    underlay_router::outbound::Result,
    Vec<PacketMut>,
    Vec<PacketMut>,
) {
    let (wireguard, disco, stun) = core.sync.classify_inbound(crate::is_derp(ep), packets);
    let mut to_peers = HashMap::new();
    let mut used = false;
    let now = core.sync.now();
    for run in core.sync.split_fast(wireguard) {
        let n = match &run {
            WgRun::Fast(_, packets) | WgRun::Slow(packets) => packets.len(),
        };
        // Only waits if every slot is taken: the step checked there was room for packets.
        let (ticket, waited) = pool.reserve(n).await;
        if waited {
            m.ring_slot_waits.inc();
        }
        match run {
            WgRun::Fast(key, packets) => {
                pool.dispatch_open(ticket, key, packets, now);
                used = true;
            }
            WgRun::Slow(packets) => {
                let (to_local, more) = core.sync.recv_slow(packets);
                merge_underlay(&mut to_peers, more);
                pool.complete_local(ticket, to_local, n, &mut core.deliver_buf);
            }
        }
    }
    if used {
        core.crypto_used();
    }
    (to_peers, disco, stun)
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
                slf.publish();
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
                slf.publish();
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

async fn option_notified(notify: Option<&tokio::sync::Notify>) {
    match notify {
        Some(notify) => notify.notified().await,
        None => core::future::pending().await,
    }
}

/// Add `more` to the packets in `into`.
fn merge_underlay(
    into: &mut underlay_router::outbound::Result,
    more: underlay_router::outbound::Result,
) {
    for (key, packets) in more {
        into.entry(key).or_default().extend(packets);
    }
}

#[cfg(test)]
mod parallel_tests;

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

    /// A transport that reserves room waits for the dataplane instead of dropping, never queues
    /// past the limit, and returns room it doesn't use.
    #[tokio::test(start_paused = true)]
    async fn underlay_ingress_reservations_wait_for_room() {
        let registry = MetricsRegistry::default();
        let (dp, _disco, _stun, _active) =
            DataPlane::new(NodeKeyPair::random(), registry.register());
        dp.set_underlay_ingress_limit(4);
        let (id, _to_underlay, tx) = dp.new_underlay_transport().await;

        let ep = DynEndpoint::udp("192.0.2.1:41641".parse().unwrap());
        let batch = |n: usize| (id, ep.clone(), packets(n));
        let queued = || dp.ingress.queued.load(Ordering::SeqCst);

        // A reservation takes what fits, without waiting.
        let mut r = tx.reserve(3).await.unwrap();
        assert_eq!((r.len(), r.waited()), (3, false));
        assert_eq!(queued(), 3);

        // Shrinking returns room; a further reservation is capped by what's left.
        r.shrink_to(2);
        assert_eq!(queued(), 2);
        let r2 = tx.reserve(8).await.unwrap();
        assert_eq!(r2.len(), 2);
        assert_eq!(queued(), 4);

        // Sending against a reservation doesn't count the packets twice. Packets beyond it are
        // dropped and counted, as with `send`.
        tx.send_reserved(&mut r, batch(3)).unwrap();
        assert!(r.is_empty());
        assert_eq!(queued(), 4);
        assert_eq!(dp.ingress.dropped.load(Ordering::Relaxed), 1);

        // The queue is full, so the next reservation waits...
        let wait = core::time::Duration::from_millis(10);
        assert!(tokio::time::timeout(wait, tx.reserve(1)).await.is_err());

        // ...until dropping an unused reservation makes room.
        drop(r2);
        assert_eq!(queued(), 2);
        let r3 = tx.reserve(8).await.unwrap();
        assert_eq!(r3.len(), 2);

        // A waiting reservation is woken when the dataplane takes queued packets.
        let waiter = tokio::spawn({
            let tx = tx.clone();
            async move {
                let r = tx.reserve(8).await.unwrap();
                (r.len(), r.waited())
            }
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        dp.step().await;
        assert_eq!(waiter.await.unwrap(), (2, true));
        drop(r3);
        assert_eq!(queued(), 0);
        assert_eq!(depth(&registry, "underlay_ingress_pkts").0, 0);

        // Once the dataplane is gone, waiting reservations give up.
        let full = tx.reserve(4).await.unwrap();
        assert_eq!(full.len(), 4);
        let waiter = tokio::spawn({
            let tx = tx.clone();
            async move { tx.reserve(1).await.is_none() }
        });
        tokio::task::yield_now().await;
        drop(dp);
        assert!(waiter.await.unwrap());
        drop(full);
    }

    /// A soft reservation admits everything sent against it, so the queue can pass its limit by
    /// what one read returns beyond its room, but no more is granted until the queue drains
    /// back under the limit, and nothing is dropped.
    #[tokio::test(start_paused = true)]
    async fn underlay_ingress_soft_reservations_overshoot_boundedly() {
        let registry = MetricsRegistry::default();
        let (dp, _disco, _stun, _active) =
            DataPlane::new(NodeKeyPair::random(), registry.register());
        dp.set_underlay_ingress_limit(4);
        let (id, _to_underlay, tx) = dp.new_underlay_transport().await;

        let ep = DynEndpoint::udp("192.0.2.1:41641".parse().unwrap());
        let batch = |n: usize| (id, ep.clone(), packets(n));
        let queued = || dp.ingress.queued.load(Ordering::SeqCst);
        let over = || depth(&registry, "underlay_ingress_over_pkts");
        let wait = core::time::Duration::from_millis(10);

        // Room for 2 reads (messages), which return 9 datagrams: all are admitted, 5 past the
        // limit.
        let mut r = tx.reserve_soft(2).await.unwrap();
        assert!(r.is_soft());
        assert_eq!((r.len(), queued()), (2, 2));
        tx.send_reserved(&mut r, batch(7)).unwrap();
        tx.send_reserved(&mut r, batch(2)).unwrap();
        assert_eq!((queued(), r.over_limit()), (9, 5));
        drop(r);
        assert_eq!(queued(), 9);
        assert_eq!(over(), (5, 5));

        // Over the limit, no reservation of either kind is granted.
        assert!(
            tokio::time::timeout(wait, tx.reserve_soft(2))
                .await
                .is_err()
        );
        assert!(tokio::time::timeout(wait, tx.reserve(1)).await.is_err());

        // The dataplane takes the first batch, leaving the queue under the limit.
        dp.step().await;
        assert_eq!(queued(), 2);
        assert_eq!(over(), (0, 5));

        // Granted again. Packets past the reservation's room but under the limit don't count as
        // over it.
        let mut r = tx.reserve_soft(1).await.unwrap();
        assert_eq!((r.len(), queued()), (1, 3));
        tx.send_reserved(&mut r, batch(2)).unwrap();
        assert_eq!((queued(), r.over_limit()), (4, 0));
        drop(r);
        dp.step().await;
        dp.step().await;
        assert_eq!(queued(), 0);

        // Room a read doesn't use is given back, as with `reserve`.
        let mut r = tx.reserve_soft(3).await.unwrap();
        r.shrink_to(1);
        assert_eq!(queued(), 1);
        tx.send_reserved(&mut r, batch(1)).unwrap();
        assert_eq!((queued(), r.over_limit()), (1, 0));
        dp.step().await;

        // A strict reservation still drops what it has no room for.
        let mut strict = tx.reserve(1).await.unwrap();
        assert!(!strict.is_soft());
        tx.send_reserved(&mut strict, batch(3)).unwrap();
        assert_eq!(queued(), 1);
        assert_eq!(dp.ingress.dropped.load(Ordering::Relaxed), 2);
        dp.step().await;

        // Nothing sent against a soft reservation was dropped.
        assert_eq!(drops(&registry), 2);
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
