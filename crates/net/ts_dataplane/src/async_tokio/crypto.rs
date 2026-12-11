//! Crypto workers: WireGuard encryption and decryption on dedicated OS threads.
//!
//! The dataplane task stays the single owner of the WireGuard [`Endpoint`](ts_tunnel::Endpoint)
//! and of everything else that changes. For data on established sessions it only classifies and
//! dispatches; the workers do the AEAD work through the endpoint's [`HotPath`]:
//!
//! - **Receive.** The task splits each underlay batch into runs of one receiver ID (see
//!   [`crate::DataPlane::split_fast`]), reserves the next slot of the [`ReleaseRing`] for each run,
//!   and hands fast runs to the least loaded worker. Slow runs (handshakes, data for sessions that
//!   aren't established) are processed by the task itself, and their output is put in their slot
//!   too, so data stays in arrival order across both paths. A worker decrypts its chunk, then
//!   unpads, filters and routes it with [`InboundPolicy`] against a [`Snapshot`] of the
//!   dataplane's configuration, then completes its slot. Whichever thread completes the head slot
//!   delivers every completed chunk, in order, to the overlay transports.
//! - **Transmit.** The task routes packets to peers as before, and hands those for peers with a
//!   current send key to a worker chosen by a hash of each packet's inner flow, so one flow is
//!   always sealed by one worker, in order. The worker seals the chunk and, if its underlay
//!   transport has an [`UnderlaySink`], sends it there itself (blocking while the transport is
//!   full); otherwise it queues it for the transport. If the key expired or went away in the
//!   meantime, it hands the packets back to the task, which sends them through the endpoint
//!   (queueing them and handshaking).
//! - **Timers.** Where the endpoint would update keepalive or rotation timers, the fast path
//!   rings a doorbell instead, and the endpoint wakes the task to process it.
//!
//! Everything in between is bounded: the ring by packets (backpressure: the task stops reading
//! its underlay input while it's full), and packets queued for sealing (the task stops reading its
//! overlay input). Neither adds a place where packets are dropped. A packet counts against the
//! sealing budget until its worker has sent or queued it, so a worker blocked on a full sink
//! pushes back on the overlay too. While it's blocked, it doesn't decrypt either: chunks already
//! queued for it wait, though new ones go to less loaded workers.

use std::{
    collections::{HashMap, VecDeque},
    hash::Hasher,
    sync::{
        Arc, Mutex, OnceLock, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering, fence},
    },
    thread,
    time::{Duration, Instant},
};

use arc_swap::ArcSwap;
use ts_metrics::{metric_set, metrics::Gauge, registry::Registered};
use ts_packet::PacketMut;
use ts_transport::{OverlayTransportId, PeerId, UnderlayTransportId};
use ts_tunnel::{HotPath, RecvKey};

use super::{QueueMetrics, ToOverlay, Tx, UnderlayQueue, UnderlaySink, UnderlaySinkWriter};
use crate::{
    DataplaneMetrics, FastSeal, InboundPolicy, overlay_router,
    ring::{Drain, ReleaseRing, Ticket},
    route_to_underlay, underlay_router,
};

/// Settings for the crypto worker pool. See [`DataPlane::with_crypto`](super::DataPlane::with_crypto).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoConfig {
    /// Worker threads. `0` keeps all encryption and decryption on the dataplane task, as before
    /// the pool existed.
    pub workers: usize,
    /// Most received packets in flight between the dataplane task and delivery: queued for a
    /// worker, being decrypted, or decrypted and waiting for an earlier chunk. While this many
    /// are in flight, the dataplane task stops taking batches from underlay transports, which
    /// then back up into the bounded underlay ingress queue and the kernel's socket buffers.
    pub ring_packets: usize,
    /// Most outbound packets queued for workers to encrypt. While this many are queued, the
    /// dataplane task stops taking batches from overlay transports.
    pub tx_packets: usize,
    /// How long an idle worker spins, looking for work, before it sleeps. A sleeping worker
    /// costs the dataplane task a wakeup (a futex syscall) to restart, and the worker a few
    /// microseconds to get going again.
    pub spin: Duration,
}

impl CryptoConfig {
    /// The most workers [`Self::default_workers`] picks.
    pub const MAX_DEFAULT_WORKERS: usize = 4;
    /// The default for [`Self::ring_packets`].
    pub const DEFAULT_RING_PACKETS: usize = 256;
    /// The default for [`Self::tx_packets`].
    pub const DEFAULT_TX_PACKETS: usize = 256;
    /// The default for [`Self::spin`].
    pub const DEFAULT_SPIN: Duration = Duration::from_micros(50);

    /// The default worker count: none with fewer than 4 CPUs, otherwise half of them, at most
    /// [`Self::MAX_DEFAULT_WORKERS`].
    ///
    /// The rest of the dataplane (the netstack, the dataplane task, the UDP underlay and the
    /// application) needs about 3–4 busy cores at the throughput 4 workers can encrypt and
    /// decrypt (one core of ChaCha20-Poly1305 is about 11 Gbit/s), so more workers would only
    /// idle. On small machines a pool just adds thread hand-offs, and the dataplane task can
    /// keep up on its own.
    pub fn default_workers() -> usize {
        let cpus = thread::available_parallelism().map_or(1, usize::from);
        Self::workers_for(cpus)
    }

    fn workers_for(cpus: usize) -> usize {
        if cpus < 4 {
            0
        } else {
            (cpus / 2).min(Self::MAX_DEFAULT_WORKERS)
        }
    }

    /// No workers: everything stays on the dataplane task.
    pub fn inline() -> Self {
        Self {
            workers: 0,
            ..Self::default()
        }
    }
}

impl Default for CryptoConfig {
    fn default() -> Self {
        Self {
            workers: Self::default_workers(),
            ring_packets: Self::DEFAULT_RING_PACKETS,
            tx_packets: Self::DEFAULT_TX_PACKETS,
            spin: Self::DEFAULT_SPIN,
        }
    }
}

/// The per-worker busy counters, which can't share a name.
const BUSY_COUNTERS: usize = 8;

metric_set! {
    /// What the crypto workers did. Each worker writes its own shard, so these are sums over
    /// workers, except for the `worker<i>_busy_ns` counters, which break `busy_ns` down by
    /// worker for the first eight.
    pub struct CryptoMetrics: "crypto" {
        /// Worker threads running: a gauge, so it reads as the pool size at any time.
        pub workers: Gauge,
        /// Time spent on jobs, over all workers. Divided by workers × wall time, the pool's
        /// utilisation.
        pub busy_ns: Counter,
        /// Time spent decrypting, including the replay check.
        pub open_ns: Counter,
        /// Time spent unpadding, filtering and routing decrypted packets.
        pub filter_ns: Counter,
        /// Time spent completing ring slots, including delivering chunks when this worker
        /// drained the ring.
        pub drain_ns: Counter,
        /// Time spent encrypting.
        pub seal_ns: Counter,
        /// Time spent handing encrypted packets to underlay transports: queueing them, or sending
        /// them through the transport's [`UnderlaySink`], including any time blocked there
        /// waiting for the transport to have room.
        pub send_ns: Counter,
        /// Encrypted packets sent through an [`UnderlaySink`], rather than queued for the
        /// transport's task.
        pub sink_pkts: Counter,
        /// Calls to [`UnderlaySinkWriter::send`]. Divided into `sink_pkts`, packets per call.
        pub sink_batches: Counter,
        /// Chunks decrypted.
        pub open_chunks: Counter,
        /// Packets in the chunks decrypted. Divided by `open_chunks`, the mean chunk size.
        pub open_pkts: Counter,
        /// Chunks encrypted.
        pub seal_chunks: Counter,
        /// Packets in the chunks encrypted.
        pub seal_pkts: Counter,
        /// Ring slots released to overlay transports by a worker (rather than by the dataplane
        /// task, which drains when it completes a slow-path slot).
        pub released_chunks: Counter,
        /// Outbound packets a worker couldn't encrypt, because the peer's send key expired or
        /// went away after the dataplane task dispatched them. They go back to the task, which
        /// sends them through the WireGuard endpoint.
        pub seal_fallback_pkts: Counter,
        /// Times a worker went to sleep after spinning idle.
        pub parks: Counter,
        /// [`Self::busy_ns`] of worker 0.
        pub worker0_busy_ns: Counter,
        /// [`Self::busy_ns`] of worker 1.
        pub worker1_busy_ns: Counter,
        /// [`Self::busy_ns`] of worker 2.
        pub worker2_busy_ns: Counter,
        /// [`Self::busy_ns`] of worker 3.
        pub worker3_busy_ns: Counter,
        /// [`Self::busy_ns`] of worker 4.
        pub worker4_busy_ns: Counter,
        /// [`Self::busy_ns`] of worker 5.
        pub worker5_busy_ns: Counter,
        /// [`Self::busy_ns`] of worker 6.
        pub worker6_busy_ns: Counter,
        /// [`Self::busy_ns`] of worker 7.
        pub worker7_busy_ns: Counter,
    }
}

impl CryptoMetrics {
    fn worker_busy(&self, worker: usize) -> Option<&ts_metrics::metrics::Counter> {
        const _: () = assert!(BUSY_COUNTERS == 8);
        Some(match worker {
            0 => &self.worker0_busy_ns,
            1 => &self.worker1_busy_ns,
            2 => &self.worker2_busy_ns,
            3 => &self.worker3_busy_ns,
            4 => &self.worker4_busy_ns,
            5 => &self.worker5_busy_ns,
            6 => &self.worker6_busy_ns,
            7 => &self.worker7_busy_ns,
            _ => return None,
        })
    }
}

/// The dataplane configuration the workers read: a copy, republished whenever the dataplane
/// task's changes.
pub(crate) struct Snapshot {
    pub(crate) src_filter_in: Arc<ts_bart::Table<PeerId>>,
    pub(crate) packet_filter: Arc<dyn ts_packetfilter::Filter + Send + Sync>,
    pub(crate) or_in: overlay_router::inbound::Router,
    pub(crate) ur_out: underlay_router::outbound::Router,
    pub(crate) overlay: HashMap<OverlayTransportId, Tx<ToOverlay>>,
    pub(crate) underlay: HashMap<UnderlayTransportId, UnderlayQueue>,
}

impl Snapshot {
    fn policy(&self) -> InboundPolicy<'_> {
        InboundPolicy {
            src_filter_in: &self.src_filter_in,
            packet_filter: &*self.packet_filter,
            or_in: &self.or_in,
        }
    }
}

/// One ring slot's output: decrypted packets for each overlay transport.
pub(crate) struct RxChunk {
    to_local: overlay_router::inbound::Result,
    /// Packets reserved for the slot, for the depth gauge.
    reserved: usize,
}

/// Packets the dataplane task must send through the WireGuard endpoint after all.
pub(crate) type Fallback = (PeerId, Vec<PacketMut>);

/// Work for a crypto worker. `now` is the dataplane's time when it dispatched the job, which the
/// worker checks expiry and rotation against: it's never staler than the decision to use the fast
/// path, and it follows the dataplane's clock (tokio's, which tests can pause).
enum Job {
    Open {
        ticket: Ticket,
        key: Arc<RecvKey>,
        packets: Vec<PacketMut>,
        now: Instant,
    },
    Seal(FastSeal, Instant),
}

/// A worker's queue, and what it takes to wake it.
struct WorkerQueue {
    jobs: Mutex<VecDeque<Job>>,
    /// `jobs.len()`, readable without the lock.
    len: AtomicUsize,
    /// Set while the worker is (about to be) parked.
    parked: AtomicBool,
    thread: OnceLock<thread::Thread>,
}

impl WorkerQueue {
    fn push(&self, job: Job) {
        {
            let mut jobs = self.jobs.lock().unwrap_or_else(PoisonError::into_inner);
            jobs.push_back(job);
            self.len.store(jobs.len(), Ordering::SeqCst);
        }
        // SeqCst with the worker's `parked` store and `len` load: either it sees our job, or we
        // see it parked and wake it.
        if self.parked.load(Ordering::SeqCst)
            && let Some(thread) = self.thread.get()
        {
            thread.unpark();
        }
    }

    /// Move every queued job into `out`.
    fn take(&self, out: &mut VecDeque<Job>) {
        let mut jobs = self.jobs.lock().unwrap_or_else(PoisonError::into_inner);
        core::mem::swap(&mut *jobs, out);
        self.len.store(0, Ordering::SeqCst);
    }

    fn len(&self) -> usize {
        self.len.load(Ordering::Relaxed)
    }
}

/// State shared by the dataplane and its workers.
pub(crate) struct Shared {
    pub(crate) snapshot: ArcSwap<Snapshot>,
    ring: ReleaseRing<RxChunk>,
    /// Packets dispatched for sealing and not yet sealed.
    tx_queued: AtomicUsize,
    tx_limit: usize,
    /// Set by the dataplane task when it's waiting for room in the ring or the tx budget.
    space_waiter: AtomicBool,
    /// Wakes the dataplane task once there's room again.
    pub(crate) space: tokio::sync::Notify,
    fallback: Tx<Fallback>,
    shutdown: AtomicBool,
    queues: Vec<Arc<WorkerQueue>>,
    /// Where to look first for the least loaded worker.
    next_rx: AtomicUsize,
    ring_gauge: Gauge,
    tx_gauge: Gauge,
    jobs_gauge: Gauge,
    spin: Duration,
}

/// The crypto worker pool. Dropping it stops and joins the workers.
pub(crate) struct Pool {
    pub(crate) shared: Arc<Shared>,
    threads: Vec<thread::JoinHandle<()>>,
}

impl core::fmt::Debug for Pool {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Pool")
            .field("workers", &self.threads.len())
            .field("ring", &self.shared.ring)
            .finish_non_exhaustive()
    }
}

impl Pool {
    /// Start `config.workers` workers, which must be at least one.
    pub(crate) fn new(
        config: &CryptoConfig,
        hot: &HotPath,
        snapshot: Snapshot,
        fallback: Tx<Fallback>,
        registry: &ts_metrics::registry::MetricsRegistry,
        queues: &QueueMetrics,
    ) -> Self {
        assert!(config.workers > 0, "a pool needs workers");
        let worker_queues: Vec<_> = (0..config.workers)
            .map(|_| {
                Arc::new(WorkerQueue {
                    jobs: Mutex::default(),
                    len: AtomicUsize::new(0),
                    parked: AtomicBool::new(false),
                    thread: OnceLock::new(),
                })
            })
            .collect();
        let ring_packets = config.ring_packets.max(1);
        let shared = Arc::new(Shared {
            snapshot: ArcSwap::from_pointee(snapshot),
            // Twice the packet limit in slots: a slot per packet in the worst case, plus room
            // for the rest of the batch that took the ring to its limit.
            ring: ReleaseRing::new(2 * ring_packets, ring_packets),
            tx_queued: AtomicUsize::new(0),
            tx_limit: config.tx_packets.max(1),
            space_waiter: AtomicBool::new(false),
            space: tokio::sync::Notify::new(),
            fallback,
            shutdown: AtomicBool::new(false),
            queues: worker_queues.clone(),
            next_rx: AtomicUsize::new(0),
            ring_gauge: queues.crypto_ring_pkts.clone(),
            tx_gauge: queues.crypto_tx_pkts.clone(),
            jobs_gauge: queues.crypto_jobs.clone(),
            spin: config.spin,
        });

        let threads = worker_queues
            .iter()
            .enumerate()
            .map(|(i, queue)| {
                let worker = Worker {
                    index: i,
                    shared: shared.clone(),
                    queue: queue.clone(),
                    hot: hot.clone(),
                    metrics: registry.register(),
                    crypto: registry.register(),
                    deliver: HashMap::new(),
                    writers: HashMap::new(),
                    writers_snapshot: 0,
                };
                let handle = thread::Builder::new()
                    .name(format!("ts-crypto-{i}"))
                    .spawn(move || worker.run())
                    .expect("spawning a crypto worker");
                // Set before any job can be queued: the pool isn't shared yet.
                queue
                    .thread
                    .set(handle.thread().clone())
                    .expect("each worker's thread is set once");
                handle
            })
            .collect();

        Self { shared, threads }
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        self.shared.shutdown.store(true, Ordering::SeqCst);
        for handle in &self.threads {
            handle.thread().unpark();
        }
        for handle in self.threads.drain(..) {
            if handle.join().is_err() {
                tracing::error!("crypto worker panicked");
            }
        }
    }
}

impl Shared {
    /// Whether the dataplane task may take another underlay batch and another overlay batch.
    /// If not, arms [`Self::space`] to wake it once it may.
    pub(crate) fn rooms(&self) -> (bool, bool) {
        let room = || (self.ring.has_room(), self.tx_room());
        let rooms = room();
        if rooms == (true, true) {
            return rooms;
        }
        self.space_waiter.store(true, Ordering::Relaxed);
        // Pairs with the fence in `released`: either we see their release, or they see us
        // waiting.
        fence(Ordering::SeqCst);
        room()
    }

    fn tx_room(&self) -> bool {
        self.tx_queued.load(Ordering::Relaxed) < self.tx_limit
    }

    /// Called after freeing room in the ring or the tx budget: wake the dataplane task if it's
    /// waiting for it.
    fn released(&self) {
        fence(Ordering::SeqCst);
        if self.space_waiter.load(Ordering::Relaxed)
            && self.space_waiter.swap(false, Ordering::Relaxed)
        {
            self.space.notify_one();
        }
    }

    /// Reserve a ring slot for a run of `pkts` packets from a batch the dataplane task has
    /// already taken, waiting if every slot is taken.
    pub(crate) async fn reserve(&self, pkts: usize) -> (Ticket, bool) {
        let mut waited = false;
        loop {
            if let Some(ticket) = self.ring.try_reserve_slot(pkts) {
                self.ring_gauge.add(pkts);
                return (ticket, waited);
            }
            waited = true;
            let notified = self.space.notified();
            self.space_waiter.store(true, Ordering::Relaxed);
            fence(Ordering::SeqCst);
            if self.ring.has_slot() {
                continue;
            }
            notified.await;
        }
    }

    /// Have the least loaded worker decrypt a run of fast-path packets into its slot.
    pub(crate) fn dispatch_open(
        &self,
        ticket: Ticket,
        key: Arc<RecvKey>,
        packets: Vec<PacketMut>,
        now: Instant,
    ) {
        let n = self.queues.len();
        let start = self.next_rx.fetch_add(1, Ordering::Relaxed);
        let best = (0..n)
            .map(|i| (start + i) % n)
            .min_by_key(|&i| self.queues[i].len())
            .unwrap_or(0);
        self.jobs_gauge.add(1);
        self.queues[best].push(Job::Open {
            ticket,
            key,
            packets,
            now,
        });
    }

    /// Fill a slot the dataplane task processed itself (slow-path data), releasing whatever
    /// that completes.
    pub(crate) fn complete_local(
        &self,
        ticket: Ticket,
        to_local: overlay_router::inbound::Result,
        reserved: usize,
        buf: &mut HashMap<OverlayTransportId, Vec<PacketMut>>,
    ) {
        let snapshot = self.snapshot.load();
        let mut deliver = Deliver {
            snapshot: &snapshot,
            buf,
            gauge: &self.ring_gauge,
        };
        let released = self
            .ring
            .complete(ticket, RxChunk { to_local, reserved }, &mut deliver);
        if released > 0 {
            self.released();
        }
    }

    /// Have workers seal outbound packets: each packet goes to the worker its inner flow hashes
    /// to, keeping the packets' order within each worker.
    pub(crate) fn dispatch_seal(&self, batches: Vec<FastSeal>, now: Instant) {
        let n = self.queues.len();
        for batch in batches {
            let pkts = batch.packets.len();
            self.tx_queued.fetch_add(pkts, Ordering::Relaxed);
            self.tx_gauge.add(pkts);
            if n == 1 {
                self.jobs_gauge.add(1);
                self.queues[0].push(Job::Seal(batch, now));
                continue;
            }
            let mut per_worker: Vec<Vec<PacketMut>> = (0..n).map(|_| vec![]).collect();
            for packet in batch.packets {
                per_worker[flow_worker(packet.as_ref(), n)].push(packet);
            }
            for (i, packets) in per_worker.into_iter().enumerate() {
                if packets.is_empty() {
                    continue;
                }
                self.jobs_gauge.add(1);
                self.queues[i].push(Job::Seal(
                    FastSeal {
                        peer_id: batch.peer_id,
                        peer: batch.peer.clone(),
                        packets,
                    },
                    now,
                ));
            }
        }
    }
}

/// Delivers released chunks to overlay transports, one batch per transport per drain.
struct Deliver<'a> {
    snapshot: &'a Snapshot,
    buf: &'a mut HashMap<OverlayTransportId, Vec<PacketMut>>,
    gauge: &'a Gauge,
}

impl Drain<RxChunk> for Deliver<'_> {
    fn release(&mut self, chunk: RxChunk) {
        self.gauge.sub(chunk.reserved);
        for (id, packets) in chunk.to_local {
            match self.buf.get_mut(&id) {
                Some(buf) => buf.extend(packets),
                None => {
                    self.buf.insert(id, packets);
                }
            }
        }
    }

    fn flush(&mut self) {
        for (id, packets) in self.buf.drain() {
            if packets.is_empty() {
                continue;
            }
            // Like `write_to_overlay`: an unknown transport's packets are dropped, and a closed
            // one is the dataplane task's to remove.
            if let Some(queue) = self.snapshot.overlay.get(&id) {
                queue.send(packets).ok();
            }
        }
    }
}

/// A worker's writer for a sink, with the sink it came from.
type SinkWriter = (Arc<dyn UnderlaySink>, Box<dyn UnderlaySinkWriter>);

struct Worker {
    index: usize,
    shared: Arc<Shared>,
    queue: Arc<WorkerQueue>,
    hot: HotPath,
    metrics: Registered<DataplaneMetrics>,
    crypto: Registered<CryptoMetrics>,
    deliver: HashMap<OverlayTransportId, Vec<PacketMut>>,
    /// This worker's writer for each transport's sink, with the sink it came from.
    writers: HashMap<UnderlayTransportId, SinkWriter>,
    /// The snapshot `writers` was last checked against, by address.
    writers_snapshot: usize,
}

impl Worker {
    fn run(mut self) {
        self.crypto.workers.set(1);
        let mut jobs = VecDeque::new();
        loop {
            self.queue.take(&mut jobs);
            if !jobs.is_empty() {
                self.shared.jobs_gauge.sub(jobs.len());
                for job in jobs.drain(..) {
                    self.run_job(job);
                }
                continue;
            }
            if self.shared.shutdown.load(Ordering::Acquire) {
                return;
            }
            if self.spin() {
                continue;
            }

            self.queue.parked.store(true, Ordering::SeqCst);
            if self.queue.len.load(Ordering::SeqCst) == 0
                && !self.shared.shutdown.load(Ordering::SeqCst)
            {
                self.crypto.parks.inc();
                thread::park();
            }
            self.queue.parked.store(false, Ordering::Relaxed);
        }
    }

    /// Spin for up to the configured time, returning whether work arrived.
    fn spin(&self) -> bool {
        let deadline = Instant::now() + self.shared.spin;
        loop {
            // Reading the clock costs more than a check, so check a few times per read.
            for _ in 0..64 {
                if self.queue.len() > 0 {
                    return true;
                }
                core::hint::spin_loop();
            }
            if Instant::now() >= deadline || self.shared.shutdown.load(Ordering::Relaxed) {
                return false;
            }
        }
    }

    fn run_job(&mut self, job: Job) {
        let start = Instant::now();
        let end = match job {
            Job::Open {
                ticket,
                key,
                packets,
                now,
            } => self.open(start, now, ticket, &key, packets),
            Job::Seal(batch, now) => self.seal(start, now, batch),
        };
        let busy = end.duration_since(start).as_nanos() as usize;
        self.crypto.busy_ns.add(busy);
        if let Some(counter) = self.crypto.worker_busy(self.index) {
            counter.add(busy);
        }
    }

    /// Decrypt, filter and route a chunk, then complete its slot. Returns when it finished.
    fn open(
        &mut self,
        start: Instant,
        now: Instant,
        ticket: Ticket,
        key: &RecvKey,
        mut packets: Vec<PacketMut>,
    ) -> Instant {
        let reserved = ticket.pkts();
        self.crypto.open_chunks.inc();
        self.crypto.open_pkts.add(packets.len());

        let results = self.hot.open_chunk(key, now, &mut packets);
        let mut results = results.iter();
        // Keepalives are empty, and the endpoint doesn't deliver them either.
        packets.retain(|p| results.next().is_some_and(Result::is_ok) && !p.is_empty());
        let opened = Instant::now();

        let snapshot = self.shared.snapshot.load();
        let to_local = snapshot
            .policy()
            .deliver(&self.metrics, [(key.peer(), packets)]);
        let filtered = Instant::now();

        let mut deliver = Deliver {
            snapshot: &snapshot,
            buf: &mut self.deliver,
            gauge: &self.shared.ring_gauge,
        };
        let released =
            self.shared
                .ring
                .complete(ticket, RxChunk { to_local, reserved }, &mut deliver);
        if released > 0 {
            self.crypto.released_chunks.add(released);
            self.shared.released();
        }
        let end = Instant::now();

        self.crypto
            .open_ns
            .add(opened.duration_since(start).as_nanos() as usize);
        self.crypto
            .filter_ns
            .add(filtered.duration_since(opened).as_nanos() as usize);
        self.crypto
            .drain_ns
            .add(end.duration_since(filtered).as_nanos() as usize);
        end
    }

    /// Seal a chunk and queue it for its underlay transport, or hand it back to the dataplane
    /// task. Returns when it finished.
    fn seal(&mut self, start: Instant, now: Instant, mut batch: FastSeal) -> Instant {
        let n = batch.packets.len();
        let sealed = self.hot.seal_chunk(&batch.peer, now, &mut batch.packets);
        let after_seal = Instant::now();
        match sealed {
            Ok(()) => {
                self.crypto.seal_chunks.inc();
                self.crypto.seal_pkts.add(n);
                let snapshot = self.shared.snapshot.load();
                self.prune_writers(&snapshot);
                let out = route_to_underlay(
                    &snapshot.ur_out,
                    &self.metrics,
                    [(batch.peer_id, batch.packets)],
                );
                for ((transport, ep), packets) in out {
                    // Like `write_to_underlay`: an unknown transport's packets are dropped, and a
                    // closed one is the dataplane task's to remove.
                    let Some(queue) = snapshot.underlay.get(&transport) else {
                        continue;
                    };
                    let packets = match &queue.sink {
                        Some(sink) => match self.sink_send(transport, sink, &ep, packets) {
                            Ok(()) => continue,
                            // The sink can't take them; the transport's task may.
                            Err(rest) => rest,
                        },
                        None => packets,
                    };
                    if let Ok(dropped) = queue.send((ep, packets))
                        && dropped > 0
                    {
                        self.metrics.drop_egress_full.add(dropped);
                    }
                }
            }
            Err(e) => {
                tracing::debug!(error = ?e, peer = ?batch.peer_id, "fast path can't seal, handing back");
                self.crypto.seal_fallback_pkts.add(n);
                // Only fails once the dataplane is gone, and the packets with it.
                self.shared
                    .fallback
                    .send((batch.peer_id, batch.packets))
                    .ok();
            }
        }
        self.shared.tx_queued.fetch_sub(n, Ordering::Relaxed);
        self.shared.tx_gauge.sub(n);
        self.shared.released();
        let end = Instant::now();

        self.crypto
            .seal_ns
            .add(after_seal.duration_since(start).as_nanos() as usize);
        self.crypto
            .send_ns
            .add(end.duration_since(after_seal).as_nanos() as usize);
        end
    }
}

impl Worker {
    /// Once the configuration has changed, drop writers for sinks that are gone, so whatever
    /// they hold (such as sockets) doesn't live as long as the worker.
    fn prune_writers(&mut self, snapshot: &Arc<Snapshot>) {
        let at = Arc::as_ptr(snapshot) as usize;
        if at == self.writers_snapshot || self.writers.is_empty() {
            self.writers_snapshot = at;
            return;
        }
        self.writers_snapshot = at;
        self.writers.retain(|id, (sink, _)| {
            snapshot
                .underlay
                .get(id)
                .and_then(|queue| queue.sink.as_ref())
                .is_some_and(|current| Arc::ptr_eq(current, sink))
        });
    }

    /// Send sealed packets through a transport's sink, with this worker's writer for it.
    fn sink_send(
        &mut self,
        transport: UnderlayTransportId,
        sink: &Arc<dyn UnderlaySink>,
        ep: &ts_transport::DynEndpoint,
        packets: Vec<PacketMut>,
    ) -> Result<(), Vec<PacketMut>> {
        let writer = match self.writers.get_mut(&transport) {
            Some((had, writer)) if Arc::ptr_eq(had, sink) => writer,
            _ => {
                let writer = sink.writer();
                &mut self
                    .writers
                    .entry(transport)
                    .insert_entry((sink.clone(), writer))
                    .into_mut()
                    .1
            }
        };
        let n = packets.len();
        let shutdown = &self.shared.shutdown;
        let stop = || shutdown.load(Ordering::Relaxed);
        self.crypto.sink_batches.inc();
        let res = writer.send(ep, packets, &stop);
        let unsent = res.as_ref().err().map_or(0, Vec::len);
        self.crypto.sink_pkts.add(n - unsent);
        res
    }
}

/// Which of `n` workers seals `packet`: a hash of its inner flow.
///
/// The flow is the 5-tuple for unfragmented TCP and UDP. For other protocols, and for IPv4
/// fragments (only the first of which has ports), it's the addresses and protocol, so all of a
/// datagram's fragments stay together. Anything that isn't IP goes to worker 0.
pub(crate) fn flow_worker(packet: &[u8], n: usize) -> usize {
    const TCP: u8 = 6;
    const UDP: u8 = 17;

    let mut h = FlowHasher::default();
    match packet.first().map(|b| b >> 4) {
        Some(4) if packet.len() >= 20 => {
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            let proto = packet[9];
            // More fragments, or a nonzero offset.
            let fragment = u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0;
            h.write(&packet[12..20]);
            h.write_u8(proto);
            if !fragment
                && matches!(proto, TCP | UDP)
                && let Some(ports) = packet.get(ihl..ihl + 4)
            {
                h.write(ports);
            }
        }
        Some(6) if packet.len() >= 40 => {
            // Extension headers aren't followed: their packets hash by addresses alone.
            let proto = packet[6];
            h.write(&packet[8..40]);
            h.write_u8(proto);
            if matches!(proto, TCP | UDP) {
                h.write(&packet[40..packet.len().min(44)]);
            }
        }
        _ => return 0,
    }
    // Multiply-shift onto 0..n, using the hash's well-mixed high bits.
    (((h.finish() >> 32) * n as u64) >> 32) as usize
}

/// FxHash's mixing step, over bytes: cheap, and good enough to spread flows.
#[derive(Default)]
struct FlowHasher(u64);

impl Hasher for FlowHasher {
    fn finish(&self) -> u64 {
        // A final avalanche, so the high bits depend on every input bit.
        let mut x = self.0;
        x ^= x >> 33;
        x = x.wrapping_mul(0xff51_afd7_ed55_8ccd);
        x ^= x >> 33;
        x
    }

    fn write(&mut self, bytes: &[u8]) {
        for chunk in bytes.chunks(8) {
            let mut word = [0u8; 8];
            word[..chunk.len()].copy_from_slice(chunk);
            self.0 = (self.0.rotate_left(5) ^ u64::from_le_bytes(word))
                .wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_workers_scale_with_cpus() {
        assert_eq!(CryptoConfig::workers_for(1), 0);
        assert_eq!(CryptoConfig::workers_for(3), 0);
        assert_eq!(CryptoConfig::workers_for(4), 2);
        assert_eq!(CryptoConfig::workers_for(8), 4);
        assert_eq!(CryptoConfig::workers_for(64), 4);
    }

    fn udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
        let builder = etherparse::PacketBuilder::ipv4(src, dst, 64).udp(sport, dport);
        let mut buf = vec![];
        builder.write(&mut buf, payload).unwrap();
        buf
    }

    #[test]
    fn flow_hash_depends_on_the_flow_only() {
        let a = udp([10, 0, 0, 1], [10, 0, 0, 2], 1000, 2000, b"x");
        let a2 = udp(
            [10, 0, 0, 1],
            [10, 0, 0, 2],
            1000,
            2000,
            b"different payload",
        );
        assert_eq!(flow_worker(&a, 8), flow_worker(&a2, 8));

        // Ports spread flows between the same hosts.
        let workers: std::collections::HashSet<_> = (0..64)
            .map(|p| flow_worker(&udp([10, 0, 0, 1], [10, 0, 0, 2], 1000 + p, 2000, b"x"), 4))
            .collect();
        assert_eq!(workers.len(), 4);

        // Fragments of one datagram hash together, ignoring what looks like ports.
        let mut first = a.clone();
        first[6] = 0x20; // More fragments.
        let mut later = a.clone();
        later[6] = 0x00;
        later[7] = 0x10; // Offset 16.
        later[20..24].copy_from_slice(&[9, 9, 9, 9]);
        assert_eq!(flow_worker(&first, 8), flow_worker(&later, 8));

        assert_eq!(flow_worker(&[], 8), 0);
        assert_eq!(flow_worker(&[0x45, 0, 0], 8), 0);
        assert!(flow_worker(&a, 1) == 0);
    }
}
