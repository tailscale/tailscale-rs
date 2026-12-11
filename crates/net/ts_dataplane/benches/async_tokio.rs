//! Async dataplane benchmark (Phase 0, C3).
//!
//! Pushes the same packets as the sans-io bench (C2, `benches/sans_io.rs`) through two
//! [`ts_dataplane::async_tokio::DataPlane`]s connected back to back over in-memory transports:
//!
//! ```text
//! bench --overlay in--> A --underlay out--> fwd task --underlay in--> B --overlay out--> bench
//! ```
//!
//! Each dataplane runs its `run()` loop in its own task, and one forwarder task per direction
//! moves batches from one side's underlay output queue to the other side's underlay input queue,
//! standing in for an underlay transport. Each iteration sends one batch into A's overlay input
//! and waits until B's overlay output has delivered every packet of it, so it covers everything
//! C2 does plus four channel hops, the dataplanes' mutexes, and the task wakeups in between.
//!
//! Both dataplanes run without crypto workers ([`CryptoConfig::inline`]), so the numbers stay
//! comparable with C2 and with runs from before the workers existed. `benches/crypto_workers.rs`
//! measures the workers.
//!
//! # Runtimes
//!
//! The tokio runtime is built once per case, outside the timed region, in two flavors:
//! - `current_thread`: everything (the bench's `block_on`, both dataplanes and both forwarders)
//!   runs on the bench thread. This isolates the cost of channels, locks and task switches,
//!   without cross-thread wakeups.
//! - `multi_thread`: [`WORKERS`] worker threads run the dataplane and forwarder tasks; the bench
//!   thread injects and collects packets from `block_on`. This adds cross-thread wakeups and is
//!   closer to how `ts_runtime` runs the dataplane, but is noisier on a loaded machine.
//!
//! # Comparing with C2
//!
//! Run both benches with the same flags, e.g.
//!
//! ```sh
//! cargo bench -p ts_dataplane --bench sans_io -- --bytes-format decimal
//! cargo bench -p ts_dataplane --bench async_tokio -- --bytes-format decimal
//! ```
//!
//! Case names match between the two (`payload=…/batch=…/filter=…/peers=…`). For each case,
//! C3 time per batch minus C2 time per batch is the overhead of the async wrapper (channels,
//! locks, task wakeups) per batch; divide by `batch` for the per-packet overhead. The `batch=1`
//! cases show the fixed per-batch overhead most clearly; the `batch=64` cases show how much of it
//! batching amortises.
//!
//! Divan reports the same counters as C2: time per batch, `ItemsCount` (packets per second) and
//! `BytesCount` (cleartext IP bytes per second; with `--bytes-format decimal`, x8 gives Gbit/s).
//!
//! After divan's output, a table gives allocations, reallocations and bytes allocated per packet
//! for each case, counted over the timed region (`block_on(step)`) only, on every thread (C6; see
//! `benches/common/alloc.rs`). The counting allocator adds a little overhead to every
//! allocation, included in the timings; run with `TS_BENCH_COUNT_ALLOCS=0` to turn it off.

use std::{sync::Arc, time::Duration};

use divan::{
    Bencher,
    counter::{BytesCount, ItemsCount},
};
use tokio::{
    runtime::{Builder, Runtime},
    task::JoinHandle,
};
use ts_dataplane::{
    DataplaneMetrics,
    async_tokio::{
        ActivePeers, CryptoConfig, DataPlane, DiscoBatch, FromOverlay, Rx, StunBatch, ToOverlay,
        Tx, UnderlayRx, UnderlayTx,
    },
};
use ts_metrics::registry::MetricsRegistry;
use ts_packet::PacketMut;
use ts_transport::{OverlayTransportId, UnderlayTransportId};
use ts_tunnel::NodeKeyPair;

mod common;

use common::{
    A_IP, B_IP, Case, FilterKind,
    alloc::{self, CountingAlloc, Tally},
    cases, configure_a, configure_b, udp_packet,
};

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

/// Worker threads for the `multi_thread` runtime: enough for A and B to run in parallel, and few
/// enough not to oversubscribe a shared machine (plus the bench thread itself).
const WORKERS: usize = 2;

/// How long setup waits for the handshake and sanity-check batches before giving up.
const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

fn main() {
    alloc::init();
    divan::main();
    alloc::print_summary();
}

/// Overlay in on A to overlay out on B, per batch, on a `current_thread` runtime.
#[divan::bench(args = cases())]
fn current_thread(bencher: Bencher, case: &Case) {
    let rt = Builder::new_current_thread().enable_time().build().unwrap();
    run_case(bencher, "current_thread", case, &rt);
}

/// Overlay in on A to overlay out on B, per batch, on a `multi_thread` runtime with [`WORKERS`]
/// workers.
#[divan::bench(args = cases())]
fn multi_thread(bencher: Bencher, case: &Case) {
    let rt = Builder::new_multi_thread()
        .worker_threads(WORKERS)
        .enable_time()
        .build()
        .unwrap();
    run_case(bencher, "multi_thread", case, &rt);
}

fn run_case(bencher: Bencher, name: &str, case: &Case, rt: &Runtime) {
    let mut pair = rt.block_on(AsyncPair::new(case.peers, case.filter));
    let pkt = udp_packet(A_IP, B_IP, case.payload);
    let template = vec![pkt; case.batch];

    // Sanity check before timing: every packet makes it through.
    rt.block_on(async {
        tokio::time::timeout(SETUP_TIMEOUT, pair.step(template.clone()))
            .await
            .expect("sanity-check batch not delivered")
    });

    let mut tally = Tally::default();
    bencher
        .counter(ItemsCount::new(case.batch))
        .counter(BytesCount::new(case.bytes_per_batch()))
        .with_inputs(|| template.clone())
        .bench_local_values(|packets| {
            tally.measure(case.batch, || rt.block_on(pair.step(packets)))
        });
    tally.record(format!("{name}/{case}"));

    drop(pair);
}

/// Two async dataplanes, A and B, connected back to back with a completed handshake.
struct AsyncPair {
    /// Overlay input on A.
    a_overlay_in: Tx<FromOverlay>,
    /// A's overlay transport id, sent along with each batch.
    a_overlay_id: OverlayTransportId,
    /// Overlay output on B.
    b_overlay_out: Rx<ToOverlay>,

    /// Dataplane and forwarder tasks, aborted on drop.
    tasks: Vec<JoinHandle<()>>,

    /// Kept alive so the dataplanes don't see closed channels; never read.
    _keep: (Rx<ToOverlay>, [SideChannels; 2], MetricsRegistry),
}

/// The disco, STUN and active-peer receivers [`DataPlane::new`] hands back.
type SideChannels = (
    Rx<DiscoBatch>,
    Rx<StunBatch>,
    tokio::sync::watch::Receiver<ActivePeers>,
);

impl AsyncPair {
    /// Build both dataplanes with `n_peers` peers each (configured as in C2), install `filter` on
    /// B, start their tasks, and complete a WireGuard handshake between them.
    async fn new(n_peers: usize, filter: FilterKind) -> Self {
        let metrics = MetricsRegistry::default();
        let key_a = NodeKeyPair::random();
        let key_b = NodeKeyPair::random();

        let (a, a_disco, a_stun, a_active) = DataPlane::with_crypto(
            key_a.clone(),
            metrics.register::<DataplaneMetrics>(),
            CryptoConfig::inline(),
        );
        let (b, b_disco, b_stun, b_active) = DataPlane::with_crypto(
            key_b.clone(),
            metrics.register::<DataplaneMetrics>(),
            CryptoConfig::inline(),
        );
        let (a, b) = (Arc::new(a), Arc::new(b));

        let (a_overlay_id, a_overlay_in, a_overlay_out) = a.new_overlay_transport().await;
        let (a_underlay_id, a_underlay_out, a_underlay_in) = a.new_underlay_transport().await;
        let (b_overlay_id, _b_overlay_in, b_overlay_out) = b.new_overlay_transport().await;
        let (b_underlay_id, b_underlay_out, b_underlay_in) = b.new_underlay_transport().await;

        configure_a(&mut *a.inner().await, key_b.public, n_peers, a_underlay_id);
        configure_b(
            &mut *b.inner().await,
            key_a.public,
            n_peers,
            filter,
            b_overlay_id,
            b_underlay_id,
        );

        let tasks = vec![
            tokio::spawn(run(a)),
            tokio::spawn(run(b)),
            tokio::spawn(forward(a_underlay_out, b_underlay_in, b_underlay_id)),
            tokio::spawn(forward(b_underlay_out, a_underlay_in, a_underlay_id)),
        ];

        let mut pair = AsyncPair {
            a_overlay_in,
            a_overlay_id,
            b_overlay_out,
            tasks,
            _keep: (
                a_overlay_out,
                [(a_disco, a_stun, a_active), (b_disco, b_stun, b_active)],
                metrics,
            ),
        };

        // The first packet triggers the handshake; the dataplane queues it until the handshake
        // completes. Then make sure a full batch goes straight through.
        tokio::time::timeout(SETUP_TIMEOUT, async {
            pair.step(vec![udp_packet(A_IP, B_IP, 64)]).await;
            pair.step(vec![udp_packet(A_IP, B_IP, 1280); 64]).await;
        })
        .await
        .expect("handshake did not complete");

        pair
    }

    /// Send `packets` into A's overlay input and wait until B's overlay output has delivered all
    /// of them: the work each benchmark iteration times.
    async fn step(&mut self, packets: Vec<PacketMut>) {
        let mut remaining = packets.len();
        self.a_overlay_in
            .send((self.a_overlay_id, packets))
            .expect("dataplane A stopped");

        while remaining > 0 {
            let delivered = self
                .b_overlay_out
                .recv()
                .await
                .expect("dataplane B stopped");
            remaining = remaining
                .checked_sub(delivered.len())
                .expect("B delivered more packets than were sent");
            // Drop inside the timed region, as in C2: freeing delivered packets is part of the
            // cost.
            drop(divan::black_box(delivered));
        }
    }
}

impl Drop for AsyncPair {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

async fn run(dp: Arc<DataPlane>) {
    match dp.run().await {}
}

/// Stand-in underlay transport: move every batch one side sends to its underlay onto the other
/// side's underlay input, as if received from the network.
///
/// The endpoint passed along is the destination endpoint the sender used, not the sender's
/// address; the dataplane only uses it for disco and STUN, which this bench doesn't exercise.
async fn forward(mut from: UnderlayRx, to: UnderlayTx, to_id: UnderlayTransportId) {
    while let Some((ep, packets)) = from.recv().await {
        if to.send((to_id, ep, packets)).is_err() {
            return;
        }
    }
}
