//! Crypto worker throughput: many flows of jumbo packets through two async dataplanes.
//!
//! Like `benches/async_tokio.rs`, two [`DataPlane`]s run back to back over in-memory underlays,
//! each in its own task. Unlike it, each iteration keeps many packets in flight: it sends
//! [`PACKETS`] single-packet batches (as the netstack does) spread over [`FLOWS`] inner flows,
//! then waits until B has delivered all of them. That measures throughput rather than one
//! batch's latency, which is what the workers change: A seals on its workers, B opens on its.
//!
//! The case argument is the worker count per dataplane; `0` is the inline dataplane (all crypto
//! on the dataplane task). Both dataplanes share the machine, so with `N` workers there are
//! `2N` worker threads, plus two dataplane tasks and two forwarders on [`RUNTIME_THREADS`] tokio
//! workers: on a small machine the larger cases are oversubscribed.
//!
//! ```sh
//! cargo bench -p ts_dataplane --bench crypto_workers -- --bytes-format decimal
//! ```
//!
//! With `--bytes-format decimal`, the bytes counter ×8 is Gbit/s of cleartext in one direction.

use std::{sync::Arc, time::Duration};

use divan::{Bencher, counter::BytesCount};
use tokio::task::JoinHandle;
use ts_dataplane::{
    DataplaneMetrics,
    async_tokio::{
        CryptoConfig, DataPlane, FromOverlay, Rx, ToOverlay, Tx, UnderlayRx, UnderlayTx,
    },
};
use ts_metrics::registry::MetricsRegistry;
use ts_packet::PacketMut;
use ts_transport::{OverlayTransportId, UnderlayTransportId};
use ts_tunnel::NodeKeyPair;

mod common;

use common::{A_IP, B_IP, FilterKind, configure_a, configure_b, udp_packet};

/// Inner packet size: the largest that keeps the outer packet within ENA Express's limit.
const PAYLOAD: usize = 8800;
/// Packets per iteration.
const PACKETS: usize = 512;
/// Inner flows the packets are spread over (round robin).
const FLOWS: u16 = 32;
/// Tokio worker threads.
const RUNTIME_THREADS: usize = 2;

fn main() {
    divan::main();
}

#[divan::bench(args = [0, 1, 2, 4], sample_count = 30)]
fn seal_open_8800(bencher: Bencher, workers: usize) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(RUNTIME_THREADS)
        .enable_time()
        .build()
        .unwrap();
    let mut pair = rt.block_on(Pair::new(workers));
    let template: Vec<PacketMut> = (0..PACKETS)
        .map(|i| {
            let mut p = udp_packet(A_IP, B_IP, PAYLOAD);
            // A distinct source port per flow. Nothing checks the UDP checksum.
            let port = 40000 + (i as u16 % FLOWS);
            p.as_mut()[20..22].copy_from_slice(&port.to_be_bytes());
            p
        })
        .collect();

    rt.block_on(pair.round(template.clone()));
    bencher
        .counter(BytesCount::new(PAYLOAD * PACKETS))
        .with_inputs(|| template.clone())
        .bench_local_values(|packets| rt.block_on(pair.round(packets)));
}

struct Pair {
    a_in: Tx<FromOverlay>,
    a_overlay: OverlayTransportId,
    b_out: Rx<ToOverlay>,
    tasks: Vec<JoinHandle<()>>,
    _keep: Vec<Box<dyn std::any::Any>>,
}

impl Drop for Pair {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl Pair {
    async fn new(workers: usize) -> Self {
        let metrics = MetricsRegistry::default();
        let (key_a, key_b) = (NodeKeyPair::random(), NodeKeyPair::random());
        let config = CryptoConfig {
            workers,
            ..CryptoConfig::default()
        };
        let (a, a_disco, a_stun, a_active) = DataPlane::with_crypto(
            key_a.clone(),
            metrics.register::<DataplaneMetrics>(),
            config.clone(),
        );
        let (b, b_disco, b_stun, b_active) = DataPlane::with_crypto(
            key_b.clone(),
            metrics.register::<DataplaneMetrics>(),
            config,
        );
        let (a, b) = (Arc::new(a), Arc::new(b));
        let (a_overlay, a_in, a_out_overlay) = a.new_overlay_transport().await;
        let (a_ul, a_ul_out, a_ul_in) = a.new_underlay_transport().await;
        let (b_overlay, _b_in, b_out) = b.new_overlay_transport().await;
        let (b_ul, b_ul_out, b_ul_in) = b.new_underlay_transport().await;
        configure_a(&mut *a.inner().await, key_b.public, 1, a_ul);
        configure_b(
            &mut *b.inner().await,
            key_a.public,
            1,
            FilterKind::AllowAll,
            b_overlay,
            b_ul,
        );
        let tasks = vec![
            tokio::spawn(run(a)),
            tokio::spawn(run(b)),
            tokio::spawn(forward(a_ul_out, b_ul_in, b_ul)),
            tokio::spawn(forward(b_ul_out, a_ul_in, a_ul)),
        ];
        let mut pair = Pair {
            a_in,
            a_overlay,
            b_out,
            tasks,
            _keep: vec![
                Box::new(a_out_overlay),
                Box::new((a_disco, a_stun, a_active)),
                Box::new((b_disco, b_stun, b_active)),
                Box::new(metrics),
            ],
        };
        tokio::time::timeout(Duration::from_secs(10), async {
            pair.round(vec![udp_packet(A_IP, B_IP, 64)]).await;
        })
        .await
        .expect("handshake did not complete");
        pair
    }

    /// Send every packet as its own batch, and wait for B to deliver them all.
    async fn round(&mut self, packets: Vec<PacketMut>) {
        let mut remaining = packets.len();
        for p in packets {
            self.a_in.send((self.a_overlay, vec![p])).unwrap();
        }
        while remaining > 0 {
            let got = self.b_out.recv().await.expect("dataplane B stopped");
            remaining = remaining
                .checked_sub(got.len())
                .expect("more packets than were sent");
            drop(divan::black_box(got));
        }
    }
}

async fn run(dp: Arc<DataPlane>) {
    match dp.run().await {}
}

async fn forward(mut from: UnderlayRx, to: UnderlayTx, to_id: UnderlayTransportId) {
    while let Some((ep, packets)) = from.recv().await {
        if to.send((to_id, ep, packets)).is_err() {
            return;
        }
    }
}
