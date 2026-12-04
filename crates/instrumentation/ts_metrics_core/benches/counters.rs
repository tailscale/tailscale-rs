#![allow(missing_docs)]

//! Compares `ts_metrics_core` with third-party metrics crates in a packet loop.
//!
//! Each iteration processes a batch of `BATCH` packets and updates 5 counters per packet. Each
//! crate is used in its highest-performance idiomatic configuration:
//!
//! - `tsrs`: each thread registers its own shard (single-writer plain load + store).
//! - `prometheus`: per-thread `LocalIntCounter`s (non-atomic), flushed into the shared
//!   `IntCounter`s (`fetch_add`) once per batch, as the crate recommends for hot paths.
//! - `prometheus_client`: shared `Counter<u64>`s (`fetch_add(Relaxed)`).
//! - `measured`: shared `Counter`s (`fetch_add(Relaxed)`).
//! - `metrics`: shared `metrics::Counter` handles, cached up front, from the standard
//!   `metrics-exporter-prometheus` recorder (`fetch_add(Release)` plus a generation check).
//! - `baseline`: the loop with no counters.
//!
//! The per-packet work is deliberately light (classify by first byte, fold a few bytes), so
//! counter overhead shows up as a large fraction of the total. Real packet processing (WireGuard
//! decryption etc.) is far more expensive per packet.
//!
//! Run with `cargo bench -p ts_metrics_core --features metrics --bench counters`.

use std::sync::LazyLock;

use divan::{Bencher, black_box};
use ts_metrics_core::{
    metric_set,
    registry::{MetricsRegistry, Registered},
};

fn main() {
    metrics_exporter_prometheus::PrometheusBuilder::new()
        .install_recorder()
        .unwrap();
    divan::main();
}

const PKT_LEN: usize = 64;
const BATCH: usize = 1024;
const NAMES: [&str; 5] = ["c0", "c1", "c2", "c3", "c4"];

/// A batch of fake packets with a mix of first bytes, like a mix of WireGuard/disco/STUN.
static PACKETS: LazyLock<Vec<[u8; PKT_LEN]>> = LazyLock::new(|| {
    (0..BATCH)
        .map(|i| {
            let mut p = [0u8; PKT_LEN];
            for (j, b) in p.iter_mut().enumerate() {
                *b = (i * 31 + j * 7) as u8;
            }
            p[0] = [1, 2, 3, 4, 0, 1, 4, 4][i % 8];
            p
        })
        .collect()
});

/// The values each packet adds to the 5 counters.
struct Incs {
    class: u64,
    len: u64,
    digest: u64,
}

/// Light per-packet work.
#[inline(always)]
fn process(p: &[u8; PKT_LEN]) -> Incs {
    let class = match p[0] {
        1..=4 => 0,
        0 => 1,
        _ => 2,
    };
    let digest = p[..16]
        .iter()
        .fold(0u64, |acc, &b| acc.rotate_left(5) ^ b as u64);
    Incs {
        class,
        len: p.len() as u64,
        digest,
    }
}

/// Processes one batch, calling `inc` once per packet.
#[inline(always)]
fn packet_loop(mut inc: impl FnMut(&Incs)) -> u64 {
    let mut acc = 0u64;
    for p in black_box(&*PACKETS) {
        let r = process(p);
        acc ^= r.digest;
        inc(&r);
    }
    acc
}

// tsrs

metric_set! {
    struct BenchMetrics: "bench" {
        c0: Counter,
        c1: Counter,
        c2: Counter,
        c3: Counter,
        c4: Counter,
    }
}

static TSRS_REGISTRY: LazyLock<MetricsRegistry> = LazyLock::new(MetricsRegistry::default);

thread_local! {
    static TSRS_SHARD: Registered<BenchMetrics> = TSRS_REGISTRY.register();
}

fn tsrs_batch() -> u64 {
    TSRS_SHARD.with(|m| {
        packet_loop(|r| {
            m.c0.inc();
            m.c1.add(r.len as usize);
            m.c2.add(r.class as usize);
            m.c3.add((r.digest & 1) as usize);
            m.c4.inc();
        })
    })
}

// prometheus

static PROMETHEUS: LazyLock<(prometheus::Registry, [prometheus::IntCounter; 5])> =
    LazyLock::new(|| {
        let registry = prometheus::Registry::new();
        let counters = NAMES.map(|n| {
            let c = prometheus::IntCounter::new(n, n).unwrap();
            registry.register(Box::new(c.clone())).unwrap();
            c
        });
        (registry, counters)
    });

thread_local! {
    static PROMETHEUS_LOCAL: [prometheus::local::LocalIntCounter; 5] =
        PROMETHEUS.1.each_ref().map(|c| c.local());
}

fn prometheus_batch() -> u64 {
    PROMETHEUS_LOCAL.with(|c| {
        let acc = packet_loop(|r| {
            c[0].inc();
            c[1].inc_by(r.len);
            c[2].inc_by(r.class);
            c[3].inc_by(r.digest & 1);
            c[4].inc();
        });
        for c in c {
            c.flush();
        }
        acc
    })
}

// prometheus-client

type PcCounter = prometheus_client::metrics::counter::Counter;

static PROMETHEUS_CLIENT: LazyLock<(prometheus_client::registry::Registry, [PcCounter; 5])> =
    LazyLock::new(|| {
        let mut registry = prometheus_client::registry::Registry::default();
        let counters = NAMES.map(|n| {
            let c = PcCounter::default();
            registry.register(n, n, c.clone());
            c
        });
        (registry, counters)
    });

fn prometheus_client_batch() -> u64 {
    let c = &PROMETHEUS_CLIENT.1;
    packet_loop(|r| {
        c[0].inc();
        c[1].inc_by(r.len);
        c[2].inc_by(r.class);
        c[3].inc_by(r.digest & 1);
        c[4].inc();
    })
}

// measured

static MEASURED: LazyLock<[measured::Counter; 5]> =
    LazyLock::new(|| core::array::from_fn(|_| measured::Counter::new()));

fn measured_batch() -> u64 {
    let c = &*MEASURED;
    packet_loop(|r| {
        c[0].inc();
        c[1].inc_by(r.len);
        c[2].inc_by(r.class);
        c[3].inc_by(r.digest & 1);
        c[4].inc();
    })
}

// metrics

static METRICS: LazyLock<[metrics::Counter; 5]> = LazyLock::new(|| {
    [
        metrics::counter!("c0"),
        metrics::counter!("c1"),
        metrics::counter!("c2"),
        metrics::counter!("c3"),
        metrics::counter!("c4"),
    ]
});

fn metrics_batch() -> u64 {
    let c = &*METRICS;
    packet_loop(|r| {
        c[0].increment(1);
        c[1].increment(r.len);
        c[2].increment(r.class);
        c[3].increment(r.digest & 1);
        c[4].increment(1);
    })
}

fn baseline_batch() -> u64 {
    packet_loop(|_| {})
}

fn init() {
    LazyLock::force(&PACKETS);
    LazyLock::force(&TSRS_REGISTRY);
    LazyLock::force(&PROMETHEUS);
    LazyLock::force(&PROMETHEUS_CLIENT);
    LazyLock::force(&MEASURED);
    LazyLock::force(&METRICS);
}

fn run(b: Bencher, batch: fn() -> u64) {
    init();
    b.counter(divan::counter::ItemsCount::new(BATCH))
        .bench(batch);
}

/// Generates one benchmark per crate, run on `$threads` threads.
macro_rules! benches {
    ($threads:expr) => {
        #[divan::bench(threads = $threads)]
        fn baseline(b: Bencher) {
            run(b, baseline_batch);
        }

        #[divan::bench(threads = $threads)]
        fn tsrs(b: Bencher) {
            run(b, tsrs_batch);
        }

        #[divan::bench(threads = $threads)]
        fn prometheus(b: Bencher) {
            run(b, prometheus_batch);
        }

        #[divan::bench(threads = $threads)]
        fn prometheus_client(b: Bencher) {
            run(b, prometheus_client_batch);
        }

        #[divan::bench(threads = $threads)]
        fn measured(b: Bencher) {
            run(b, measured_batch);
        }

        #[divan::bench(threads = $threads)]
        fn metrics(b: Bencher) {
            run(b, metrics_batch);
        }
    };
}

/// 5 counters per packet, one thread.
mod thread_1 {
    use super::*;

    benches!(1);
}

/// 5 counters per packet, 8 threads concurrently. Times are per batch, per thread.
mod threads_8 {
    use super::*;

    benches!(8);
}
