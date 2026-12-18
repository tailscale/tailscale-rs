use std::sync::atomic::Ordering;

use portable_atomic::AtomicU64;

use crate::{Metric, Snapshot};

/// A monotonic counter.
///
/// `add` does a relaxed load followed by a relaxed store because x64 and aarch64 compile these ops
/// to plain `mov` or `ldr`/`str`. Aligned loads and stores are atomic on these platforms without
/// additional synchronization. Benchmarking showed [`AtomicU64::load`] + [`AtomicU64::store`]
/// to be significantly faster than [`AtomicU64::fetch_add`], even without contention.
///
/// As a result, this counter requires a single writer to avoid losing updates. It's intended to be
/// used inside a [`MetricSet`](crate::MetricSet) and owned by a single actor instance, so this is
/// fine.
///
/// Wraps around on overflow. If you do overflow a u64 you get a prize.
pub struct Counter {
    id: u32,
    value: AtomicU64,
}

impl Counter {
    /// Increments the counter by 1.
    pub fn inc(&self) {
        self.add(1);
    }

    /// Adds `n` to the counter.
    pub fn add(&self, n: usize) {
        let v = self.value.load(Ordering::Relaxed);
        self.value.store(v.wrapping_add(n as _), Ordering::Relaxed);
    }
}

impl Metric for Counter {
    fn __zeroed(metric_id: u32) -> Self {
        Counter {
            id: metric_id,
            value: AtomicU64::new(0),
        }
    }

    fn accumulate(&self, snapshot: &mut impl Snapshot) {
        snapshot.add_counter(self.id, self.value.load(Ordering::Relaxed));
    }
}

impl crate::private::Sealed for Counter {}
