use std::sync::atomic::{AtomicU64, Ordering};

use crate::{
    metrics::Metric,
    snapshot::{Kind, Point, Snapshot},
};

/// A monotonic counter.
///
/// **Single writer:** `inc`/`add` are a plain load followed by a plain store, not an atomic
/// read-modify-write, so they compile to ordinary `mov` (x86-64) or `ldr`/`str` (aarch64). This is
/// only correct if one thread at a time writes a given counter. Concurrent writers don't cause UB
/// but will lose increments.
///
/// Wraps around on overflow.
pub struct Counter {
    id: u32,
    value: AtomicU64,
}

impl Counter {
    /// Increments the counter by 1.
    #[inline]
    pub fn inc(&self) {
        self.add(1);
    }

    /// Adds `n` to the counter.
    #[inline]
    #[cfg_attr(not(feature = "metrics"), allow(unused_variables))]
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
        snapshot.add_point(Point {
            kind: Kind::Counter,
            id: self.id,
            value: self.value.load(Ordering::Relaxed),
        });
    }
}
