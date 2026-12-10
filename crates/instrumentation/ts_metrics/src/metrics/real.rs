use std::sync::{
    Arc,
    atomic::{AtomicI64, AtomicU64, Ordering},
};

use crate::{
    metrics::Metric,
    registry::MetricIdRegistry,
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
    pub fn add(&self, n: usize) {
        let v = self.value.load(Ordering::Relaxed);
        self.value.store(v.wrapping_add(n as _), Ordering::Relaxed);
    }
}

impl Metric for Counter {
    fn __zeroed(metric_ids: &mut MetricIdRegistry, name: &'static str, _: &'static str) -> Self {
        Counter {
            id: metric_ids.id_for(name, Kind::Counter),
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

/// A level that goes up and down, such as a queue depth, along with the highest level since the
/// peak was last reset.
///
/// Exported as two time series: `<name>` is the current level, and `<name>_peak` is the peak.
/// Plain [snapshots](crate::registry::MetricsRegistry::snapshot) leave the peak alone;
/// [`snapshot_and_reset_peaks`](crate::registry::MetricsRegistry::snapshot_and_reset_peaks)
/// restarts it from the current level, so a reader that polls with it sees the peak over each
/// interval.
///
/// **Multiple writers:** unlike [`Counter`], updates are atomic read-modify-writes, so a queue's
/// producer and consumer can share one gauge. Clones share the same value, so a gauge can be handed
/// to each task that touches the queue. `add` costs one atomic add plus, only when it sets a new
/// peak, an atomic max; `sub` is one atomic subtract.
///
/// A gauge isn't persisted when its shard is dropped: a queue that's gone holds nothing.
#[derive(Clone)]
pub struct Gauge {
    id: u32,
    peak_id: u32,
    cell: Arc<GaugeCell>,
}

#[derive(Default)]
struct GaugeCell {
    /// Signed, so a consumer that briefly runs ahead of its producer's `add` can't wrap around.
    cur: AtomicI64,
    peak: AtomicI64,
}

impl Gauge {
    /// Raises the level by `n`.
    #[inline]
    pub fn add(&self, n: usize) {
        let n = n as i64;
        let new = self.cell.cur.fetch_add(n, Ordering::Relaxed) + n;
        self.raise_peak(new);
    }

    /// Lowers the level by `n`.
    #[inline]
    pub fn sub(&self, n: usize) {
        self.cell.cur.fetch_sub(n as i64, Ordering::Relaxed);
    }

    /// Sets the level to `v`. Meant for a single writer that reads the level from elsewhere (such
    /// as a channel's length); mixing it with concurrent `add`/`sub` loses their updates.
    #[inline]
    pub fn set(&self, v: usize) {
        let v = v as i64;
        self.cell.cur.store(v, Ordering::Relaxed);
        self.raise_peak(v);
    }

    /// The current level.
    pub fn get(&self) -> u64 {
        self.cell.cur.load(Ordering::Relaxed).max(0) as u64
    }

    /// The highest level since the peak was last reset.
    pub fn peak(&self) -> u64 {
        self.cell.peak.load(Ordering::Relaxed).max(0) as u64
    }

    #[inline]
    fn raise_peak(&self, v: i64) {
        // The load keeps the common case (no new peak) to a plain read.
        if v > self.cell.peak.load(Ordering::Relaxed) {
            self.cell.peak.fetch_max(v, Ordering::Relaxed);
        }
    }
}

impl Metric for Gauge {
    fn __zeroed(
        metric_ids: &mut MetricIdRegistry,
        name: &'static str,
        peak_name: &'static str,
    ) -> Self {
        Gauge {
            id: metric_ids.id_for(name, Kind::Gauge),
            peak_id: metric_ids.id_for(peak_name, Kind::Gauge),
            cell: Arc::default(),
        }
    }

    fn accumulate(&self, snapshot: &mut impl Snapshot) {
        let peak = if snapshot.resets_peaks() {
            // Restart the peak from zero, then raise it to the current level, so an `add` that
            // races with this lands in one interval or the other rather than being lost.
            let peak = self.cell.peak.swap(0, Ordering::Relaxed);
            self.raise_peak(self.cell.cur.load(Ordering::Relaxed));
            peak
        } else {
            self.cell.peak.load(Ordering::Relaxed)
        };
        let cur = self.get();

        snapshot.add_point(Point {
            kind: Kind::Gauge,
            id: self.id,
            value: cur,
        });
        snapshot.add_point(Point {
            kind: Kind::Gauge,
            id: self.peak_id,
            value: (peak.max(0) as u64).max(cur),
        });
    }
}
