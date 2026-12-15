use crate::{metrics::Metric, snapshot::Snapshot};

/// A monotonic counter. The `metrics` feature is disabled, so this is a no-op.
pub struct Counter;

impl Counter {
    /// Increments the counter by 1.
    #[inline]
    pub fn inc(&self) {}

    /// Adds `n` to the counter.
    #[inline]
    pub fn add(&self, _n: usize) {}
}

impl Metric for Counter {
    fn __zeroed(_metric_id: u32) -> Self {
        Counter
    }

    fn accumulate(&self, _: &mut impl Snapshot) {}
}
