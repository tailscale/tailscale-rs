use crate::{metrics::Metric, snapshot::Snapshot};

/// A monotonic counter. The `metrics` feature is off, so this records nothing.
pub struct Counter;

impl Counter {
    /// Does nothing: the `metrics` feature is off.
    #[inline]
    pub fn inc(&self) {}

    /// Does nothing: the `metrics` feature is off.
    #[inline]
    pub fn add(&self, _n: usize) {}
}

impl Metric for Counter {
    fn __zeroed(_metric_id: u32) -> Self {
        Counter
    }

    fn accumulate(&self, _: &mut impl Snapshot) {}
}
