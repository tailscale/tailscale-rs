use crate::{metrics::Metric, snapshot::Snapshot};

/// A monotonic counter. The `metrics` feature is disabled, so this is a no-op.
pub struct Counter;

impl Counter {
    /// Does nothing, because metrics are disabled.
    pub fn inc(&self) {}

    /// Does nothing, because metrics are disabled.
    pub fn add(&self, _n: usize) {}
}

impl Metric for Counter {
    fn __zeroed(_metric_id: u32) -> Self {
        Counter
    }

    fn accumulate(&self, _: &mut impl Snapshot) {}
}
