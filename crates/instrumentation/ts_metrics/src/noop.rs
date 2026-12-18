use crate::Snapshot;

/// A no-op counter that discards all events. Used when the `metrics` feature is disabled.
pub struct Counter;

impl Counter {
    /// Does nothing, because metrics are disabled.
    pub fn inc(&self) {}

    /// Does nothing, because metrics are disabled.
    pub fn add(&self, _n: usize) {}
}

impl crate::Metric for Counter {
    fn __zeroed(_metric_id: u32) -> Self {
        Counter
    }

    fn accumulate(&self, _: &mut impl Snapshot) {}
}

impl crate::private::Sealed for Counter {}
