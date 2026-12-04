use std::sync::atomic::Ordering;
use crate::metrics::Metric;
use crate::snapshot::Snapshot;

pub struct Counter;

impl Counter {
    pub fn inc(&self) {
    }

    /// Adds `n` to the counter.
    pub fn add(&self, _n: usize) {
    }
}

impl Metric for Counter {
    fn __zeroed(metric_id: u32) -> Self {
        Counter
    }

    fn accumulate(&self, _: &mut impl Snapshot) {
    }
}
