use crate::metrics::Metric;
use crate::snapshot::Snapshot;

pub struct Counter;

impl Metric for Counter {
    fn __zeroed(metric_id: u32) -> Self {
        Counter
    }

    fn accumulate(&self, _: &mut impl Snapshot) {
    }
}
