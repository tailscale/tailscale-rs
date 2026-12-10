use crate::{
    metrics::Metric,
    registry::MetricIdRegistry,
    snapshot::{Kind, Snapshot},
};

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
    fn __zeroed(metric_ids: &mut MetricIdRegistry, name: &'static str, _: &'static str) -> Self {
        metric_ids.id_for(name, Kind::Counter);
        Counter
    }

    fn accumulate(&self, _: &mut impl Snapshot) {}
}

/// A level, such as a queue depth, and its peak. The `metrics` feature is off, so this records
/// nothing.
#[derive(Clone)]
pub struct Gauge;

impl Gauge {
    /// Does nothing: the `metrics` feature is off.
    #[inline]
    pub fn add(&self, _n: usize) {}

    /// Does nothing: the `metrics` feature is off.
    #[inline]
    pub fn sub(&self, _n: usize) {}

    /// Does nothing: the `metrics` feature is off.
    #[inline]
    pub fn set(&self, _v: usize) {}

    /// Always 0: the `metrics` feature is off.
    #[inline]
    pub fn get(&self) -> u64 {
        0
    }

    /// Always 0: the `metrics` feature is off.
    #[inline]
    pub fn peak(&self) -> u64 {
        0
    }
}

impl Metric for Gauge {
    fn __zeroed(
        metric_ids: &mut MetricIdRegistry,
        name: &'static str,
        peak_name: &'static str,
    ) -> Self {
        metric_ids.id_for(name, Kind::Gauge);
        metric_ids.id_for(peak_name, Kind::Gauge);
        Gauge
    }

    fn accumulate(&self, _: &mut impl Snapshot) {}
}
