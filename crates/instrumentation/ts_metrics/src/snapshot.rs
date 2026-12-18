use std::collections::BTreeMap;

/// A measurement of a metric. `id`s are stable for different snapshots from the same
/// [MetricsRegistry](crate::MetricsRegistry)
#[derive(Copy, Clone, Debug)]
pub struct Point {
    /// The id of the metric. Each time series (currently, a named metric) has a unique id.
    pub id: u32,
    /// The metric value.
    pub value: u64,
}

/// Base trait for snapshots. [FullSnapshot] is the interesting and useful type for external code.
/// This type is public only so that [crate::MetricSet] implementations can see it.
pub trait Snapshot: Send + private::Sealed {
    /// Add a counter value to this snapshot. Duplicates are summed together.
    fn add_counter(&mut self, metric_id: u32, value: u64);
}

mod private {
    pub trait Sealed {}
}

pub(crate) struct PartialSnapshot(BTreeMap<u32, u64>);

impl PartialSnapshot {
    pub(crate) fn new() -> PartialSnapshot {
        PartialSnapshot(BTreeMap::new())
    }
}

impl Snapshot for PartialSnapshot {
    fn add_counter(&mut self, metric_id: u32, value: u64) {
        self.0
            .entry(metric_id)
            .and_modify(|v| *v += value)
            .or_insert(value);
    }
}

impl private::Sealed for PartialSnapshot {}

/// A snapshot of all metrics known to the [crate::registry::MetricsRegistry] at the time of creation.
pub struct FullSnapshot(Vec<u64>);

impl FullSnapshot {
    pub(crate) fn new(len: usize) -> Self {
        Self(vec![0; len])
    }

    pub(crate) fn add_partial(&mut self, other: &PartialSnapshot) {
        other.0.iter().for_each(|(id, v)| {
            self.add_counter(*id, *v);
        })
    }

    /// Create a copy of the points stored in this snapshot.
    pub fn points(&self) -> Vec<Point> {
        self.0[1..] // Metric ids start from 1 (see MetricIdRegistry::default for why) so index 0 is always junk
            .iter()
            .enumerate()
            .map(|(id, v)| Point {
                id: (id + 1) as u32,
                value: *v,
            })
            .collect()
    }
}

impl Snapshot for FullSnapshot {
    fn add_counter(&mut self, metric_id: u32, value: u64) {
        if let Some(v) = self.0.get_mut(metric_id as usize) {
            *v += value;
        }
    }
}

impl private::Sealed for FullSnapshot {}
