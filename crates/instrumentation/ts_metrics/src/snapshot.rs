use std::collections::BTreeMap;

/// All of the metric types supported by this crate.
#[derive(Copy, Clone, Debug)]
pub enum Kind {
    /// A monotonic counter.
    Counter,
}

/// A measurement of a metric. `kind` and `id` are stable for different snapshots from the same
/// [crate::registry::MetricsRegistry]
#[derive(Copy, Clone, Debug)]
pub struct Point {
    /// What kind of metric this is.
    pub kind: Kind,
    /// The id of the metric. Each time series (currently, a named metric) has a unique id.
    pub id: u32,
    /// The metric value.
    pub value: u64,
}

/// Base trait for snapshots. [FullSnapshot] is the interesting and useful type for external code.
/// This type is public only so that [crate::metric_set::MetricSet] implementations can see it.
pub trait Snapshot: Send {
    /// Add a point to a snapshot. The caller must ensure that `p.id` is valid.
    fn add_point(&mut self, p: Point);
}

pub(crate) struct PartialSnapshot(BTreeMap<u32, u64>);

impl PartialSnapshot {
    pub(crate) fn new() -> PartialSnapshot {
        PartialSnapshot(BTreeMap::new())
    }
}

impl Snapshot for PartialSnapshot {
    fn add_point(&mut self, p: Point) {
        match p.kind {
            Kind::Counter => self
                .0
                .entry(p.id)
                .and_modify(|v| *v += p.value)
                .or_insert(p.value),
        };
    }
}

/// A snapshot of all metrics known to the [crate::registry::MetricsRegistry] at the time of creation.
pub struct FullSnapshot(Vec<u64>);

impl FullSnapshot {
    pub(crate) fn new(len: usize) -> Self {
        Self(vec![0; len])
    }

    pub(crate) fn add_partial(&mut self, other: &PartialSnapshot) {
        other.0.iter().for_each(|(id, v)| {
            self.add_point(Point {
                kind: Kind::Counter,
                id: *id,
                value: *v,
            })
        })
    }

    /// Create a copy of the points stored in this snapshot.
    pub fn points(&self) -> Vec<Point> {
        self.0[1..]
            .iter()
            .enumerate()
            .map(|(id, v)| Point {
                kind: Kind::Counter,
                id: (id + 1) as u32,
                value: *v,
            })
            .collect()
    }
}

impl Snapshot for FullSnapshot {
    fn add_point(&mut self, p: Point) {
        match p.kind {
            Kind::Counter => self.0.get_mut(p.id as usize).map(|v| *v += p.value),
        };
    }
}
