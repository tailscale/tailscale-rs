use std::collections::BTreeMap;

/// All of the metric types supported by this crate.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A monotonic counter.
    Counter,
    /// A level that goes up and down, or the peak of one; see
    /// [`Gauge`](crate::metrics::Gauge). Differences between snapshots of a gauge are
    /// meaningless, so delta-based exporters should skip these.
    Gauge,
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

    /// Whether taking this snapshot resets the peaks of gauges.
    fn resets_peaks(&self) -> bool {
        false
    }
}

/// Values folded in from dropped shards. Only counters persist: a dropped gauge's queue is gone.
pub(crate) struct PartialSnapshot(BTreeMap<u32, u64>);

impl PartialSnapshot {
    pub(crate) fn new() -> PartialSnapshot {
        PartialSnapshot(BTreeMap::new())
    }
}

impl Snapshot for PartialSnapshot {
    fn add_point(&mut self, p: Point) {
        match p.kind {
            Kind::Counter => {
                self.0
                    .entry(p.id)
                    .and_modify(|v| *v += p.value)
                    .or_insert(p.value);
            }
            Kind::Gauge => {}
        }
    }
}

/// A snapshot of all metrics known to the [crate::registry::MetricsRegistry] at the time of creation.
pub struct FullSnapshot {
    values: Vec<u64>,
    /// The kind of each metric, indexed by id like `values`.
    kinds: Vec<Kind>,
    reset_peaks: bool,
}

impl FullSnapshot {
    pub(crate) fn new(kinds: Vec<Kind>, reset_peaks: bool) -> Self {
        Self {
            values: vec![0; kinds.len()],
            kinds,
            reset_peaks,
        }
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
        self.values
            .iter()
            .zip(&self.kinds)
            .enumerate()
            .skip(1)
            .map(|(id, (v, kind))| Point {
                kind: *kind,
                id: id as u32,
                value: *v,
            })
            .collect()
    }

    /// Like [`Self::points`], but only counters. Gauges are levels, not totals, so anything that
    /// reports differences between snapshots should use this.
    pub fn counter_points(&self) -> Vec<Point> {
        let mut points = self.points();
        points.retain(|p| p.kind == Kind::Counter);
        points
    }
}

impl Snapshot for FullSnapshot {
    fn add_point(&mut self, p: Point) {
        if let Some(v) = self.values.get_mut(p.id as usize) {
            *v += p.value;
        }
    }

    fn resets_peaks(&self) -> bool {
        self.reset_peaks
    }
}
