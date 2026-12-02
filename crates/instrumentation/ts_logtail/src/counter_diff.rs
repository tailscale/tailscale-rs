use ts_metrics_core::{Point, Snapshot, counter_delta};

/// A change between two [`Snapshot`]s that needs to be reported in a delta export.
pub enum Change {
    /// A metric the server already knows about has increased by `delta`.
    Increment { id: u64, delta: u64 },
    /// A metric that wasn't in the previous snapshot. Its name must be reported along with its
    /// value.
    New { id: u64, point: Point },
}

/// Iterator over the changes between two snapshots from the same registry. On most exports,
/// logtail only reports metrics that have changed since the last export.
///
/// Relies on `prev` being a prefix of `cur`, which `MetricsRegistry` guarantees, so a point's wire
/// ID is its index plus one.
pub struct CounterDiffIterator<'a, 'b> {
    idx: usize,
    prev: &'a Snapshot,
    cur: &'b Snapshot,
}

impl<'a, 'b> CounterDiffIterator<'a, 'b> {
    pub fn new(prev: &'a Snapshot, cur: &'b Snapshot) -> Self {
        CounterDiffIterator { idx: 0, prev, cur }
    }
}

impl Iterator for CounterDiffIterator<'_, '_> {
    type Item = Change;

    fn next(&mut self) -> Option<Self::Item> {
        let prev = self.prev.points();
        let cur = self.cur.points();

        while let Some(point) = cur.get(self.idx) {
            let idx = self.idx;
            self.idx += 1;
            let id = idx as u64 + 1;

            let Some(old) = prev.get(idx) else {
                return Some(Change::New { id, point: *point });
            };
            debug_assert_eq!(old.name, point.name, "snapshot order changed");

            let delta = counter_delta(old.value, point.value);
            if delta != 0 {
                return Some(Change::Increment { id, delta });
            }
        }

        None
    }
}
