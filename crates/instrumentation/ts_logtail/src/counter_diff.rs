use ts_metrics_core::snapshot::{Point, Snapshot};

/// A change between two [`Snapshot`]s that needs to be reported in a delta export.
pub enum Change {
    /// A metric the server already knows about has increased by `delta`.
    Increment { id: u32, delta: u64 },
    /// A metric that wasn't in the previous snapshot. Its name must be reported along with its
    /// value.
    New { id: u32, value: u64 },
}

/// Iterator over the changes between two snapshots from the same registry. On most exports,
/// logtail only reports metrics that have changed since the last export.
pub struct CounterDiffIterator<'a, 'b> {
    idx_prev: usize,
    points_prev: &'a Vec<Point>,

    idx_cur: usize,
    points_cur: &'b Vec<Point>,
}

impl<'a, 'b> CounterDiffIterator<'a, 'b> {
    pub fn new(points_prev: &'a Vec<Point>, points_cur: &'b Vec<Point>) -> Self {
        CounterDiffIterator {
            idx_prev: 0,
            points_prev,
            idx_cur: 0,
            points_cur,
        }
    }
}

impl<'a, 'b> Iterator for CounterDiffIterator<'a, 'b> {
    type Item = Change;

    fn next(&mut self) -> Option<Self::Item> {
        while let Some(cur) = self.points_cur.get(self.idx_cur) {
            self.idx_cur += 1;

            let Some(prev) = self.points_prev.get(self.idx_prev) else {
                return Some(Change::New {
                    id: cur.id,
                    value: cur.value,
                });
            };

            if cur.id != prev.id {
                return Some(Change::New {
                    id: cur.id,
                    value: cur.value,
                });
            }

            self.idx_prev += 1;
            let delta = cur.value - prev.value;
            if delta != 0 {
                return Some(Change::Increment { id: cur.id, delta });
            }
        }

        None
    }
}
