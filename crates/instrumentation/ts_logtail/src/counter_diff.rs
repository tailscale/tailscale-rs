use ts_metrics_core::{Point, Snapshot};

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
pub struct CounterDiffIterator<'a, 'b> {
    new_metrics_possible: bool,

    idx_prev: usize,
    points_prev: &'a Vec<Point>,

    idx_cur: usize,
    points_cur: &'b Vec<Point>,
}

impl <'a, 'b> CounterDiffIterator<'a, 'b> {
    pub fn new(points_prev: &'a Vec<Point>, points_cur: &'b Vec<Point>) -> Self {
        CounterDiffIterator {
            // The registry never drops metrics, so snapshots can only grow. If prev and cur are
            // the same length then we can fast-path in next()
            new_metrics_possible: points_prev.len() != points_cur.len(),
            idx_prev: 0,
            points_prev,
            idx_cur: 0,
            points_cur
        }
    }
}

impl <'a, 'b> Iterator for CounterDiffIterator<'a, 'b> {
    type Item = Change;

    fn next(&mut self) -> Option<Self::Item> {
        if !self.new_metrics_possible {
            while self.idx_prev < self.points_prev.len() {
                let prev = self.points_prev[self.idx_prev];
                let cur = self.points_cur[self.idx_prev];

                self.idx_prev += 1;

                let delta = cur.value - prev.value;
                if delta != 0 {
                    return Some(Change::Increment { id, delta })
                }
            }

            None
        } else {
            while let Some(cur) = self.points_cur.get(self.idx_cur) {
                self.idx_cur += 1;

                if let Some(prev) = self.points_prev.get(self.idx_prev) {
                    if cur.name == prev.name {
                        self.idx_prev += 1;
                        let delta = cur.value - prev.value;
                        if delta != 0 {
                            return Some(Change::Increment { id, delta });
                        }
                    } else {
                        return Some(Change::New { id, point: *cur });
                    }
                } else {
                    return Some(Change::New { id, point: *cur });
                }
            }

            None
        }
    }
}
