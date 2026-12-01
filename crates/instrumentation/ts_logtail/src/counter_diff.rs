use ts_metrics_core::MetricsSnapshot;

/// Iterator over the diffs between two `MetricsSnapshot`. On most exports, logtail only reports
/// counters that have changed since the last export.
pub struct CounterDiffIterator<'a, 'b> {
    idx: usize,
    prev: &'a MetricsSnapshot,
    cur: &'b MetricsSnapshot,
}

impl<'a, 'b> CounterDiffIterator<'a, 'b> {
    pub fn new(prev: &'a MetricsSnapshot, cur: &'b MetricsSnapshot) -> Self {
        CounterDiffIterator {
            idx: 0,
            prev,
            cur
        }
    }
}

impl <'a, 'b> Iterator for CounterDiffIterator<'a, 'b> {
    type Item = CounterDiff;

    fn next(&mut self) -> Option<Self::Item> {
        while self.idx < self.prev.len() && self.prev.metric_value(self.idx) == self.cur.metric_value(self.idx) {
            self.idx += 1;
        }

        if self.idx == self.prev.len() {
            None
        } else {
            let result = Some(CounterDiff {
                idx: self.idx,
                name: self.prev.metric_name(self.idx),
                diff: self.cur.metric_value(self.idx) - self.prev.metric_value(self.idx),
            });
            self.idx += 1;
            result
        }
    }
}

pub struct CounterDiff {
    pub idx: usize,
    pub name: &'static str,
    pub diff: usize,
}