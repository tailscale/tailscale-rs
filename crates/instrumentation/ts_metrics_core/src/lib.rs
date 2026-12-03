#![doc = include_str!("../README.md")]

pub mod metrics;
pub mod registry;
pub mod metric_set;

use std::collections::{BTreeMap};

pub struct Snapshot {
    counter_values: BTreeMap<u32, u64>,
}

impl Snapshot {
    pub fn new() -> Self {
        Snapshot {
            counter_values: BTreeMap::new(),
        }
    }

    pub(crate) fn add_snapshot(&mut self, other: &Snapshot) {
        for (k, v) in &other.counter_values {
            *self.counter_values.entry(k).or_insert(0) += v;
        }
    }

    pub(crate) fn add_counter(&mut self, id: u32, value: u64) {
        *self.counter_values.entry(id).or_insert(0) += value;
    }

    pub fn points(&self) -> Vec<Point> {
        self.counter_values.iter().map(|(id, value)| Point {
            id: *id,
            value: *value
        }).collect()
    }
}

#[derive(Copy, Clone, Debug)]
pub struct Point {
    pub name: &'static str,
    pub value: u64
}

#[cfg(all(test, feature = "metrics"))]
mod tests {
    use super::*;

    metric_set! {
        /// Test metrics A.
        pub struct A: "a" {
            /// x
            pub x: Counter,
            /// y
            pub y: Counter,
        }
    }

    fn values(s: &Snapshot) -> Vec<(&'static str, u64)> {
        s.points().iter().map(|p| (p.name, p.value)).collect()
    }

    #[test]
    fn single_shard() {
        let reg = registry::MetricsRegistry::default();
        let a = reg.register::<A>();
        a.x.inc();
        a.y.add(5);
        assert_eq!(values(&reg.snapshot()), [("tsrs_a_x", 1), ("tsrs_a_y", 5)]);
    }

    #[test]
    fn survives_restart() {
        let reg = registry::MetricsRegistry::default();
        let a = reg.register::<A>();
        a.x.add(3);
        drop(a);
        assert_eq!(values(&reg.snapshot()), [("tsrs_a_x", 3), ("tsrs_a_y", 0)]);

        let a = reg.register::<A>();
        a.x.inc();
        assert_eq!(values(&reg.snapshot()), [("tsrs_a_x", 4), ("tsrs_a_y", 0)]);
    }

    #[test]
    fn instances_sum() {
        let reg = registry::MetricsRegistry::default();
        let a1 = reg.register::<A>();
        let a2 = reg.register::<A>();
        a1.x.add(2);
        a2.x.add(3);
        assert_eq!(values(&reg.snapshot()), [("tsrs_a_x", 5), ("tsrs_a_y", 0)]);
        drop(a1);
        assert_eq!(values(&reg.snapshot()), [("tsrs_a_x", 5), ("tsrs_a_y", 0)]);
        drop(a2);
        assert_eq!(values(&reg.snapshot()), [("tsrs_a_x", 5), ("tsrs_a_y", 0)]);
    }
}
