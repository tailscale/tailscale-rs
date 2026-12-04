#![doc = include_str!("../README.md")]

pub mod metric_set;
pub mod metrics;
pub mod registry;
pub mod snapshot;

#[cfg(all(test, feature = "metrics"))]
mod tests {
    use super::*;
    use crate::registry::MetricsRegistry;
    use crate::snapshot::Snapshot;

    metric_set! {
        /// Test metrics A.
        pub struct A: "a" {
            /// x
            pub x: Counter,
            /// y
            pub y: Counter,
        }
    }

    fn values(reg: &MetricsRegistry) -> Vec<(&'static str, u64)> {
        reg.snapshot()
            .points()
            .iter()
            .map(|p| (reg.get_metric_name(p.id).unwrap(), p.value))
            .collect()
    }

    #[test]
    fn single_shard() {
        let reg = MetricsRegistry::default();
        let a = reg.register::<A>();
        a.x.inc();
        a.y.add(5);
        assert_eq!(values(&reg), [("tsrs_a_x", 1), ("tsrs_a_y", 5)]);
    }

    #[test]
    fn survives_restart() {
        let reg = MetricsRegistry::default();
        let a = reg.register::<A>();
        a.x.add(3);
        drop(a);
        assert_eq!(values(&reg), [("tsrs_a_x", 3), ("tsrs_a_y", 0)]);

        let a = reg.register::<A>();
        a.x.inc();
        assert_eq!(values(&reg), [("tsrs_a_x", 4), ("tsrs_a_y", 0)]);
    }

    #[test]
    fn instances_sum() {
        let reg = MetricsRegistry::default();
        let a1 = reg.register::<A>();
        let a2 = reg.register::<A>();
        a1.x.add(2);
        a2.x.add(3);
        assert_eq!(values(&reg), [("tsrs_a_x", 5), ("tsrs_a_y", 0)]);
        drop(a1);
        assert_eq!(values(&reg), [("tsrs_a_x", 5), ("tsrs_a_y", 0)]);
        drop(a2);
        assert_eq!(values(&reg), [("tsrs_a_x", 5), ("tsrs_a_y", 0)]);
    }
}
