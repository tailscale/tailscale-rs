#![doc = include_str!("../README.md")]

/// [`metric_set::MetricSet`] and the metric_set! macro
pub mod metric_set;
/// [`metrics::Metric`] and its implementations.
pub mod metrics;
/// [`registry::MetricsRegistry`] and supporting types.
pub mod registry;
/// snapshot types, used both for bookkeeping by the registry and for exporting metrics
pub mod snapshot;

#[cfg(all(test, feature = "metrics"))]
mod tests {
    use super::*;
    use crate::registry::MetricsRegistry;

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

    metric_set! {
        /// Test metrics G.
        pub struct G: "g" {
            /// q
            pub q: Gauge,
            /// n
            pub n: Counter,
        }
    }

    fn reset_values(reg: &MetricsRegistry) -> Vec<(&'static str, u64)> {
        reg.snapshot_and_reset_peaks()
            .points()
            .iter()
            .map(|p| (reg.get_metric_name(p.id).unwrap(), p.value))
            .collect()
    }

    #[test]
    fn gauge_goes_up_and_down() {
        let reg = MetricsRegistry::default();
        let g = reg.register::<G>();
        g.q.add(3);
        g.q.sub(1);
        g.q.add(2);
        assert_eq!((g.q.get(), g.q.peak()), (4, 4));
        g.q.sub(4);
        assert_eq!((g.q.get(), g.q.peak()), (0, 4));
        assert_eq!(
            values(&reg),
            [("tsrs_g_q", 0), ("tsrs_g_q_peak", 4), ("tsrs_g_n", 0)]
        );

        // A clone shares the level, so a producer and consumer can each hold one.
        let q = g.q.clone();
        q.add(1);
        assert_eq!(g.q.get(), 1);

        g.q.set(7);
        g.q.set(2);
        assert_eq!((g.q.get(), g.q.peak()), (2, 7));
    }

    #[test]
    fn gauge_peak_resets_on_read() {
        let reg = MetricsRegistry::default();
        let g = reg.register::<G>();
        g.q.add(5);
        g.q.sub(3);

        // A plain snapshot leaves the peak alone.
        assert_eq!(values(&reg)[..2], [("tsrs_g_q", 2), ("tsrs_g_q_peak", 5)]);
        assert_eq!(
            reset_values(&reg)[..2],
            [("tsrs_g_q", 2), ("tsrs_g_q_peak", 5)]
        );
        // After a reset the peak restarts from the current level...
        assert_eq!(
            reset_values(&reg)[..2],
            [("tsrs_g_q", 2), ("tsrs_g_q_peak", 2)]
        );
        // ...and follows it from there.
        g.q.add(1);
        g.q.sub(3);
        assert_eq!(
            reset_values(&reg)[..2],
            [("tsrs_g_q", 0), ("tsrs_g_q_peak", 3)]
        );
        assert_eq!(
            reset_values(&reg)[..2],
            [("tsrs_g_q", 0), ("tsrs_g_q_peak", 0)]
        );
    }

    #[test]
    fn gauges_sum_and_are_not_retired() {
        let reg = MetricsRegistry::default();
        let g1 = reg.register::<G>();
        let g2 = reg.register::<G>();
        g1.q.add(2);
        g2.q.add(3);
        g1.n.add(1);
        assert_eq!(
            values(&reg),
            [("tsrs_g_q", 5), ("tsrs_g_q_peak", 5), ("tsrs_g_n", 1)]
        );

        // A dropped gauge's queue is gone, but its counters live on.
        drop(g1);
        assert_eq!(
            values(&reg),
            [("tsrs_g_q", 3), ("tsrs_g_q_peak", 3), ("tsrs_g_n", 1)]
        );
    }

    #[test]
    fn point_kinds() {
        use crate::snapshot::Kind;

        let reg = MetricsRegistry::default();
        let _g = reg.register::<G>();
        let snap = reg.snapshot();
        let kinds = snap.points().iter().map(|p| p.kind).collect::<Vec<_>>();
        assert_eq!(kinds, [Kind::Gauge, Kind::Gauge, Kind::Counter]);
        let counters = snap.counter_points();
        assert_eq!(counters.len(), 1);
        assert_eq!(reg.get_metric_name(counters[0].id), Some("tsrs_g_n"));
    }
}
