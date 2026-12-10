use crate::{registry::MetricIdRegistry, snapshot::Snapshot};

/// A group of metrics owned by one actor instance.
///
/// Note: Implemented by `metric_set!`. It should never be implemented by hand.
pub trait MetricSet: Send + Sync + Sized + 'static {
    /// Constructs a zeroed set. Use [`MetricsRegistry::register`] instead.
    #[doc(hidden)]
    fn __zeroed(metric_ids: &mut MetricIdRegistry) -> Self;

    /// Adds the current value of each metric to `out`.
    fn accumulate(&self, out: &mut impl Snapshot);
}

/// Defines a [`MetricSet`]: a struct of metrics owned by one actor.
///
/// Each field is exported as `tsrs_<prefix>_<field>`; a [`Gauge`](crate::metrics::Gauge) field
/// also exports its peak as `tsrs_<prefix>_<field>_peak`. Get an instance with
/// [`MetricsRegistry::register`](crate::registry::MetricsRegistry::register).
///
/// ```
/// ts_metrics::metric_set! {
///     /// Example metrics.
///     pub struct ExampleMetrics: "example" {
///         /// Things that happened.
///         pub things: Counter,
///         /// Things waiting.
///         pub waiting: Gauge,
///     }
/// }
///
/// let registry = ts_metrics::registry::MetricsRegistry::default();
/// let metrics = registry.register::<ExampleMetrics>();
/// metrics.things.inc();
/// metrics.waiting.add(2);
/// metrics.waiting.sub(1);
/// ```
#[macro_export]
macro_rules! metric_set {
    (
        $(#[$meta:meta])*
        $vis:vis struct $name:ident : $prefix:literal {
            $(
                $(#[$fmeta:meta])*
                $fvis:vis $field:ident : $ty:ident
            ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        $vis struct $name {
            $(
                $(#[$fmeta])*
                $fvis $field: $crate::metrics::$ty,
            )+
        }

        impl $crate::metric_set::MetricSet for $name {
            fn __zeroed(metric_ids: &mut $crate::registry::MetricIdRegistry) -> Self {
                Self {
                    $($field: {
                        <$crate::metrics::$ty as $crate::metrics::Metric>::__zeroed(
                            metric_ids,
                            concat!("tsrs_", $prefix, "_", stringify!($field)),
                            concat!("tsrs_", $prefix, "_", stringify!($field), "_peak"),
                        )
                    },)+
                }
            }

            fn accumulate(&self, out: &mut impl $crate::snapshot::Snapshot) {
                $(
                    $crate::metrics::Metric::accumulate(&self.$field, out);
                )+
            }
        }
    };
}
