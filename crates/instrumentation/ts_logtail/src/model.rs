use std::{
    fmt,
    fmt::{Display, Formatter},
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

use chrono::{DateTime, Utc};
use serde::Serializer;
use ts_metrics::{
    registry::MetricsRegistry,
    snapshot::{FullSnapshot, Point},
};

use crate::{
    counter_diff::{Change, CounterDiffIterator},
    enc, id,
};

const PKG_VERSION: &str = if let Some(version) = option_env!("CARGO_PKG_VERSION") {
    version
} else {
    ""
};

/// Logtail expects each log message in a stream to have a monotonically increasing proc_seq field.
static PROC_SEQ: AtomicUsize = AtomicUsize::new(1); // 0 is "not present"

static METRICS_EXPORT_TEXT: OnceLock<String> = OnceLock::new();

/// Set up the message sent to logtail with metrics exports. `features_str` should be the cargo
/// features enabled for the `tailscale` crate.
pub(crate) fn init_metrics_export_text(features_str: &str) {
    METRICS_EXPORT_TEXT.get_or_init(|| {
        format!(
            "metrics for tailscale-rs {} features={}",
            PKG_VERSION, features_str
        )
    });
}

/// The type of logtail export to perform. Logtail metrics deltas are significantly more compact
/// than a full export, so deltas should be preferred.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum MetricsExportType {
    /// Delta export: only changed metric ids and the delta from the previous export are reported
    DELTA,
    /// Full export: all metric names, ids, and current values are reported
    FULL,
}

/// Model struct for the log entry format expected by logtail
#[derive(serde::Serialize)]
pub struct LogEntry<'a> {
    logtail: Logtail,
    text: &'a str,
    metrics: Option<LogtailMetricsSerializer>,
}

impl<'a> LogEntry<'a> {
    /// Create a "message" log entry, for sending log lines to logtail
    pub fn with_message(text: &'a str) -> LogEntry<'a> {
        LogEntry {
            logtail: Logtail::new(),
            text,
            metrics: None,
        }
    }
}

impl LogEntry<'static> {
    /// Create a "metrics" log entry, for sending a metrics export to logtail. When sending a delta
    /// export, `prev` should be the snapshot most recently sent successfully.
    ///
    /// Note: `prev` and `cur` must both be obtained from the given `metrics_registry` for metric
    /// names to be reported correctly.
    pub fn with_metrics(
        export_type: MetricsExportType,
        metrics_registry: MetricsRegistry,
        prev: &FullSnapshot,
        cur: &FullSnapshot,
    ) -> Option<LogEntry<'static>> {
        let points_prev = if export_type == MetricsExportType::FULL {
            vec![]
        } else {
            prev.counter_points()
        };
        let points_cur = cur.counter_points();

        CounterDiffIterator::new(&points_prev, &points_cur)
            .next()
            .map(|_| LogEntry {
                logtail: Logtail::new(),
                text: METRICS_EXPORT_TEXT
                    .get()
                    .map(|s| s.as_str())
                    .unwrap_or("init_metrics_export_text was not called"),
                metrics: Some(LogtailMetricsSerializer {
                    metrics_registry,
                    points_prev,
                    points_cur,
                }),
            })
    }
}

#[derive(serde::Serialize)]
struct Logtail {
    client_time: DateTime<Utc>,
    proc_id: u32,
    proc_seq: usize,
}

impl Logtail {
    fn new() -> Self {
        Logtail {
            client_time: Utc::now(),
            proc_id: id::PROC_ID.0,
            proc_seq: PROC_SEQ.fetch_add(1, Ordering::Relaxed),
        }
    }
}

struct LogtailMetricsSerializer {
    metrics_registry: MetricsRegistry,
    points_prev: Vec<Point>,
    points_cur: Vec<Point>,
}

impl Display for LogtailMetricsSerializer {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut name_len_buf = enc::VarintBuf::new();
        let mut id_buf = enc::VarintBuf::new();
        let mut value_buf = enc::VarintBuf::new();

        for change in CounterDiffIterator::new(&self.points_prev, &self.points_cur) {
            match change {
                Change::Increment { id, delta } => {
                    id_buf.encode(id as u64);
                    value_buf.encode(delta);
                    f.write_fmt(format_args!("I{}{}", id_buf, value_buf))?;
                }
                Change::New { id, value } => {
                    let Some(name) = self.metrics_registry.get_metric_name(id) else {
                        tracing::error!("unknown metric id {} at export time", id);
                        continue;
                    };

                    name_len_buf.encode(name.len() as u64);
                    id_buf.encode(id as u64);
                    value_buf.encode(value);
                    f.write_fmt(format_args!(
                        "N{}{}S{}{}",
                        name_len_buf, name, id_buf, value_buf
                    ))?
                }
            }
        }

        Ok(())
    }
}

impl serde::Serialize for LogtailMetricsSerializer {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

#[cfg(test)]
mod tests {
    use ts_metrics::{metric_set, registry::MetricsRegistry};

    use super::*;

    metric_set! {
        struct T: "t" {
            a: Counter,
            b: Counter,
        }
    }

    metric_set! {
        struct U: "u" {
            c: Counter,
        }
    }

    fn encode(
        metrics_registry: MetricsRegistry,
        prev: &FullSnapshot,
        cur: &FullSnapshot,
    ) -> String {
        LogtailMetricsSerializer {
            metrics_registry,
            points_prev: prev.counter_points(),
            points_cur: cur.counter_points(),
        }
        .to_string()
    }

    #[test]
    fn delta_and_full() {
        let reg = MetricsRegistry::default();
        let t = reg.register::<T>();
        let prev = reg.snapshot();

        t.a.add(3);
        let u = reg.register::<U>();
        u.c.inc();
        let cur = reg.snapshot();

        // Increment for a (id 1), b unchanged, c is new so it's named and set (id 3).
        assert_eq!(encode(reg.clone(), &prev, &cur), "I0206N10tsrs_u_cS0602");
        assert_eq!(encode(reg.clone(), &cur, &cur), "");
    }

    metric_set! {
        struct V: "v" {
            q: Gauge,
        }
    }

    /// Gauges aren't totals, so they're left out of the delta encoding even when they fall.
    #[test]
    fn gauges_are_skipped() {
        let reg = MetricsRegistry::default();
        let t = reg.register::<T>();
        let v = reg.register::<V>();
        v.q.add(5);
        let prev = reg.snapshot();

        v.q.sub(5);
        t.a.inc();
        let cur = reg.snapshot();

        assert_eq!(encode(reg.clone(), &prev, &cur), "I0202");
    }
}
