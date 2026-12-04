use std::{
    fmt,
    fmt::{Display, Formatter},
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

use crate::{
    counter_diff::{Change, CounterDiffIterator},
    enc, id,
};
use chrono::{DateTime, Utc};
use serde::Serializer;
use ts_metrics_core::registry::MetricsRegistry;
use ts_metrics_core::snapshot::{Point, Snapshot};

const PKG_VERSION: &str = if let Some(version) = option_env!("CARGO_PKG_VERSION") {
    version
} else {
    ""
};

static PROC_SEQ: AtomicUsize = AtomicUsize::new(1); // 0 is "not present"

static METRICS_EXPORT_TEXT: OnceLock<String> = OnceLock::new();

pub(crate) fn init_metrics_export_text(features_str: &str) {
    METRICS_EXPORT_TEXT.get_or_init(|| {
        format!(
            "metrics for tailscale-rs {} features={}",
            PKG_VERSION, features_str
        )
    });
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum MetricsExportType {
    DELTA,
    FULL,
}

#[derive(serde::Serialize)]
pub struct LogEntry<'a> {
    logtail: Logtail,
    text: &'a str,
    metrics: Option<LogtailMetricsSerializer>,
}

impl<'a> LogEntry<'a> {
    pub fn with_message(text: &'a str) -> LogEntry<'a> {
        LogEntry {
            logtail: Logtail::new(),
            text,
            metrics: None,
        }
    }
}

impl LogEntry<'static> {
    pub fn with_metrics(
        export_type: MetricsExportType,
        metrics_registry: MetricsRegistry,
        prev: &impl Snapshot,
        cur: &impl Snapshot,
    ) -> Option<LogEntry<'static>> {
        let points_prev = if export_type == MetricsExportType::FULL {
            vec![]
        } else {
            prev.points()
        };
        let points_cur = cur.points();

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
    use ts_metrics_core::{metric_set, registry::MetricsRegistry};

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
        prev: &impl Snapshot,
        cur: &impl Snapshot,
    ) -> String {
        LogtailMetricsSerializer {
            metrics_registry,
            points_prev: prev.points(),
            points_cur: cur.points(),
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
}
