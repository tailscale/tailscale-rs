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
use ts_metrics_core::{Point, Snapshot};

use crate::{
    counter_diff::{Change, CounterDiffIterator},
    enc, id,
};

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
pub struct LogEntry<'a, 'b, 'c> {
    logtail: Logtail,
    text: &'a str,
    metrics: Option<LogtailMetricsSerializer<'b, 'c>>,
}

impl<'a> LogEntry<'a, '_, '_> {
    pub fn with_message(text: &'a str) -> LogEntry<'a, '_, '_> {
        LogEntry {
            logtail: Logtail::new(),
            text,
            metrics: None,
        }
    }
}

impl<'prev, 'cur> LogEntry<'static, 'prev, 'cur> {
    pub fn with_metrics(
        export_type: MetricsExportType,
        prev: &'prev Snapshot,
        cur: &'cur Snapshot,
    ) -> Option<LogEntry<'static, 'prev, 'cur>> {
        Some(export_type)
            .filter(|et| match et {
                MetricsExportType::FULL => true,
                MetricsExportType::DELTA => CounterDiffIterator::new(prev, cur).next().is_some(),
            })
            .map(|_| LogEntry {
                logtail: Logtail::new(),
                text: METRICS_EXPORT_TEXT
                    .get()
                    .map(|s| s.as_str())
                    .unwrap_or("init_metrics_export_text was not called"),
                metrics: Some(LogtailMetricsSerializer {
                    export_type,
                    prev,
                    cur,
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

struct LogtailMetricsSerializer<'a, 'b> {
    export_type: MetricsExportType,
    prev: &'a Snapshot,
    cur: &'b Snapshot,
}

impl<'a, 'b> Display for LogtailMetricsSerializer<'a, 'b> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut id_buf = enc::VarintBuf::new();
        let mut value_buf = enc::VarintBuf::new();

        match self.export_type {
            MetricsExportType::DELTA => {
                for change in CounterDiffIterator::new(self.prev, self.cur) {
                    match change {
                        Change::Increment { id, delta } => {
                            id_buf.encode(id);
                            value_buf.encode(delta);
                            f.write_fmt(format_args!("I{}{}", id_buf, value_buf))?;
                        }
                        Change::New { id, point } => write_named(f, id, &point)?,
                    }
                }
            }
            MetricsExportType::FULL => {
                for (idx, point) in self.cur.points().iter().enumerate() {
                    write_named(f, idx as u64 + 1, point)?;
                }
            }
        }

        Ok(())
    }
}

/// Writes a metric's name and absolute value.
fn write_named(f: &mut Formatter<'_>, id: u64, point: &Point) -> fmt::Result {
    let mut name_len_buf = enc::VarintBuf::new();
    let mut id_buf = enc::VarintBuf::new();
    let mut value_buf = enc::VarintBuf::new();
    name_len_buf.encode(point.name.len() as u64);
    id_buf.encode(id);
    value_buf.encode(point.value);
    f.write_fmt(format_args!(
        "N{}{}S{}{}",
        name_len_buf, point.name, id_buf, value_buf
    ))
}

impl<'a, 'b> serde::Serialize for LogtailMetricsSerializer<'a, 'b> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}

#[cfg(test)]
mod tests {
    use ts_metrics_core::{MetricsRegistry, metric_set};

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

    fn encode(export_type: MetricsExportType, prev: &Snapshot, cur: &Snapshot) -> String {
        LogtailMetricsSerializer {
            export_type,
            prev,
            cur,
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
        assert_eq!(
            encode(MetricsExportType::DELTA, &prev, &cur),
            "I0206N10tsrs_u_cS0602"
        );
        assert_eq!(
            encode(MetricsExportType::FULL, &prev, &cur),
            "N10tsrs_t_aS0206N10tsrs_t_bS0400N10tsrs_u_cS0602"
        );
        assert_eq!(encode(MetricsExportType::DELTA, &cur, &cur), "");
    }
}
