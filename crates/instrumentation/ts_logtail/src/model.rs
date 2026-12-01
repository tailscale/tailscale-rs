use crate::counter_diff::CounterDiffIterator;
use crate::{enc, id};
use chrono::{DateTime, Utc};
use serde::Serializer;
use std::fmt;
use std::fmt::{Display, Formatter};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use ts_metrics_core::{Metrics, MetricsSnapshot, Point};

const PKG_VERSION: &str = if let Some(version) = option_env!("CARGO_PKG_VERSION") {
    version
} else {
    ""
};

static PROC_SEQ: AtomicUsize = AtomicUsize::new(1); // 0 is "not present"

static METRICS_EXPORT_TEXT: OnceLock<String> = OnceLock::new();

pub(crate) fn init_metrics_export_text(features_str: &str) {
    METRICS_EXPORT_TEXT.get_or_init(|| format!("metrics for tailscale-rs {} features={}", PKG_VERSION, features_str));
}

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum MetricsExportType {
    DELTA,
    FULL
}

#[derive(serde::Serialize)]
pub struct LogEntry<'a, 'b, 'c> {
    logtail: Logtail,
    text: &'a str,
    metrics: Option<LogtailMetricsSerializer<'b, 'c>>,
}

impl <'a> LogEntry<'a, '_, '_> {
    pub fn with_message(text: &'a str) -> LogEntry<'a, '_, '_> {
        LogEntry {
            logtail: Logtail::new(),
            text,
            metrics: None,
        }
    }
}

impl <'prev, 'cur> LogEntry<'static, 'prev, 'cur> {
    pub fn with_metrics(export_type: MetricsExportType, prev: &'prev MetricsSnapshot, cur: &'cur MetricsSnapshot) -> Option<LogEntry<'static, 'prev, 'cur>> {
        Some(export_type)
            .filter(|et| match et {
                MetricsExportType::FULL => true,
                MetricsExportType::DELTA => CounterDiffIterator::new(prev, cur).next().is_some(),
            })
            .map(|_| LogEntry {
                logtail: Logtail::new(),
                text: METRICS_EXPORT_TEXT.get().map(|s| s.as_str()).unwrap_or("init_metrics_export_text was not called"),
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
            proc_seq: PROC_SEQ.fetch_add(1, Ordering::Relaxed)
        }
    }
}

struct LogtailMetricsSerializer<'a, 'b> {
    export_type: MetricsExportType,
    prev: &'a MetricsSnapshot,
    cur: &'b MetricsSnapshot,
}

impl<'a, 'b> Display for LogtailMetricsSerializer<'a, 'b> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        let mut id_buf = enc::VarintBuf::new();
        let mut value_buf = enc::VarintBuf::new();

        match self.export_type {
            MetricsExportType::DELTA => {
                for diff in CounterDiffIterator::new(self.prev, self.cur) {
                    id_buf.encode((diff.idx + 1) as u64);
                    value_buf.encode(diff.diff as u64);
                    f.write_fmt(format_args!("I{}{}", id_buf, value_buf))?;
                }
            },
            MetricsExportType::FULL => {
                let mut name_len_buf = enc::VarintBuf::new();

                let mut iter = self.cur.into_iter().enumerate();
                while let Some((idx, Point { name, value })) = iter.next() {
                    name_len_buf.encode(name.len() as u64);
                    id_buf.encode((idx + 1) as u64);
                    value_buf.encode(value as u64);
                    f.write_fmt(format_args!("N{}{}S{}{}", name_len_buf, name, id_buf, value_buf))?;
                }
            }
        }

        Ok(())
    }
}

impl<'a, 'b> serde::Serialize for LogtailMetricsSerializer<'a, 'b> {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.collect_str(self)
    }
}