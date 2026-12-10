//! Periodic samples of the runtime's queue depth gauges (tailscale-rs only).
//!
//! Each sample has every `tsrs_queue_*` gauge's depth at that moment and its `_peak` since the
//! previous sample, so a queue that fills and drains between samples still shows up.

use std::{collections::BTreeMap, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::{sync::watch, task::JoinHandle, time::Instant};

use crate::net::Net;

/// How often the gauges are sampled.
const INTERVAL: Duration = Duration::from_secs(1);

/// The gauges at one moment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelineSample {
    /// Seconds since the test started.
    pub t: f64,
    /// Metric name to value: each gauge's current level, and as `<name>_peak` its highest level
    /// since the previous sample.
    pub gauges: BTreeMap<String, u64>,
}

/// Samples the gauges every [`INTERVAL`] until [`Sampler::finish`].
pub struct Sampler {
    stop: watch::Sender<bool>,
    task: JoinHandle<Vec<PipelineSample>>,
}

impl Sampler {
    /// Start sampling `net`, or `None` in kernel mode.
    pub fn start(net: &Net, start: Instant) -> Option<Self> {
        let Net::Ts(dev) = net else {
            return None;
        };
        let dev = dev.clone();
        let (stop, mut stopped) = watch::channel(false);
        let task = tokio::spawn(async move {
            // Restart the peaks, so the first sample covers only the test.
            if let Err(e) = dev.gauge_snapshot().await {
                tracing::warn!(error = %e, "resetting gauge peaks");
            }

            let mut out = vec![];
            let mut tick = tokio::time::interval_at(start + INTERVAL, INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = tick.tick() => {}
                    _ = stopped.changed() => break,
                }
                match dev.gauge_snapshot().await {
                    Ok(gauges) => out.push(PipelineSample {
                        t: start.elapsed().as_secs_f64(),
                        gauges,
                    }),
                    Err(e) => tracing::warn!(error = %e, "sampling gauges"),
                }
            }
            out
        });
        Some(Self { stop, task })
    }

    /// Stop sampling and return the samples.
    pub async fn finish(self) -> Vec<PipelineSample> {
        let _ = self.stop.send(true);
        self.task.await.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "pipeline sampler failed");
            vec![]
        })
    }
}

/// Stop `sampler`, if there is one, and return its samples.
pub async fn finish(sampler: Option<Sampler>) -> Option<Vec<PipelineSample>> {
    Some(sampler?.finish().await)
}
