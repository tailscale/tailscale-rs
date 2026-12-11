//! Wall-clock accounting for the long-running tasks on the data path.
//!
//! A cycle profile shows how much CPU a task used, but not whether it was the bottleneck: a task
//! at 0.8 cores might be saturated if it spends the rest of the time runnable but waiting for a
//! worker thread. Each monitored task is wrapped in a [`tokio_metrics::TaskMonitor`], and its
//! totals are copied into `tsrs_task_<task>_*` counters every [`SYNC_INTERVAL`]:
//!
//! - `poll_ns`: time spent being polled (running).
//! - `scheduled_ns`: time spent woken but waiting to be polled (runnable, not running).
//! - `idle_ns`: time spent waiting to be woken.
//! - `polls` and `scheduled`: how many polls and wakeups, for averages.
//! - `idled`: how many polls were followed by an idle, that is, the task wasn't woken again
//!   before the poll ended. The rest were woken during the poll (by themselves or another task)
//!   and went straight back to the run queue. `idled / polls` near 1 means the task usually runs
//!   out of work; near 0 means it's almost always runnable.
//!
//! Over a span of wall time, `poll_ns + scheduled_ns + idle_ns` adds up to it (for a task that
//! lives throughout), so `poll_ns` close to the span means the task is saturated, and a large
//! `scheduled_ns` means it's being starved of threads. One exception: a task woken during its
//! own poll counts as scheduled from that wakeup, so `scheduled_ns` overlaps `poll_ns`. The time
//! really spent waiting for a thread is then the span minus `poll_ns` and `idle_ns`.

use core::time::Duration;
use std::future::Future;

use tokio_metrics::TaskMonitor;
use ts_metrics::{metric_set, metrics::Counter, registry::Registered};

/// How often a monitored task's totals are copied into its counters.
const SYNC_INTERVAL: Duration = Duration::from_millis(250);

metric_set! {
    /// Wall-clock accounting for the data path's long-running tasks; see the module docs.
    pub struct TaskMetrics: "task" {
        /// The netstack (smoltcp) task: time polled.
        pub netstack_poll_ns: Counter,
        /// The netstack task: time woken but not yet polled.
        pub netstack_scheduled_ns: Counter,
        /// The netstack task: time waiting to be woken.
        pub netstack_idle_ns: Counter,
        /// The netstack task: polls.
        pub netstack_polls: Counter,
        /// The netstack task: wakeups.
        pub netstack_scheduled: Counter,
        /// The netstack task: polls followed by an idle (not woken again during the poll).
        pub netstack_idled: Counter,

        /// The relay from the netstack to the dataplane: time polled.
        pub relay_down_poll_ns: Counter,
        /// The relay from the netstack to the dataplane: time woken but not yet polled.
        pub relay_down_scheduled_ns: Counter,
        /// The relay from the netstack to the dataplane: time waiting to be woken.
        pub relay_down_idle_ns: Counter,
        /// The relay from the netstack to the dataplane: polls.
        pub relay_down_polls: Counter,
        /// The relay from the netstack to the dataplane: wakeups.
        pub relay_down_scheduled: Counter,
        /// The relay from the netstack to the dataplane: polls followed by an idle (not woken again during the poll).
        pub relay_down_idled: Counter,

        /// The relay from the dataplane to the netstack: time polled.
        pub relay_up_poll_ns: Counter,
        /// The relay from the dataplane to the netstack: time woken but not yet polled.
        pub relay_up_scheduled_ns: Counter,
        /// The relay from the dataplane to the netstack: time waiting to be woken.
        pub relay_up_idle_ns: Counter,
        /// The relay from the dataplane to the netstack: polls.
        pub relay_up_polls: Counter,
        /// The relay from the dataplane to the netstack: wakeups.
        pub relay_up_scheduled: Counter,
        /// The relay from the dataplane to the netstack: polls followed by an idle (not woken again during the poll).
        pub relay_up_idled: Counter,

        /// The dataplane task: time polled.
        pub dataplane_poll_ns: Counter,
        /// The dataplane task: time woken but not yet polled.
        pub dataplane_scheduled_ns: Counter,
        /// The dataplane task: time waiting to be woken.
        pub dataplane_idle_ns: Counter,
        /// The dataplane task: polls.
        pub dataplane_polls: Counter,
        /// The dataplane task: wakeups.
        pub dataplane_scheduled: Counter,
        /// The dataplane task: polls followed by an idle (not woken again during the poll).
        pub dataplane_idled: Counter,

        /// The direct UDP socket readers (all sockets together): time polled.
        pub direct_rx_poll_ns: Counter,
        /// The direct UDP socket readers: time woken but not yet polled.
        pub direct_rx_scheduled_ns: Counter,
        /// The direct UDP socket readers: time waiting to be woken.
        pub direct_rx_idle_ns: Counter,
        /// The direct UDP socket readers: polls.
        pub direct_rx_polls: Counter,
        /// The direct UDP socket readers: wakeups.
        pub direct_rx_scheduled: Counter,
        /// The direct UDP socket readers: polls followed by an idle (not woken again during the poll).
        pub direct_rx_idled: Counter,
    }
}

/// A monitored task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Monitored {
    /// The netstack (smoltcp) task.
    Netstack,
    /// The relay from the netstack to the dataplane.
    RelayDown,
    /// The relay from the dataplane to the netstack.
    RelayUp,
    /// The dataplane task.
    Dataplane,
    /// A direct UDP socket reader.
    DirectRx,
}

impl Monitored {
    /// The counters for this task: poll, scheduled and idle time, polls, wakeups, idles.
    fn counters(self, m: &TaskMetrics) -> [&Counter; 6] {
        match self {
            Self::Netstack => [
                &m.netstack_poll_ns,
                &m.netstack_scheduled_ns,
                &m.netstack_idle_ns,
                &m.netstack_polls,
                &m.netstack_scheduled,
                &m.netstack_idled,
            ],
            Self::RelayDown => [
                &m.relay_down_poll_ns,
                &m.relay_down_scheduled_ns,
                &m.relay_down_idle_ns,
                &m.relay_down_polls,
                &m.relay_down_scheduled,
                &m.relay_down_idled,
            ],
            Self::RelayUp => [
                &m.relay_up_poll_ns,
                &m.relay_up_scheduled_ns,
                &m.relay_up_idle_ns,
                &m.relay_up_polls,
                &m.relay_up_scheduled,
                &m.relay_up_idled,
            ],
            Self::Dataplane => [
                &m.dataplane_poll_ns,
                &m.dataplane_scheduled_ns,
                &m.dataplane_idle_ns,
                &m.dataplane_polls,
                &m.dataplane_scheduled,
                &m.dataplane_idled,
            ],
            Self::DirectRx => [
                &m.direct_rx_poll_ns,
                &m.direct_rx_scheduled_ns,
                &m.direct_rx_idle_ns,
                &m.direct_rx_polls,
                &m.direct_rx_scheduled,
                &m.direct_rx_idled,
            ],
        }
    }
}

/// The totals a [`Monitored`] task's counters track, as of the last sync.
#[derive(Debug, Default, Clone, Copy)]
struct Totals([u64; 6]);

impl Totals {
    fn of(m: &tokio_metrics::TaskMetrics) -> Self {
        let ns = |d: Duration| d.as_nanos() as u64;
        Self([
            ns(m.total_poll_duration),
            ns(m.total_scheduled_duration),
            ns(m.total_idle_duration),
            m.total_poll_count,
            m.total_scheduled_count,
            m.total_idled_count,
        ])
    }
}

/// Add what `monitor` recorded since `last` to `which`'s counters.
fn sync(monitor: &TaskMonitor, which: Monitored, metrics: &TaskMetrics, last: &mut Totals) {
    let now = Totals::of(&monitor.cumulative());
    for ((counter, now), last) in which.counters(metrics).iter().zip(now.0).zip(last.0) {
        counter.add(now.saturating_sub(last) as usize);
    }
    *last = now;
}

/// Wrap `fut`, a long-running task's future, so its wall-clock accounting is exported as
/// `which`'s `tsrs_task_*` counters in `metrics`.
///
/// A small companion task copies the totals into the counters every [`SYNC_INTERVAL`], and once
/// more when `fut` finishes or is dropped. (Syncing from inside the wrapper would poll `fut` on
/// every sync tick, and those extra polls would be counted as the task's.)
pub(crate) fn monitored<F>(
    which: Monitored,
    metrics: Registered<TaskMetrics>,
    fut: F,
) -> impl Future<Output = F::Output> + Send
where
    F: Future + Send,
    F::Output: Send,
{
    let monitor = TaskMonitor::new();
    let fut = monitor.instrument(fut);
    let (done, mut done_rx) = tokio::sync::oneshot::channel::<()>();

    tokio::spawn(async move {
        let mut last = Totals::default();
        let mut tick = tokio::time::interval(SYNC_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                // Resolves (with an error) once `done` is dropped with the wrapper.
                _ = &mut done_rx => break,
                _ = tick.tick() => sync(&monitor, which, &metrics, &mut last),
            }
        }
        sync(&monitor, which, &metrics, &mut last);
    });

    async move {
        let _done = done;
        fut.await
    }
}

#[cfg(test)]
mod tests {
    use ts_metrics::registry::MetricsRegistry;

    use super::*;

    fn counter(registry: &MetricsRegistry, name: &str) -> u64 {
        registry
            .snapshot()
            .points()
            .iter()
            .find(|p| registry.get_metric_name(p.id) == Some(name))
            .map_or(0, |p| p.value)
    }

    /// A task's polls, wakeups and idle time show up in its counters, within its lifetime.
    ///
    /// `tokio_metrics` measures with the real clock, so this uses real (short) sleeps.
    #[tokio::test]
    async fn accounts_poll_and_idle_time() {
        const SLEEP: Duration = Duration::from_millis(20);

        let registry = MetricsRegistry::default();
        let start = std::time::Instant::now();
        monitored(Monitored::Netstack, registry.register(), async {
            for _ in 0..3 {
                tokio::time::sleep(SLEEP).await;
            }
        })
        .await;
        let elapsed = start.elapsed().as_nanos() as u64;
        // The final sync runs on the companion task once the wrapper is gone.
        tokio::time::sleep(Duration::from_millis(10)).await;

        let poll = counter(&registry, "tsrs_task_netstack_poll_ns");
        let scheduled = counter(&registry, "tsrs_task_netstack_scheduled_ns");
        let idle = counter(&registry, "tsrs_task_netstack_idle_ns");
        // A first poll and one per sleep.
        assert_eq!(counter(&registry, "tsrs_task_netstack_polls"), 4);
        assert_eq!(counter(&registry, "tsrs_task_netstack_scheduled"), 3);
        // Each sleep's poll ends before its timer fires.
        assert_eq!(counter(&registry, "tsrs_task_netstack_idled"), 3);
        assert!(idle >= 3 * SLEEP.as_nanos() as u64, "idle {idle}");
        assert!(poll > 0);
        assert!(
            poll + scheduled + idle <= elapsed,
            "{poll} + {scheduled} + {idle} > {elapsed}"
        );
        // Other tasks' counters are untouched.
        assert_eq!(counter(&registry, "tsrs_task_dataplane_polls"), 0);
    }
}
