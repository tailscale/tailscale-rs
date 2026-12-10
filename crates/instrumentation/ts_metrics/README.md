# ts_metrics

Low-overhead, per-actor metrics for tailscale-rs.

- Each actor defines its own metrics with `metric_set!` and gets a shard of them from
  `MetricsRegistry::register` in `on_start`.
- Each shard has a single writer, so updating a counter is a plain load and store, with no
  locked read-modify-write.
- Counters are aggregated across all shards of a set, including dropped ones. They outlive actor
  restarts, and multiple instances of an actor sum into the same exported metric.
- Gauges track a level, such as a queue depth, and its peak. Unlike counters they take atomic
  updates from any number of writers, and they aren't kept after their shard is dropped.
- `MetricsRegistry::snapshot` reads every metric for export. `snapshot_and_reset_peaks` also
  restarts each gauge's peak, for a single periodic sampler.

Without the `metrics` feature, metrics are zero-sized and updates compile to nothing.
