# ts_metrics_core

Low-overhead, per-actor metrics for tailscale-rs.

- Each actor defines its own metrics with `metric_set!` and gets a shard of them from
  `MetricsRegistry::register` in `on_start`.
- Each shard has a single writer, so updating a counter is a plain load and store, with no
  locked read-modify-write.
- Counters are aggregated across all shards of a set, including dropped ones. They outlive actor
  restarts, and multiple instances of an actor sum into the same exported metric.
- `MetricsRegistry::snapshot` reads every metric for export.

Without the `metrics` feature, metrics are zero-sized and updates compile to nothing.
