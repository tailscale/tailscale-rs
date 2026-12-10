# Vendored dependencies

Crates here are patched copies of crates.io packages, wired in with `[patch.crates-io]` in the
root `Cargo.toml`. They aren't workspace members, so the workspace lints and checks don't apply
to them. Each was copied unmodified from its crates.io release, and local changes are made in
separate commits so they're easy to find and send upstream.

| Crate | Version | Why |
|-------|---------|-----|
| `smoltcp` | 0.14.0 | A FIN-WAIT-1 hang: a fast retransmit armed with only a FIN unacknowledged sends nothing and stops the retransmit timer. See `ts_netstack_smoltcp/tests/tcp_loss.rs`, `eof_survives_lost_fin_then_dup_acks`. |
