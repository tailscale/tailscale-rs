# 100 Gbps project: follow-ups

Status: open items. Last updated 2026-12-07. Part of the
[100 Gbps dataplane project](100g-overview.md).

Problems found while doing the [Phase 0](100g-phase-0.md) work that aren't part of the task that
found them. Each entry records what's known so far, so it can be picked up without redoing the
investigation.

## F1. Netstack in-memory pipe can deadlock when bounded

Found by: T2 (C4 netstack throughput benches), commit `ts_netstack_smoltcp: report gbit/s per
core from throughput benches`.

### Symptom

With the netstack throughput benches running two `ts_netstack_smoltcp` netstacks back to back
over a **bounded** `WakingPipe`, the run sometimes hangs forever: no throughput, no progress, no
error. With the old bench pipe bound of 32 packets:

- `throughput_tcp -c 8` hung about half the time;
- `throughput_tcp -w 1` (one tokio worker) always hung;
- `throughput_udp -c 8` also hung;
- one connection with several workers ran fine.

### Cause

`WakingPipeSender`'s `smoltcp::phy::TxToken::consume`
(`crates/net/overlay/ts_netstack_smoltcp/src/pipe.rs`) calls the **blocking** `flume::Sender::send`
on the pipe, from inside the netstack's poll loop, which runs as a tokio task:

```rust
fn consume<R, F>(self, len: usize, f: F) -> R {
    let mut b = BytesMut::zeroed(len);
    let ret = f(&mut b);
    if self.tx.send(b.freeze()).is_err() { /* ... */ }
    self.remote_waker.wake();
    ret
}
```

Backpressure isn't applied anywhere earlier:

- `WakingPipeDev::transmit` returns a token whenever the remote end is still connected. It
  doesn't check `tx_ready()` (whether the channel is full).
- `poll_tx` and `poll_rx` do check `tx_ready()` before waking the netstack. But smoltcp can emit
  several packets in one poll (a window's worth of TCP segments, plus ACKs), and each one calls
  `consume`.

So once the pipe fills mid-poll, `consume` parks the tokio **worker thread**, not just the task.
With TCP, data flows one way and ACKs the other, so both netstacks send into a pipe the other one
drains. If both fill at once, each netstack's worker thread is blocked in `send` waiting for the
other to receive, and neither can. With one worker (`-w 1`), any blocked send stalls the whole
runtime, including the peer that would drain it, so it always hangs. More connections mean more
packets per poll in both directions, which is why `-c 8` hit it often and `-c 1` didn't.

### Production impact

`ts_runtime` currently isn't affected: `netstack::piped` (used by
`crates/ts_runtime/src/netstack_actor.rs`) builds the pipe with `WakingPipe::unbounded()`, so
`send` never blocks. The flip side is **no backpressure at all** between the netstack and the
dataplane: if the dataplane falls behind, packets queue without limit in that channel and memory
grows. Any future change that bounds this pipe, for example to add backpressure or cap memory in
Phase 6, will hit the deadlock unless `consume` is fixed first.

The pipe is also used by `piped_netstacks` in `ts_netstack_smoltcp/examples/common/mod.rs`
(which takes an optional bound) and by `ts_netstack_smoltcp/tests/tcp.rs`.

### Current workaround (benches only)

T2 changed only the bench defaults, since runtime changes were out of scope:

- `throughput_tcp`: `--pipe-capacity 0` (unbounded) by default. TCP windows already limit the data
  in flight; peak memory was about 17 MB at `-c 8`.
- `throughput_udp`: `--pipe-capacity 1024` by default. No hangs were seen at that size.
- Both benches abort with a "stalled?" error 10 s after `--run-seconds` instead of hanging. That
  guard can't fire with `-w 1` and a bounded pipe, because the only worker thread is blocked.

Passing a small `--pipe-capacity` (e.g. 32) with `-c 8` or `-w 1` should reproduce the hang.

### Fix options (not evaluated)

- Return `None` from `WakingPipeDev::transmit` and `receive` when the pipe is full, so smoltcp
  stops emitting packets and retries on the next poll. `poll_tx` already registers a waker for
  when space frees up.
- Or make `consume` non-blocking (`try_send`) and drop on full, as a real NIC would. This is simple,
  but TCP sees it as loss.
- Either way, add a regression test with a small bound and several connections on a
  single-threaded runtime.

This belongs with Phase 6 (netstack) work, and any decision to bound the production pipe should
wait for it.

## F2. ChaCha20-Poly1305 uses portable code on aarch64

Found by: T1 (C1 `ts_tunnel` session bench).

### Symptom

On the Graviton dev box (aarch64), the C1 bench measures about 400 MB/s (about 3.3 Gbit/s) per
core for both `Endpoint` and the raw cipher, at 1280 B and up. This matches the earlier RustCrypto
baseline in the [overview](100g-overview.md#measurements-so-far) (3.4 Gbit/s), versus
8.5–10.5 Gbit/s for aws-lc-rs on the same CPU. The C2 dataplane bench is crypto-bound at the same
rate: about 1.7 Gbit/s for encrypt plus decrypt.

### Cause (confirmed from crate source; not yet measured)

- `ts_tunnel` uses `chacha20poly1305 = "0.10"` (workspace `Cargo.toml`), locked at **0.10.1**,
  which depends on **chacha20 0.9.1** and **poly1305 0.8.0**. (chacha20 0.10.2 and poly1305 0.9.1
  are also in `Cargo.lock`, but through other dependents.)
- **chacha20 0.9.1** only uses its NEON backend on aarch64 when built with
  `--cfg chacha20_force_neon` (`src/lib.rs`, the
  `cfg(all(chacha20_force_neon, target_arch = "aarch64", target_feature = "neon"))` branch).
  Otherwise it falls through to `backends::soft`. The repo sets no such `RUSTFLAGS`: there's no
  `.cargo/config.toml`. chacha20 0.10 enables NEON on aarch64 by default.
- **poly1305 0.8.0** only has SIMD backends for x86/x86_64 (AVX2). On aarch64 it always uses
  the portable implementation, and no cfg changes that.

So on the rig (c8gn, Graviton4) the current tunnel runs both halves of the AEAD in portable code.

### Next steps

1. Quick measurement:
   `RUSTFLAGS="--cfg chacha20_force_neon" cargo bench -p ts_tunnel --bench session`, compared with
   the default build. This shows how much of the gap to aws-lc-rs is ChaCha20 alone. Poly1305
   stays portable, so it won't close the whole gap.
2. If it's a big win, decide whether it's worth carrying as an interim measure until the
   aws-lc-rs swap: a workspace `.cargo/config.toml` `rustflags` entry, or a documented build flag
   for the rig. Note that `RUSTFLAGS` changes invalidate the whole build cache, and the `cfg` has
   to reach dependents built by downstream users too, so this is a rig-only fix unless it's
   upstream.
3. Re-check after any `chacha20poly1305` bump. A release that depends on chacha20 0.10 gets NEON
   by default. Check which release does before relying on this.
4. Record before and after numbers in the results doc either way, so the aws-lc-rs swap is
   compared against the best RustCrypto configuration rather than the portable one.
