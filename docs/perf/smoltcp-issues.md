# Issues found in smoltcp

Status: open list. Last updated 2026-12-11.

tailscale-rs vendors smoltcp 0.14.0 at `third_party/smoltcp` (pristine import `3f28534`) and
carries local patches. This doc lists the problems the 100 Gbps work has uncovered in its TCP
implementation: what's fixed locally, and what's still open. Fixes for the open items are deferred
until the netstack work (see [sharded-netstack.md](sharded-netstack.md)) is done. Whether and how
to upstream any of this is undecided.

Line numbers are for `third_party/smoltcp/src/socket/tcp.rs` unless noted.

## Summary

| # | Issue | Effect | Status |
|---|---|---|---|
| 1 | CUBIC credits at most one MSS per ACK | cwnd held at ~350 KB with stretch ACKs | Open; repro tests |
| 2 | The advertised window's right edge can retreat | Spurious fast retransmits with 1 MiB buffers | Open; repro test |
| 3 | The sender ignores incoming SACK | A 5-segment loss burst takes ~5 RTTs to repair | Open |
| 4 | CUBIC's initial window is 2 × 1024 bytes and doesn't follow the MSS | Slow start begins below one jumbo segment | Open |
| 5 | The sender overran the advertised window by one byte | Seen once in a trace (8805 vs 8804) | Open, unconfirmed |
| 6 | A lone FIN wasn't resent on fast retransmit | Connections hung at EOF | Fixed locally (`d8cc256`) |
| 7 | A FIN after a window-truncated payload was accepted | Silent data loss at end of stream | Fixed locally (`7b52344`) |
| — | No loss recovery beyond RTO; no SACK reporting | — | Added locally: NewReno (`014a14f`), 3-block SACK reporting (`1fd4749`), recovery counters and a settable min RTO (`0de7b33`) |

Defaults worth knowing, which aren't bugs but matter for performance: the minimum RTO is 1 s
(`RTTE_MIN_RTO`, `tcp.rs:155`; `TS_RS_BENCH_TCP_MIN_RTO_MS` overrides it), the delayed-ACK timer
is 10 ms (`ACK_DELAY_DEFAULT`, `tcp.rs:303`), and the reassembler tracks at most 4 holes
(`ASSEMBLER_MAX_SEGMENT_COUNT` in `build.rs`, fixed at build time).

## How these were found

A retransmit investigation (branch `smmckay/retx-investigation`, merged) accounted for every lost
packet in two rig runs at 44bd7d6 (`20261211T151300Z`, GRO off, and `20261211T151535Z`, GRO on;
2× c8gn.4xlarge, 32 TCP streams bidirectional, inner MTU 8800, 1 MiB TCP buffers, ~21.7 Gbit/s).

- Nearly every retransmit replaces a packet the receiving kernel dropped when the UDP socket's
  receive buffer overflowed: about 3.4K–4.9K packets per direction per run. Every tailscale-rs
  drop counter was 0, and nothing was lost on the wire.
- Each overflow drops a run of 5–6 packets, usually of one flow, and causes one fast-retransmit
  episode.
- The overflows come from receive-path stalls behind the busy netstack task, not from smoltcp.
  Issues 1–3 shape how TCP reacts to them.
- With GRO on, the kernel counts one `RcvbufErrors` per dropped GRO skb (about 4.8 datagrams), so
  compare packets sent with packets received rather than trusting that counter.

`tools/perf/retx-accounting.py RUN_DIR...` reproduces the accounting (`--per-second` for the time
correlation).

## 1. CUBIC credits at most one MSS per ACK

`Cubic::on_ack` takes `let segment = len.min(self.mss)` (`congestion/cubic.rs:89`) and feeds that
to slow start and to the TCP-friendly estimate `W_est`. RFC 9438 counts the segments acknowledged,
and RFC 3465 (appropriate byte counting) allows crediting up to `L × MSS` per ACK.

Our receivers ACK once per processed batch, so every 5.2–6 segments on the rig. Each ACK then
credits one segment's worth for five or six segments acknowledged:

- after a loss at 58 segments, 128 RTTs (the rig's mean gap between one stream's loss events)
  regain 12 segments with stretch ACKs, against 111 with per-segment ACKs;
- with β = 0.7, the equilibrium is where `0.3 × W ≈ 12` segments, so W ≈ 40 segments ≈ 350 KB.
  The rig measured 358–365 KB, against a ~990 KB receive window;
- slow start is slowed the same way: one RTT takes cwnd from 10 to 12 segments instead of 10 to 20.

**Repro:** `stretch_acks_slow_congestion_avoidance` and `stretch_acks_slow_slow_start` in the
`stretch_ack_test` module of `congestion/cubic.rs`. smoltcp is outside the workspace, so run them
from a copy with an empty `[workspace]` table added to its `Cargo.toml`:
`cargo test --features std,socket-tcp-cubic,medium-ip,proto-ipv4,socket-tcp --lib stretch_ack`.

**Fix:** credit the bytes acknowledged (at least `min(len, L × MSS)`) in slow start, the cubic
increment and `W_est`. Check `reno.rs` for the same pattern.

## 2. The advertised window's right edge can retreat

The window field is `rx_buffer.window() >> remote_win_shift`, rounded down (`scaled_window`,
`tcp.rs:816-818`). The shift is the receive buffer's bit length minus 16 (`tcp.rs:635`, `:994`):
5 for 1 MiB, 3 for 256 KiB.

So the right edge the receiver advertises is about `seq + capacity − ((−free) mod 2^shift)`, and it
moves as the free space changes. With 8760-byte segments, `8760 mod 32 = 24`, so each segment
received can pull the edge back by 8, 16 or 24 bytes at 1 MiB. At 256 KiB, `8760 mod 8 = 0` and it
never moves.

When a sender fills the window it was given and the edge has since retreated, the receiver trims
the tail of the segment (`tcp.rs:1886-1891`, `:1952-1963`). That leaves a hole of a few bytes. The
duplicate ACKs for it make the sender retransmit a whole MSS and cut cwnd, though nothing was lost.

- On a lossless link with 1 MiB buffers, 57 and 45 fast retransmits per direction in 5 s, and 115K
  of 195K ACKs moved the edge back by up to 24 bytes. None at 256 KiB.
- On the rig it only fires while a sender is limited by the receive window (1–4% of samples at
  1 MiB), so probably tens of the ~740 fast retransmits per direction. That's an estimate. Fixing
  issue 1 will make window-limited sending, and so this issue, more common.

**Repro:** `lossless_link_has_no_fast_retransmits` in
`crates/net/overlay/ts_netstack_smoltcp/tests/tcp_loss.rs`. It's `#[ignore]` and **fails on
purpose** at 1 MiB; it passes with `TCP_RETX_BUF_KIB=256`:
`cargo test -p ts_netstack_smoltcp --release --test tcp_loss -- --ignored --nocapture lossless_link_has_no_fast_retransmits`.

**Fix:** never shrink the advertised right edge (RFC 7323 §2.4, RFC 9293 §3.8.6.2.2): round the
window up, or remember the furthest edge advertised and keep it monotonic, as Linux's
`tcp_select_window` does, and accept data up to it.

## 3. The sender ignores incoming SACK

The vendored copy now *reports* up to three SACK blocks (`1fd4749`), but the sender doesn't use
SACK information. Loss recovery is NewReno (`014a14f`, `tcp.rs:2357-2371`): one segment
retransmitted per partial ACK. A typical rig loss burst of 5–6 segments therefore takes about 5
RTTs (~50 ms at today's srtt) to repair, and recovery can end in an RTO if the burst is at the tail.

`burst_loss_resends_are_needed` (`tests/tcp_loss.rs`, `#[ignore]`) checks that each lost segment is
resent once under the rig's loss pattern. It passes, so recovery is slow but not spurious.

**Fix:** SACK-based loss recovery (RFC 6675), which repairs a burst in about one RTT.

## 4. CUBIC's initial window doesn't follow the MSS

`Cubic::new` starts with `cwnd = 2 × DEFAULT_MSS` where `DEFAULT_MSS = 1024`
(`congestion/cubic.rs:12`, `:39`). `set_mss`, called with the peer's MSS during the handshake
(`tcp.rs:2102`, `:2155`), updates `mss` but not `cwnd`. With an 8760-byte MSS, slow start begins
with a window of 2048 bytes, less than one segment. RFC 5681 allows 2–4 segments and RFC 6928 ten.

This mostly affects short transfers and recovery after RTO, not steady-state bulk throughput.

**Fix:** set the initial window in segments of the negotiated MSS (e.g. `min(10 × MSS, max(2 ×
MSS, 14600))` per RFC 6928) when `set_mss` runs before any data is sent.

## 5. The sender overran the advertised window by one byte

A socket dump during an earlier investigation showed a sender with 8805 bytes in flight against an
advertised window of 8804. It hasn't been reproduced or explained. It may be related to issue 2
(rounding) or to how a FIN is counted against the window.

## Instrumentation that would help

None of this exists yet:
- **Receiver:** bytes trimmed at the window edge, segments dropped as out of window, duplicate data
  received (below `rcv_nxt` or already reassembled). These would split fast retransmits into
  loss-driven and edge-driven on the rig.
- **Sender:** segments retransmitted per recovery episode, episode duration, and sends limited by
  the receive window.
