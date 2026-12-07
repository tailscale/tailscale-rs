# Benchmarks

Last updated 2026-12-07.

This lists every benchmark in the repo: what it's for, how to run it and how to read its output.
For the performance project these support, see [docs/perf](perf/100g-overview.md); the
`C1`–`C6` IDs below refer to its [Phase 0 plan](perf/100g-phase-0.md#c-microbenchmarks).

| Crate | Bench | Measures | Plan ID |
|---|---|---|---|
| `ts_tunnel` | `session` | WireGuard data-path encrypt/decrypt, and the raw AEAD | C1 |
| `ts_dataplane` | `sans_io` | The sync dataplane, both directions | C2, C6 |
| `ts_dataplane` | `async_tokio` | The same packets through the async dataplane | C3, C6 |
| `ts_netstack_smoltcp` | `throughput_tcp` | TCP between two netstacks | C4, C6 |
| `ts_netstack_smoltcp` | `throughput_udp` | UDP between two netstacks | C4, C6 |
| `ts_devtools` | `udp_io` (bin) | Kernel UDP send/receive methods | C5 |
| `ts_metrics` | `counters` | Counter update cost vs. other metrics crates | — |
| `ts_packetfilter_state` | `access` | Packet filter lookups and construction | — |
| `ts_bart` | `table`, `table_mut` | Routing table lookups and mutations | — |
| `ts_bitset` | `bitset256` | 256-bit bitset operations | — |
| `ts_actor` | `actor`, `mailbox` | Actor messaging and mailbox throughput | — |
| `ts_devtools` | `throughput` (bin) | Informal end-to-end TCP sink over a real tailnet | — |

## General notes

- **Profile.** `cargo bench` uses the `bench` profile (`opt-level = 3`, `codegen-units = 1`, debug
  info kept), so benches don't need `--release`. Standalone bins like `udp_io` should be built with
  `--profile faststrip` rather than `--release`: the `release` profile optimizes for size
  (`opt-level = "s"`).
- **Tracing is off.** The bench profile compiles tracing out, so benches print warnings with
  `eprintln!`.
- **Divan benches.** Most benches use [divan](https://docs.rs/divan). Useful flags after `--`:
  - a positional filter (substring or regex of the bench name), e.g. `-- encrypt`;
  - `--sample-count N` / `--max-time SECS` to shorten runs;
  - `--bytes-format decimal`, so that bytes/s × 8 gives Gbit/s; the default is binary (GiB/s);
  - `--help`.

  Divan prints the fastest, slowest, median and mean time **per iteration**. Use the median.
  Where a bench sets a counter, divan also prints throughput (items/s or bytes/s) computed from
  that time.
- **Noise.** Run on an idle machine, and compare numbers only between runs on the same machine.
  The dev box isn't the perf rig, so its numbers are only a sanity check; record official numbers
  from the rig as described in the [Phase 0 plan](perf/100g-phase-0.md#g-results-and-tracking).
- **Allocation counts.** `ts_dataplane` and `ts_netstack_smoltcp` install a counting global
  allocator (C6), described under each bench. `ts_bart`, `ts_bitset` and `ts_packetfilter_state`
  use divan's `AllocProfiler` instead, which adds alloc/dealloc columns to divan's output for the
  bench thread only.

## `ts_tunnel`: `session` (C1)

`crates/net/protocol/ts_tunnel/benches/session.rs`

**Purpose.** The cost of WireGuard transport-data encryption and decryption through the public
`Endpoint::send` / `Endpoint::recv` API, and of the bare ChaCha20-Poly1305 AEAD at the same sizes.
It provides the before/after numbers for replacing the AEAD (the aws-lc-rs swap).

**What it does.**
- Two `Endpoint`s complete a real handshake once.
- `encrypt` and `decrypt` time one batch through `send` / `recv`.
- `raw_cipher::encrypt` and `raw_cipher::decrypt` call `ChaCha20Poly1305` directly, in place
  and detached, on plain buffers.
- Sizes are 64, 512, 1280, 1420 and 8900 B of cleartext. Batches are 1 and 64.
- Buffers are preallocated with room for the header and tag, so reallocation isn't measured.

**Run.**
```sh
cargo bench -p ts_tunnel --bench session
cargo bench -p ts_tunnel --bench session -- raw_cipher   # raw AEAD only
```

**Interpret.**
- Throughput is cleartext bytes/s.
- `Endpoint` time minus `raw_cipher` time, for the same size and batch, is the per-call overhead
  of the endpoint (headers, counters, session lookup).
- At 1280 B and up the AEAD dominates and the two should be close; the overhead is most visible
  at 64 B with batch 1.
- On aarch64 the current RustCrypto ChaCha20-Poly1305 runs in portable code; see
  [F2 in the follow-ups](perf/100g-followups.md#f2-chacha20-poly1305-uses-portable-code-on-aarch64)
  before comparing against other implementations.

## `ts_dataplane`: `sans_io` (C2)

`crates/net/ts_dataplane/benches/sans_io.rs`, with setup in `benches/common/mod.rs`

**Purpose.** The cost of the sync, sans-io dataplane with no I/O, tasks or channels: overlay
routing, WireGuard encryption, underlay routing, decryption, the source filter and the packet
filter. This is the ceiling the async dataplane and the runtime can reach.

**What it does.**
- Two `DataPlane`s, A and B, are wired back to back with a completed handshake.
- Each iteration runs `process_outbound` on A with one batch of cleartext IPv4/UDP packets, then
  `process_inbound` on B with the resulting ciphertext.
- Every combination of these parameters is run (24 cases):

  | Parameter | Values |
  |---|---|
  | `payload` | 64, 1280 or 8900 B, total IP length |
  | `batch` | 1 or 64 packets per iteration |
  | `filter` | `allow_all`, or `rules`: a 7-rule tailnet-style policy in the `CheckingFilter<HashbrownFilter, BartFilter>` that `ts_runtime` installs |
  | `peers` | 1 or 1000 |

- With 1000 peers, all of them are configured on both sides but only one carries traffic, so
  those cases measure larger per-peer tables, not traffic spread across peers.

**Run.**
```sh
cargo bench -p ts_dataplane --bench sans_io -- --bytes-format decimal
TS_BENCH_COUNT_ALLOCS=0 cargo bench -p ts_dataplane --bench sans_io   # without alloc counting
```

**Interpret.**
- Time per iteration is per batch; divide by `batch` for ns/packet.
- Items/s is packets/s. Bytes/s is cleartext IP bytes; with `--bytes-format decimal`, × 8 gives
  Gbit/s.
- After divan's output, a table gives `allocs/pkt`, `reallocs/pkt` and `bytes/pkt` per case,
  counted over the timed region only:
  - `allocs` includes reallocs;
  - a realloc counts its full new size;
  - frees aren't counted.
- Timings include the counting allocator's small overhead; set `TS_BENCH_COUNT_ALLOCS=0` to turn
  it off.
- Large payloads are crypto-bound, so compare them with C1. The `batch=1` vs. `batch=64` and
  `allow_all` vs. `rules` differences show per-batch overhead and filter cost.

## `ts_dataplane`: `async_tokio` (C3)

`crates/net/ts_dataplane/benches/async_tokio.rs`

**Purpose.** The extra cost of the async wrapper, `ts_dataplane::async_tokio::DataPlane`:
channels, locks and task wakeups. C3 minus C2 is that overhead.

**What it does.**
- The same 24 cases and packets as `sans_io`.
- Each dataplane runs its `run()` loop in its own task, and a forwarder task per direction stands
  in for the underlay transport.
- An iteration sends one batch into A's overlay input and waits until B's overlay output has
  delivered all of it.
- Each case runs on two tokio runtimes, built once per case:
  - `current_thread`: everything on the bench thread, so it measures channels, locks and task
    switches only;
  - `multi_thread` with 2 workers: adds cross-thread wakeups, closer to how `ts_runtime` runs.

**Run.**
```sh
cargo bench -p ts_dataplane --bench sans_io -- --bytes-format decimal
cargo bench -p ts_dataplane --bench async_tokio -- --bytes-format decimal
```

**Interpret.**
- Case names match `sans_io`. For each case, C3 time per batch minus C2 time per batch is the
  wrapper overhead per batch; divide by `batch` for per packet.
- `batch=1` shows the fixed per-batch cost; `batch=64` shows how well batching amortizes it.
- The allocation table is the same as for C2, but counts cover the whole process, including
  worker threads.

## `ts_netstack_smoltcp`: `throughput_tcp` and `throughput_udp` (C4)

`crates/net/overlay/ts_netstack_smoltcp/benches/`, with shared flags and reporting in
`benches/support/mod.rs`

**Purpose.** How fast the smoltcp netstack moves data, with no dataplane or crypto. It shows how
one netstack instance scales with MTU and connection count, and sizes Phase 6.

**What it does.**
- Two netstacks are connected by an in-memory `WakingPipe`.
- Each TCP connection, or UDP socket pair, has its own sender and receiver task.
- The run lasts for a fixed time.
- CPU time (user + sys, from `getrusage`) is measured for the whole process over the measured
  interval.

**Run.** The benches need `--features tokio`.
```sh
cargo bench -p ts_netstack_smoltcp --features tokio --bench throughput_tcp -- --help
cargo bench -p ts_netstack_smoltcp --features tokio --bench throughput_tcp -- --mtu 8900 -c 8
for mtu in 1280 8900; do for c in 1 8; do
  cargo bench -p ts_netstack_smoltcp --features tokio --bench throughput_udp -- --mtu $mtu -c $c
done; done
```

**Flags.**

| Flag | Applies to | Default |
|---|---|---|
| `-r/--run-seconds` | both | 5 |
| `--mtu` | both | 1280 |
| `-c/--connections` | both | 1 (max 1024) |
| `-w/--workers` (tokio worker threads) | both | 4 |
| `--command-channel-capacity` | both | 128 |
| `--pipe-capacity` (0 = unbounded) | both | TCP 0, UDP 1024 |
| `--write-size` / `--read-size` | TCP | 32768 each |
| `--tcp-buffer-size` | TCP | 262144 |
| `--payload-size` | UDP | MTU − 28; larger is rejected |
| `--udp-buffer-size` | UDP | 262144 |
| `--udp-message-count` | UDP | 1024 |

Small `--pipe-capacity` values can deadlock; see
[F1 in the follow-ups](perf/100g-followups.md#f1-netstack-in-memory-pipe-can-deadlock-when-bounded).
A run that stalls aborts with a "stalled?" error 10 s after the deadline, except with `-w 1`
and a bounded pipe, where it hangs.

**Interpret.**
- Output is a headline line plus one `key=value` line for scripts.
- Throughput counts payload **received**, in Gbit/s (`gbit_per_s`). `mbyte_per_s` is also given.
- `cores` = CPU seconds ÷ wall seconds, and `gbit_per_s_per_core` = throughput ÷ cores. This is
  the efficiency number to compare.
- UDP adds `sent_packets`, `recv_packets`, `loss_pct`, `mpps` and `cpu_ns_per_packet`.
  UDP loss means a receive buffer overflowed.
- Allocations (C6) come as `allocs`, `reallocs`, `alloc_bytes`, `allocs_per_pkt` and
  `alloc_bytes_per_pkt`. The packet count differs by bench:
  - **UDP:** packets sent.
  - **TCP:** estimated as received bytes ÷ MSS (MTU − 40), which ignores pure ACKs and short
    segments. So TCP `allocs_per_pkt` is an upper bound.
- `TS_BENCH_COUNT_ALLOCS=0` turns alloc counting off.
- Numbers from before this bench was reworked (no MTU cap, 14000 B UDP datagrams, MB/s labelled
  `mbps`) aren't comparable.

## `ts_devtools`: `udp_io` (C5)

`tools/ts_devtools/src/bin/udp_io.rs`

**Purpose.** Compares kernel UDP I/O methods, to size the Phase 2 UDP path before building it.

**Methods.** Pick one with `-m/--method`; all but `direct` are Linux only.

| Method | Send | Receive |
|---|---|---|
| `direct` | tokio `send_to` per packet (today's `ts_runtime` `direct.rs` pattern) | `readable()` + a `try_recv_from` loop |
| `mmsg` | `sendmmsg` | `recvmmsg` |
| `gso` | `UDP_SEGMENT` | `recvmmsg` |
| `gro` | `UDP_SEGMENT` | `UDP_GRO` + `recvmmsg` |
| `all` | each of the above in turn (loopback only) | |

`--tx` / `--rx` override the send or receive half on its own, for example `--tx sendmmsg --rx gro`.

**Run.**
```sh
cargo build --profile faststrip -p ts_devtools --bin udp_io
target/faststrip/udp_io -m all -d 3                     # loopback, 1200 B payloads
target/faststrip/udp_io -m all -d 3 -s 8900 -b 7 --json
# two hosts
udp_io --mode recv -m gro --flows 4                                     # receiver
udp_io --mode send -m gro --addr RX_IP:47000 --flows 4 -d 10            # sender
```

**Other flags:**

| Flag | Meaning | Default |
|---|---|---|
| `-s/--payload` | Payload size | 1200 |
| `-b/--batch` | mmsg message count and GSO segment count; payload × batch must fit in 65507 B | 32 |
| `-d/--duration` | Run time | 5 s |
| `-f/--flows` | Flows; one socket and one thread per side each, using ports `port+i` | |
| `--addr` | Address | loopback 127.0.0.1:47000; recv binds 0.0.0.0:47000 |
| `--sockbuf` | `SO_SNDBUF` / `SO_RCVBUF` | |
| `--idle-timeout` | Recv mode: exit after traffic stops for this long | 2 s |
| `--json` | One JSON object per run | |

**Interpret.**
- Per side, the tool reports:
  - packets, kpps and Gbit/s (UDP payload bytes only, no headers);
  - CPU user/sys time from `getrusage(RUSAGE_THREAD)` summed over worker threads;
  - cores used and Gbit/s per core;
  - syscalls with packets per syscall, and errors.
- Loopback also reports loss.
- On loopback, the kernel does the receiver's work in the sender's context, so sender CPU is
  inflated and receiver CPU understated. Per-core numbers are only meaningful across two hosts.
  Likewise, `recvmmsg` batching only shows up when the receiver falls behind, which needs two
  hosts.
- The `direct` receive path doesn't copy into a `PacketMut` as `direct.rs` does; it measures the
  syscall pattern only.

## `ts_metrics`: `counters`

`crates/instrumentation/ts_metrics/benches/counters.rs`

**Purpose.** Shows that `ts_metrics` counters are cheap enough for the packet path, compared with
`prometheus`, `prometheus-client`, `measured` and `metrics`, each in its fastest idiomatic setup.

**What it does.**
- Each iteration processes a batch of 1024 64-byte packets with deliberately light per-packet
  work, updating 5 counters per packet.
- `baseline` is the same loop with no counters.
- Each crate runs on 1 thread (`thread_1`) and on 8 concurrent threads (`threads_8`).

**Run.**
```sh
cargo bench -p ts_metrics --features metrics --bench counters
```

**Interpret.**
- Items/s is packets/s.
- Time minus `baseline` is the counter overhead per batch; divide by 1024 for per packet.
- `threads_8` times are per batch, per thread; contention shows up there.
- The per-packet work is far lighter than real packet processing, so the overhead looks large
  relative to it on purpose.

## `ts_packetfilter_state`: `access`

`crates/net/overlay/ts_packetfilter_state/benches/access.rs`

**Purpose.** Packet filter lookup (`can_access`) and construction cost for the three filter
implementations: `BTreeFilter`, `HashMapFilter` and `BartFilter`.

**What it does.**
- `can_access_empty`: an empty filter, as a baseline.
- `can_access_sample_*`: lookups against `sample_filter.json`, an anonymized real policy. Each
  case is asserted to give the expected result:
  - `miss`: no matching rule;
  - `wildcard_port`;
  - `specific_port_wildcard_ip`;
  - `specific_srcdst`.
- `alloc_sample_ruleset` / `alloc_small_ruleset`: building a filter from rules.

**Run.**
```sh
cargo bench -p ts_packetfilter_state --bench access
```

**Interpret.**
- Time is per lookup or per build. Compare implementations within each case.
- `miss` is the worst case for the map-based filters, which have to scan everything.
- Divan's alloc columns show allocations per build.
- If `sample_filter.json` is regenerated, the IPs and ports in the sample cases must be updated.

## `ts_bart`: `table` and `table_mut`

`crates/data_structures/ts_bart/benches/`

**Purpose.** Routing table (BART) performance for the table variants:
- `simple` / `split`;
- `inline` / `box` storage;
- IPv4, IPv6 or both.

The tables are loaded from a real prefix dump (`benches/common/prefixes.txt.gz`).

**What it does.**
- **`table`:** `contains`, `lookup`, `lookup_prefix` and `lookup_lpm` across the table
  variants. Lookups hit the first or last prefix, or a random one.
- **`table`, `*_mono` cases:** fixed single-case versions, useful for profiling.
- **`table_mut`:** `insert`, `modify` and `remove`, each on a miss, on an empty table and on a
  hit.
- **Feature-dependent variants:** the `inline` variants are skipped when the `smallvec` feature is
  on.

**Run.**
```sh
cargo bench -p ts_bart --bench table
cargo bench -p ts_bart --bench table_mut
cargo bench -p ts_bart --features smallvec --bench table   # smallvec-backed arrays
```

**Interpret.**
- Time is per operation.
- Compare variants on the same operation and target (the case name encodes
  `variant/storage/family/hit/prefix`).
- Divan's alloc columns show allocation per operation; lookups should show none.

## `ts_bitset`: `bitset256`

`crates/data_structures/ts_bitset/benches/bitset256.rs`

**Purpose.** Micro-costs of `Bitset256` operations, which underlie BART:
- `rank`, `count_ones`;
- `bit_or` / `bit_and`, and their `_assign` forms;
- `intersects`, `intersection_top`;
- `first_set`, `last_set`, `next_set`.

The benches are modelled on bart's own.

**Run.**
```sh
cargo bench -p ts_bitset --bench bitset256
```

**Interpret.**
- Times are per operation, in nanoseconds or less.
- The arguments are bit positions or one-hot patterns; differences between them show whether an
  operation depends on where the set bits are.
- Use these to check for regressions in BART's inner loops, not as absolute numbers.

## `ts_actor`: `actor` and `mailbox`

`crates/utils/ts_actor/benches/`

**Purpose.** Messaging costs in the actor framework the runtime is built on.

**What it does.**
- **`actor` (`echo`):** sends N messages (128 to 16 Ki) one at a time to an echo actor, waiting
  for each reply, on a multi-thread tokio runtime. This is the round-trip latency between actors.
- **`mailbox` (`async_mailbox`):** sends N messages (16 Ki to 1 Mi) into an `async_mailbox` as
  fast as possible, while a task drains them. This is one-way mailbox throughput.

**Run.**
```sh
cargo bench -p ts_actor --bench actor
cargo bench -p ts_actor --bench mailbox
```

**Interpret.**
- Items/s is messages/s; for `echo`, round trips/s.
- Time per message = iteration time ÷ N.
- The results depend on thread scheduling, so expect noise on a loaded machine.

## `ts_devtools`: `throughput` (informal)

`tools/ts_devtools/src/bin/throughput.rs`

**Purpose.** An informal end-to-end check over a real tailnet. It joins as a `tailscale::Device`,
listens on TCP port 1234 on its tailnet IPv4 address, discards everything it receives and sends
random data back as fast as it can. Phase 0 plans to replace it with `tsperf` (E1).

**Run.**
```sh
cargo run --profile faststrip -p ts_devtools --bin throughput -- -k <auth-key> -H <hostname>
```
Then connect to `<tailnet-ip>:1234` from another tailnet node with any TCP load tool.

**Interpret.**
- The server prints nothing about throughput; measure on the client side.
- Filling buffers with `rand` costs real CPU at high rates, so this tool can become the
  bottleneck. Don't use it for rig numbers.
