# Phase 0: measurement and baselines

Status: draft. Last updated 2026-12-07. Part of the
[100 Gbps dataplane project](100g-overview.md).

## Purpose

Make `tailscale-rs` performance measurable and repeatable at every layer, before any
optimization. Each later phase states its exit criteria as numbers that this phase produces, so
Phase 0 delivers:

1. Benchmarks for each component, plus an end-to-end harness. Raw dataplane injection is the
   first measurement point; end-to-end TCP through the in-process netstack is the second.
2. Metrics that show where packets go and why they are dropped.
3. Reference baselines (no tunnel, kernel WireGuard) and current `tailscale-rs` numbers on the
   same rig.
4. Answers to the open questions that shape Phases 1–6, especially what limits smoltcp today, which
   scopes Phase 6.

## Goals

- Every number can be reproduced from a script, with the git SHA and rig details recorded next
  to it.
- The dataplane can be measured without the netstack. smoltcp's ceiling (about 6.5 Gbit/s at a
  1280 MTU, with no crypto) would otherwise hide dataplane improvements.
- Measurement noise is known, so a 5% change can be told apart from noise.

## Non-goals

- Optimizations. Small fixes needed only to make a benchmark run are fine. Anything that changes
  hot-path behaviour belongs to a later phase.
- Automated, CI-gated performance regression tracking. That's a stretch goal; see
  [G3](#g-results-and-tracking).
- Anything that's out of scope for the whole project (see the
  [overview](100g-overview.md#scope)): TUN, path-MTU discovery, Go interop, crypto beyond
  aws-lc-rs, and DERP.

## Already done

| Item | Result | Where |
|---|---|---|
| A1: rig | 2× c8gn.4xlarge, set up | — |
| A2: security group | Configured | — |
| A5: control plane for `tailscale-rs` runs | Configured | — |
| Ad-hoc single-core ChaCha20-Poly1305 benchmark (RustCrypto vs. aws-lc-rs) | 3.4 vs. 8.5 Gbit/s at 1280 B; 3.5 vs. 10.5 at 8900 B | [Overview](100g-overview.md#measurements-so-far) |
| smoltcp TCP benchmark at MTU 1280, 8900 and uncapped | 6.5, 16.5 and 20 Gbit/s | Overview |
| No-tunnel and kernel WireGuard matrix on 2× c8gn.4xlarge | Runs 0–4 | Overview |
| `ts_tunnel` encrypt/decrypt benchmark through the public `Endpoint` API | Not yet landed | Branch `smmckay/ts_tunnel-bench` |
| `ts_metrics` crate (counters, a registry, logtail export) | In progress | Branch `smmckay/perf` |

## Workstreams

### A. Rig and runbook

A1 (rig), A2 (security group) and A5 (control plane) are done. Remaining:

**A3. Host setup script** (`tools/perf/host-setup.sh`):

- Installs the tools: iperf3, wireguard-tools, sysstat, jq, ethtool and `perf` (the
  `linux-tools` package).
- Installs the Rust toolchain from `rust-toolchain.toml`.
- Builds the benchmark binaries in the `profiling` profile (F1).
- Records whether `irqbalance` is running.

**A4. Rig snapshot script** (`tools/perf/rig-info.sh`). It writes `rig.txt` into every results
directory with:

- instance type, kernel and placement group;
- the network-card (ENA) driver and version (`ethtool -i`), queue count (`ethtool -l`) and MTU;
- whether the card's receive hashing includes UDP ports (`ethtool -n <nic> rx-flow-hash udp4`);
- the vCPU count and `sysctl net.core.*` / `net.ipv4.udp*` settings;
- `rustc -vV`, the git SHA and dirty flag, the cargo profile, features and `RUSTFLAGS`.

**A6. Script location.** Commit the scripts to `tools/perf/` with a `README.md` runbook. That
includes the WireGuard scripts already used: `wg-up.sh` and `wg-bench.sh`. Raw results stay out
of git (see G1).

### B. Reference baselines on the rig

B1 (no tunnel, 32 streams) and B2 (kernel WireGuard matrix) are done. Remaining:

| ID | Run | Question it answers |
|---|---|---|
| B3 | No-tunnel `iperf3 -P 1` (TCP), and a single-flow UDP run | Is the 7.9 Gbps from one tunnel AWS's per-flow cap, or kernel WireGuard's single-peer path? If one plain TCP flow gets about 9.5–10 Gbps, it's WireGuard. |
| B4 | Kernel WireGuard run 2 repeated 3 times with roles swapped (client on B) | Does the 40/25 split come from overload feedback (it follows the role or changes at random) or from a difference between the hosts (it always favours A)? |
| B5 | `perf record -a -g` on both hosts during kernel WireGuard run 2 | What share of cycles goes to chacha20/poly1305 versus queueing, UDP and TCP? Checks the estimate of about 5.7 Gbit/s per core. |
| B6 (optional) | Go `tailscaled` (kernel TUN mode) on both hosts, iperf3 matrix over `tailscale0` | A reference number for the existing Go client on the same rig. This is not an interop test. |
| B7 | B1 and kernel WireGuard run 2 repeated 5 times each | Run-to-run variance: median and min/max. This sets the noise floor for every later comparison. |

Keep the duration fixed (30 s), because "up to" instance sizes can burst. Check the sustained
and peak bandwidth with
`aws ec2 describe-instance-types --instance-types c8gn.4xlarge --query 'InstanceTypes[].NetworkInfo.NetworkCards'`.

### C. Microbenchmarks

These need no rig. Use divan, as `ts_bart`, `ts_actor` and `ts_tunnel` already do, with
`BytesCount` or `ItemsCount` counters so the output reads as throughput. Benches must pass
`bin/check` clippy, which builds `--benches`.

| ID | Bench | Details |
|---|---|---|
| C1 | `ts_tunnel` sessions | Land the bench from `smmckay/ts_tunnel-bench`. Add 8900 B payloads. Add a raw-cipher case at the same sizes, so per-call overhead = `Endpoint` result − raw cipher. Gives the before/after numbers for the aws-lc-rs swap. |
| C2 | `ts_dataplane` sans-io (new `crates/net/ts_dataplane/benches/`) | Two `crate::DataPlane`s connected back to back. The routing fields are already `pub`: `or_out`, `ur_out`, `or_in`, `src_filter_in`, `packet_filter`. Add a peer on each side, complete a handshake, then time `process_outbound` on A plus `process_inbound` on B. Parameters: payload 64 / 1280 / 8900; batch 1 / 64; an allow-all filter (the crate only has `DropAllFilter`, so the bench needs its own `Filter` impl) vs. a realistic rule set; 1 vs. 1000 peers. Report pps, Gbit/s and ns/packet. |
| C3 | `async_tokio::DataPlane` | The same packets as C2, through the async wrapper and in-memory transports. The C3 − C2 difference is the cost of channels, locks and task wakeups. |
| C4 | Netstack throughput | Fix the units in `throughput_tcp` / `throughput_udp`: `data_rate_mbps` is really MB/s. Make MTU, buffer sizes, connection count and tokio worker count CLI flags (they're constants today; the overview numbers needed a patched copy). Record CPU time used, so results come out as Gbit/s per core. Run at 1280 and 8900, with 1 and 8 connections, to show how one netstack instance scales. Profile it (F3). |
| C5 | UDP I/O (new `ts_devtools` bin, runs on loopback or across the rig) | Compares four ways of doing UDP I/O: (1) the current `direct.rs` pattern (`send_to` per packet; `readable()` + `try_recv_from` loop); (2) `sendmmsg` / `recvmmsg`; (3) UDP GSO send; (4) UDP GRO receive. Reports pps and Gbit/s per core, sizing Phase 2 before it's built. |
| C6 | Allocation and copy counters | A counting `#[global_allocator]` wrapper inside the C2, C3 and C4 benches (bench-only, no new dependency). Reports allocations and bytes allocated per packet. This is the progress number for Phase 1 (dataplane) and Phase 6 (netstack). |
| C7 | Netstack socket API cost | `TcpStream` read and write calls per second over the in-memory pipe, with 1 KiB and 64 KiB buffers, plus the time per command round trip. Separates the cost of the flume command channel from TCP processing. |

### D. Instrumentation

This builds on `ts_metrics`. Today the dataplane exports `rx_pkts_wg`, `rx_pkts_disco` and
`rx_pkts_stun`. The registry supports only `Counter`, and exports to logtail every 15 s
(`crates/ts_runtime/src/metrics.rs`).

**D1. Dataplane counters.** Update them once per batch, not per packet.

- **Packets and bytes** at each stage: from the overlay, to the overlay, encrypted, decrypted, and
  underlay tx/rx by transport (direct vs. DERP).
- **Drops by reason:**
  - queued because there's no session;
  - replay reject;
  - decrypt failure;
  - source filter;
  - packet filter;
  - no route;
  - malformed.
- **Batch counts.** Mean batch size = total packets ÷ batch count, so no histogram type is needed.

**D2. Direct UDP counters.** Syscalls, packets, bytes and errors in each direction, so we can read
packets per syscall.

**D3. Local snapshot dump.** A way for devtools to write a JSON snapshot of the registry (the
start-to-end delta) without going through logtail. That needs a hook from `tailscale::Device`.
Keep it feature-gated or `#[doc(hidden)]`, and out of the type parameters users have to write
(see `AGENTS.md`).

**D4. Overhead check.** Run C2 and C3 with and without the `metrics` feature. The difference must
be within noise (under 2%).

**D5. Path guard.** The harness aborts a run if the DERP counters move, so we only measure the
direct path.

### E. End-to-end harness for `tailscale-rs`

`tailscale-rs` has no TUN mode, and won't get one, so iperf3 can't run over it. We need a load
generator that runs inside the process.

**E1. `tsperf`** (working name; a new `ts_devtools` bin that replaces the server-only
`throughput` bin).

- **Modes:** `server` and `client`. The client finds the server with `Device::peer_by_name`.
- **Raw injection:** see E3. Build it first, because it's the first measurement point.
- **TCP:** `-P N` streams, `--bidir`, `-t` seconds and the write size. Write from one fixed,
  preallocated buffer. The current `throughput` tool fills every buffer with `rand`, which costs
  real CPU at these rates.
- **UDP:** a target rate or flood, and a payload size. Reports sent, received and lost.
- **`--kernel` socket mode:** runs the same tool over plain OS sockets, on the bare network or a
  kernel WireGuard interface. That rules out differences between load generators when comparing,
  and is how E6 checks the tool.
- **Output:** JSON with the iperf3 field names the existing `jq` uses (`.end.sum_received`,
  `.end.sum_received_bidir_reverse`), plus the D3 metrics delta.
- **Start condition:** waits until the direct path is up before starting (using D1 counters or the
  path state).

**E2. Benchmark settings.** Expose these as hidden settings, either environment variables or a
`#[doc(hidden)]` config. Today the runtime hard-codes them in `crates/ts_runtime/src/lib.rs`.
Phase 5 later turns the MTU into a supported option.

- **Netstack MTU** (currently 1280). Jumbo only works rs↔rs with both ends configured, over a
  jumbo underlay.
- **TCP buffer size** (currently 64 KiB). That caps each stream at buffer ÷ round-trip time,
  about 5 Gbit/s at a 100 µs round trip.
- **Command channel capacity** (currently 128).
- **Tokio worker count.**

**E3. Raw overlay injection** (skips smoltcp; the first measurement point).

- A hidden hook attaches a synthetic overlay transport. `DataplaneActor::new_overlay_transport`
  already exists internally.
- The sending side generates IP/UDP packets for the peer's tailnet address at a set size and
  rate. A sink on the receiving side counts them and reports loss.
- This measures the dataplane plus UDP I/O on their own, which is the main progress number for
  Phases 1–5.
- Design choice: a `bench-hooks` feature on `ts_runtime`, or a `#[doc(hidden)]` method on
  `Device`. Pick whichever keeps the public API clean.

**E4. Run orchestration** (`tools/perf/run-matrix.sh`). From the orchestrator, over SSH:

1. Run `rig-info.sh` on both hosts.
2. Start the server.
3. Start collectors on both hosts: `mpstat -P ALL 1`, ENA `*_allowance_exceeded` counters before
   and after, and an optional `perf record`.
4. Run the client.
5. Collect everything into `results/<date>-<sha>-<label>/`.
6. Append a summary row (markdown and CSV) with the G2 fields.

**E5. Baseline matrix for current `tailscale-rs`.**

| Mode | Streams | MTU | Purpose |
|---|---|---|---|
| Raw injection | n/a | 1280 / 8900 | Dataplane plus UDP I/O only; the number Phases 1–5 move |
| TCP | 1 | 1280 | Cost of a single flow through the netstack |
| TCP | 32, bidir | 1280 | Main end-to-end number, comparable to kernel WireGuard runs 2–4 |
| TCP | 32, bidir | 8900 | Jumbo end to end; needs E2 |
| UDP flood | 8 | 1280 / 8900 | Packet rate and loss through the netstack's UDP path |

**E6. Load generator check.** `tsperf --kernel` on the bare network must come within 5% of iperf3
(run 0). Otherwise the tool itself is the bottleneck.

### F. Profiling workflow

**F1. Build profile.** Add a `profiling` profile to the root `Cargo.toml` with
`inherits = "release"` and `debug = "line-tables-only"`. Build with
`RUSTFLAGS="-C force-frame-pointers=yes"` so `perf record -g` gets reliable call stacks on
aarch64.

**F2. Recipes for the runbook.**

- **During steady state:** `perf record -F 999 -a -g -- sleep 20`, then render flame graphs with
  `inferno`.
- **Counters:** `perf stat -e cycles,instructions,cache-misses`. First check that the hardware
  counters are available on c8gn; if not, fall back to `cpu-clock` sampling.
- **Per-thread CPU:** `pidstat -t 1`.

**F3. Baseline profiles.** Store them with the run results.

- Both hosts at the E5 raw-injection points, and at the main E5 TCP point (32 streams, bidir).
- The C4 netstack bench at 1280 and 8900. The Phase 6 scoping write-up breaks this profile down by
  smoltcp TCP processing, copies, command-channel handling and task wakeups.
- The B5 kernel WireGuard profile.

### G. Results and tracking

**G1. Where results live.**

- Summary rows go in `docs/perf/100g-results.md`, grouped by milestone. Each row links to its raw
  results directory.
- Raw results are stored outside git, in a shared bucket or as CI artifacts.

**G2. Fields recorded for every run:**

- Gbit/s in each direction, and the total;
- CPU average and max core on both hosts;
- **Gbit/s per busy vCPU**, the main efficiency number;
- drops or loss by reason (D1);
- ENA allowance counter deltas;
- MTU, stream count, mode, git SHA and rig ID.

**G3. Regression tracking.**

- During Phase 0: by hand. Any PR that touches the hot path includes before-and-after numbers
  from the relevant benches (C1–C4).
- Stretch: a nightly run of the E5 matrix on the rig, alerting on regressions bigger than B7's
  noise floor.

## Questions Phase 0 must answer

| # | Question | Answered by |
|---|---|---|
| 1 | What is AWS's per-flow cap on this rig, and what limits one kernel WireGuard tunnel to 7.9 Gbps? | B3 |
| 2 | Is the lopsided split under saturation an overload effect or a host difference? | B4 |
| 3 | How much of kernel WireGuard's CPU goes to crypto, and how much to everything else? | B5 |
| 4 | What does `tailscale-rs` achieve today in raw injection and end to end, and which component saturates first: the dataplane task, the netstack task, or the UDP actor? | E5, F3 |
| 5 | How far apart are the netstack ceiling and the dataplane ceiling? This sets Phase 6's target. | E5 (TCP vs. raw injection) |
| 6 | What limits smoltcp today: per-segment processing, copies, command-channel round trips, or TCP behaviour (window, congestion control)? Does one instance scale past one core? This scopes Phase 6 and Decision 5. | C4, C6, C7, F3 |
| 7 | Does the network card spread UDP flows across receive queues by port? (Phase 4 depends on this; the `mpstat` sample from kernel WireGuard run 2 suggests yes.) | A4 |
| 8 | How much do results vary from run to run? | B7 |

## Tasks

Sizes: S is up to about 1 day, M is a few days, L is about a week or more.

| ID | Task | Size | Depends on |
|---|---|---|---|
| T1 | Land the `ts_tunnel` bench, with 8900 B and raw-cipher cases (C1) | S | — |
| T2 | Netstack bench units, CLI flags and CPU accounting (C4) | S | — |
| T3 | `ts_dataplane` sans-io bench (C2) | M | — |
| T4 | Async dataplane bench (C3) | S | T3 |
| T5 | Allocation counters in benches (C6) | S | T2, T3 |
| T6 | UDP I/O bench (C5) | M | — |
| T7 | Dataplane and direct-UDP counters (D1, D2) | M | `ts_metrics` branch |
| T8 | Local metrics snapshot dump and overhead check (D3, D4) | S | T7 |
| T9 | `tsperf` TCP, UDP and `--kernel` modes (E1), checked against iperf3 (E6) | M | T11 |
| T10 | Hidden benchmark settings (E2) | S | — |
| T11 | `tsperf` skeleton plus the raw overlay injection hook and mode (E1, E3) | M | T8 |
| T12 | Rig scripts and runbook (A3, A4, A6, E4), including the path guard (D5) | M | T11 |
| T13 | ~~Control plane setup (A5)~~ | — | Done |
| T14 | Remaining reference baselines (B3–B7) | S | T12 for B5; none for the rest |
| T15 | `profiling` build profile and recipes; baseline profiles (F1–F3) | S | T2, T12 |
| T16 | `tailscale-rs` baseline matrix (E5) | S | T9, T10, T11, T12 |
| T17 | Results doc with every question answered, including the Phase 6 scoping write-up (G1) | S | T14–T16 |
| T18 | Netstack socket API bench (C7) | S | — |

Suggested order:

1. **Off-rig work in parallel:** T1–T6, T10 and T18, plus T14's B3, B4 and B7, which only need
   the existing scripts.
2. **Instrumentation and raw injection:** T7 and T8, then T11 (the first measurement point), then
   T12. T9's TCP and UDP modes follow.
3. **Measure and write up:** T15, T16 and T17.

## Exit criteria

- A new person can reproduce kernel WireGuard run 2 and the E5 raw-injection run from
  `tools/perf/README.md` in under an hour.
- C1–C7 have landed, and their baseline numbers are recorded in the results doc.
- `tsperf` has landed (raw injection, TCP, UDP and `--kernel` modes) and is within 5% of iperf3
  on the bare network (E6).
- D1–D5 have landed, with metrics overhead within noise.
- The E5 matrix and F3 profiles are recorded for the current `main`.
- All eight questions are answered in the results doc.
- The Phase 6 scoping write-up exists: what limits smoltcp, with profiles, and a recommendation
  for Decision 5.

## Risks

| Risk | Mitigation |
|---|---|
| Instance burst credits or bandwidth allowances skew results | Fixed run durations, allowance counters in every run, and B7's noise floor |
| The load generator becomes the bottleneck | E6 check; a fixed send buffer instead of `rand` |
| Benchmark hooks leak into the public API | Feature gates or `#[doc(hidden)]`; keep them out of public type parameters |
| Results mix MTUs or settings | Every row records MTU, mode and settings; `rig-info.sh` runs every time |
| Jumbo runs need settings that don't exist yet | Land E2 early; until then, run the 1280 points only |
