# Benchmark rig scripts

Scripts for the [100 Gbps project's Phase 0](../../docs/perf/100g-phase-0.md) measurements on the
two-host rig. They run from an orchestrator (any machine that can SSH to both hosts, or one of the
hosts, using `local` for itself). Raw results stay out of git: `results/` is ignored.

| Script | Plan ID | What it does |
|---|---|---|
| `rig-info.sh` | A4 | Prints the host's instance, NIC, sysctl and build details. Stored as `rig.txt` with every run. |
| `run-matrix.sh` | E4 | Runs one benchmark point across both hosts and records it. |
| `summarize-run.py` | E4 | Computes a run's summary row; `run-matrix.sh` calls it. |
| `profile-tasks.py` | — | Breaks a `--perf` profile down by tokio task, in cores. See [Reading a profile](#reading-a-profile). |
| `e5-baseline.sh` | E5 | Runs the whole tailscale-rs baseline matrix through `run-matrix.sh`. |

## Prerequisites

On both hosts:

- `mpstat` and `pidstat` (sysstat), `ethtool` and `perf` (only for `--perf`, with passwordless `sudo` unless
  `PERF_CMD` says otherwise), and `iperf3` for iperf3 runs.
- A checkout at `TSPERF_REPO` with `tsperf` built:
  `cargo build --profile profiling -p ts_devtools --bin tsperf`. For quick iterations,
  `--profile profiling-fast` rebuilds about 3.5× faster for about 2% less throughput. Run it with
  `TSPERF_PROFILE=profiling-fast`, which `rig.txt` records, and compare only runs built with the
  same profile.
- `net.core.rmem_max` and `net.core.wmem_max` of at least the underlay socket buffer size
  tailscale-rs requests (7 MiB by default, or `TS_RS_BENCH_UNDERLAY_SOCKET_BUFFER`). Processes
  without `CAP_NET_ADMIN` are capped at these values, and the Linux defaults (212992) drop most
  of a burst of jumbo packets. The runtime logs the sizes it got at startup (a warning if they're
  far below the request); `rig.txt` records the sysctls.

  ```sh
  sudo sysctl -w net.core.rmem_max=7340032 net.core.wmem_max=7340032
  # To keep them across reboots:
  printf 'net.core.rmem_max = 7340032\nnet.core.wmem_max = 7340032\n' |
      sudo tee /etc/sysctl.d/90-tsperf-sockbuf.conf
  ```
- For tailscale-rs runs, a key file that is already authorized, or an auth key passed via
  `TSPERF_SERVER_ARGS` / `TSPERF_CLIENT_ARGS` (`-k ...`). The tailnet ACLs must allow TCP and UDP
  between the two nodes, over IPv4 and IPv6 (raw mode uses IPv6).

On the orchestrator: `bash`, `ssh` and `python3`.

## Configuration

`run-matrix.sh` takes these from the environment (or the matching flags; see `--help`):

| Variable | Meaning | Default |
|---|---|---|
| `TSPERF_CLIENT`, `TSPERF_SERVER` | SSH targets of the hosts, or `local` | — |
| `TSPERF_TARGET` | What the client connects to: the server's tailnet name for tsperf, or its IP for `--kernel` and iperf3 | — |
| `TSPERF_REPO` | Checkout on the hosts (expanded by the remote shell) | `$HOME/src/tailscale/tailscale-rs.git` |
| `TSPERF_PROFILE` | Cargo profile `tsperf` was built with | `profiling` |
| `TSPERF_BIN` | `tsperf` binary on the hosts | `$TSPERF_REPO/target/$TSPERF_PROFILE/tsperf` |
| `TSPERF_SERVER_ARGS` | Extra `tsperf server` arguments (key file, hostname, auth key) | — |
| `TSPERF_CLIENT_ARGS` | Extra `tsperf client` arguments | — |
| `TSPERF_ENV` | `VAR=value` words prefixed to both `tsperf` commands, e.g. the [benchmark settings](#benchmark-settings-e2) | — |
| `TSPERF_PORT` | Control port | 5201 |
| `TSPERF_RESULTS` | Results root on the orchestrator | `./results` |
| `TSPERF_RIG_ID` | Rig ID in summary rows | instance types from `rig.txt` |
| `DURATION` | Test seconds | 30 |
| `PERF_CMD` | How to run perf on the hosts | `sudo perf` |

## Benchmark settings (E2)

The runtime reads these hidden, unsupported settings from the environment
(`crates/ts_runtime/src/bench_settings.rs`). Pass them to both hosts through `TSPERF_ENV`:

| Variable | Setting | Default |
|---|---|---|
| `TS_RS_BENCH_MTU` | Netstack MTU (1280–65535); set the same on both nodes | 1280 |
| `TS_RS_BENCH_TCP_BUFFER_SIZE` | Per-socket TCP buffer, bytes | 65536 |
| `TS_RS_BENCH_TCP_MIN_RTO_MS` | Lower bound on each TCP socket's retransmission timeout, ms (1–60000) | 1000 |
| `TS_RS_BENCH_COMMAND_CHANNEL_CAPACITY` | Netstack command channel (0 = unbounded) | 128 |
| `TS_RS_BENCH_UDP_BUFFER_SIZE` | Per-socket UDP buffer, bytes | 4096, or the MTU if larger |
| `TS_RS_BENCH_UDP_MESSAGE_COUNT` | Per-socket UDP queue length | 32 |
| `TS_RS_BENCH_UNDERLAY_SOCKET_BUFFER` | Kernel send/receive buffer for the direct UDP underlay sockets, bytes (0 = OS default) | 7340032 (7 MiB) |
| `TS_RS_BENCH_CRYPTO_WORKERS` | Dataplane crypto worker threads (0–64; 0 = all crypto on the dataplane task, as before) | half the CPUs; 0 below 4 CPUs |
| `TS_RS_BENCH_CRYPTO_RING_PACKETS` | Received packets in flight through the crypto workers before the dataplane stops reading underlays | 256 |
| `TS_RS_BENCH_CRYPTO_TX_PACKETS` | Outbound packets queued for the crypto workers before the dataplane stops reading overlays | 256 |
| `TS_RS_BENCH_CRYPTO_SPIN_US` | How long an idle crypto worker spins before sleeping, µs | 50 |
| `TOKIO_WORKER_THREADS` | Tokio worker threads (tokio's own variable; `tsperf --workers` overrides it) | one per CPU |
| `TS_RS_BENCH_TOKIO_LIFO_SLOT` | Whether tsperf's tokio runtime uses its LIFO slot (1) or not (0). A task woken from a worker sits in that worker's unstealable LIFO slot until the waker's poll ends. 0 needs a `--cfg tokio_unstable` build, which `.cargo/config.toml` provides unless `RUSTFLAGS` is set; otherwise tsperf refuses to start | 1 |

`tsperf -J` records the values each side ran with under `.start.tsperf.settings`.

Some limits are fixed when smoltcp is built rather than read at run time. The main one is how
many out-of-order holes a TCP socket can buffer: 4 by default. A segment that would open another
hole is dropped without an ACK, and `tsrs_netstack_tcp_dropped_out_of_order` counts those drops.
Set `SMOLTCP_ASSEMBLER_MAX_SEGMENT_COUNT` at build time to change the limit. tsperf records the
value it was built with as `tcp_reassembly_max_holes` in its settings.
`e5-baseline.sh` sets `TS_RS_BENCH_MTU` for each point and keeps anything else in `TSPERF_ENV`.

## Examples

```sh
export TSPERF_CLIENT=host-a TSPERF_SERVER=host-b TSPERF_TARGET=tsperf-b
export TSPERF_SERVER_ARGS='-c $HOME/tsperf_b_keys.json -H tsperf-b'
export TSPERF_CLIENT_ARGS='-c $HOME/tsperf_a_keys.json -H tsperf-a'

# One tailscale-rs point, with perf profiles on both hosts.
tools/perf/run-matrix.sh -l raw-1280 -m 1280 --perf -- -m raw -P 4 --bidir -l 1232

# TCP with a jumbo netstack MTU and bigger socket buffers.
TSPERF_ENV='TS_RS_BENCH_MTU=8900 TS_RS_BENCH_TCP_BUFFER_SIZE=1048576' \
    tools/perf/run-matrix.sh -l tcp32-8900-1m -m 8900 -- -P 32 --bidir

# Sweep the minimum TCP retransmission timeout.
for rto in 1000 200 50 20; do
    TSPERF_ENV="TS_RS_BENCH_MTU=8900 TS_RS_BENCH_TCP_BUFFER_SIZE=4194304 TS_RS_BENCH_TCP_MIN_RTO_MS=$rto" \
        tools/perf/run-matrix.sh -l tcp32-8900-4m-minrto-$rto -m 8900 -- -P 32 --bidir
done

# Compare reassembly limits: build a second binary under its own target dir (on both hosts), then
# point TSPERF_BIN at it.
SMOLTCP_ASSEMBLER_MAX_SEGMENT_COUNT=32 CARGO_TARGET_DIR=target/holes32 \
    cargo build --profile profiling -p ts_devtools --bin tsperf
for rto in 1000 50; do
    TSPERF_BIN=$PWD/target/holes32/profiling/tsperf \
    TSPERF_ENV="TS_RS_BENCH_MTU=8900 TS_RS_BENCH_TCP_BUFFER_SIZE=4194304 TS_RS_BENCH_TCP_MIN_RTO_MS=$rto" \
        tools/perf/run-matrix.sh -l tcp32-8900-4m-holes32-minrto-$rto -m 8900 -- -P 32 --bidir
done

# The same tool over the bare network (E6), and iperf3 for comparison.
TSPERF_TARGET=10.0.0.2 tools/perf/run-matrix.sh -l kernel-tcp32 -k -m 9001 -- -P 32 --bidir
TSPERF_TARGET=10.0.0.2 tools/perf/run-matrix.sh -l iperf3-tcp32 --tool iperf3 -m 9001 -- -P 32 --bidir

# The whole E5 matrix, five times each to see the noise.
tools/perf/e5-baseline.sh --repeat 5
```

## Reading a profile

pidstat and `perf report --sort tid` can't show whether one task is saturated, because tokio moves
tasks between worker threads. `profile-tasks.py` assigns each sample in `perf.script.gz` to a
task by the frames on its stack, and reports each task's cores and what owns them:

```sh
tools/perf/profile-tasks.py results/<run>/client/perf.script.gz
# Also each task's hottest leaf symbols, and the share of stacks that go through tracing:
tools/perf/profile-tasks.py results/<run>/server/perf.script.gz --self --match 'tracing_(core|subscriber)::'
```

- **Tasks:** the netstack, the dataplane, the direct UDP actor and tsperf's own load tasks by
  default; `--task NAME=REGEX` replaces them. A task at about 1.00 cores is a serialization
  point.
- **Cores:** samples are weighted by their period (cycles), not counted, since `perf record -F`
  oversamples bursts of work on mostly idle CPUs. Cycles become cores at `--ghz` (default 2.8,
  Graviton4) over the profile's span.
- **Owners:** walking from the leaf toward the root, the first frame that isn't an inlined helper,
  the standard library, an atomic or libc. `memcpy` counts toward its caller, kernel time is
  `kernel`, and C code (such as aws-lc) appears by symbol.

It reads about 80 MB of `perf script` output a minute.

## What a run records

Each run gets `results/<UTC date>-<sha>-<label>/`:

- `params.txt`: the settings and the exact server and client commands.
- `client/` and `server/`: `rig.txt`, `mpstat.txt`, `pidstat.txt` (every active thread on the
  host, each second), `ena-before.txt` / `ena-after.txt`, `snmp-before.txt` / `snmp-after.txt`
  (`/proc/net/snmp` and `/proc/net/snmp6`), `udpq.txt` (the kernel queues of the program's UDP
  sockets each second, from `udp-queues.sh`), the server's log, the client's JSON (`client.json`), log and exit code, and with `--perf`,
  `perf.script.gz` (`perf script` output, ready for `inferno-collapse-perf | inferno-flamegraph`).
- `summary.json`: the run's summary row.

The row is also appended to `results/summary.csv`. `results/summary.md` is regenerated from it.
If the columns change, older rows are rewritten with blanks for the new columns. The row has
the G2 fields:

- **Throughput:** `fwd_gbps` is `.end.sum_received` (client to server, or server to client with
  `-R`), `rev_gbps` is `.end.sum_received_bidir_reverse`, and `total_gbps` is their sum. All
  count payload bytes at the receiver. Datagram modes also report loss.
- **Late packets (datagram modes):** packets that arrive more than 1 s after the deadline
  (`tsperf`'s `DRAIN`) are counted as `late_packets`, not received. They count as lost, and
  they don't stretch the receiver's `seconds`. Many late packets mean they were sitting in a
  queue, not dropped. `fwd_late_pkts` and `rev_late_pkts` hold the counts, and `summary.md`
  shows them next to the loss.
- **Stage loss (tailscale-rs only):** `fwd_stages` and `rev_stages` split each direction's
  packets by where they stopped, as a % of what the sender's dataplane routed to the direct
  underlay:
  - `egress`: dropped because the sender's underlay queue was full (`drop_egress_full`).
  - `wire`: never read from the receiver's socket (the network or the kernel's socket buffers).
  - `ingress`: dropped because the receiver's dataplane queue was full (`drop_ingress_full`).
  - `queued`: read from the socket but not yet taken by the dataplane.
  - `dp`: dropped in the dataplane.
  - `app` (datagram modes): reached the overlay but not the application (the netstack or the raw
    sink).

  These come from the `.metrics_cutoff` snapshots, taken at the deadline plus the drain time, so
  whatever is still queued at that point shows up as `queued`. Control-connection packets are
  counted too, so values under about 0.1% are noise.
- **TCP recovery (tailscale-rs TCP only):** `fwd_tcp` and `rev_tcp` summarize each direction's
  loss recovery. `rtos` (`*_tcp_rtos`), `fr` (`*_tcp_fast_rexmits`) and `retx%`
  (`*_tcp_retx_pct`, bytes retransmitted as a % of bytes sent) come from the sending host's
  `tsrs_netstack_tcp_*` metrics, which count every socket on the host, and `ooo`
  (`*_tcp_ooo_drops`) is out-of-order segments the receiving host dropped unacknowledged because
  its reassembly buffer had no room for another hole. The rest comes from the sender's
  once-a-second socket samples in the client JSON's `.tcp_samples`: median/p90 smoothed RTT
  (`*_srtt_p50_ms`, `*_srtt_p90_ms`), and median RTO, cwnd (`*_cwnd_p50_kb`), bytes in flight
  and peer window, and how many streams saw at least one RTO.
- **Stalls (tailscale-rs TCP only):** `fwd stalled s` and `rev stalled s` (`*_stalled_s`, also
  `stalled=` in `*_tcp`) count the once-a-second sample rounds in which a direction's streams
  together had less than 10% of their usual bytes in flight (the test's 90th percentile),
  leaving out the first second and anything after the deadline. A nonzero count usually means
  every stream sat in RTO backoff at once, after a burst of loss; it's why identical
  configurations' totals can differ by gigabits. Blank for runs without `.tcp_samples`.
- **Pipeline (tailscale-rs only):** `client_pipeline` and `server_pipeline` show where each
  host's single-task stages spent the test, and how deep its queues got. Blank for older runs.
  - `dp idle= proc= lock= wr=`: the dataplane task's share of wall time (the test plus the drain,
    from `.metrics_cutoff`'s `tsrs_dataplane_*_ns`) idle in `select!`, processing, waiting on
    its mutexes, and writing to its output queues, then packets per step. Near 0% idle means
    the dataplane is the bottleneck; mostly idle means it's waiting on something upstream. `dp~`
    means there was no cutoff snapshot, so the shares are of total step time instead.
  - `udp tx= blk= rx= rxwait= wtx= gso= gso_fb=`: time sending direct UDP (`blk`: of which
    waiting for the socket to become writable), as a share of the test, summed over every thread
    that sends, so it can pass 100%: the actor, and since dc40e6c the crypto workers (`wtx`, their
    part). Then the socket readers' share handing receive batches to the dataplane (`rx`) and
    waiting for room in it (`rxwait`); since 5c20de7 the readers are separate tasks. `gso` is
    segments per GSO super-datagram (about 7 at an 8800-byte MTU), and `gso_fb` counts sends
    that fell back to plain datagrams. On receive: `rmsg` is messages per `recvmmsg`, `gro`
    datagrams per GRO-coalesced message, `slab_new` the share of those that needed a freshly
    allocated buffer (high means consumers hold buffers long), and `gro_fb` fallbacks.
  - `peak`: the highest depth of each queue on the data path over the test, from the
    once-a-second `.pipeline_samples` (each sample's `tsrs_queue_*_peak` is the peak since the
    previous one). In path order: `ns_tx` (netstack to relay, packets), `dp_ov` (relay to
    dataplane, batches), `udp_tx` (dataplane to UDP actor, packets), `mbox` (UDP actor mailbox,
    messages, bounded at 64), `dp_ul` (UDP actor to dataplane, packets, bounded by the ingress
    limit), `dp_ul_over` (how far a GRO read took `dp_ul` past its limit), `relay` (dataplane to relay, batches) and `ns_rx` (relay to netstack, packets). The
    full queue sits before the slow stage.
  - `tasks ns= rdown= dp= rup= rx=`: for each monitored tokio task (the netstack, the relay
    from it to the dataplane, the dataplane, the relay back, and the direct UDP socket readers),
    the share of the test it ran and, after the slash, the share it was woken but waiting for a
    worker thread (`tsrs_task_*`, from `tokio-metrics`). Unlike a cycle profile, this shows a
    saturated task (run near 100%) or a starved one (a large wait). The wait share includes the
    rest of the poll when a task is woken during its own poll, so it overlaps the run share. The
    real wait for a thread is then 100% minus the run share and the idle share
    (`tsrs_task_*_idle_ns`). Since the `idled` counter, a third figure (`/41i`) gives the share of
    the task's polls followed by an idle. The rest were woken again before the poll ended, so a
    task near `0i` is almost always runnable.
  - `sock rxq= txq= drops=`: the queues behind the pipeline, in the kernel: the mean and peak
    bytes in the program's UDP socket receive and send buffers (summed over its sockets, as
    charged to the buffers, so including per-packet overhead), and the datagrams the kernel
    dropped for those sockets. A standing `rxq` is delay our gauges can't see.
- **Threads and memory:** from `pidstat`, for the `tsperf` or `iperf3` process.
  `*_top_threads` lists the four busiest threads' mean %CPU over the same window (`rt` is a
  tokio worker). `*_hot_threads` counts threads at 90% or more, and `*_rss_peak_mb` is the peak
  RSS. A single hot thread while the cores look idle is a serialization point.
- **Kernel UDP:** deltas of the `InErrors`, `RcvbufErrors`, `SndbufErrors` and `NoPorts`
  counters, summed over IPv4 and IPv6. `rcvbuf` explains `wire` loss on the receiving host.
- **Drops:** every nonzero `tsrs_network_drop_*` counter on either host (tailscale-rs only).
- **ENA:** deltas of the `*_allowance_exceeded` counters on each host. Anything nonzero means
  AWS shaped the traffic, and the run says more about the instance than about the software.
- **Status:** `ok`; `derp` if the D5 path guard tripped (`tsrs_network_underlay_tx_derp_pkts`
  moved on either host, exit 3); `partial` if the client failed partway through but still wrote
  JSON with what it had (`.error` says why; fields that needed the server's results are blank;
  exit 4); `failed` if the client failed without usable JSON, with its `.error` if it printed
  one, such as a setup step that timed out (exit 4).

The time window comes from the client JSON's `.start.timestamp.timesecs`, so the hosts' clocks
need to agree to within a second or so (chrony is enough).
