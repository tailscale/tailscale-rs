# Benchmark rig scripts

Scripts for the [100 Gbps project's Phase 0](../../docs/perf/100g-phase-0.md) measurements on the
two-host rig. They run from an orchestrator (any machine that can SSH to both hosts, or one of the
hosts, using `local` for itself). Raw results stay out of git: `results/` is ignored.

| Script | Plan ID | What it does |
|---|---|---|
| `rig-info.sh` | A4 | Prints the host's instance, NIC, sysctl and build details. Stored as `rig.txt` with every run. |
| `run-matrix.sh` | E4 | Runs one benchmark point across both hosts and records it. |
| `summarize-run.py` | E4 | Computes a run's summary row; `run-matrix.sh` calls it. |
| `e5-baseline.sh` | E5 | Runs the whole tailscale-rs baseline matrix through `run-matrix.sh`. |

## Prerequisites

On both hosts:

- `mpstat` (sysstat), `ethtool` and `perf` (only for `--perf`, with passwordless `sudo` unless
  `PERF_CMD` says otherwise), and `iperf3` for iperf3 runs.
- A checkout at `TSPERF_REPO` with `tsperf` built:
  `cargo build --profile faststrip -p ts_devtools --bin tsperf`.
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
| `TSPERF_PROFILE` | Cargo profile `tsperf` was built with | `faststrip` |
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
| `TS_RS_BENCH_COMMAND_CHANNEL_CAPACITY` | Netstack command channel (0 = unbounded) | 128 |
| `TS_RS_BENCH_UDP_BUFFER_SIZE` | Per-socket UDP buffer, bytes | 4096, or the MTU if larger |
| `TS_RS_BENCH_UDP_MESSAGE_COUNT` | Per-socket UDP queue length | 32 |
| `TOKIO_WORKER_THREADS` | Tokio worker threads (tokio's own variable; `tsperf --workers` overrides it) | one per CPU |

`tsperf -J` records the values each side ran with under `.start.tsperf.settings`.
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

# The same tool over the bare network (E6), and iperf3 for comparison.
TSPERF_TARGET=10.0.0.2 tools/perf/run-matrix.sh -l kernel-tcp32 -k -m 9001 -- -P 32 --bidir
TSPERF_TARGET=10.0.0.2 tools/perf/run-matrix.sh -l iperf3-tcp32 --tool iperf3 -m 9001 -- -P 32 --bidir

# The whole E5 matrix, five times each to see the noise.
tools/perf/e5-baseline.sh --repeat 5
```

## What a run records

Each run gets `results/<UTC date>-<sha>-<label>/`:

- `params.txt`: the settings and the exact server and client commands.
- `client/` and `server/`: `rig.txt`, `mpstat.txt`, `ena-before.txt` / `ena-after.txt`, the
  server's log, the client's JSON (`client.json`), log and exit code, and with `--perf`,
  `perf.script.gz` (`perf script` output, ready for `inferno-collapse-perf | inferno-flamegraph`).
- `summary.json`: the run's summary row.

The row is also appended to `results/summary.csv` and `results/summary.md`, with the G2 fields:

- **Throughput:** `fwd_gbps` is `.end.sum_received` (client to server, or server to client with
  `-R`), `rev_gbps` is `.end.sum_received_bidir_reverse`, and `total_gbps` is their sum. All
  count payload bytes at the receiver. Datagram modes also report loss.
- **CPU:** from `mpstat`, over the test window minus 2 s at each end. `*_cpu_avg_pct` is the
  mean busy % across all cores, `*_cpu_max_core_pct` the busiest core's mean, and
  `*_busy_vcpus` the sum of busy cores (16 = all 16 vCPUs saturated).
- **`gbps_per_busy_vcpu`:** `total_gbps` ÷ the mean of the two hosts' busy vCPUs. Each host
  handles the whole total (it sends one direction and receives the other), so this is Gbit/s
  per busy vCPU per host. It's the main efficiency number.
- **Drops:** every nonzero `tsrs_network_drop_*` counter on either host (tailscale-rs only).
- **ENA:** deltas of the `*_allowance_exceeded` counters on each host. Anything nonzero means
  AWS shaped the traffic, and the run says more about the instance than about the software.
- **Status:** `ok`; `derp` if the D5 path guard tripped (`tsrs_network_underlay_tx_derp_pkts`
  moved on either host, exit 3); `failed` if the client failed (exit 4).

The time window comes from the client JSON's `.start.timestamp.timesecs`, so the hosts' clocks
need to agree to within a second or so (chrony is enough).
