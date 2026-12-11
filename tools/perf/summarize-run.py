#!/usr/bin/env python3
"""Summarize one run-matrix.sh results directory (Phase 0 task E4, step 6).

Reads the client's JSON (tsperf or iperf3), both hosts' mpstat and pidstat samples, ENA counters
and /proc/net/snmp UDP counters, writes summary.json into the run directory, and appends a row
with the G2 fields to summary.csv under the results root. summary.md is regenerated from
summary.csv.

Exit status: 0 if the run is valid, 3 if the D5 path guard tripped (DERP counters moved), 4 if the
client failed or produced no usable JSON. A client that failed partway through still reports what
it has, with an `error` field: the row then has the fields it could compute and a `partial`
status, and the exit status is 4.
"""

import argparse
import calendar
import collections
import csv
import json
import os
import re
import sys
import time

DERP_TX = "tsrs_network_underlay_tx_derp_pkts"
DROP_PREFIX = "tsrs_network_drop_"

# Seconds trimmed from each end of the test window before averaging CPU, to skip ramp-up and
# teardown. Only applied to tests longer than 3x this.
CPU_TRIM = 2.0

# Processes whose threads pidstat is summarized for.
LOAD_COMMANDS = {"tsperf", "iperf3"}

# A thread at least this busy (%CPU averaged over the test window) counts as saturated.
HOT_THREAD_PCT = 90.0

# Kernel UDP counters reported from /proc/net/snmp and /proc/net/snmp6, summed over v4 and v6.
SNMP_UDP = {
    "InErrors": "inerr", "RcvbufErrors": "rcvbuf", "SndbufErrors": "sndbuf", "NoPorts": "noports",
}

# Dataplane metrics for the per-stage packet accounting (see stages()).
M_TX = "tsrs_network_underlay_tx_direct_pkts"
M_SOCK_RX = "tsrs_direct_rx_pkts"
M_DP_RX = "tsrs_network_underlay_rx_direct_pkts"
M_TO_OVERLAY = "tsrs_network_to_overlay_pkts"
M_INGRESS_DROP = "tsrs_network_drop_ingress_full"
M_EGRESS_DROP = "tsrs_network_drop_egress_full"

# Netstack TCP loss recovery metrics (see tcp_recovery()).
M_TCP_RTO = "tsrs_netstack_tcp_rto_expirations"
M_TCP_FAST = "tsrs_netstack_tcp_fast_retransmits"
M_TCP_RETX_BYTES = "tsrs_netstack_tcp_retransmitted_bytes"
M_TCP_OOO_DROP = "tsrs_netstack_tcp_dropped_out_of_order"

# Dataplane step accounting and direct UDP actor timing (see pipeline()).
DP_STEP = "tsrs_dataplane_"
DIRECT = "tsrs_direct_"
# Dataplane crypto workers (see pipeline()). Per-worker busy counters exist for the first 8.
CRYPTO = "tsrs_crypto_"
TASK = "tsrs_task_"
# Monitored tokio tasks (ts_runtime's task_metrics), in path order, with their short names.
TASKS = [("netstack", "ns"), ("relay_down", "rdown"), ("dataplane", "dp"),
         ("relay_up", "rup"), ("direct_rx", "rx")]
NET = "tsrs_network_"
CRYPTO_BUSY_COUNTERS = 8

# Queue depth gauges in tsperf's `pipeline_samples`, in data path order, with short labels: out
# of the netstack, through the dataplane, to the UDP socket; then back from the socket, through
# the dataplane, into the netstack.
QUEUES = [
    ("netstack_egress_pkts", "ns_tx"),
    ("overlay_down_batches", "dp_ov"),
    ("crypto_tx_pkts", "seal"),
    ("underlay_egress_pkts", "udp_tx"),
    ("direct_mailbox_msgs", "mbox"),
    ("underlay_ingress_pkts", "dp_ul"),
    ("underlay_ingress_over_pkts", "dp_ul_over"),
    ("crypto_ring_pkts", "ring"),
    ("overlay_up_batches", "relay"),
    ("netstack_ingress_pkts", "ns_rx"),
]

# How long tsperf keeps counting after the deadline; `metrics_cutoff` covers duration + this.
DRAIN_SECS = 1.0

FIELDS = [
    "date", "label", "sha", "rig", "tool", "protocol", "kernel", "streams", "bidir", "mtu",
    "duration", "fwd_gbps", "rev_gbps", "total_gbps", "fwd_loss_pct", "rev_loss_pct",
    "client_cpu_avg_pct", "client_cpu_max_core_pct", "client_busy_vcpus",
    "server_cpu_avg_pct", "server_cpu_max_core_pct", "server_busy_vcpus",
    "gbps_per_busy_vcpu", "drops", "ena_client", "ena_server", "derp_tx_pkts", "status",
    "results_dir",
    "fwd_late_pkts", "rev_late_pkts", "fwd_stages", "rev_stages",
    "client_top_threads", "server_top_threads", "client_hot_threads", "server_hot_threads",
    "client_rss_peak_mb", "server_rss_peak_mb", "udp_client", "udp_server",
    "fwd_tcp", "rev_tcp", "fwd_tcp_rtos", "rev_tcp_rtos", "fwd_tcp_fast_rexmits",
    "rev_tcp_fast_rexmits", "fwd_tcp_retx_pct", "rev_tcp_retx_pct", "fwd_tcp_ooo_drops",
    "rev_tcp_ooo_drops", "fwd_srtt_p50_ms", "rev_srtt_p50_ms", "fwd_srtt_p90_ms",
    "rev_srtt_p90_ms", "fwd_cwnd_p50_kb", "rev_cwnd_p50_kb", "fwd_stalled_s", "rev_stalled_s",
    "client_pipeline", "server_pipeline",
]

MD_COLUMNS = [
    ("label", "label"), ("date", "date"), ("sha", "sha"), ("tool", "tool"),
    ("protocol", "mode"), ("streams", "streams"), ("bidir", "bidir"), ("mtu", "MTU"),
    ("fwd_gbps", "fwd Gb/s"), ("rev_gbps", "rev Gb/s"), ("total_gbps", "total Gb/s"),
    ("fwd_stalled_s", "fwd stalled s"), ("rev_stalled_s", "rev stalled s"),
    ("fwd_loss_pct", "fwd loss %"), ("rev_loss_pct", "rev loss %"),
    ("client_cpu_avg_pct", "client cpu avg/max %"), ("server_cpu_avg_pct", "server cpu avg/max %"),
    ("gbps_per_busy_vcpu", "Gb/s per busy vCPU"), ("drops", "drops"),
    ("fwd_stages", "fwd stage loss"), ("rev_stages", "rev stage loss"),
    ("fwd_tcp", "fwd tcp recovery"), ("rev_tcp", "rev tcp recovery"),
    ("client_pipeline", "client pipeline"), ("server_pipeline", "server pipeline"),
    ("client_top_threads", "client top threads %"), ("server_top_threads", "server top threads %"),
    ("client_rss_peak_mb", "client RSS MB"), ("server_rss_peak_mb", "server RSS MB"),
    ("udp_client", "kernel UDP client"), ("udp_server", "kernel UDP server"),
    ("ena_client", "ENA client"), ("ena_server", "ENA server"), ("status", "status"),
    ("results_dir", "results"),
]


def load_json(path):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return None


def parse_mpstat(path, t0, t1):
    """Per-core busy % from `mpstat -P ALL 1` output (LC_ALL=C, TZ=UTC, S_TIME_FORMAT=ISO),
    restricted to samples within [t0, t1] (Unix time)."""
    try:
        f = open(path)
    except OSError:
        return None

    day = None
    prev = None
    offset = 0
    cores = {}
    with f:
        for line in f:
            if day is None:
                m = re.search(r"(\d{4})-(\d{2})-(\d{2})", line) or re.search(
                    r"(\d{2})/(\d{2})/(\d{4})", line)
                if m:
                    g = m.groups()
                    ymd = g if len(g[0]) == 4 else (g[2], g[0], g[1])
                    day = calendar.timegm(time.strptime("-".join(ymd), "%Y-%m-%d"))
                continue

            parts = line.split()
            if len(parts) < 4 or not re.fullmatch(r"\d{2}:\d{2}:\d{2}", parts[0]):
                continue
            if not parts[1].isdigit():
                continue  # header lines and the "all" row

            h, m, s = (int(x) for x in parts[0].split(":"))
            secs = h * 3600 + m * 60 + s
            if prev is not None and secs < prev - 60:
                offset += 86400  # crossed midnight
            prev = secs

            ts = day + offset + secs
            if t0 <= ts <= t1:
                try:
                    idle = float(parts[-1])
                except ValueError:
                    continue
                cores.setdefault(int(parts[1]), []).append(100.0 - idle)

    if not cores:
        return None

    means = [sum(v) / len(v) for v in cores.values()]
    return {
        "avg_pct": sum(means) / len(means),
        "max_core_pct": max(means),
        "busy_vcpus": sum(means) / 100.0,
        "cores": len(means),
        "samples": min(len(v) for v in cores.values()),
    }


def parse_pidstat(path, t0, t1):
    """Per-thread CPU and peak RSS of the load generator from `pidstat -h -H -u -r -t 1` output.

    pidstat lists only tasks that were active in an interval, so each thread's average is taken
    over every sample in [t0, t1], counting the missing ones as idle. RSS is the peak over the
    whole capture."""
    try:
        f = open(path)
    except OSError:
        return None

    cols = None
    tgid = None  # the load generator process the following thread rows belong to, if any
    times = set()
    threads = {}  # tid -> [name, sum of %CPU in window]
    rss_kb = 0
    with f:
        for line in f:
            parts = line.split()
            if not parts:
                continue
            if parts[0] == "#":
                cols = {name: i - 1 for i, name in enumerate(parts) if i > 0}
                continue
            if cols is None or not parts[0].isdigit() or len(parts) < len(cols):
                continue

            ts = int(parts[cols["Time"]])
            command = " ".join(parts[cols["Command"]:])
            if parts[cols["TGID"]] != "-":
                tgid = parts[cols["TGID"]] if command in LOAD_COMMANDS else None
                if tgid is not None:
                    rss_kb = max(rss_kb, int(parts[cols["RSS"]]))
                if t0 <= ts <= t1:
                    times.add(ts)
                continue
            if tgid is None or not t0 <= ts <= t1:
                continue

            tid = parts[cols["TID"]]
            entry = threads.setdefault(tid, [command.removeprefix("|__"), 0.0])
            entry[1] += float(parts[cols["%CPU"]])

    if not times and not rss_kb:
        return None
    n = max(len(times), 1)
    busiest = sorted(((pct / n, name) for name, pct in threads.values()), reverse=True)
    return {
        "top": busiest[:4],
        "hot": sum(1 for pct, _ in busiest if pct >= HOT_THREAD_PCT),
        "rss_peak_mb": rss_kb / 1024.0 if rss_kb else None,
    }


def fmt_threads(top):
    # Thread names repeat (every tokio worker is "tokio-rt-worker"), so only shorten them.
    short = {"tokio-rt-worker": "rt"}
    return " ".join(f"{short.get(name, name)}:{pct:.0f}" for pct, name in top) or "n/a"


def parse_snmp(run_dir, side):
    """Deltas of the kernel's UDP error counters, summed over IPv4 and IPv6."""
    def read(name):
        out = {}
        try:
            with open(os.path.join(run_dir, side, name)) as f:
                lines = f.read().splitlines()
        except OSError:
            return None
        # /proc/net/snmp: pairs of "Udp: <names>" / "Udp: <values>" lines.
        for a, b in zip(lines, lines[1:]):
            if a.startswith("Udp:") and b.startswith("Udp:") and not b.split()[1].isalpha():
                for k, v in zip(a.split()[1:], b.split()[1:]):
                    if k in SNMP_UDP:
                        out[k] = out.get(k, 0) + int(v)
        # /proc/net/snmp6: "Udp6InErrors <value>" lines.
        for line in lines:
            parts = line.split()
            if len(parts) == 2 and parts[0].startswith("Udp6") and parts[0][4:] in SNMP_UDP:
                out[parts[0][4:]] = out.get(parts[0][4:], 0) + int(parts[1])
        return out

    before, after = read("snmp-before.txt"), read("snmp-after.txt")
    if before is None or after is None:
        return None
    return {SNMP_UDP[k]: v - before.get(k, 0) for k, v in after.items()}


def stages(sender, receiver, app_pkts):
    """Where one direction's packets went, as a percentage of what the sender's dataplane routed
    to the direct underlay.

    egress: dropped because the sender's underlay queue was full (drop_egress_full).
    wire: sent but never read from the receiver's socket (network or kernel socket buffers).
    ingress: read from the socket but dropped because the receiver's dataplane queue was full
    (drop_ingress_full).
    queued: read from the socket and still waiting for the dataplane at the snapshot.
    dp: reached the dataplane but not the overlay (decrypt, replay, filters...).
    app: reached the overlay but not the application (netstack, or the raw sink). Datagram
    modes only.

    Control-connection, disco and DERP packets are counted in some of these too, so values under
    about 0.1% are noise.
    """
    tx = sender.get(M_TX, 0)
    if not tx:
        return None
    egress = sender.get(M_EGRESS_DROP, 0)
    sock, ingress, dp, overlay = (receiver.get(k, 0) for k in (M_SOCK_RX, M_INGRESS_DROP,
                                                                 M_DP_RX, M_TO_OVERLAY))
    out = [("egress", egress), ("wire", tx - egress - sock), ("ingress", ingress),
           ("queued", sock - ingress - dp), ("dp", dp - overlay)]
    if app_pkts is not None:
        out.append(("app", overlay - app_pkts))
    return " ".join(f"{k}={100.0 * max(v, 0) / tx:.1f}%" for k, v in out)


def percentile(values, q):
    """The nearest-rank q-th percentile (0-100) of values, or None if there are none."""
    values = sorted(v for v in values if v is not None)
    if not values:
        return None
    return values[min(len(values) - 1, max(0, round(q / 100.0 * len(values)) - 1))]


# A sample round counts as stalled when the direction's total bytes in flight is under this
# fraction of its usual level (the 90th percentile over the test).
STALL_FRACTION = 0.1


def stalled_seconds(mine, duration):
    """Sample rounds (one a second) in which a direction's streams had almost nothing in flight.

    `mine` is the direction's sender samples; streams sampled together share a `t`. The first
    second (slow start) and anything after `duration` (the drain and close) are left out, so this
    counts stalls mid-test, such as every stream backing off after a retransmission timeout.
    A level relative to the test's own p90 works whatever the buffer size.
    """
    rounds = collections.defaultdict(int)
    for s in mine:
        t = s.get("t")
        if t is not None and s.get("in_flight") is not None:
            rounds[t] += s["in_flight"]
    window = [v for t, v in rounds.items() if t >= 1.5 and (not duration or t <= duration)]
    usual = percentile(window, 90)
    if not usual:
        return None
    return sum(1 for v in window if v < STALL_FRACTION * usual)


def tcp_recovery(sender, receiver, samples, reverse, sent_bytes, duration=None):
    """One TCP direction's loss recovery, from the sending end's netstack metrics (`sender`),
    the receiving end's (`receiver`) and the sending end's periodic socket samples of the
    direction's streams (tsperf's `tcp_samples`).

    The metrics count every socket on the host, so the sender's also include the few
    retransmissions on its receiving streams (lone FINs, say), and the control connection.

    Returns the row fields, keyed without the fwd_/rev_ prefix, or None if there's nothing.
    """
    out = {}
    if sender:
        out["tcp_rtos"] = sender.get(M_TCP_RTO, 0)
        out["tcp_fast_rexmits"] = sender.get(M_TCP_FAST, 0)
        if sent_bytes:
            out["tcp_retx_pct"] = r(100.0 * sender.get(M_TCP_RETX_BYTES, 0) / sent_bytes, 3)
    if receiver:
        out["tcp_ooo_drops"] = receiver.get(M_TCP_OOO_DROP, 0)

    mine = [s for s in samples or [] if s.get("sender") and bool(s.get("reverse")) == reverse]
    if mine:
        srtt = [s.get("srtt_ms") for s in mine]
        out["srtt_p50_ms"] = r(percentile(srtt, 50), 1)
        out["srtt_p90_ms"] = r(percentile(srtt, 90), 1)
        cwnd = percentile([s.get("cwnd") for s in mine], 50)
        out["cwnd_p50_kb"] = round(cwnd / 1024.0) if cwnd is not None else None
        out["stalled_s"] = stalled_seconds(mine, duration)
    if not out:
        return None

    parts = []
    for key, label in (("tcp_rtos", "rtos"), ("tcp_fast_rexmits", "fr"),
                       ("tcp_retx_pct", "retx%"), ("tcp_ooo_drops", "ooo")):
        if out.get(key) is not None:
            parts.append(f"{label}={out[key]}")
    if mine:
        rto = percentile([s.get("rto_ms") for s in mine], 50)
        inflight = percentile([s.get("in_flight") for s in mine], 50)
        rwin = percentile([s.get("remote_win") for s in mine], 50)
        # Streams that saw a timeout, from each stream's last sample.
        last = {}
        for s in mine:
            last[s.get("stream")] = s
        rto_streams = sum(1 for s in last.values() if s.get("rto_expirations"))
        parts.append(f"srtt={out['srtt_p50_ms']}/{out['srtt_p90_ms']}ms")
        if rto is not None:
            parts.append(f"rto={round(rto)}ms")
        parts.append(f"cwnd={out['cwnd_p50_kb']}KB")
        if inflight is not None:
            parts.append(f"inflight={round(inflight / 1024.0)}KB")
        if rwin is not None:
            parts.append(f"rwin={round(rwin / 1024.0)}KB")
        parts.append(f"rto_streams={rto_streams}/{len(last)}")
        if out["stalled_s"] is not None:
            parts.append(f"stalled={out['stalled_s']}s")
    out["tcp"] = " ".join(parts)
    return out


def pipeline(metrics, wall, samples):
    """One host's pipeline: where its dataplane task and direct UDP actor spent the test, and how
    deep each queue on the data path got.

    `metrics` is the host's metrics delta and `wall` the seconds it covers, or None if unknown
    (then shares are of the dataplane's total step time). `samples` is the host's
    `pipeline_samples`.

    dp: the dataplane task's share of wall time idle in select!, processing, waiting on its
    locks and writing to its output queues, then packets per step. A dataplane near 0% idle is
    saturated; one mostly idle is starved by something upstream.
    udp: the direct UDP actor's share handling tx batches (blk: of which waiting for socket
    writability) and rx batches.
    crypto: the crypto worker pool, if it ran: workers, their mean and busiest busy share (a
    worker near 100% is saturated; a busiest far above the mean means flows hash unevenly),
    packets per decrypted chunk, the share of WireGuard packets on the fast path each way,
    packets handed back to the slow path (fb), and the share of dataplane steps that found the
    ring or tx queue full (backpressure).
    peak: each queue's highest depth over the test (see QUEUES), in packets except dp_ov and
    relay (batches) and mbox (messages).
    tasks: for each monitored tokio task, the share of wall time it ran (polled) and, after the
    slash, the share it was woken but waiting for a thread. Then, where recorded, the share of
    its polls followed by an idle (`i`): the rest were woken during the poll. Run near 100% is a saturated task;
    a large wait share is a task starved of worker threads. Needs the cutoff wall time.

    Returns None if there's nothing to report, as for runs from before these were recorded.
    """
    parts = []
    m = metrics or {}
    step_ns = m.get(DP_STEP + "step_ns", 0)
    if step_ns:
        denom = wall * 1e9 if wall else step_ns

        def share(*keys, prefix=DP_STEP):
            return f"{100.0 * sum(m.get(prefix + k, 0) for k in keys) / denom:.0f}%"

        steps = m.get(DP_STEP + "steps", 0)
        pkts = m.get(DP_STEP + "overlay_down_pkts", 0) + m.get(DP_STEP + "underlay_up_pkts", 0)
        per_step = f" {pkts / steps:.1f}pkt/step" if steps else ""
        approx = "" if wall else "~"
        idle, proc = share("idle_ns"), share("process_ns")
        lock = share("lock_core_ns", "lock_poll_ns")
        wr = share("write_underlay_ns", "write_overlay_ns")
        parts.append(f"dp{approx} idle={idle} proc={proc} lock={lock} wr={wr}{per_step}")
        if m.get(DIRECT + "tx_batches") or m.get(DIRECT + "rx_batches"):
            tx, blk, rx, rxwait = (
                share(k, prefix=DIRECT)
                for k in ("tx_ns", "tx_blocked_ns", "rx_ns", "rx_backpressure_ns")
            )
            # tx/blk: every thread sending direct UDP (the actor, and since dc40e6c the crypto
            # workers), so it can pass 100%; wtx is the workers' part. rxwait: time the socket
            # readers spent waiting for room in the dataplane's ingress queue, with datagrams
            # left in the kernel buffer. gso: segments per GSO super-datagram.
            udp = f"udp tx={tx} blk={blk} rx={rx} rxwait={rxwait}"
            if m.get(DIRECT + "tx_worker_ns"):
                udp += f" wtx={share('tx_worker_ns', prefix=DIRECT)}"
            gso_msgs = m.get(DIRECT + "tx_gso_msgs", 0)
            if gso_msgs:
                udp += f" gso={m.get(DIRECT + 'tx_gso_pkts', 0) / gso_msgs:.1f}seg"
            if m.get(DIRECT + "tx_gso_fallbacks"):
                udp += f" gso_fb={m[DIRECT + 'tx_gso_fallbacks']}"
            # Receive with recvmmsg (+ GRO): messages per syscall, segments per GRO message, the
            # share of GRO messages that needed a fresh slab, and fallbacks.
            rx_msgs = m.get(DIRECT + "rx_msgs", 0)
            if rx_msgs:
                udp += f" rmsg={rx_msgs / max(m.get(DIRECT + 'rx_syscalls', 0), 1):.1f}/call"
                gro_msgs = m.get(DIRECT + "rx_gro_msgs", 0)
                if gro_msgs:
                    udp += f" gro={m.get(DIRECT + 'rx_gro_pkts', 0) / gro_msgs:.1f}seg"
                    allocs = m.get(DIRECT + "rx_slab_allocs", 0)
                    udp += f" slab_new={100.0 * allocs / gro_msgs:.0f}%"
            if m.get(DIRECT + "rx_fallbacks"):
                udp += f" gro_fb={m[DIRECT + 'rx_fallbacks']}"
            parts.append(udp)
        crypto = crypto_summary(m, wall, samples, steps)
        if crypto:
            parts.append(crypto)

    if wall:
        tasks = []
        for name, short in TASKS:
            if not m.get(f"{TASK}{name}_polls"):
                continue
            run = 100.0 * m.get(f"{TASK}{name}_poll_ns", 0) / (wall * 1e9)
            wait = 100.0 * m.get(f"{TASK}{name}_scheduled_ns", 0) / (wall * 1e9)
            entry = f"{short}={run:.0f}/{wait:.0f}%"
            # Share of polls that ran out of work (not woken again before the poll ended), for
            # runs that record it.
            idled = m.get(f"{TASK}{name}_idled")
            if idled is not None:
                entry += f"/{100.0 * idled / m[f'{TASK}{name}_polls']:.0f}i"
            tasks.append(entry)
        if tasks:
            parts.append("tasks " + " ".join(tasks))

    peaks = {}
    for sample in samples or []:
        for name, v in (sample.get("gauges") or {}).items():
            if name.endswith("_peak"):
                peaks[name] = max(peaks.get(name, 0), v)
    if peaks:
        depths = (f"{label}={peaks.get('tsrs_queue_' + q + '_peak', 0)}" for q, label in QUEUES)
        parts.append("peak " + " ".join(depths))
    return " | ".join(parts) or None


def crypto_summary(m, wall, samples, steps):
    """The crypto line of pipeline(), or None if the host had no workers busy."""
    busy = m.get(CRYPTO + "busy_ns", 0)
    if not busy:
        return None
    per = [m.get(f"{CRYPTO}worker{i}_busy_ns", 0) for i in range(CRYPTO_BUSY_COUNTERS)]
    workers = max(
        (s.get("gauges", {}).get(CRYPTO + "workers", 0) for s in samples or []), default=0
    ) or sum(1 for b in per if b)
    denom = wall * 1e9 if wall else None
    if denom and workers:
        shares = f"busy={100.0 * busy / (workers * denom):.0f}% max={100.0 * max(per) / denom:.0f}%"
    else:
        shares = f"busy~{busy / 1e9:.1f}s"
    chunks = m.get(CRYPTO + "open_chunks", 0)
    chunk = f" chunk={m.get(CRYPTO + 'open_pkts', 0) / chunks:.1f}" if chunks else ""

    def fast(direction):
        f, s = m.get(f"{NET}{direction}_fast_pkts", 0), m.get(f"{NET}{direction}_slow_pkts", 0)
        return f"{100.0 * f / (f + s):.0f}%" if f + s else "-"

    full = ""
    if steps:
        ring, tx = (100.0 * m.get(DP_STEP + k, 0) / steps for k in ("steps_ring_full", "steps_tx_full"))
        full = f" full ring={ring:.0f}% tx={tx:.0f}%"
    fb = m.get(CRYPTO + "seal_fallback_pkts", 0)
    return (
        f"crypto w={workers} {shares}{chunk} fast rx={fast('rx')} tx={fast('tx')} fb={fb}{full}"
    )


def parse_udpq(path, t0, t1):
    """Kernel UDP socket queues of the program under test, from udp-queues.sh.

    Each sample sums the program's sockets. Returns the mean and peak receive and send queue in
    KiB (as charged to the socket buffers, so including skb overhead) and the datagrams the
    kernel dropped for those sockets, or None without samples.
    """
    by_time = {}
    drops = {}
    try:
        with open(path) as f:
            for line in f:
                parts = line.split()
                if len(parts) != 5 or ":" not in parts[3]:
                    continue
                try:
                    t = float(parts[0])
                    tx, rx = (int(x, 16) for x in parts[3].split(":"))
                    dropped = int(parts[4])
                except ValueError:
                    continue
                sock = (parts[1], parts[2])
                lo, hi = drops.get(sock, (dropped, dropped))
                drops[sock] = (min(lo, dropped), max(hi, dropped))
                if t0 <= t <= t1:
                    q = by_time.setdefault(t, [0, 0])
                    q[0] += rx
                    q[1] += tx
    except OSError:
        return None
    if not by_time:
        return None
    rxs = [q[0] for q in by_time.values()]
    txs = [q[1] for q in by_time.values()]
    return {
        "rx_mean_kib": sum(rxs) / len(rxs) / 1024,
        "rx_max_kib": max(rxs) / 1024,
        "tx_mean_kib": sum(txs) / len(txs) / 1024,
        "tx_max_kib": max(txs) / 1024,
        "drops": sum(hi - lo for lo, hi in drops.values()),
    }


def fmt_udpq(q):
    return (f"sock rxq={q['rx_mean_kib']:.0f}/{q['rx_max_kib']:.0f}KiB "
            f"txq={q['tx_mean_kib']:.0f}/{q['tx_max_kib']:.0f}KiB drops={q['drops']}")


def parse_ena(run_dir, side):
    def read(name):
        out = {}
        try:
            with open(os.path.join(run_dir, side, name)) as f:
                for line in f:
                    k, _, v = line.strip().partition(":")
                    if v.strip().isdigit():
                        out[k.strip()] = int(v)
        except OSError:
            pass
        return out

    before, after = read("ena-before.txt"), read("ena-after.txt")
    if not after:
        return None
    return {k.replace("_allowance_exceeded", ""): v - before.get(k, 0) for k, v in after.items()}


def fmt_ena(d):
    if d is None:
        return "n/a"
    return " ".join(f"{k}={v}" for k, v in sorted(d.items()))


def rig_id(run_dir):
    if os.environ.get("TSPERF_RIG_ID"):
        return os.environ["TSPERF_RIG_ID"]
    types = []
    for side in ("client", "server"):
        t = "unknown"
        try:
            with open(os.path.join(run_dir, side, "rig.txt")) as f:
                for line in f:
                    if line.startswith("instance_type:"):
                        t = line.split(":", 1)[1].strip()
                        break
        except OSError:
            pass
        types.append(t)
    return f"2x {types[0]}" if types[0] == types[1] else "+".join(types)


def r(x, nd=2):
    return None if x is None else round(x, nd)


def summarize(args):
    run_dir = args.run_dir
    row = {k: None for k in FIELDS}
    row.update(
        date=os.path.basename(run_dir).split("-", 1)[0],
        label=args.label,
        sha=args.sha,
        rig=rig_id(run_dir),
        tool=args.tool,
        mtu=args.mtu or None,
        results_dir=os.path.relpath(run_dir, args.results),
    )

    try:
        with open(os.path.join(run_dir, "client", "client.rc")) as f:
            rc = int(f.read().strip() or "1")
    except (OSError, ValueError):
        rc = None

    report = load_json(os.path.join(run_dir, "client", "client.json"))
    if report is None or "end" not in report:
        err = (report or {}).get("error", "no client JSON")
        row["status"] = f"failed (rc={rc}): {err}"
        return row, 4

    start = report.get("start", {})
    test = start.get("test_start", {})
    end = report["end"]
    ts = start.get("tsperf", {})

    row.update(
        protocol=test.get("protocol"),
        kernel=ts.get("kernel", True) if args.tool == "tsperf" else True,
        streams=test.get("num_streams"),
        bidir=bool(test.get("bidir")),
        duration=test.get("duration"),
    )

    def gbps(key):
        s = end.get(key)
        return None if s is None else s.get("bits_per_second", 0) / 1e9

    def loss(key):
        s = end.get(key) or {}
        if "lost_percent" in s:
            return s["lost_percent"]
        if key == "sum_received" and "lost_percent" in end.get("sum", {}):
            return end["sum"]["lost_percent"]
        return None

    def late(key):
        return (end.get(key) or {}).get("late_packets")

    row.update(fwd_late_pkts=late("sum_received"), rev_late_pkts=late("sum_received_bidir_reverse"))

    fwd, rev = gbps("sum_received"), gbps("sum_received_bidir_reverse")
    total = (fwd or 0) + (rev or 0)
    row.update(
        fwd_gbps=r(fwd, 3), rev_gbps=r(rev, 3), total_gbps=r(total, 3),
        fwd_loss_pct=r(loss("sum_received"), 3),
        rev_loss_pct=r(loss("sum_received_bidir_reverse"), 3),
    )

    # CPU over the test window.
    t0 = start.get("timestamp", {}).get("timesecs_f") or start.get("timestamp", {}).get("timesecs")
    dur = float(test.get("duration") or 0)
    busy = {}
    if t0:
        trim = CPU_TRIM if dur > 3 * CPU_TRIM else 0.0
        for side in ("client", "server"):
            cpu = parse_mpstat(os.path.join(run_dir, side, "mpstat.txt"), t0 + trim, t0 + dur - trim)
            if cpu:
                row[f"{side}_cpu_avg_pct"] = r(cpu["avg_pct"], 1)
                row[f"{side}_cpu_max_core_pct"] = r(cpu["max_core_pct"], 1)
                row[f"{side}_busy_vcpus"] = r(cpu["busy_vcpus"], 2)
                busy[side] = cpu["busy_vcpus"]
            threads = parse_pidstat(os.path.join(run_dir, side, "pidstat.txt"),
                                    t0 + trim, t0 + dur - trim)
            if threads:
                row[f"{side}_top_threads"] = fmt_threads(threads["top"])
                row[f"{side}_hot_threads"] = threads["hot"]
                row[f"{side}_rss_peak_mb"] = r(threads["rss_peak_mb"], 0)
    if len(busy) == 2 and sum(busy.values()) > 0:
        # Each host handles the whole total (it sends one direction and receives the other), so
        # divide by the mean of the two hosts' busy vCPUs.
        row["gbps_per_busy_vcpu"] = r(total / (sum(busy.values()) / 2), 3)

    # Drops by reason and the path guard, from tsperf's metrics deltas.
    metrics = {k: v for k, v in (report.get("metrics") or {}).items() if v is not None}
    drops = []
    derp = 0
    for side, key in (("client", "local"), ("server", "remote")):
        m = metrics.get(key) or {}
        derp += m.get(DERP_TX, 0)
        drops += [f"{side}:{k[len(DROP_PREFIX):]}={v}" for k, v in sorted(m.items())
                  if k.startswith(DROP_PREFIX) and v]
    row["drops"] = " ".join(drops) if drops else ("none" if metrics else "n/a")
    row["derp_tx_pkts"] = derp if metrics else None

    # Per-stage accounting, from the snapshot at the deadline plus the drain time if there is
    # one: the end-of-test snapshot includes anything that drained afterwards.
    snap = {k: v for k, v in (report.get("metrics_cutoff") or {}).items() if v is not None}
    if len(snap) < 2:
        snap = metrics
    if len(snap) == 2:
        datagram = row["protocol"] in ("UDP", "RAW")
        # Without --bidir, -R makes the server the primary sender.
        primary = ("remote", "local") if test.get("reverse") else ("local", "remote")
        for col, key, (snd, rcv) in (("fwd_stages", "sum_received", primary),
                                     ("rev_stages", "sum_received_bidir_reverse",
                                      primary[::-1])):
            if key not in end:
                continue
            app = end[key].get("packets") if datagram else None
            row[col] = stages(snap[snd], snap[rcv], app)

    # TCP loss recovery per direction: the sender's metrics and samples, the receiver's drops.
    # Older tsperf versions record neither, and the metrics deltas leave out zeros, so without
    # `tcp_samples` there's no telling "no retransmissions" from "not counted".
    if row["protocol"] == "TCP" and not row["kernel"] and "tcp_samples" in report:
        samples = report["tcp_samples"] or {}
        primary = ("remote", "local") if test.get("reverse") else ("local", "remote")
        for prefix, (snd, rcv), reverse, sent_key in (
                ("fwd", primary, bool(test.get("reverse")), "sum_sent"),
                ("rev", primary[::-1], True, "sum_sent_bidir_reverse")):
            if prefix == "rev" and "sum_received_bidir_reverse" not in end:
                continue
            rec = tcp_recovery(metrics.get(snd), metrics.get(rcv), samples.get(snd), reverse,
                               (end.get(sent_key) or {}).get("bytes"), dur)
            for k, v in (rec or {}).items():
                row[f"{prefix}_{k}"] = v

    # Where each host's dataplane spent its time, and its queue peaks. The cutoff snapshot covers
    # a known span (the test plus the drain); the end-of-test one includes an unknown wait for
    # streams to finish.
    cutoff = report.get("metrics_cutoff") or {}
    pipeline_samples = report.get("pipeline_samples") or {}
    for side, key in (("client", "local"), ("server", "remote")):
        if cutoff.get(key):
            m, wall = cutoff[key], (dur + DRAIN_SECS if dur else None)
        else:
            m, wall = metrics.get(key), None
        row[f"{side}_pipeline"] = pipeline(m, wall, pipeline_samples.get(key))
        # The kernel socket queues behind the pipeline (mean/peak), over the CPU window.
        if t0:
            trim = CPU_TRIM if dur > 3 * CPU_TRIM else 0.0
            q = parse_udpq(os.path.join(run_dir, side, "udpq.txt"), t0 + trim, t0 + dur - trim)
            if q:
                row[f"{side}_pipeline"] = " | ".join(
                    x for x in (row[f"{side}_pipeline"], fmt_udpq(q)) if x)

    for side in ("client", "server"):
        udp = parse_snmp(run_dir, side)
        row[f"udp_{side}"] = fmt_ena(udp) if udp is not None else "n/a"

    row["ena_client"] = fmt_ena(parse_ena(run_dir, "client"))
    row["ena_server"] = fmt_ena(parse_ena(run_dir, "server"))

    if report.get("error"):
        row["status"] = f"partial (rc={rc}): {report['error']}"
        return row, 4
    if rc not in (0, None):
        row["status"] = f"failed (rc={rc})"
        return row, 4
    if derp:
        row["status"] = "derp"
        return row, 3
    row["status"] = "ok"
    return row, 0


def append_rows(args, row):
    os.makedirs(args.results, exist_ok=True)

    # Rows from before a change to FIELDS are rewritten with the new header (and blanks for
    # the new columns), so the file stays one table.
    csv_path = os.path.join(args.results, "summary.csv")
    rows = []
    if os.path.exists(csv_path):
        with open(csv_path, newline="") as f:
            rows = list(csv.DictReader(f))
    rows.append({k: "" if v is None else v for k, v in row.items()})
    with open(csv_path + ".tmp", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS, extrasaction="ignore", restval="")
        w.writeheader()
        w.writerows(rows)
    os.replace(csv_path + ".tmp", csv_path)

    def cell(row, key):
        v = row.get(key) or None
        if key in ("client_cpu_avg_pct", "server_cpu_avg_pct"):
            side = key.split("_")[0]
            mx = row.get(f"{side}_cpu_max_core_pct")
            return "–" if v is None else f"{v}/{mx}"
        if key in ("fwd_loss_pct", "rev_loss_pct") and v is not None:
            late = row.get(key.replace("loss_pct", "late_pkts"))
            return f"{v} ({late} late)" if late not in (None, "", "0") else str(v)
        if key == "results_dir":
            return f"[dir]({v}/)"
        return "–" if v is None else str(v).replace("|", "\\|")

    md_path = os.path.join(args.results, "summary.md")
    with open(md_path + ".tmp", "w") as f:
        f.write("| " + " | ".join(h for _, h in MD_COLUMNS) + " |\n")
        f.write("|" + "---|" * len(MD_COLUMNS) + "\n")
        for row in rows:
            f.write("| " + " | ".join(cell(row, k) for k, _ in MD_COLUMNS) + " |\n")
    os.replace(md_path + ".tmp", md_path)


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("run_dir")
    p.add_argument("--results", required=True)
    p.add_argument("--label", required=True)
    p.add_argument("--sha", required=True)
    p.add_argument("--tool", required=True)
    p.add_argument("--mtu", default="")
    args = p.parse_args()

    row, status = summarize(args)
    with open(os.path.join(args.run_dir, "summary.json"), "w") as f:
        json.dump(row, f, indent=2)
        f.write("\n")
    append_rows(args, row)

    print(json.dumps({k: row[k] for k in ("label", "fwd_gbps", "rev_gbps", "total_gbps",
                                          "gbps_per_busy_vcpu", "status")}))
    return status


if __name__ == "__main__":
    sys.exit(main())
