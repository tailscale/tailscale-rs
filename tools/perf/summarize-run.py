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
]

MD_COLUMNS = [
    ("label", "label"), ("date", "date"), ("sha", "sha"), ("tool", "tool"),
    ("protocol", "mode"), ("streams", "streams"), ("bidir", "bidir"), ("mtu", "MTU"),
    ("fwd_gbps", "fwd Gb/s"), ("rev_gbps", "rev Gb/s"), ("total_gbps", "total Gb/s"),
    ("fwd_loss_pct", "fwd loss %"), ("rev_loss_pct", "rev loss %"),
    ("client_cpu_avg_pct", "client cpu avg/max %"), ("server_cpu_avg_pct", "server cpu avg/max %"),
    ("gbps_per_busy_vcpu", "Gb/s per busy vCPU"), ("drops", "drops"),
    ("fwd_stages", "fwd stage loss"), ("rev_stages", "rev stage loss"),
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
