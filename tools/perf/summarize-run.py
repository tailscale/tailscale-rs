#!/usr/bin/env python3
"""Summarize one run-matrix.sh results directory (Phase 0 task E4, step 6).

Reads the client's JSON (tsperf or iperf3), both hosts' mpstat samples and ENA counters, writes
summary.json into the run directory, and appends a row with the G2 fields to summary.csv and
summary.md under the results root.

Exit status: 0 if the run is valid, 3 if the D5 path guard tripped (DERP counters moved), 4 if the
client failed or produced no usable JSON.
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

FIELDS = [
    "date", "label", "sha", "rig", "tool", "protocol", "kernel", "streams", "bidir", "mtu",
    "duration", "fwd_gbps", "rev_gbps", "total_gbps", "fwd_loss_pct", "rev_loss_pct",
    "client_cpu_avg_pct", "client_cpu_max_core_pct", "client_busy_vcpus",
    "server_cpu_avg_pct", "server_cpu_max_core_pct", "server_busy_vcpus",
    "gbps_per_busy_vcpu", "drops", "ena_client", "ena_server", "derp_tx_pkts", "status",
    "results_dir",
]

MD_COLUMNS = [
    ("label", "label"), ("date", "date"), ("sha", "sha"), ("tool", "tool"),
    ("protocol", "mode"), ("streams", "streams"), ("bidir", "bidir"), ("mtu", "MTU"),
    ("fwd_gbps", "fwd Gb/s"), ("rev_gbps", "rev Gb/s"), ("total_gbps", "total Gb/s"),
    ("fwd_loss_pct", "fwd loss %"), ("rev_loss_pct", "rev loss %"),
    ("client_cpu_avg_pct", "client cpu avg/max %"), ("server_cpu_avg_pct", "server cpu avg/max %"),
    ("gbps_per_busy_vcpu", "Gb/s per busy vCPU"), ("drops", "drops"),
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
    if report is None or "end" not in report or report.get("error"):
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

    row["ena_client"] = fmt_ena(parse_ena(run_dir, "client"))
    row["ena_server"] = fmt_ena(parse_ena(run_dir, "server"))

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

    csv_path = os.path.join(args.results, "summary.csv")
    new = not os.path.exists(csv_path)
    with open(csv_path, "a", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new:
            w.writeheader()
        w.writerow({k: "" if v is None else v for k, v in row.items()})

    def cell(key):
        v = row.get(key)
        if key in ("client_cpu_avg_pct", "server_cpu_avg_pct"):
            side = key.split("_")[0]
            mx = row.get(f"{side}_cpu_max_core_pct")
            return "–" if v is None else f"{v}/{mx}"
        if key == "results_dir":
            return f"[dir]({v}/)"
        return "–" if v is None else str(v).replace("|", "\\|")

    md_path = os.path.join(args.results, "summary.md")
    new = not os.path.exists(md_path)
    with open(md_path, "a") as f:
        if new:
            f.write("| " + " | ".join(h for _, h in MD_COLUMNS) + " |\n")
            f.write("|" + "---|" * len(MD_COLUMNS) + "\n")
        f.write("| " + " | ".join(cell(k) for k, _ in MD_COLUMNS) + " |\n")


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
