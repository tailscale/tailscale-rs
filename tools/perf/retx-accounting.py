#!/usr/bin/env python3
"""Account for TCP retransmissions in run-matrix.sh results directories.

For each direction (fwd = client -> server, rev = server -> client) this lines up:

- packets the sender's dataplane handed to its UDP socket and packets the receiver's dataplane
  read from its UDP socket (the gap is everything lost on the wire or in either kernel);
- the receiver's kernel UDP RcvbufErrors/InErrors (deltas of /proc/net/snmp). With UDP GRO on
  the socket the kernel counts one error per dropped *skb*, which may hold several coalesced
  datagrams, so the counter is also scaled by the run's mean GRO segments per message;
- every `tsrs_network_drop_*` counter on both hosts;
- the sender's netstack loss recovery counters (fast retransmits, RTOs, retransmitted segments),
  and the receiver's dropped out-of-order segments;

and then, per second, the fast retransmits of the direction's streams (from tsperf's
`tcp_samples`) next to the receiver's kernel socket drops (from udpq.txt).

Usage: retx-accounting.py RUN_DIR [RUN_DIR...] [--per-second]
"""

import argparse
import collections
import json
import os
import sys

M_TX = "tsrs_direct_tx_pkts"
M_RX = "tsrs_direct_rx_pkts"
M_GRO_MSGS = "tsrs_direct_rx_gro_msgs"
M_GRO_PKTS = "tsrs_direct_rx_gro_pkts"
M_RX_MSGS = "tsrs_direct_rx_msgs"
M_OV_PKTS = "tsrs_network_from_overlay_pkts"
M_OV_BYTES = "tsrs_network_from_overlay_bytes"
M_FAST = "tsrs_netstack_tcp_fast_retransmits"
M_RTO = "tsrs_netstack_tcp_rto_expirations"
M_RETX_SEGS = "tsrs_netstack_tcp_retransmitted_segments"
M_RETX_BYTES = "tsrs_netstack_tcp_retransmitted_bytes"
M_OOO = "tsrs_netstack_tcp_dropped_out_of_order"
DROP_PREFIX = "tsrs_network_drop_"

# Inner MTU of the runs this was written for; used only to split overlay packets into full data
# segments and small (ACK) packets.
DATA_PKT_BYTES = 8800
ACK_PKT_BYTES = 64


def snmp_udp(run_dir, side):
    def read(name):
        out = collections.Counter()
        with open(os.path.join(run_dir, side, name)) as f:
            lines = f.read().splitlines()
        for a, b in zip(lines, lines[1:]):
            if a.startswith("Udp:") and b.startswith("Udp:") and not b.split()[1].isalpha():
                for k, v in zip(a.split()[1:], b.split()[1:]):
                    out[k] += int(v)
        for line in lines:
            parts = line.split()
            if len(parts) == 2 and parts[0].startswith("Udp6"):
                out[parts[0][4:]] += int(parts[1])
        return out

    try:
        before, after = read("snmp-before.txt"), read("snmp-after.txt")
    except OSError:
        return {}
    return {k: after[k] - before.get(k, 0) for k in after}


def udpq_drops(run_dir, side):
    """Cumulative kernel drops of the program's sockets per sample time (epoch seconds)."""
    by_t = collections.defaultdict(int)
    try:
        with open(os.path.join(run_dir, side, "udpq.txt")) as f:
            for line in f:
                p = line.split()
                if len(p) == 5 and ":" in p[3]:
                    by_t[float(p[0])] += int(p[4])
    except OSError:
        pass
    return sorted(by_t.items())


def per_second_fast(samples):
    """Per sample time: summed cumulative fast retransmits, RTOs, retransmitted segments."""
    by_t = collections.defaultdict(lambda: [0, 0, 0])
    for s in samples:
        t = round(s["t"])
        v = by_t[t]
        v[0] += s.get("fast_retransmits", 0)
        v[1] += s.get("rto_expirations", 0)
        v[2] += s.get("retransmitted_segments", 0)
    return sorted(by_t.items())


def direction(name, snd, rcv, rcv_snmp, rcv_side):
    tx, rx = snd.get(M_TX, 0), rcv.get(M_RX, 0)
    gro_msgs, gro_pkts = rcv.get(M_GRO_MSGS, 0), rcv.get(M_GRO_PKTS, 0)
    rx_msgs = rcv.get(M_RX_MSGS, 0)
    segs_per_msg = rx / rx_msgs if rx_msgs else 1.0
    rcvbuf = rcv_snmp.get("RcvbufErrors", 0)
    inerr = rcv_snmp.get("InErrors", 0)
    drops = {f"{side}:{k[len(DROP_PREFIX):]}": v for side, m in (("snd", snd), ("rcv", rcv))
             for k, v in m.items() if k.startswith(DROP_PREFIX) and v}
    ov_pkts, ov_bytes = snd.get(M_OV_PKTS, 0), snd.get(M_OV_BYTES, 0)
    # ov_bytes = data * DATA + acks * ACK, data + acks = ov_pkts.
    data = (ov_bytes - ov_pkts * ACK_PKT_BYTES) / (DATA_PKT_BYTES - ACK_PKT_BYTES)
    ack_share = 1 - data / ov_pkts if ov_pkts else 0.0
    gap = tx - rx
    fast, rto = snd.get(M_FAST, 0), snd.get(M_RTO, 0)
    segs = snd.get(M_RETX_SEGS, 0)
    rows = [
        ("underlay tx pkts (sender)", tx),
        ("underlay rx pkts (receiver)", rx),
        ("lost between sockets (tx - rx)", gap),
        (f"receiver RcvbufErrors (skbs; rx {segs_per_msg:.2f} pkts/msg, "
         f"gro {gro_pkts / gro_msgs if gro_msgs else 0:.2f} seg/gro msg)", rcvbuf),
        ("receiver InErrors", inerr),
        ("RcvbufErrors x mean pkts/msg", round(rcvbuf * segs_per_msg)),
        ("gap - RcvbufErrors (lower bound of non-rcvbuf loss if GRO=0)", gap - rcvbuf),
        ("tsrs_network_drop_* (both hosts)", sum(drops.values())),
        ("  ack share of sender's overlay pkts (est.)", f"{100 * ack_share:.1f}%"),
        ("  est. lost data segments (gap x (1 - ack share))", round(gap * (1 - ack_share))),
        ("sender fast retransmits", fast),
        ("sender RTO expirations", rto),
        ("sender retransmitted segments", segs),
        ("  retx segs / fast retransmit", f"{segs / fast:.2f}" if fast else "-"),
        ("  retx segs - est. lost data segs (spurious upper bound)",
         round(segs - gap * (1 - ack_share))),
        ("  RcvbufErrors skbs / fast retransmit", f"{rcvbuf / fast:.2f}" if fast else "-"),
        ("receiver dropped out-of-order", rcv.get(M_OOO, 0)),
    ]
    print(f"  {name}")
    for k, v in rows:
        print(f"    {k:<72} {v}")
    for k, v in sorted(drops.items()):
        print(f"      {k} {v}")


def per_second(name, samples, drops, t0):
    fr = per_second_fast(samples)
    # Kernel drops at the end of each second of the test.
    def drops_at(t):
        best = 0
        for ts, d in drops:
            if ts <= t0 + t + 0.5:
                best = d
        return best

    print(f"  {name} per second: t  d_fast  d_rto  d_retx_segs  d_rcv_kernel_drops")
    prev = (0, 0, 0, drops_at(0))
    xs, ys = [], []
    for t, (f, r, s) in fr:
        d = drops_at(t)
        df, dr, ds, dd = f - prev[0], r - prev[1], s - prev[2], d - prev[3]
        print(f"    {t:3d} {df:6d} {dr:6d} {ds:12d} {dd:10d}")
        xs.append(df)
        ys.append(dd)
        prev = (f, r, s, d)
    # udpq.txt is sampled about every 1.05 s, so a drop and the retransmits it causes can land in
    # adjacent seconds: also correlate over 2-second bins, and count fast retransmits in seconds
    # with no kernel drops in that second or either neighbour.
    if len(xs) > 4:
        x2 = [xs[i] + xs[i + 1] for i in range(0, len(xs) - 1, 2)]
        y2 = [ys[i] + ys[i + 1] for i in range(0, len(ys) - 1, 2)]
        lonely = sum(x for i, x in enumerate(xs) if not any(ys[max(0, i - 1):i + 2]))
        print(f"    corr(fast, kernel drops): 1 s {corr(xs, ys)}, 2 s bins {corr(x2, y2)}; "
              f"fast retransmits with no kernel drops within 1 s: {lonely}/{sum(xs)}")


def corr(xs, ys):
    n = len(xs)
    mx, my = sum(xs) / n, sum(ys) / n
    cov = sum((x - mx) * (y - my) for x, y in zip(xs, ys))
    vx = sum((x - mx) ** 2 for x in xs)
    vy = sum((y - my) ** 2 for y in ys)
    return f"{cov / (vx * vy) ** 0.5:.2f}" if vx and vy else "n/a"


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("runs", nargs="+")
    ap.add_argument("--per-second", action="store_true")
    args = ap.parse_args()
    for run in args.runs:
        with open(os.path.join(run, "client", "client.json")) as f:
            d = json.load(f)
        m = d.get("metrics_cutoff") or d["metrics"]
        cli, srv = m.get("local", {}), m.get("remote", {})
        print(os.path.basename(os.path.normpath(run)))
        direction("fwd (client -> server)", cli, srv, snmp_udp(run, "server"), "server")
        direction("rev (server -> client)", srv, cli, snmp_udp(run, "client"), "client")
        if args.per_second:
            t0 = d["start"]["timestamp"]["timesecs_f"]
            ts = d.get("tcp_samples", {})
            fwd = [s for s in ts.get("local", []) if s.get("sender") and not s.get("reverse")]
            rev = [s for s in ts.get("remote", []) if s.get("sender") and s.get("reverse")]
            per_second("fwd", fwd, udpq_drops(run, "server"), t0)
            per_second("rev", rev, udpq_drops(run, "client"), t0)
        print()


if __name__ == "__main__":
    sys.exit(main())
