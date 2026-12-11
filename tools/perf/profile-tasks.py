#!/usr/bin/env python3
"""Break a run's perf profile down by tokio task, in cores.

Reads `perf.script.gz` (the `perf script` output run-matrix.sh records with `--perf`) and reports
how many cores each of tailscale-rs's long-running tasks used, and what each spent them on.

Tokio moves tasks between worker threads, so per-thread tools (pidstat, `perf report --sort tid`)
can't show whether one task is saturated. Instead each sample is assigned to a task by the frames
on its stack (`--task`), so a task at 1.00 cores is a serialization point no matter which threads
it ran on.

Samples are weighted by their period, the cycles they stand for. `perf record -F` adjusts the
period per CPU, and on mostly idle CPUs it samples a short burst of work far more often than its
share of time, so raw sample counts overstate it. Cycles are converted to cores with `--ghz`
(Graviton4, as on the c8gn rig, runs at 2.8 GHz) over the time the profile covers.

For each task the report lists the code that owns its cycles: walking from the leaf toward the
root, the first frame that isn't an inlined helper, a standard library function, an atomic, or
libc. That attributes `memcpy` to the copy's caller and a `Vec` push to the code pushing, and
leaves kernel time as `kernel`.

Examples:

    profile-tasks.py results/<run>/client/perf.script.gz
    profile-tasks.py results/<run>/server/perf.script.gz --self --top 15
    profile-tasks.py results/<run>/client/perf.script.gz --match 'tracing_(core|subscriber)'
"""

import argparse
import collections
import gzip
import re
import sys

# Tasks recognized by default: (name, regex matched against the whole stack). The first match
# wins, and samples matching none are counted as `other`.
DEFAULT_TASKS = [
    # The netstack task and its relays (if any); `netstack_io` since the wiring moved there.
    ("netstack", r"ts_runtime::netstack_(actor|io)"),
    # Before dataplane: direct UDP's receive tasks and send handler call into
    # `ts_dataplane::async_tokio` (UnderlayTx / UnderlayRx), but the dataplane task's stacks never
    # contain `ts_runtime::direct`.
    # The socket readers (now a task per socket; in older runs, a stream attached to the actor),
    # then the rest of the direct UDP actor, which is mostly sends.
    ("direct-rx", r"ts_runtime::direct::udp_rx"),
    ("direct-udp", r"ts_runtime::direct"),
    ("dataplane", r"ts_dataplane::async_tokio"),
    ("tsperf", r"tsperf::"),
]

# Rust crates whose frames are attributed to their caller.
GENERIC_CRATES = {"core", "alloc", "std", "compiler_builtins", "hashbrown"}

# Non-inlined symbols attributed to their caller: compiler-rt atomics and libc routines (which
# also come from libc.so, but are matched by name in case libc is linked statically).
GENERIC_SYMBOLS = re.compile(r"^(__aarch64_|__rust_|__memcpy|__memmove|__memset|memcpy|memmove|"
                             r"memset|malloc|realloc|calloc|cfree|free|_int_|__libc_|\[unknown\])")

HEADER = re.compile(r"^(?P<comm>.+?)\s+(?P<tid>\d+)\s+\[(?P<cpu>\d+)\]\s+(?P<time>\d+\.\d+):"
                    r"\s+(?P<period>\d+)\s+(?P<event>\S+):")
FRAME = re.compile(r"^\s*[0-9a-f]+\s+(?P<sym>.*?)\s+\((?P<module>[^()]*)\)$")


def samples(path):
    """Yield (comm, time, period, frames) for each sample; frames are (symbol, module), leaf first."""
    opener = gzip.open if path.endswith(".gz") else open
    with opener(path, "rt", errors="replace") as f:
        head, frames = None, []
        for line in f:
            if not line.strip():
                if head:
                    yield head["comm"], float(head["time"]), int(head["period"]), frames
                head, frames = None, []
            elif not line[0].isspace():
                head = HEADER.match(line)
                frames = []
            elif head:
                m = FRAME.match(line)
                if m:
                    sym = re.sub(r"\+0x[0-9a-f]+$", "", m["sym"])
                    frames.append((re.sub(r"::h[0-9a-f]{16}$", "", sym), m["module"]))
        if head:
            yield head["comm"], float(head["time"]), int(head["period"]), frames


def crate_of(sym):
    """The crate a Rust symbol belongs to, or None if it has no path."""
    m = re.match(r"^<*([A-Za-z_][A-Za-z0-9_]*)::", sym)
    return m.group(1) if m else None


def owner(frames):
    """The crate (or C symbol, or `kernel`) that owns a sample; see the module docs."""
    for sym, module in frames:
        if "kernel.kallsyms" in module:
            return "kernel"
        if "libc.so" in module or "ld-linux" in module or GENERIC_SYMBOLS.match(sym):
            continue
        crate = crate_of(sym)
        if crate is None:
            if module == "inlined":
                continue
            return sym  # a C function, e.g. aws-lc's
        if crate not in GENERIC_CRATES:
            return crate
    return "unattributed"


def shorten(sym, width=120):
    return sym if len(sym) <= width else sym[: width - 3] + "..."


def main():
    p = argparse.ArgumentParser(
        description=__doc__.split("\n\n")[0],
        epilog="See the module docstring (or tools/perf/README.md) for how samples are attributed.",
    )
    p.add_argument("perf_script", help="perf script output, optionally gzipped")
    p.add_argument("--ghz", type=float, default=2.8, help="CPU clock, to turn cycles into cores")
    p.add_argument("--comm", default="tokio-rt-worker",
                   help="only count samples from threads with this name (default: %(default)s)")
    p.add_argument("--task", action="append", metavar="NAME=REGEX",
                   help="recognize a task by a regex over its stack; replaces the defaults")
    p.add_argument("--top", type=int, default=10, help="owners (or symbols) to list per task")
    p.add_argument("--self", dest="self_syms", action="store_true",
                   help="also list each task's hottest leaf symbols")
    p.add_argument("--match", action="append", default=[], metavar="REGEX",
                   help="report the share of each task's cycles whose stack matches REGEX")
    args = p.parse_args()

    tasks = DEFAULT_TASKS
    if args.task:
        tasks = [tuple(t.split("=", 1)) for t in args.task]
    task_res = [(name, re.compile(pat)) for name, pat in tasks]
    match_res = [(pat, re.compile(pat)) for pat in args.match]

    cycles = collections.Counter()
    owners = collections.defaultdict(collections.Counter)
    leaves = collections.defaultdict(collections.Counter)
    matched = collections.defaultdict(collections.Counter)
    t_min, t_max = None, None

    for comm, t, period, frames in samples(args.perf_script):
        t_min = t if t_min is None else min(t_min, t)
        t_max = t if t_max is None else max(t_max, t)
        if comm != args.comm:
            continue
        stack = "\n".join(sym for sym, _ in frames)
        task = next((name for name, r in task_res if r.search(stack)), "other")
        cycles[task] += period
        owners[task][owner(frames)] += period
        if frames:
            leaf, module = frames[0]
            leaves[task]["kernel: " + leaf if "kernel.kallsyms" in module else leaf] += period
        for pat, r in match_res:
            if r.search(stack):
                matched[task][pat] += period

    if t_min is None:
        sys.exit(f"{args.perf_script}: no samples")
    secs = t_max - t_min
    core = args.ghz * 1e9 * secs
    total = sum(cycles.values())
    order = [name for name, _ in task_res if cycles[name]] + (["other"] if cycles["other"] else [])

    print(f"{args.comm}: {total / core:.2f} cores over {secs:.1f} s at {args.ghz} GHz")
    for task in order:
        print(f"  {task:12s} {cycles[task] / core:5.2f} cores  {100 * cycles[task] / total:5.1f}%")

    for task in order:
        print(f"\n{task} ({cycles[task] / core:.2f} cores): by owner")
        for name, c in owners[task].most_common(args.top):
            print(f"  {c / core:6.3f}  {100 * c / cycles[task]:5.1f}%  {shorten(name)}")
        if args.self_syms:
            print(f"{task}: hottest leaf symbols")
            for name, c in leaves[task].most_common(args.top):
                print(f"  {c / core:6.3f}  {100 * c / cycles[task]:5.1f}%  {shorten(name)}")
        for pat, _ in match_res:
            c = matched[task][pat]
            print(f"  stack matches {pat!r}: {c / core:.3f} cores, {100 * c / cycles[task]:.1f}%")


if __name__ == "__main__":
    main()
