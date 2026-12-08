#!/usr/bin/env bash
# e5-baseline.sh: run the Phase 0 E5 baseline matrix for tailscale-rs, one run-matrix.sh call per
# point.
#
# | Point              | Mode          | Streams   | MTU  |
# |--------------------|---------------|-----------|------|
# | raw-1280           | raw injection | (bidir)   | 1280 |
# | raw-8900           | raw injection | (bidir)   | 8900 |
# | tcp1-1280          | TCP           | 1         | 1280 |
# | tcp32-bidir-1280   | TCP           | 32, bidir | 1280 |
# | tcp32-bidir-8900   | TCP           | 32, bidir | 8900 |
# | udp8-1280          | UDP flood     | 8         | 1280 |
# | udp8-8900          | UDP flood     | 8         | 8900 |
#
# "MTU" is the tailnet MTU: the size of the IP packets the dataplane carries. Each point sets the
# netstack MTU on both hosts with the runtime's hidden E2 setting (TS_RS_BENCH_MTU, added to
# TSPERF_ENV). Raw injection builds its own packets at that size (payload = MTU - 48 for IPv6 +
# UDP); UDP payloads are MTU - 28 (IPv4 + UDP).
#
# The 8900 points need an underlay MTU of at least 8980 on both hosts (WireGuard and outer UDP/IP
# headers); AWS's 9001 fits. Pass --no-jumbo to skip them.
#
# The client host, server host and target come from the same environment variables as
# run-matrix.sh (TSPERF_CLIENT, TSPERF_SERVER, TSPERF_TARGET, ...). See tools/perf/README.md.

set -uo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

usage() {
    cat <<'EOF'
Usage: e5-baseline.sh [options] [-- RUN_MATRIX_ARGS...]

  -r, --repeat N       Run every point N times (default 1; use 5 to measure noise, as in B7).
      --no-jumbo       Skip the MTU 8900 points (for an underlay without jumbo frames).
      --only REGEX     Only run points whose name matches REGEX (e.g. '^raw-').
      --raw-streams N  Sender streams per direction for raw injection (default 4).
  -n, --dry-run        Print the run-matrix.sh commands without running them.
  -h, --help           Show this help.

Arguments after `--` go to every run-matrix.sh call (e.g. --perf, -o DIR, -d SECS).
EOF
}

repeat=1
jumbo=1
only=
raw_streams=4
dry_run=0

while [[ $# -gt 0 ]]; do
    case $1 in
        -r|--repeat) repeat=$2; shift 2 ;;
        --no-jumbo) jumbo=0; shift ;;
        --only) only=$2; shift 2 ;;
        --raw-streams) raw_streams=$2; shift 2 ;;
        -n|--dry-run) dry_run=1; shift ;;
        -h|--help) usage; exit 0 ;;
        --) shift; break ;;
        *) echo "e5-baseline.sh: unknown option $1" >&2; usage >&2; exit 2 ;;
    esac
done
passthrough=("$@")

# name | MTU | tsperf client args
points=(
    "raw-1280|1280|-m raw -P $raw_streams --bidir -l 1232"
    "raw-8900|8900|-m raw -P $raw_streams --bidir -l 8852"
    "tcp1-1280|1280|-m tcp -P 1"
    "tcp32-bidir-1280|1280|-m tcp -P 32 --bidir"
    "tcp32-bidir-8900|8900|-m tcp -P 32 --bidir"
    "udp8-1280|1280|-m udp -P 8 -b 0 -l 1252"
    "udp8-8900|8900|-m udp -P 8 -b 0 -l 8872"
)

base_env=${TSPERF_ENV:-}

failed=()
ran=0

for ((rep = 1; rep <= repeat; rep++)); do
    for point in "${points[@]}"; do
        IFS='|' read -r name mtu client_args <<<"$point"

        [[ -n $only && ! $name =~ $only ]] && continue
        if ((mtu > 1280 && jumbo == 0)); then
            ((rep == 1)) && echo "skipping $name (--no-jumbo)" >&2
            continue
        fi

        label=e5-$name
        ((repeat > 1)) && label=$label-r$rep

        # shellcheck disable=SC2206 # client_args is a list of words by design
        # ${a[@]+"${a[@]}"}: bash < 4.4 treats an empty array as unbound under set -u.
        cmd=("$SCRIPT_DIR/run-matrix.sh" -l "$label" -m "$mtu" ${passthrough[@]+"${passthrough[@]}"} -- $client_args)
        run_env="$base_env TS_RS_BENCH_MTU=$mtu"
        if [[ $dry_run == 1 ]]; then
            printf 'TSPERF_ENV=%q ' "$run_env"
            printf '%q ' "${cmd[@]}"
            echo
            continue
        fi

        echo "=== $label ===" >&2
        ran=$((ran + 1))
        if ! TSPERF_ENV=$run_env "${cmd[@]}"; then
            failed+=("$label")
        fi
    done
done

[[ $dry_run == 1 ]] && exit 0

echo "e5-baseline.sh: $ran run(s), ${#failed[@]} failed" >&2
if ((${#failed[@]} > 0)); then
    printf '  failed: %s\n' "${failed[@]}" >&2
    exit 1
fi
