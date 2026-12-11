#!/usr/bin/env bash
# run-matrix.sh: run one benchmark point across the two-host rig and record the results.
#
# Phase 0 task E4 (docs/perf/100g-phase-0.md). From the orchestrator, over SSH:
#
#   1. run rig-info.sh on both hosts;
#   2. start the server (tsperf or iperf3);
#   3. start collectors on both hosts: `mpstat -P ALL 1`, `pidstat -t 1` (per-thread CPU and RSS),
#      ENA *_allowance_exceeded counters and /proc/net/snmp{,6} (kernel UDP drops) before and
#      after, udp-queues.sh (the kernel socket queues of the program under test, every second),
#      and optionally `perf record`;
#   4. run the client;
#   5. collect everything into <results>/<date>-<sha>-<label>/;
#   6. append a summary row (G2 fields) to <results>/summary.md and <results>/summary.csv.
#
# It also applies the D5 path guard: if the DERP packet counters moved during a tailscale-rs run,
# the row is marked "derp" and the script exits 3.
#
# See tools/perf/README.md for the options and environment variables. e5-baseline.sh calls this
# once per matrix point.

set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

usage() {
    cat <<'EOF'
Usage: run-matrix.sh -l LABEL [options] [-- CLIENT_ARGS...]

  -l, --label LABEL      Name for this run (required). Used in the results directory name.
  -a, --client HOST      SSH target of the client host, or "local".     [$TSPERF_CLIENT]
  -b, --server HOST      SSH target of the server host, or "local".     [$TSPERF_SERVER]
  -s, --target ADDR      What the client connects to: the server's tailnet name or IP for
                         tsperf, or its underlay (or kernel WireGuard) IP for --kernel and
                         iperf3.                                        [$TSPERF_TARGET]
      --tool TOOL        tsperf (default) or iperf3.
  -k, --kernel           Run tsperf over OS sockets (tsperf --kernel).
  -m, --mtu MTU          MTU recorded in the summary row.               [$TSPERF_MTU]
  -d, --duration SECS    Test duration (default 30).                    [$DURATION]
  -o, --results DIR      Results root (default ./results).              [$TSPERF_RESULTS]
      --perf             Record `perf record -a -g` on both hosts during the test.
      --perf-delay SECS  Seconds after the test starts before recording (default 5).
      --perf-secs SECS   Seconds to record (default 20).
  -h, --help             Show this help.

Anything after `--` is passed to the client: tsperf client options (e.g. -m raw -P 4 --bidir)
or iperf3 client options (e.g. -P 32 --bidir).
EOF
}

label=
client=${TSPERF_CLIENT:-}
server=${TSPERF_SERVER:-}
target=${TSPERF_TARGET:-}
tool=tsperf
kernel=0
mtu=${TSPERF_MTU:-}
duration=${DURATION:-30}
results=${TSPERF_RESULTS:-results}
perf=0
perf_delay=5
perf_secs=20

# Shell fragments, expanded by the shell on each host. The tsperf commands run under `env` so
# $remote_env's assignments still apply behind nohup and timeout.
repo=${TSPERF_REPO:-'$HOME/src/tailscale/tailscale-rs.git'}
profile=${TSPERF_PROFILE:-profiling}
bin=${TSPERF_BIN:-"$repo/target/$profile/tsperf"}
server_args=${TSPERF_SERVER_ARGS:-}
client_args=${TSPERF_CLIENT_ARGS:-}
remote_env=${TSPERF_ENV:-}
perf_cmd=${PERF_CMD:-sudo perf}
port=${TSPERF_PORT:-5201}

server_timeout=${SERVER_TIMEOUT:-120}

while [[ $# -gt 0 ]]; do
    case $1 in
        -l|--label) label=$2; shift 2 ;;
        -a|--client) client=$2; shift 2 ;;
        -b|--server) server=$2; shift 2 ;;
        -s|--target) target=$2; shift 2 ;;
        --tool) tool=$2; shift 2 ;;
        -k|--kernel) kernel=1; shift ;;
        -m|--mtu) mtu=$2; shift 2 ;;
        -d|--duration) duration=$2; shift 2 ;;
        -o|--results) results=$2; shift 2 ;;
        --perf) perf=1; shift ;;
        --perf-delay) perf_delay=$2; shift 2 ;;
        --perf-secs) perf_secs=$2; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        --) shift; break ;;
        *) echo "run-matrix.sh: unknown option $1" >&2; usage >&2; exit 2 ;;
    esac
done

die() { echo "run-matrix.sh: $*" >&2; exit 1; }
log() { echo "[$(date -u +%T)] $*" >&2; }

[[ -n $label ]] || die "--label is required"
[[ -n $client && -n $server && -n $target ]] || die "--client, --server and --target are required"
[[ $label =~ ^[A-Za-z0-9._-]+$ ]] || die "label may only contain letters, digits, '.', '_' and '-'"
case $tool in
    tsperf|iperf3) ;;
    *) die "unknown tool $tool" ;;
esac

# Run a bash script (a string) on a host.
run_on() {
    local host=$1 script=$2
    if [[ $host == local ]]; then
        bash -s <<<"$script"
    else
        ssh -o BatchMode=yes -o ConnectTimeout=10 "$host" bash -s <<<"$script"
    fi
}

# Copy a file from a host, if it exists.
fetch() {
    local host=$1 src=$2 dst=$3
    if run_on "$host" "test -f $src && cat $src" >"$dst"; then
        :
    else
        rm -f "$dst"
    fi
}

extra=$(printf '%q ' "$@")
run_id=$(date -u +%Y%m%dT%H%M%SZ)
rd_client=/tmp/tsperf-$run_id-client
rd_server=/tmp/tsperf-$run_id-server

sha_info=$(run_on "$client" "cd $repo && git rev-parse --short=12 HEAD && { git diff --quiet HEAD || echo dirty; }") \
    || die "can't read the git SHA in $repo on $client"
sha=$(sed -n 1p <<<"$sha_info")
[[ $(sed -n 2p <<<"$sha_info") == dirty ]] && sha=$sha-dirty

out=$results/$run_id-$sha-$label
mkdir -p "$out/client" "$out/server"
log "run $label -> $out"

if [[ $tool == tsperf ]]; then
    kflag=
    [[ $kernel == 1 ]] && kflag=--kernel
    server_cmd="env $remote_env $bin $kflag -p $port server -1 $server_args"
    client_cmd="env $remote_env $bin $kflag -p $port client $target -t $duration -J $client_args $extra"
    ready_pattern='tsperf server listening'
else
    server_cmd="iperf3 -s -1 -p $port --forceflush"
    client_cmd="iperf3 -c $target -p $port -t $duration -J $extra"
    ready_pattern='Server listening'
fi

cat >"$out/params.txt" <<EOF
label: $label
run_id: $run_id
sha: $sha
client_host: $client
server_host: $server
target: $target
tool: $tool
kernel: $kernel
mtu: ${mtu:-unknown}
duration: $duration
perf: $perf
server_cmd: $server_cmd
client_cmd: $client_cmd
EOF

# Kill anything this run left behind on the hosts.
cleanup() {
    for pair in "$client:$rd_client" "$server:$rd_server"; do
        local host=${pair%%:*} rd=${pair#*:}
        run_on "$host" "
            for f in $rd/*.pid; do [ -f \"\$f\" ] && kill \$(cat \"\$f\") 2>/dev/null; done
            rm -rf $rd" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

# 1. Rig info.
for side in client server; do
    host=${!side}
    rd_var=rd_$side
    run_on "$host" "mkdir -p ${!rd_var}" || die "can't reach $host"
    run_on "$host" "$(printf 'set -- --repo %s --profile %q\n' "$repo" "$profile"; cat "$SCRIPT_DIR/rig-info.sh")" \
        >"$out/$side/rig.txt" || log "rig-info.sh failed on $host"
done

# 2. Server.
log "starting server on $server"
run_on "$server" "cd $rd_server && { nohup $server_cmd >server.log 2>&1 </dev/null & echo \$! >server.pid; }"

deadline=$((SECONDS + server_timeout))
until run_on "$server" "grep -q '$ready_pattern' $rd_server/server.log"; do
    if ! run_on "$server" "kill -0 \$(cat $rd_server/server.pid) 2>/dev/null"; then
        fetch "$server" "$rd_server/server.log" "$out/server/server.log"
        die "server exited before it was ready; see $out/server/server.log"
    fi
    ((SECONDS < deadline)) || die "server not ready after ${server_timeout}s"
    sleep 1
done
log "server ready"

# 3. Collectors.
# The program whose UDP sockets udp-queues.sh samples.
if [[ $tool == tsperf ]]; then
    sock_comm=$(basename "$bin")
else
    sock_comm=iperf3
fi
sock_comm=${sock_comm:0:15}  # /proc/PID/comm is truncated to 15 characters.

start_collectors() {
    local host=$1 rd=$2
    run_on "$host" "
        cd $rd
        cat >udp-queues.sh <<'UDP_QUEUES_EOF'
$(cat "$SCRIPT_DIR/udp-queues.sh")
UDP_QUEUES_EOF
        { nohup bash udp-queues.sh $sock_comm 1 >udpq.txt 2>&1 </dev/null & echo \$! >udpq.pid; }
        nic=\$(ip route show default | awk '{for (i = 1; i < NF; i++) if (\$i == \"dev\") { print \$(i + 1); exit }}')
        ethtool -S \"\$nic\" 2>/dev/null | grep allowance_exceeded >ena-before.txt
        cat /proc/net/snmp /proc/net/snmp6 >snmp-before.txt 2>/dev/null
        { nohup env LC_ALL=C TZ=UTC S_TIME_FORMAT=ISO mpstat -P ALL 1 >mpstat.txt 2>&1 </dev/null & echo \$! >mpstat.pid; }
        # Every active thread on the host: -C would also filter threads by name, and tokio's
        # workers aren't named after the binary. -H prints Unix timestamps.
        { nohup env LC_ALL=C TZ=UTC pidstat -h -H -u -r -t 1 >pidstat.txt 2>&1 </dev/null & echo \$! >pidstat.pid; }"
}

stop_collectors() {
    local host=$1 rd=$2
    run_on "$host" "
        cd $rd
        nic=\$(ip route show default | awk '{for (i = 1; i < NF; i++) if (\$i == \"dev\") { print \$(i + 1); exit }}')
        ethtool -S \"\$nic\" 2>/dev/null | grep allowance_exceeded >ena-after.txt
        cat /proc/net/snmp /proc/net/snmp6 >snmp-after.txt 2>/dev/null
        kill -INT \$(cat mpstat.pid) \$(cat pidstat.pid) 2>/dev/null
        kill \$(cat udpq.pid) 2>/dev/null
        rm -f mpstat.pid pidstat.pid udpq.pid"
}

start_perf() {
    local host=$1 rd=$2
    run_on "$host" "cd $rd && { nohup sh -c 'sleep $perf_delay; $perf_cmd record -F 999 -a -g -o perf.data -- sleep $perf_secs' >perf.log 2>&1 </dev/null & echo \$! >perf.pid; }"
}

finish_perf() {
    local host=$1 rd=$2
    run_on "$host" "
        cd $rd
        for i in \$(seq 120); do kill -0 \$(cat perf.pid) 2>/dev/null || break; sleep 1; done
        rm -f perf.pid
        [ -f perf.data ] || exit 0
        # Resolving inlined frames dominates perf script's run time and is single-threaded, so
        # decode one time slice per CPU in parallel. gzip members concatenate into one stream.
        n=\$(nproc)
        for i in \$(seq \$n); do
            range=\$(awk -v n=\$n -v i=\$i 'BEGIN { printf \"%.6f%%-%.6f%%\", 100 * (i - 1) / n, i == n ? 100 : 100 * i / n }')
            $perf_cmd script -i perf.data --time \$range 2>/dev/null </dev/null | gzip >perf.script.\$i.gz &
        done
        wait
        for i in \$(seq \$n); do cat perf.script.\$i.gz; done >perf.script.gz
        rm -f perf.script.*.gz
        true"
}

# Both hosts decode their profiles at the same time.
finish_perf_both() {
    finish_perf "$client" "$rd_client" &
    local pid=$!
    finish_perf "$server" "$rd_server"
    wait "$pid"
}

start_collectors "$client" "$rd_client"
start_collectors "$server" "$rd_server"

# 4. Client.
log "running client on $client: $client_cmd"
run_on "$client" "cd $rd_client && timeout $((duration + 300)) $client_cmd >client.json 2>client.log; echo \$? >client.rc" &
client_pid=$!

if [[ $perf == 1 ]]; then
    # tsperf over tailscale-rs logs this just before the test starts; other clients start at once.
    if [[ $tool == tsperf && $kernel == 0 ]]; then
        wait_until=$((SECONDS + server_timeout))
        until run_on "$client" "grep -q 'direct path is up' $rd_client/client.log" \
            || ! kill -0 "$client_pid" 2>/dev/null || ((SECONDS > wait_until)); do
            sleep 0.5
        done
    fi
    log "starting perf on both hosts (in ${perf_delay}s, for ${perf_secs}s)"
    start_perf "$client" "$rd_client"
    start_perf "$server" "$rd_server"
fi

wait "$client_pid" || true
log "client finished"

stop_collectors "$client" "$rd_client"
stop_collectors "$server" "$rd_server"
if [[ $perf == 1 ]]; then
    finish_perf_both
fi

# The one-off server exits after the test; don't wait forever if it doesn't.
run_on "$server" "
    for i in \$(seq 30); do kill -0 \$(cat $rd_server/server.pid) 2>/dev/null || break; sleep 1; done
    kill \$(cat $rd_server/server.pid) 2>/dev/null; rm -f $rd_server/server.pid; true"

# 5. Collect.
collected="mpstat.txt pidstat.txt udpq.txt ena-before.txt ena-after.txt snmp-before.txt snmp-after.txt perf.log perf.script.gz"
for f in client.json client.log client.rc $collected; do
    fetch "$client" "$rd_client/$f" "$out/client/$f"
done
for f in server.log $collected; do
    fetch "$server" "$rd_server/$f" "$out/server/$f"
done

# 6. Summarize.
status=0
python3 -I "$SCRIPT_DIR/summarize-run.py" "$out" \
    --results "$results" --label "$label" --sha "$sha" --tool "$tool" --mtu "${mtu:-}" || status=$?
log "done: $out (status $status)"
exit "$status"
