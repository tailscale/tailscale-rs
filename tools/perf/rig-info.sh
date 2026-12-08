#!/usr/bin/env bash
# rig-info.sh: print a snapshot of this host's benchmark-relevant configuration.
#
# Phase 0 task A4 (docs/perf/100g-phase-0.md). run-matrix.sh runs it on both hosts and stores the
# output as rig.txt next to every run's results. It can also be run by hand:
#
#   tools/perf/rig-info.sh [--repo DIR] [--profile PROFILE] [--features FEATURES]
#
# Every command is best effort: anything unavailable is reported as such rather than failing.

set -u

repo=.
profile=${TSPERF_PROFILE:-faststrip}
features=${TSPERF_FEATURES:-default}

while [[ $# -gt 0 ]]; do
    case $1 in
        --repo) repo=$2; shift 2 ;;
        --profile) profile=$2; shift 2 ;;
        --features) features=$2; shift 2 ;;
        *) echo "rig-info.sh: unknown argument $1" >&2; exit 2 ;;
    esac
done

section() { printf '\n## %s\n' "$*"; }

# Run a command, or say why it couldn't run.
try() { "$@" 2>&1 || echo "(failed: $*)"; }

imds() {
    local token
    token=$(curl -sf -m 2 -X PUT http://169.254.169.254/latest/api/token \
        -H 'X-aws-ec2-metadata-token-ttl-seconds: 60') || return 1
    curl -sf -m 2 -H "X-aws-ec2-metadata-token: $token" \
        "http://169.254.169.254/latest/meta-data/$1"
}

nic=$(ip route show default 2>/dev/null | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')

echo "date: $(date -u +%FT%TZ)"
echo "hostname: $(hostname)"
echo "instance_type: $(imds instance-type || echo unknown)"
echo "instance_id: $(imds instance-id || echo unknown)"
echo "availability_zone: $(imds placement/availability-zone || echo unknown)"
echo "placement_group: $(imds placement/group-name || echo none)"
echo "kernel: $(uname -r)"
echo "vcpus: $(nproc)"
echo "nic: ${nic:-unknown}"
echo "mtu: $(cat "/sys/class/net/$nic/mtu" 2>/dev/null || echo unknown)"
echo "irqbalance: $(systemctl is-active irqbalance 2>/dev/null || echo unknown)"

section "ethtool -i $nic"
try ethtool -i "$nic"

section "ethtool -l $nic"
try ethtool -l "$nic"

section "ethtool -n $nic rx-flow-hash udp4"
try ethtool -n "$nic" rx-flow-hash udp4

section "sysctl net.core"
try sysctl net.core

section "sysctl net.ipv4.udp*"
try sysctl -a -r '^net\.ipv4\.udp'

section "build"
cd "$repo" 2>/dev/null || echo "(repo $repo not found)"
export PATH="$HOME/.cargo/bin:$PATH"
echo "repo: $(pwd)"
echo "git_sha: $(git rev-parse HEAD 2>/dev/null || echo unknown)"
if git diff --quiet HEAD 2>/dev/null; then echo "git_dirty: no"; else echo "git_dirty: yes"; fi
echo "cargo_profile: $profile"
echo "cargo_features: $features"
echo "RUSTFLAGS: ${RUSTFLAGS:-}"

section "rustc -vV"
try rustc -vV
