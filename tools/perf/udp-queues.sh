#!/usr/bin/env bash
# udp-queues.sh: sample the kernel UDP socket queues of one program, once a second.
#
# Usage: udp-queues.sh COMM [INTERVAL]
#
# Our pipeline gauges stop at the socket. This covers the queues behind it: datagrams waiting in
# a socket's receive buffer for the program to read them, and sent datagrams the kernel hasn't
# finished transmitting. Each sample finds the sockets of every process named COMM (through
# /proc/PID/fd) and prints one line per socket from /proc/net/udp and /proc/net/udp6:
#
#   <unix time> <udp|udp6> <local addr:port> <tx_queue>:<rx_queue> <drops>
#
# Addresses and queues are in /proc's hex (mawk, Ubuntu's default awk, can't convert them).
# tx_queue and rx_queue are the bytes charged to the socket's send and receive buffers (skb
# truesize, so somewhat more than the payload). drops counts datagrams the kernel dropped for the
# socket, mostly because its receive buffer was full. run-matrix.sh runs this on both hosts and
# summarize-run.py reports the queues as `sock rxq=... txq=...`.

set -u

comm=${1:?usage: udp-queues.sh COMM [INTERVAL]}
interval=${2:-1}

while :; do
    t=$(date +%s.%N)
    inodes="|"
    for pid in $(pgrep -x "$comm"); do
        for fd in /proc/"$pid"/fd/*; do
            link=$(readlink "$fd" 2>/dev/null) || continue
            case $link in
                socket:\[*\]) inode=${link#socket:[}; inodes+="${inode%]}|" ;;
            esac
        done
    done
    if [[ $inodes != "|" ]]; then
        for f in udp udp6; do
            # Fields: sl local rem st tx_queue:rx_queue tr:tm retrnsmt uid timeout inode ref
            # pointer drops.
            awk -v t="$t" -v f="$f" -v inodes="$inodes" '
                FNR > 1 && index(inodes, "|" $10 "|") {
                    print t, f, $2, $5, $NF
                }' /proc/net/"$f" 2>/dev/null
        done
    fi
    sleep "$interval"
done
