# Perf progress on `smmckay/parallel-crypto` (2026-12-09 to 2026-12-11)

The headline benchmark is `ts-tcp-P-32-bidir`: tsperf with 32 TCP streams in both directions, on
2× c8gn.4xlarge. Throughput went from about **1.9 Gbit/s on Dec 9 to 24.5 Gbit/s on Dec 11**
(`20261211T181424Z`). The changes that produced a noticeable gain are below, oldest first. Results
are in `tools/perf/results/`. Before/after settings were checked against each run's `params.txt`
rather than the directory labels, because several labels are wrong.

Each figure is one 30 s run unless noted. Run-to-run noise is about ±1 Gbit/s at the top end, and
up to ±2 Gbit/s in the Dec 9–10 runs. Changes 1–4 ran at inner MTU 8900, whose outer datagrams
exceed ENA Express's 8900-byte SRD limit, so compare those numbers only with each other.

## 1. Larger kernel socket buffers on the direct UDP sockets (`2917fff`)

The direct UDP sockets were using the default 212 KB receive buffer. Every bit of the "wire" loss in
the first clean raw flood turned out to be `RcvbufErrors`: 763K packets dropped on the receiver, 72%
loss. Asking for multi-MiB socket buffers roughly halved the loss and lifted delivered throughput.
This was measured on the raw-mode flood; the TCP benchmark wasn't run yet.

**Raw flood, one direction, MTU 8900: 0.90 → 1.53 Gbit/s** (`182159Z` → `191332Z`)

## 2. Switch WireGuard AEAD to aws-lc-rs (`fe1b218`)

perf showed the single dataplane task pinned at exactly 1.00 core, and the RustCrypto
ChaCha20-Poly1305 code took about 92% of that core. aws-lc-rs runs about 3× faster per core on
Graviton4, which raised the ceiling of that one core. TCP with one stream gained only 9% because
it's limited by per-packet cost, not crypto.

**tcp32-bidir-8900: 1.86 → 3.02 Gbit/s** (both runs only partial). Raw bidir at 8900: 0.21 → 1.66.

## 3. Cap UDP receive batches and yield between them (`3b701e0`)

The big socket buffers exposed a bug: `udp_rx` read until `WouldBlock` with no cap and never
yielded. With a fast sender, one batch could hold millions of packets. Raw-1280 collapsed to 0.012
Gbit/s, with 14.6 GB RSS and 11M `ingress_full` drops. Capping each batch and yielding between full
ones fixed it.

**tcp32-bidir-8900: 3.02 → 4.36 Gbit/s** (partial). tcp32-bidir-1280: 1.00 → 1.40. Raw-1280 bidir:
0.012 → 2.55.

## 4. Prefer RFC 1918 paths in path discovery (`f0b95d5`, a hack)

Every run had synchronized 5–18 s RTO stalls on all 32 streams. The cause was the kernel fragmenting
jumbo datagrams: path discovery re-picked the "best" path every 5 s with no hysteresis and sometimes
flipped to the 1500-MTU public endpoint. About ⅔ of the fragments were lost. Preferring private
paths, with some stickiness, removed the stalls and the fragmentation entirely. Path-MTU discovery
is the real fix.

**tcp32-bidir-8900, ingress 512, 256 KiB buffers: 4.89 / 4.96 → 6.16 / 5.85 / 5.85 Gbit/s**

Caveat: the min RTO also changed between these runs, 50 ms → 200 ms.

## 5. Move crypto onto a worker pool (`12c6ca0` and the series ending there)

After the stall fix, the single dataplane task was about 90% busy, and two-thirds of that was AEAD.
This series moved encryption and decryption onto 4 crypto worker threads. It added an ordered
release ring for decryption, a key fast path the workers can use from any thread, and a replay
window grown to 8192 bits. The before/after is a clean A/B on the same build at inner MTU 8800, the
first SRD-eligible setting.

**5.63 → 13.51 Gbit/s** (`023735Z` → `024212Z`; the after run is labeled "0-workers" but really
used 4)

## 6. Ingress backpressure instead of drops (`03c0375`, `2aff4fd`)

When the ring was over its soft limit, the dataplane stopped pulling from ingress, and the ingress
budget then dropped packets instead of pushing back on the socket. That produced 11–16K
self-inflicted drops per run and kept TCP cwnd-limited. Underlays now reserve room before they
read. The result had zero drops, retransmits or RTOs, and matched what an 8192-packet ingress queue
achieved without the fix.

**13.51 → 16.31 Gbit/s** (`024212Z` → `031413Z`). Caveat: the after run had perf off; the same build
with perf on did 14.6.

## 7. A receive task per socket, outside the actor mailbox (`5c20de7`)

Receive batches shared the direct UDP actor's 64-entry mailbox with transmit batches. Those spent
about half their wall time in per-packet `sendto`, so receives waited behind sends and the kernel
dropped datagrams. Each socket now gets its own reader task. `RcvbufErrors` fell from about 4.5K to
2.8K, and 1 MiB TCP buffers now beat 256 KiB.

**14.6 → 15.94 Gbit/s** (perf on both; `032438Z` → `040403Z`, the after run with 1 MiB buffers).
With 256 KiB buffers: 14.6 → 15.44.

## 8. GSO batched sends from the crypto workers (`66202ca` series: `5a5df64`, `2fa7cd1`, `a922cf3`)

The actor's per-packet `sendto` was the last serial stage on the send side. The crypto workers now
send their own encrypted packets through an underlay sink, using `sendmmsg` with UDP GSO (about 5.7
segments per message). The mailbox peak dropped from 64 to 0. With GSO off, worker-side sends alone
reached 16.8.

**15.07 → 18.03 Gbit/s** (same build A/B: `050655Z` with worker sends off → `050925Z`)

## 9. Zero-copy batched relays, 64-packet chunk cap, GRO receive (`44bd7d6` series)

The relay tasks between the netstack and the dataplane sent one packet per batch, with a copy each
way. Together they cost 0.27 cores, 56% of it `memcpy`. Batching them without copies cut that to
0.06. Capping decrypt chunks at 64 packets also split up oversized reads. GRO receive (`recvmmsg`)
contributed only a little: 21.55 with it off vs 21.77 on.

**18.03 → 21.77 Gbit/s** (`050925Z` → `151535Z`)

## 10. Netstack wins (`dc04e7f` series: `0079705`, `0ab1dcd`, `6483e1c`, `eec86a2`, …)

The netstack task was busy 78% of the wall time. The relays were removed entirely, so the netstack
reads and writes the dataplane's channels directly. Receive checksum verification became optional,
the retry of blocked commands was fixed, and transmitted packets are now carved from 64 KiB slabs.
Mean netstack poll time fell from 700 to 430 µs, and the standing queue moved to the crypto workers.

**21.77 → 23.52 Gbit/s** (`151535Z` → `164204Z`)

## 11. Disable tokio's LIFO slot (`b0eba92`; a tsperf knob, not a library change)

The dataplane and crypto tasks sat in tokio's LIFO slot behind the netstack's long polls, waiting
11–13 s of each 30 s run. With `TS_RS_BENCH_TOKIO_LIFO_SLOT=0`, that wait fell to 3.5 s, srtt fell
from 11 to 8–9 ms, and RTOs fell from 10 to 1. The library runs on the caller's runtime, so the real
fix has to be something else: a dedicated netstack thread, or yielding after a flush.

**21.09 → 24.54 Gbit/s** (same build A/B: `181633Z` → `181424Z`; +4% over the best earlier run)

## Not on the list (no clear throughput gain)

- **smoltcp correctness work:** the FIN/EOF stall fixes, CUBIC, NewReno/SACK, and the 32-hole
  reassembly limit made runs finish cleanly, but the totals stayed within noise.
- **Tracing/kameo log reduction:** saved CPU, but the runs weren't CPU-bound at that point.
- **Going from 4 to 8 crypto workers** (`24cf78e`'s new default) was slightly worse: 22.3 vs 23.5
  Gbit/s.
- **Not yet measured on the rig:** transmit-slab reuse (`f3f1b36`).
