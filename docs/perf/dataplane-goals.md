# Dataplane goals and approaches

Status: draft for discussion. Last updated 2026-12-11.

There are three goals we could build the multi-core dataplane for. Each leads to a different
design. This doc describes each goal, gives an overview of how we'd reach it, and estimates its
throughput on the bench rig (2× c8gn.4xlarge, 16 vCPUs, one underlay UDP flow per peer, inner MTU
8800).

| Goal | Approach | Per peer (full duplex, each direction) | Aggregate per host, many peers (each direction) | Threads on the hot path | Complexity |
|---|---|---|---|---|---|
| [A. Maximum single-peer throughput](#a-maximum-single-peer-throughput) | Netstack shards fused into crypto workers; decrypt jobs fanned out; release ring | **~23–28 Gbit/s** | ~23–28 Gbit/s (CPU-bound) | rx threads + N workers | High |
| [B. High aggregate throughput](#b-high-aggregate-throughput-limited-per-peer) | Decrypt on the rx threads; shards seal and send; no release ring | **~7 Gbit/s** | ~25 Gbit/s with evenly spread peers | M rx threads + N workers | Medium |
| [C. Simple implementation](#c-max-performance-from-a-simple-implementation) | Three threads: rx+decrypt, netstack, seal+send | **~5–6 Gbit/s** | same as per peer | 3 | Low |

For reference, the current tip at 466d6a4 does 12.3 Gbit/s each way (24.5 total) on one peer,
with 4 crypto workers and the netstack on tokio (run `20261211T181424Z`).

All three keep the hot path on dedicated OS threads, off tokio. Handshakes, disco, DERP and the
control plane stay on tokio as the slow path.

## Cost model

All estimates below come from this per-stage cost model, built from rig measurements. *R* is the
full-duplex rate per host in Gbit/s: each host seals and sends *R*, and receives and opens *R*.

| Stage | Cores per Gbit/s | Source |
|---|---|---|
| Seal (aws-lc ChaCha20-Poly1305) | 0.092 | ~10.9 Gbit/s per core in the profile of `20261210T230026Z` (f0b95d5) |
| Open | 0.092 | same |
| Send (GSO `sendmmsg`, mostly kernel) | 0.069 | ~0.75 of the workers' 2.72 cores at 10.9 Gbit/s sent (44bd7d6, `151535Z`) |
| Receive (GRO `recvmmsg`, mostly kernel) | 0.031 | rx task 0.37–0.39 cores at 12.3 Gbit/s received (466d6a4) |
| Netstack, both directions | 0.055 | 0.65 cores at 11.75 Gbit/s each way (dc04e7f, `164204Z`) |
| **Total, excluding the app** | **~0.34 per Gbit/s of *R*** | |
| App (tsperf) | ~0.05 | estimate, 1–1.5 cores at 25G full duplex |

Check against the measured tip: at *R* = 12.3, the model gives 4.2 cores, plus about 0.6 for the
app. The rig measured 5.5 busy vCPUs per host. The difference is roughly the softirq and the slow
path, which the model leaves out.

How the figures were derived:
- A single-threaded stage's **ceiling** is 1 / (its cores per Gbit/s). The **planning** figure
  assumes about 85% of a core is usable before queueing delay inflates TCP's RTT and caps the
  window.
- Not modeled:
  - **Softirq.** One underlay flow lands on one NIC rx queue, so one CPU does all of that peer's
    receive softirq. The multicore doc guesses about one core at 25G; this hasn't been measured.
  - **Memory bandwidth.**
  - **Cross-core cache misses.** Called out per design where they matter.
- TCP throughput is window ÷ RTT. A stage running near saturation adds queueing delay and costs
  more than its CPU share suggests. That's why planning uses 85%.

## A. Maximum single-peer throughput

This is the current design, described in [multicore-dataplane.md](multicore-dataplane.md) and
[sharded-netstack.md](sharded-netstack.md).

**Approach:**
- **Receive threads:** one per socket in an `SO_REUSEPORT` group. Each one does GRO receive,
  classifies packets against a lock-free session view, and dispatches decrypt chunks to the
  least-loaded worker.
- **Crypto workers** (half the CPUs) carry one netstack shard each. Each loop pass:
  1. runs control commands;
  2. feeds its rx queue to smoltcp;
  3. pulls app data into smoltcp;
  4. seals and sends smoltcp's output with GSO, run to completion;
  5. runs at most one decrypt job between shard steps.
- **Release ring:** decrypt jobs finish out of order. The ring releases them in arrival order,
  and the drain routes each packet to the shard that owns its inner flow, chosen by a symmetric
  5-tuple hash.
- **Replay window:** shared per session, behind a lock taken once per 64-packet chunk. The window
  doesn't depend on order, so workers can check it in parallel.

**What limits it:**
- **Workers.** They carry seal, open, send and the netstack: 0.31 cores per Gbit/s. With 8
  workers at 90%, *R* ≈ 23. With `TS_RS_BENCH_CRYPTO_WORKERS=10`, *R* ≈ 29, but that leaves only
  6 vCPUs for the rx thread (0.031 *R*, about 0.8 cores), the app (about 1.3 cores), softirq and
  the slow path. Estimate: **23–28 Gbit/s each way**.
- **Per peer, beyond the rig.** The single rx thread tops out near 32 Gbit/s received. The single
  NIC queue's softirq core probably binds first, at about 25 Gbit/s. More cores only raise
  aggregate throughput across peers, not one peer's.
- **Single TCP flow:** 8–10 Gbit/s, bounded by one shard's seal core. This is accepted.

**Cost:**
- the release ring, its serial drain, and the `RxChunk` slots;
- least-loaded dispatch, and a shared in-flight budget with ingress reservations for backpressure;
- worker loops that mix shard steps with decrypt jobs, with per-pass budgets so timers and ACKs
  don't wait behind decrypt backlog;
- a ciphertext hop between cores on every received packet: the rx thread receives it, and another
  core decrypts it.

Most of this is already built: the ring, workers and dispatch are in place, and the netstack
sharding isn't.

## B. High aggregate throughput, limited per peer

**Approach:**
- **Receive threads decrypt.** Each receive thread owns one socket in the `SO_REUSEPORT` group. It
  does GRO receive, classifies, opens the packets itself, and routes the plaintext straight to
  the owning netstack shard. The kernel sends all of one peer's packets to one socket, so a
  thread sees each of its peers' packets in arrival order. Decryption on one thread keeps that
  order, and the release ring goes away.
- **There's still a crossbar** between rx threads and shards, because the outer 4-tuple hash (rx
  thread) and the inner 5-tuple hash (shard) never line up. It's the same `deliver(shard, …)`
  step as in A, just called from the rx thread.
- **Workers** carry the netstack shard plus seal and send, as in A, with no decrypt jobs. Their
  loop is shorter and easier to budget.
- **Thread counts become two knobs:** rx threads (`TS_RS_BENCH_UDP_RX_THREADS`) and workers.

**What it removes compared with A:**
- the release ring, the drain, `RxChunk` slots and `dispatch_open`;
- the shared in-flight budget and ingress reservations. A receive thread whose downstream shard
  queue is full just stops reading, and the kernel socket buffer absorbs the burst.
- the ciphertext hop. Packets are decrypted while they're still in the rx thread's cache: a
  64-packet GRO batch is about 560 KB, which fits in Graviton4's 2 MB L2. This should save about
  5–15% of open cost. The figures below don't include that saving.

**What it doesn't remove:**
- **The replay window's lock.** A peer's packets normally all land on one thread, so the lock is
  uncontended, but that isn't guaranteed. The v4 and v6 sockets are in different groups, DERP
  arrives on its own path, and the mapping changes when sockets are rebound. The lock is already
  taken only once per chunk, so making it thread-local wouldn't save anything measurable.

**What limits it:**
- **Per peer: one rx thread.** Receive plus open costs 0.123 cores per Gbit/s: a ceiling of 8.1
  Gbit/s received, about **7 Gbit/s** planned. The single-peer headline benchmark would fall from
  today's 12.3 each way to about 7 (about 14 total).
- **Aggregate on the rig**, assuming peers spread evenly, e.g. 4 rx threads and 7 workers (11 of
  16 vCPUs, leaving 5 for the app, softirq and slow path):
  - rx: 4 × 0.85 / 0.123 ≈ 27.6 Gbit/s;
  - workers: 7 × 0.9 / 0.216 ≈ 29 Gbit/s.

  Estimate: **~25 Gbit/s each way**. That's about the same as A on the same cores. B's advantage
  is simplicity, not throughput. Many peers also spread softirq across NIC queues, which helps A
  and B equally.
- **Uneven load across rx threads.** The kernel hashes peers to sockets, so with few peers and
  heavy-tailed traffic it can balance badly. For example, with 4 equally loaded peers on 4
  threads, all four land on different threads only 9% of the time. Typically two share a thread,
  which halves their rate. A busy peer also slows every other peer on its thread. Two mitigations:
  - **Steering with a reuseport BPF program:** assign peers to threads explicitly, e.g. round
    robin when a peer is added, and rebalance on load. Moving a peer reorders a few packets at the
    handover, which TCP and the replay window tolerate.
  - **Spilling a hot thread's chunks to the workers:** this reintroduces out-of-order completion,
    and with it the release ring, so it is a step back toward A.

**Benchmarking:** the single-peer headline doesn't measure this goal. We'd need a many-peer rig:
several tsperf client nodes, each its own process and peer, on one host, talking to one server
node on the other. Only the server behaves like a real many-peer node.

## C. Max performance from a simple implementation

**Approach:** one thread per stage, no worker pool, no sharding, no release ring.

```
 rx thread                 netstack thread                    tx thread
 GRO recvmmsg              one smoltcp Interface              seal (nonces owned by this thread)
 classify                  app byte rings                     GSO sendmmsg
 open, replay check   ──►  ingress / egress / timers   ──►
       (in order)          SPSC ring                SPSC ring
```

- **Rx thread:** receives, classifies, opens and checks replay, then hands packets to the
  netstack in order. Everything else goes to the tokio slow path.
- **Netstack thread:** one smoltcp `Interface` and `SocketSet`, with the app-facing byte rings
  from sharded-netstack.md's ring API. It emits batches to the tx thread.
- **Tx thread:** seals and sends with GSO. It owns every peer's nonce counter, so nonces need no
  atomics.
- **Ordering is natural everywhere,** and every queue is single-producer, single-consumer. The
  replay window and nonce counters each have one hot-path owner. The slow path still touches the
  replay window during session confirmation, so it keeps a lock, but the lock is never contended.

**Why three threads, not two (netstack + tx on one, rx on the other):**

| Layout | Thread costs (cores per Gbit/s) | Bottleneck | Ceiling | Planning |
|---|---|---|---|---|
| Two threads: rx \| netstack + tx | 0.123 \| 0.216 | netstack + tx | 4.6 | ~3.9 |
| **Three threads: rx \| netstack \| tx** | 0.123 \| 0.055 \| 0.161 | tx | 6.2 | **~5.3** |

- **Throughput:** three threads give about 35% more. Sealing and sending is the biggest stage.
  Putting it on its own core leaves rx and tx roughly balanced (0.123 vs 0.161), so neither
  direction's core idles while the other saturates.
- **Latency:** in the two-thread layout, sealing a 64-packet batch takes about 0.4 ms, and the
  netstack can't process ACKs or timers during that time. TCP sees that directly as RTT. With
  three threads, the netstack stays responsive.
- **What three threads cost:** a handoff between the netstack and tx (an SPSC ring plus a wake).
  Packets that smoltcp just wrote are then sealed on another core, which might add 5–10% to
  seal cost. Even at +10%, the tx thread's ceiling is about 5.9 Gbit/s (5.0 planned), still well ahead of two
  threads. This hop is what A and B avoid by fusing tx into the shards.
- **The other two-thread split** (rx + netstack | tx) balances better on paper (0.178 vs
  0.161). But it keeps the netstack → tx handoff and puts the netstack behind decrypt work, so it
  saves a thread without keeping two-thread's one advantage.

**What limits it:** the tx thread, at about **5–6 Gbit/s each way** (10–12 total). That's the same
for one peer or many. It's roughly half of today's tip, and about twice the old single-task
dataplane (`20261210T230026Z`, 2.9 each way), thanks to GSO/GRO and running off tokio. About 2.5
busy cores per host.

**Why choose it:**
- it suits small machines;
- it serves as a correctness baseline for A and B;
- it would make a good first step if mainline needs something reviewable soon.

Most of it can reuse code that already exists: `ts_udp` batching, the lock-free session view and
the ring API.

## How they relate

- **C → B:** turn the tx thread into N sharded workers that also run the netstack, and run M rx
  threads instead of one. Each rx thread keeps its in-order decrypt.
- **B → A:** add decrypt fan-out and the release ring back, so one peer can use more than one
  core for receive. The ring already exists on `smmckay/parallel-crypto`, so going to B means
  deleting working code, not avoiding writing it.
- **Shared by A and B:** the sharded netstack, the crossbar (`deliver(shard, …)`), run-to-
  completion tx in shards, receive threads off tokio, and the lock-free session view. Netstack
  sharding is the next step either way. The decision between A and B can wait until the receive
  threads land.

## Open questions

- **Which deployment matters most?** One heavy peer (point-to-point bulk transfer) needs A.
  Many moderate peers (exit nodes, subnet routers) are served by B. The recorded target today is
  25 Gbit/s full duplex per peer, which only A reaches.
- **Softirq per NIC queue at 25G** is unmeasured. If it binds well below 25G, A's single-peer
  advantage over B shrinks.
- **The cold-cache penalty on open** (B's saving) can be measured with the crypto worker bench,
  using buffers last written on another core versus the same core.
