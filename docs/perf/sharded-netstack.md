# Sharded netstack: design

Status: draft. Last updated 2026-12-11.

This is step 3 of [the multi-core dataplane](multicore-dataplane.md): splitting the in-process
smoltcp netstack into per-core shards, and replacing the per-operation command channel between
app socket handles and the netstack with shared byte rings. It assumes the architecture and the
steps already built that are described there: crypto workers, the release ring, GSO sends from
the workers through `UnderlaySink`, and GRO receive.

This is a prototype. Nothing here is bound by API compatibility: `ts_netstack_smoltcp`,
`ts_dataplane`, `ts_runtime` and the `tailscale` crate can all change as the design needs.

## Proposal

- **All hot-path work runs on dedicated OS threads, never on tokio.** In the end state, a
  packet only touches threads we own between the NIC and the app's stream:
  - receive threads, one per socket in an `SO_REUSEPORT` group (see [Receive
    threads](#receive-threads));
  - the crypto workers, which carry the netstack shards, sealing and the release drain.

  Tokio keeps:
  - the app's futures. Only `Waker`s and byte rings cross the boundary.
  - the control plane;
  - the slow path: handshakes, disco, DERP, path discovery and session timers.

  The reason is measured. Disabling tokio's LIFO slot on tsperf's runtime gave +16% (rig runs
  `20261211T181633Z` → `181424Z`, 21.1 → 24.5 Gbit/s). With the slot on, the dataplane task was
  runnable but unpolled for 36–42% of wall time, behind the netstack's long polls. We can't
  change that setting on the caller's runtime, so the hot path mustn't depend on how the
  caller's tokio schedules work. Cache affinity and blocking syscalls point the same way.
- **The netstack becomes N shards. Each is a `netcore::Netstack` (its own smoltcp `Interface` and
  `SocketSet`), owned by one crypto worker thread.** The worker runs its shard and its crypto jobs
  in one loop. Transmit runs to completion on that thread: smoltcp builds a batch, the worker seals
  it and sends it with GSO. No packet changes cores between the TCP state machine and the socket.
  N is the number of crypto workers.
- **Workers (and so shards) default to half the available CPUs**, 8 on the rig, overridable with
  `TS_RS_BENCH_CRYPTO_WORKERS`. The current cap of 4 goes away. A proper config interface comes
  later.
- **Each TCP flow belongs to one shard**, chosen by a symmetric hash of the inner 5-tuple. The
  crypto worker that decrypts a chunk works out each packet's shard while it is filtering. The
  serial release drain then appends packets to per-shard rx queues through a new `OverlaySink`.
  UDP, ICMP, raw sockets, fragments and anything else that isn't plain TCP go to **shard 0** (the
  "home shard"). Overlay UDP throughput isn't a goal now, but nothing here rules out sharding UDP
  later (see [Keeping UDP sharding possible](#keeping-udp-sharding-possible)).
- **Outbound connects pick their shard first**, choosing the least loaded one, and then search for
  an ephemeral port whose 5-tuple hashes to it. Ports come from one table shared by all shards.
  **Listeners are replicated on every shard**, and established connections from all of them go
  into one accept queue per listener.
- **App handles stop sending commands for data.** A `TcpStream` shares an `Arc<StreamShared>`
  with its shard: an SPSC byte ring for each direction, state flags, and wakers. `send` and `recv`
  are a copy plus a few atomic operations, and they wake the shard only on the transitions that
  matter. A per-shard control queue remains for rare operations (connect, listen, bind, close,
  set IPs, dumps). As a side effect, `send` and `recv` become cancel-safe, `poll_shutdown` sends a
  FIN, and a dropped stream can no longer lose its FIN to a full command queue.
- **A hot shard pauses input for everyone**, through the shared in-flight budget, for now.
  Benchmarks use enough flows to spread well. Per-shard queue discipline (FQ-CoDel) is the
  proposed longer-term answer, as a later step (see
  [Later: per-shard queue discipline](#later-per-shard-queue-discipline)).
- **We patch the vendored smoltcp** wherever a patch gives a measurable gain for reasonable
  effort: smoltcp's buffers as the rings (Phase B), attaching listener buffers on SYN, a
  reassembly hook for fragments, and changed-socket reporting. Each patch lands only with a
  measurement that justifies it. Upstreaming is decided later.
- **Migration is in measurable steps** (see [Migration plan](#migration-plan)): the ring API on
  today's single netstack task, then 1 shard fed directly by the dataplane, then N shards, then
  shards fused into the crypto workers (the end state), then the smoltcp patches. Receive threads
  (step R) land in parallel with these. Each step has an A/B knob.
- **Expected outcome:** netstack cost at 25 Gbit/s full duplex of about **1.2–1.4 cores spread over
  8 shards**, against 1.5 cores for one core's worth of work today (which can't go above one core).
  A single TCP flow tops out at about 8–10 Gbit/s (one core of AEAD for its send side), which is
  accepted: users are used to about 5 Gbit/s per flow on AWS. The next limit is the crypto workers
  themselves (AEAD plus send at roughly 6.3 cores), followed by the single underlay flow's one NIC
  queue and the softirq behind it.

### Key decisions

| Question | Decision | Rejected, and why |
|---|---|---|
| Where hot-path work runs | Dedicated OS threads: receive threads and crypto workers. Tokio only for app futures, control and the slow path | **Tokio tasks:** their scheduling depends on the caller's runtime (the LIFO slot cost 16% on the rig), work stealing breaks cache affinity, and the hot path would share run queues with app tasks. |
| Receive | One thread per socket, each with its own socket in an `SO_REUSEPORT` group. Classify and dispatch decrypts directly | **Several threads on one socket:** they contend on the socket's queue lock, and their batches interleave out of arrival order, which inner TCP sees as reordering. **Reader tasks feeding the dataplane task (today):** a tokio hop and a lock for every batch. |
| Where shards run | On the crypto worker threads (fused) | **Tokio tasks:** work stealing breaks cache affinity, the blocking `sendmmsg`/`poll` of run-to-completion tx can't run there, and shards would share run queues with app tasks. **Dedicated shard threads as the end state:** every tx batch is handed to another core, plus a wake, and 2N busy threads don't fit 16 vCPUs. Their one advantage, a single-flow send rate above one core of AEAD, isn't needed (see [Single-flow rate](#single-flow-rate)). Dedicated threads remain only as an optional intermediate step (step 3). |
| Worker and shard count | Shards = crypto workers = half the CPUs (at least 1), overridable with `TS_RS_BENCH_CRYPTO_WORKERS` | **The old cap of 4** (`CryptoConfig::MAX_DEFAULT_WORKERS`, now removed): too few for fused shards at 25G. **More shards than workers:** a hand-off again. **Fewer shards than workers:** caps hot flows at one netstack core per shard. |
| Flow → shard | Symmetric 5-tuple hash for TCP. Everything else to shard 0 | **Per-flow steering table** (a concurrent map of 5-tuple → shard): a lookup per rx packet, and table state to keep consistent across shards for no gain over the hash. **Hash of the local port only, for TCP:** a listener's connections would all land on one shard. |
| Choosing the shard for connects | Pick the least loaded shard, then search for a port that hashes to it (about N probes) | **Pick any free port and accept the shard it hashes to:** random placement, so 32 flows over 8 shards often put 7–8 on one shard. |
| Listeners | Replicate on all shards, with one merged accept queue | **One listening shard that hands accepted sockets to others:** smoltcp sockets can't move between `Interface`s with their state intact. |
| App ↔ shard data path | SPSC byte rings in `StreamShared`. Phase A: a separate ring. Phase B: smoltcp's own socket buffers become the rings | **Batched commands:** keeps the allocation, the oneshot channel and the blocked-command sweep. **App locks the smoltcp socket directly:** `Interface::poll_*` needs `&mut SocketSet`, so every app operation would contend with the whole shard poll. **Running app code on shard threads (Seastar-style):** we're a library, and apps run on their own tokio runtime. |
| Cross-shard state | Broadcast control commands, and ack before returning (IPs, listen) | Shared `Interface` behind a lock: smoltcp owns its state, and `poll` takes `&mut`. |
| UDP and other non-TCP traffic | Shard 0 | **Shard UDP now:** overlay UDP throughput isn't a goal. The design keeps the option open. |
| Rx backpressure, hot shards | Packets waiting in shard queues count against the ring's in-flight budget, so ingress pauses for every flow | **Drop at a per-shard cap:** with few flows the imbalance is structural and the cap would fire constantly. A per-flow signal (FQ-CoDel) is the planned replacement. |
| Vendored smoltcp | Patch it when a patch is measurably worth it | **Work around smoltcp from outside:** costs copies (Phase A rings), memory (listener buffers) and O(sockets) scans. |

## Where we are

Run `20261211T151535Z-44bd7d6c12f8-ts-tcp-udp-gro-1` (44bd7d6, 32 streams bidirectional, inner MTU
8800, 1 MiB TCP buffers, 4 crypto workers): **21.8 Gbit/s total**, srtt 10 ms, about 750 fast
retransmits per direction, `ooo=0`.

- **The netstack task is the next serial stage.** It is polled 78% of wall time (mean poll about
  700 µs). In the cycle profile it is 0.67 cores: smoltcp 44%, the `ts_netstack_smoltcp` wrapper
  25%, kernel 15%. About 39% of its stacks are in `memcpy`.
- **The crypto workers** are 68% busy each (4 workers, 2.7 cores). The tx budget is full 53% of
  the time (`full tx=53%`).
- **Queues between the netstack and the dataplane:** the egress pipe peaked at 2324–2845 packets
  (`ns_tx`), about 20–25 MB at 8800 bytes, and the ingress pipe at 1200–1600 (`ns_rx`). Both
  pipes are unbounded (`piped_observed` → `WakingPipe::unbounded_observed`, `lib.rs:63-77`). This
  is where the 10 ms srtt comes from: the TCP window is queued inside our own process.

### Retransmits

A separate investigation ([smoltcp-issues.md](smoltcp-issues.md)) found three causes. Fixing them
is deferred until the netstack work here is done, but the design must not make them worse:

1. **Nearly all retransmits replace kernel UDP receive-buffer drops** (`rcvbuf` in the run
   summary). The drops come from receive-path stalls behind the busy netstack: while the rx path
   waits, the kernel socket buffer overflows, and many flows lose a burst at once.
2. **smoltcp's CUBIC under-credits stretch ACKs.** The netstack ACKs once per processed batch,
   which covers about 5–6 segments, and CUBIC credits each ACK with at most one MSS
   (`congestion/cubic.rs:89`). That caps cwnd at about 350 KB.
3. **The advertised window's right edge can retreat** with 1 MiB buffers, because of window-scale
   rounding. The sender then sees what looks like a shrunk window and fast-retransmits
   spuriously.

Where this design touches each one is in
[Effect on the retransmit findings](#effect-on-the-retransmit-findings).

### What the wrapper costs

Every data operation on a stream is a round trip through the netstack task:

| Step | Code |
|---|---|
| App copies its buffer into a new `Bytes` | `netsock/tcp/stream.rs:99-101` (`send`), `:231` (`poll_write`) |
| A new `flume::bounded(1)` oneshot for the response | `netcore/command/request.rs:108` |
| `send_async` into the command channel (capacity 32, `netcore/config.rs:36`) | `request.rs:110-117` |
| `poll_read`/`poll_write` box a new future per operation | `netsock/tcp/stream.rs:188`, `:234` |
| The netstack task wakes, and `process_one_cmd` dispatches | `netcore/mod.rs:203-245`, `run.rs:69-95` |
| `Recv` copies out of smoltcp into another new `Bytes` | `socket_impl/tcp/stream.rs:109-117` |
| The app copies again from that `Bytes` into its buffer | `netsock/tcp/stream.rs:158`, `:208` |
| An operation that would block is requeued, and **every** blocked command is run again on every pump | `netcore/mod.rs:227-233`, `pump_blocked_commands` at `:474-482`, which `pump_waiters` calls up to three times per `poll_device_io` (`:281`, `:321`, `:337`) |

With 32 streams, each with a pending `Recv` and often a pending `Send`, the blocked queue holds
about 64 commands, and each pump runs all of them through `process_tcp_stream`.

At 44bd7d6, packets took two more hops through relay tasks (`netstack_actor.rs:126-148`, `:150-173`)
and two unbounded `WakingPipe` channels, and each transmitted packet was a separately allocated
`BytesMut` (`pipe.rs:328-347`). **Since `smmckay/netstack-wins` (merged), both relays are gone:**
the netstack reads and writes the dataplane's channels directly (`OverlayDev` in
`ts_runtime::netstack_io`), flushing every 64 packets and at the end of each round of I/O, and
transmitted packets are carved from 64 KiB buffers. See "Netstack wins" in
[multicore-dataplane.md](multicore-dataplane.md).

### Cancel safety today

- `TcpStream::send` (`netsock/tcp/stream.rs:97-105`): once the command is in the channel,
  dropping the future doesn't un-send it. `process_one_cmd` only checks
  `resp.is_disconnected()` *before* running a command (`netcore/mod.rs:212`). If the netstack runs
  the command first, the bytes are queued in smoltcp and the caller sees a cancellation.
- `TcpStream::recv` is worse. If the future is dropped after the netstack ran `Recv`, the bytes
  have already been dequeued from smoltcp (`socket_impl/tcp/stream.rs:109`) and are lost. A
  `select!` around `recv` can drop stream data.
- `Drop` sends `Close` with `request_nonblocking`, which **drops the request when the channel is
  full** (`request.rs:166-174`). The stream then never sends its FIN.

## Shard model and threading

### One shard per crypto worker

```
                app tasks (tokio)                         control (tokio/kameo)
     TcpStream ── Arc<StreamShared> ──┐            NetstackHandle ── per-shard control queues
                                      ▼                                   │
  ┌─────────────────── worker i (pinned OS thread) ───────────────────────▼──────────────────┐
  │ loop:                                                                                    │
  │   1. control commands      (connect / listen / close / set_ips / dump)                   │
  │   2. shard rx queue  ──►  smoltcp ingress  ──►  publish rx rings, wake readers           │
  │   3. dirty streams   ──►  pull tx rings into smoltcp, apply closes                       │
  │   4. smoltcp egress  ──►  route → seal_chunk → UnderlaySinkWriter (GSO sendmmsg)         │
  │   5. crypto jobs     ──►  open chunks (any worker), complete ring slots, drain           │
  │   6. spin, then park_timeout(until the shard's poll_at)                                  │
  └──────────────────────────────────────────────────────────────────────────────────────────┘
        ▲ shard rx queue (bounded)
        │  OverlaySink::deliver(shard, packets), called by whoever drains the release ring
```

- **Threads.** The existing `ts-crypto-i` workers (`async_tokio/crypto.rs:601-630`) gain a shard
  step. `ts_dataplane` mustn't depend on `ts_netstack_smoltcp`, so the worker runs a
  `Box<dyn OverlayShard>` that the overlay registers:

  ```rust
  // ts_dataplane::async_tokio (#[doc(hidden)], like UnderlaySink)
  pub trait ShardedOverlay: Send + Sync + 'static {
      fn shards(&self) -> usize;
      /// Which shard owns this inner packet. Called on crypto workers, in parallel.
      fn shard_of(&self, packet: &[u8]) -> usize;
      /// Hand packets to a shard. Called by the release drain, on any worker.
      fn deliver(&self, shard: usize, packets: Vec<PacketMut>);
      /// The per-thread half. Called once per worker.
      fn take_shard(&self, index: usize) -> Box<dyn OverlayShard>;
  }

  pub trait OverlayShard: Send {
      /// Do the shard's pending work, putting outbound packets into `tx`. Returns whether it
      /// did anything, and when it next needs to run.
      fn step(&mut self, now: Instant, tx: &mut TxBatch) -> ShardStep;
  }
  ```

  `DataPlane::set_overlay(id, Arc<dyn ShardedOverlay>)` replaces `new_overlay_transport` for the
  netstack. `TxBatch` is a `Vec<PacketMut>` with a limit. The worker routes and seals it exactly
  as `Worker::seal` does today (`crypto.rs:720-777`).
- **Run-to-completion tx.** smoltcp writes each packet into a `PacketMut` with
  `TX_SPARE_CAPACITY` headroom (as `pipe.rs:328-347` does now). The worker then routes it with
  the overlay outbound router (moved into `Snapshot`, see [Shared state](#shared-state)), seals the
  batch with one nonce reservation for each peer, and sends it through its `UnderlaySinkWriter`.
  The cache lines smoltcp just wrote are the ones that get sealed and handed to the kernel.
- **Rx.** Decrypt chunks still go to the least loaded worker (`dispatch_open`, `crypto.rs:469`),
  which also calls `shard_of` for each packet as part of filtering. `RxChunk` carries the packets
  already split by shard. The drain (`Deliver::flush`, `crypto.rs:569-583`) calls `deliver(shard,
  batch)` once for each shard that has packets, then wakes that worker if it is parked. That is
  the same `parked`/`unpark` handshake as `WorkerQueue::push` (`crypto.rs:266-279`).
- **Loop budget.** Each pass processes at most 64 rx packets and emits at most 64 tx packets per
  shard, and runs at most one crypto job between shard steps. Timers and ACKs then never wait
  behind a long backlog of decrypt work. The other session's "bound work per poll" change does
  the same thing for today's task, so its constants carry over. The rx budget also sets how many
  segments one ACK covers (see [Effect on the retransmit
  findings](#effect-on-the-retransmit-findings)).
- **Waiting.** The spin-then-park stays. The park becomes `park_timeout(poll_at - now)` using
  `Netstack::poll_at` (`netcore/mod.rs:125`). The idle spin stays configurable with
  `TS_RS_BENCH_CRYPTO_SPIN_US`. Its default becomes 50 µs with 4 or more CPUs (today's
  `DEFAULT_SPIN`), and 0 below 4 CPUs, where the worker parks at once rather than burn a scarce
  core. Shards read the
  clock once per pass, through the injected `Clock` (`lib.rs:39`), so tests can supply their own.
- **Worker count.** Done: `CryptoConfig::workers_for` no longer caps the default at 4: 0 below
  4 CPUs, otherwise `cpus / 2`. In the end state the minimum is 1 (see Small machines).
  `TS_RS_BENCH_CRYPTO_WORKERS` (`ts_runtime/src/bench_settings.rs:45`) overrides it, as now. On
  large hosts this means many shards; the costs that grow with N (listener replicas, broadcast
  control, the connect port search) are covered in [Risks](#risks).
- **Small machines.** Today, with `CryptoConfig::workers == 0` (fewer than 4 CPUs), there are
  no worker threads. Crypto runs inline on the dataplane task (`CryptoConfig::inline()`), and the
  netstack runs on a tokio task. In the end state there's no separate small-machine path. The
  default is at least 1 worker, carrying shard 0 and all the crypto, with no idle spin (see
  Waiting). Keeping a tokio fallback would mean maintaining a second dataplane, in a different
  concurrency model, that the rig never exercises.

### Single-flow rate

Fused, one flow's shard core also seals that flow's tx (about 11 Gbit/s of AEAD per core), so a
single stream's send rate is capped near **8–10 Gbit/s**. Its rx decrypt still spreads across
workers. Kernel WireGuard has the same per-flow shape, and AWS limits a single flow to about
5 Gbit/s outside a placement group, so this is accepted.

Dedicated shard threads would lift that cap to the netstack limit (about 35–45 Gbit/s per shard)
at the cost of a tx hand-off per batch and N more busy threads. They are not an end state. Step 3
may still run shards on dedicated threads before fusing them, if it's easier to bring up and
measure N shards that way; its knob is removed after step 4.

### Receive threads

- **One OS thread per socket, each with its own socket.** The sockets form an `SO_REUSEPORT`
  group on the underlay port, one group per address family. They replace today's tokio reader
  tasks (`direct.rs`, `udp_rx`). Each thread loops:
  1. a blocking `recvmmsg` with GRO;
  2. reserve ring slots;
  3. classify;
  4. dispatch decrypt chunks to the workers (`dispatch_open`).

  It waits in `epoll` on its socket and an `eventfd`, so shutdown and socket rebinds (netmon
  changes) can wake it.
- **The dataplane task leaves the fast path.** Today every received batch goes through the
  dataplane task, which classifies it under `core_state`, a `tokio::sync::Mutex` (`async_tokio.rs`
  `step` → `inbound_parallel`), before dispatching. The receive thread classifies with a lock-free
  read view of peers and sessions instead, which the control path publishes. It's the same
  mechanism as the outbound routing `Snapshot` (see [Shared state](#shared-state)). Anything that
  isn't data for an established session goes to the dataplane task over a channel: handshakes,
  cookie replies, disco and unknown senders. That task stays the slow path.
- **Backpressure.** When the ring's in-flight budget is full, the thread stops reading, and the
  kernel socket buffer absorbs the burst. Today's readers do the same with ingress reservations.
- **Order.** The kernel picks a socket in the group by hashing the 4-tuple, so all of an underlay
  flow's packets arrive on one socket, in order, on one thread. The release ring keeps that order
  through decryption.
- **Sending.** The sockets in a group share the local address and port. A worker can therefore
  send to a peer from any of them, and the 4-tuple the peer sees doesn't change. Workers keep
  their own `UnderlaySinkWriter`s.
- **Count.** `TS_RS_BENCH_UDP_RX_THREADS`, 1 per address family by default for now. More threads
  only help with several underlay flows: many peers, or several underlay flows per peer (out of
  scope for now). One peer's single flow always lands on one socket, as it lands on one NIC rx
  queue.
- **Cost.** Today's reader is 0.37–0.39 cores per host at about 12.3 Gbit/s received (466d6a4,
  85% of it kernel). One thread should therefore carry about 20–25 Gbit/s before its queueing
  delay matters. That's about where the single underlay flow's softirq core and AWS's per-flow
  limit also start to bind.
- **Later:** steer each socket's thread to its NIC queue's CPU (`SO_INCOMING_CPU` or a
  reuseport BPF program).
- **Who can join the group.** Linux only lets sockets with the same effective UID join a
  reuseport group, so another user can't bind into it and take our traffic.

## Flow → shard mapping

### The hash

A new `no_std` crate (`crates/net/ts_flowhash`), shared by `ts_dataplane` and
`ts_netstack_smoltcp`, replaces `flow_worker` (`crypto.rs:836-870`):

```rust
#[non_exhaustive]
pub enum FlowKey { Tcp { a: (IpAddr, u16), b: (IpAddr, u16) }, Home }
/// Parse an inbound IP packet's flow. Walks IPv6 extension headers.
pub fn flow_key(packet: &[u8]) -> FlowKey;
/// The full 64-bit flow hash, before reduction. Symmetric.
pub fn tcp_hash(a: (IpAddr, u16), b: (IpAddr, u16)) -> u64;
/// `tcp_hash` reduced to `0..n`. Symmetric: shard(a, b) == shard(b, a).
pub fn tcp_shard(a: (IpAddr, u16), b: (IpAddr, u16), n: usize) -> usize;
```

- **Symmetric.** The two endpoints are put in canonical order (the smaller `(addr, port)` first)
  before hashing, so a packet and its reply give the same value. Received packets are hashed by
  (src, dst) and the connect path by (local, remote), and the two agree with nothing to keep in
  sync. The mixing step stays FxHash-style with a final avalanche, and the reduction to `0..n`
  stays multiply-shift, as in `FlowHasher` today. Multiply-shift uses the hash's high bits, so
  the low bits remain free for anything else that wants a per-flow value inside a shard (the FQ
  buckets of the [later queue discipline](#later-per-shard-queue-discipline)).
- **One function for everything.** Classifying received packets, classifying loopback packets,
  choosing connect ports, and dispatching tx to crypto workers in step 3 must all call
  `tcp_shard`. A mismatch doesn't just slow things down: if a segment reaches a shard that doesn't
  have its connection, smoltcp answers with a **RST** and the connection dies. Property tests
  cover this (see [Tests](#tests)).
- **What goes where:**

  | Packet | Shard |
  |---|---|
  | IPv4 TCP, not fragmented | `tcp_shard` |
  | IPv6 TCP, after any Hop-by-Hop / Routing / Destination Options headers (up to 8 headers or 256 bytes) | `tcp_shard` |
  | IPv6 with a Fragment header, or an unknown extension header | 0 |
  | IPv4 fragment (MF set or offset ≠ 0), any protocol | 0 |
  | UDP, ICMP / ICMPv6, other protocols | 0 |
  | Not IP | dropped (smoltcp would drop it anyway) |

- **Fragments of TCP.** Rare with inner MTU ≤ 8840 and an MSS derived from it, but legal. Shard 0
  reassembles them (smoltcp's `proto-ipv4-fragmentation` / `proto-ipv6-fragmentation` features
  are already enabled). If the reassembled datagram belongs to another shard, shard 0 forwards it
  to that shard's rx queue, counted as `tsrs_netstack_fragment_redirects`. The `Interface`
  doesn't expose the reassembled packet before dispatching it, so this takes a small smoltcp
  patch (see [smoltcp patches](#smoltcp-patches)). The hook hands back any reassembled datagram,
  not only TCP, so UDP can use it later. Until the patch exists, shard 0 drops TCP fragments
  addressed to another shard and counts them; it never delivers them to the wrong socket set.
- **ICMP errors** (dest unreachable, packet too big) go to shard 0. smoltcp doesn't act on them
  for TCP sockets (`third_party/smoltcp/src/iface/interface` only *generates* them), so nothing is
  lost.
- **Raw sockets** (`netsock/raw.rs`) live on shard 0. "Intercepts all matching traffic" stays true
  for every protocol except TCP, whose packets now go to other shards. Nothing outside the crate
  opens raw sockets, so `raw_open` for `IpProtocol::Tcp` returns an error when there is more than
  one shard.

### UDP on shard 0

All UDP sockets live on shard 0 and keep the command path (now shard 0's control queue), so
`UdpSocket` only changes its channel type. Overlay UDP is then limited to one netstack core,
which is fine while TCP is the throughput target. Moving UDP data to an SPSC *datagram* ring
(length-prefixed records) follows the `StreamShared` pattern and can come later, if UDP command
overhead ever shows up.

### Keeping UDP sharding possible

Hashing UDP by 5-tuple doesn't work: our UDP sockets are unconnected (`send_to`/`recv_from` only,
`netsock/udp.rs`), so one socket receives from any remote, and its datagrams would land on every
shard. The workable scheme is **one socket, one shard**, keyed by the local port. These are the
choices in this design that could block it, and what keeps them open:

| Concern | Keep it open by |
|---|---|
| **The hash.** A UDP key is the local endpoint, which is the destination on rx and the source on loopback tx: it isn't symmetric like the TCP key. | `FlowKey` is `#[non_exhaustive]` and `flow_key` is defined on packets in their inbound orientation (loopback packets are classified as received). A later `FlowKey::Udp { local_port }` and `udp_shard(port, n)` slot in without changing `shard_of`. Key by **port only**, not address, so wildcard-bound and address-bound sockets agree. |
| **Port allocation.** Choosing a shard needs the port picker. | `PortTable` is per protocol (TCP and UDP port spaces are separate), and the "choose a shard, then search for a port" logic is generic over a `fn(port) -> shard`. An explicit-port `udp_bind` takes whatever shard the port hashes to, as an explicit-port TCP connect does. |
| **A shard without the socket.** smoltcp answers a datagram for an unbound port with ICMP port unreachable, the UDP analogue of the misroute RST. | The same rule as TCP: one shared function decides placement, and the per-shard "unknown socket" counter covers UDP too. |
| **Fragments.** Every fragmented UDP datagram would need redirecting. | The reassembly hook returns any protocol, and redirect goes through the normal `deliver` path. |
| **Shard 0 being special.** | `UdpSocket` stores its shard index, as `TcpStream` does, and nothing outside placement assumes UDP means shard 0. ICMP, raw and fragments stay on shard 0 regardless. |
| **Connected UDP.** If a connected-socket API is added later, it could hash by 5-tuple. | Not needed for the local-port scheme; noted only so a connected API doesn't assume shard 0. |

### Rx path, end to end

1. A receive thread reads a GRO batch, reserves ring slots, classifies it and dispatches chunks
   itself, without going through the dataplane task (see [Receive threads](#receive-threads)).
2. A worker runs `open_chunk` and the inbound policy (unchanged). The new part: it groups the
   surviving packets by `shard_of`, and the `RxChunk` slot holds `[(shard, Vec<PacketMut>)]` for
   the netstack's transport (other overlay transports, such as `raw_overlay`, are unchanged).
3. The drain releases chunks in order and appends each shard's packets to a per-drain buffer.
   `flush` calls `ShardedOverlay::deliver` once per shard, which appends to that shard's bounded
   SPSC rx ring.
4. The shard's next pass feeds its queue to smoltcp through a `ShardDevice`. This replaces
   `WakingPipeDev` with the rx ring, which smoltcp's `RxToken` borrows from, and drops the `flume`
   channel.

Order within a flow is preserved: the release ring keeps arrival order, a flow maps to exactly
one shard queue, and each queue is FIFO.

## Connection lifecycle

### Port table

One `PortTable` per protocol and local IP, shared by all shards and the `NetstackHandle`:

```rust
struct PortTable { bits: [AtomicU64; 1024] } // 65536 bits = 8 KiB per local IP
```

- **Claiming a port** is a `fetch_or`. A claim that finds the bit already set fails. This keeps
  today's rule that a local port is in use for *any* remote while a socket holds it
  (`tcp_ports_in_use`, `socket_impl/tcp/stream.rs:167-182`). Listeners claim their port too.
  Accepted connections share their listener's port and claim nothing.
- **Releasing.** A port is freed when its socket leaves the `SocketSet`, in `drain_tcp_closes`
  (`socket_impl/tcp/stream.rs:146-163`), or after the last shard closes its replica of a listener
  (a countdown in `ListenerShared`).
- This replaces the O(sockets) scan in `tcp_ports_in_use` with an O(1) bit test, and it replaces
  `Netstack::next_ephemeral_port` with a per-shard cursor.

### Outbound connect

| Step | Who | What |
|---|---|---|
| 1 | caller (`NetstackHandle::tcp_connect`) | With `local_port: None`: choose the shard `s` with the fewest live streams (an atomic count per shard, ties broken round-robin). Starting from `s`'s cursor in `EPHEMERAL_PORTS`, find a port `p` with `tcp_shard((local, p), remote, n) == s` whose bit is clear, and claim it. That takes about n probes of a hash and a bit test, roughly 100 ns at n = 8. With `Some(p)`: `s = tcp_shard(...)`, and claim `p` or fail with `AddrInUse`. |
| 2 | caller | Build `Arc<StreamShared>` and send `Control::Connect { local, remote, shared, done }` to shard `s`, then wake it. |
| 3 | shard `s` | `tcp::Socket::connect`, add it to the `SocketSet`, and put it on the shard's `connecting` list. This replaces re-polling `check_conn` through `WouldBlock` (`socket_impl/tcp/stream.rs:202-234`). |
| 4 | shard `s` | After each ingress pass, check `connecting`. `Established` completes `done`. Reset or closed releases the port and fails. |
| 5 | caller | Return `TcpStream { shared }`. |

If the connect future is dropped, `done`'s receiver closes. The shard sees that when it would
complete, and closes the socket (today's `resp.is_disconnected()` rule, `netcore/mod.rs:212`).

If the range has no port left for shard `s`, the search falls back to any free port, accepting
whatever shard it hashes to. Exhaustion is reported only when no port is free at all.

Choosing the shard gives exact balance for outbound flows. When the remote is also tailscale-rs
with the same N, the symmetric hash puts the flow on the same shard *index* there, so the
listener side is balanced too. That is the case for tsperf on the rig. Rejected alternatives:

- *Any port; shard = hash.* Simplest, but the placement is random (balls into bins). With 32
  flows over 8 shards, the expected busiest shard has about 8 flows against a mean of 4, and the
  slowest shard sets the pace for bulk transfers.
- *Port encodes the shard* (for example `p % n == s`, as some RSS stacks do), with no hash for
  TCP. The remote's choice of port then decides inbound placement, and nothing spreads a
  listener's connections. It also ties the hash to N in a way that breaks when the two ends
  differ.

### Listeners

- **`tcp_listen`** claims the port, creates `Arc<ListenerShared>`, sends `Control::Listen` to every
  shard, and **waits for every ack** before returning. Otherwise a SYN that reaches a shard
  before its replica exists would be answered with a RST.

  ```rust
  struct ListenerShared {
      endpoint: SocketAddr,
      accept: Mutex<VecDeque<Arc<StreamShared>>>,  // MPSC from shards, popped by accept()
      waiters: WakerList,                            // accept() futures and blocking accepts
      closed: AtomicBool,
      replicas: AtomicUsize,                         // last shard to drop its replica frees the port
      backlog: usize,
  }
  ```

- **Per shard,** `TcpListenerState` (`listener.rs:34-62`) keeps its LISTEN socket and its
  half-open queue, and gains `shared: Arc<ListenerShared>`. Today a socket only moves from
  half-open to accepted when an `Accept` command runs (`listener.rs:102-210`). The shard now does
  that move in `pump_tcp_accept` (`listener.rs:244-312`) on every pass. Each newly established
  socket gets a `StreamShared` and goes into `shared.accept`, and the shard wakes one waiter.
- **SYN handling is unchanged within a shard.** The SYN reaches the shard the 5-tuple hashes to,
  and that shard's LISTEN socket takes it and goes to `SynReceived`. `pump_tcp_accept` then puts a
  fresh LISTEN socket in its place (`listener.rs:296-309`). That runs after every ingress packet
  that changed socket state (`netcore/mod.rs:301`), so two SYNs in one batch are both taken.
- **Listener buffers.** Each LISTEN socket is created with full buffers
  (`socket_impl/tcp/mod.rs:20-27`), 2 × `tcp_buffer_size`, which is 2 MiB per listener per shard
  at the rig's 1 MiB setting, or 16 MiB per listener at N = 8. A smoltcp patch attaches buffers
  when the SYN arrives, before the window scale is chosen (see [smoltcp
  patches](#smoltcp-patches)).
- **`accept`** pops from `shared.accept` or waits on `waiters`. Connections come out in the order
  they were established, whichever shard they're on.
- **Backlog.** When `shared.accept` holds `backlog` streams (default 128), shards leave further
  sockets in `SynReceived`/`Established` in their half-open queues instead of moving them. This
  matches the kernel's behaviour: the client's data waits, with the window closed by the
  buffers.
- **Close.** `TcpListener::drop` sets `closed` and sends `Control::CloseListener` to every shard
  through the control queue, which is unbounded for closes (see below). Each shard closes its
  LISTEN socket and its half-open sockets, as `listener.rs:211-238` does today. Streams already in
  `shared.accept` but never accepted are dropped with the `ListenerShared`, and their `Drop`
  closes them like any stream. The last replica to close frees the port.

### Stream close

- **`TcpStream::drop`** sets `APP_CLOSED` in `StreamShared::state` and marks the stream dirty. No
  queue capacity is needed, so the close can't be lost, unlike `request_nonblocking` today
  (`request.rs:166`).
- **The shard** first moves any bytes left in the tx ring into smoltcp (Phase A), then calls
  `close()` and adds the socket to `pending_tcp_closes`, as now (`socket_impl/tcp/stream.rs:131-140`).
  The shard drops its `Arc<StreamShared>` when `drain_tcp_closes` removes the socket.
- **`poll_shutdown` / `poll_close`** set `APP_SHUT_WR`. The shard closes the write side once the
  tx ring is empty, and the future completes when smoltcp leaves `Established`/`CloseWait`. Today
  these are no-ops (`netsock/tcp/stream.rs:332-342`), and the comment there explains why a
  command-driven stack couldn't do better.

## App-facing API

### `StreamShared`

```rust
pub(crate) struct StreamShared {
    tx: SpscBytes,           // app produces, shard consumes
    rx: SpscBytes,           // shard produces, app consumes
    state: AtomicU32,        // APP_CLOSED | APP_SHUT_WR | PEER_FIN | RESET | SHARD_GONE | ...
    error: OnceLock<netcore::Error>,
    rx_waker: WakerSlot,     // app reader waiting for data / FIN
    tx_waker: WakerSlot,     // app writer waiting for room
    dirty: AtomicBool,       // already on the shard's dirty list
    want_window_update: AtomicBool,
    shard: u16,
    handle: SocketHandle,    // only the shard dereferences it
    local: SocketAddr,
    remote: SocketAddr,
}
```

`SpscBytes` is a power-of-two byte ring with cache-line-separated `head`/`tail` atomics. It
exposes up to two contiguous readable or writable slices, so both sides copy with `memcpy`
directly and never byte by byte.

### Operations

| App call | Fast path | Wake the shard when | Blocks when |
|---|---|---|---|
| `send(&[u8])` / `poll_write` | Copy `min(len, free)` into `tx` and publish `head` | `tx` was empty before this write (the shard may have nothing to send) | `tx` full: register `tx_waker`, recheck, return `Pending` |
| `recv(&mut [u8])` / `poll_read` | Copy out of `rx` and publish `tail` | The read freed enough to reopen a window the shard had closed (`want_window_update` set and free space ≥ min(MSS × 2, ring / 4)) | `rx` empty and no `PEER_FIN`: register `rx_waker`, recheck, return `Pending` |
| `recv_bytes()` | As `recv`, into a new `Bytes` of the readable length | as above | as above |
| `drop` / `poll_shutdown` | Set the flag | always | never (drop) / until FIN state (shutdown) |

"Wake the shard" means: if `!dirty.swap(true)`, push the stream's index onto the shard's dirty
list (`Mutex<Vec<u32>>`, which is uncontended in practice because of the `dirty` dedupe), then
unpark the worker if it's parked. This is the same doorbell pattern as `PeerHot`.

### On the shard

- **Dirty streams:** for each one, clear `dirty`, then move bytes from `tx` into the socket with
  `send_slice` on up to two slices (Phase A). Apply close and shutdown flags. If the read side
  reopened the window, do nothing special: the egress pass that follows sends the window update.
- **After ingress:** smoltcp doesn't say which sockets changed, so the shard keeps a `readers`
  set: streams whose `rx_waker` is registered. For each, move bytes from the socket into `rx`
  (Phase A), set `PEER_FIN`/`RESET` as appropriate, and wake. This costs O(waiting readers), like
  today's blocked list, but there's no command object, allocation or channel per entry. The
  changed-socket patch (see [smoltcp patches](#smoltcp-patches)) makes it O(touched).
- **Wakes are coalesced:** each stream is woken at most once per pass in each direction.
- Waking an app `Waker` from a worker thread puts the task on tokio's inject queue. The same
  happens today when the netstack task answers a command, so this costs nothing new.

### Copies

| | App → wire | Wire → app |
|---|---|---|
| Today | app → `Bytes` → smoltcp tx buffer → packet | packet → smoltcp rx buffer → `Bytes` → app |
| Phase A (separate ring) | app → `tx` ring → smoltcp → packet | packet → smoltcp → `rx` ring → app |
| Phase B (smoltcp buffer *is* the ring) | app → smoltcp tx buffer → packet | packet → smoltcp rx buffer → app |

Phase A keeps the copy count but removes everything else per operation, with no smoltcp changes.
Phase B removes one copy in each direction, and the extra ring memory with it (see [smoltcp
patches](#smoltcp-patches)).

### Concurrency on one handle

`send`, `recv` and friends take `&self`, and `ts_python` shares streams across tasks
(`crates/bindings/ts_python/src/tcp.rs:62`, `:76`). Each direction therefore has a small lock: a
CAS-acquired busy flag, falling back to a `WakerList` if contended. That keeps one producer and
one consumer on each ring. Concurrent writers on one stream serialize, as they would on a kernel
socket. `poll_read`/`poll_write` take `&mut self`, so they never contend.

### Cancel safety

Each operation copies only in the poll that returns `Ready`, so:

- `send` queues bytes **if and only if** it returned `Ok(n)`. A dropped future queued nothing.
- `recv` dequeues bytes **if and only if** it returned them. A `select!` can't lose data.
- `tcp_connect` dropped before completing: the shard closes the half-open socket and releases the
  port.
- `accept` dropped: the stream stays in `shared.accept` for the next caller.

### Blocking variants

`send_blocking`, `recv_blocking`, `accept_blocking` and `std::io::{Read, Write}` (used by `ts_ffi`,
`crates/bindings/ts_ffi/src/tcp.rs:35`, `:91`, `:114`) register a waker that unparks the calling
thread, and they loop on the same fast path. There's no channel round trip.

### API changes

There are no compatibility constraints; these are the changes the design implies, not limits on
it.

| Crate | Change |
|---|---|
| `tailscale` | `Device.channel: Channel` becomes `NetstackHandle`. `bench::TcpSocketInfo` gains `shard: usize`. Behaviour: cancel-safe `send`/`recv`, `poll_shutdown` sends a FIN, and the close on drop is never lost (a CHANGELOG entry). Signatures can change wherever that's simpler. |
| `ts_netstack_smoltcp` | `HasChannel`/`CreateSocket`/`NetstackControl` over `Channel` are replaced by methods on `NetstackHandle`. `tcp::stream::Command::{Send, Recv}` go away. `TcpStream` loses its `unsafe impl Sync` (`netsock/tcp/stream.rs:58`), because it no longer holds boxed futures. `piped`/`piped_pair` take a shard count. |
| `ts_dataplane` | `ShardedOverlay`, `OverlayShard`, `DataPlane::set_overlay`. (`CryptoConfig::MAX_DEFAULT_WORKERS` is already gone.) |
| `ts_runtime` | `NetstackActor` no longer owns the netstack task or the relays (`netstack_actor.rs:111-173`). It holds the `NetstackHandle`, forwards `StateUpdate` → `set_ips`, and syncs metrics. Shards live as long as the dataplane's worker pool, not the supervised actor. |

## Shared state

| State | Today | Sharded |
|---|---|---|
| Interface IPs | `direct_set_ips` on the one `Interface` (`netcore/mod.rs:174-199`), driven by `StateUpdate` (`netstack_actor.rs:246-270`) | `NetstackHandle::set_ips` broadcasts `Control::SetIps` and waits for every ack, so a connect issued after it returns sees the new IPs. Each shard's `Interface` holds its own copy. |
| `Interface` config (MTU, loopback, `HardwareAddress::Ip`) | Built in `Netstack::new` (`netcore/mod.rs:85-122`) | Built identically per shard from the same `Config`. |
| Routes | None in smoltcp (`Medium::Ip`, everything leaves through the device). Peer routing is in the dataplane | No change in smoltcp. The fused tx path needs the overlay **outbound** router, so `or_out` joins `crypto::Snapshot` (`crypto.rs:213-220`). Peer activity (`active_peers.insert`, `ts_dataplane/src/lib.rs:580`) becomes a `last_tx` atomic in `PeerHot`, read by GC. Packets for peers with no usable `SendKey` take the existing `fallback` channel to the dataplane task (`send_fallback`). Packets that `or_out` marks as loopback are classified again and appended to the owning shard's rx queue. |
| Netmap | Not seen by the netstack | Unchanged. |
| Timers | One `poll_at` for the whole stack (`run.rs:63`) | One per shard. The worker parks until the earliest. |
| Listener IDs, ephemeral cursor | `next_tcp_listener_id`, `next_ephemeral_port` on `Netstack` | A global `AtomicUsize` for IDs, a cursor per shard, and the shared `PortTable`s. |
| TCP loss recovery counters | `closed_tcp_recovery_stats` plus a walk over open sockets (`stack_control_impl.rs:83-91`), fetched every 5 s (`netstack_actor.rs:201-228`) | Kept per shard. `tcp_recovery_stats()` broadcasts and sums. |
| Socket dumps (tsperf `tcpinfo`, `dump_tcp_sockets`) | `Command::TcpSockets` (`stack_control_impl.rs:109-134`) | Broadcast, concatenate, and tag each entry with `shard`. A dump is a per-shard snapshot, not one atomic one. That's fine for debugging. |
| Metrics | Task-level metrics for `ns`, `rdown`, `rup`; pipe depth gauges | Per shard: `busy_ns`, passes, rx/tx packets, segments per ACK, live streams, dirty/reader set sizes, rx queue depth and peak, time the shard's queue held the budget full. Fixed per-index names, like `worker{i}_busy_ns` (`crypto.rs:195-211`). Relay and pipe gauges go away. The run summary gets a `shards` section showing imbalance (max/mean of `rx_pkts`). |

### Control queue

Each shard gets a `flume::unbounded` queue of `Control` for the rare operations, which means the
existing `Request`/`Command` machinery without the stream data commands. It is unbounded because
closes must never be lost. It's still effectively bounded: an app can't create sockets faster than
the shards accept them without waiting on the `done` replies.

## Backpressure and queues

| Queue | Bound | When full |
|---|---|---|
| Shard rx queue | Packets count against the ring's in-flight budget (`ring_packets`) until the shard **takes** them, not when the drain releases them | `Shared::rooms()` (`crypto.rs:420-431`) reports no room, so the receive threads stop reading their sockets, and the kernel socket buffers absorb the burst. Lossless inside our process, but see below. |
| Stream `tx` ring | Phase A: `tcp_buffer_size / 4`. Phase B: smoltcp's tx buffer | The app's `send` returns `Pending` |
| Stream `rx` ring | Phase A: `tcp_buffer_size / 4`. Phase B: smoltcp's rx buffer | The shard leaves data in smoltcp, whose advertised window shrinks. This is TCP flow control, as now. |
| Shard tx (fused) | 64 packets per pass | The worker's `sendmmsg` blocks on `EAGAIN` (`poll` for writable, as now). That shard stops for the duration, which is correct, because the link is full. |
| Shard tx (step 3, dedicated threads, if used) | The crypto tx budget (`tx_packets`, `crypto.rs:62-65`) | `ShardDevice::transmit` returns `None`, smoltcp keeps the data in socket buffers, and the shard is woken by `Shared::released()` |

**Transmit backpressure is local.** Today the unbounded egress pipe is where TCP's window waits
whenever the dataplane task stops taking overlay batches (`ns_tx` peak 2.3–2.8K packets, about
20 MB). Sharded, smoltcp emits at most one batch per pass and stops when the socket won't take
it, so unsent data stays in smoltcp's socket buffers and the queue between the TCP sender and the
wire is one batch plus the kernel's UDP send buffer and qdisc. This is the same idea as Linux's
TCP small queues, and it is why the transmit side needs no AQM. TCP's RTT estimate then reflects
the real path, which should bring srtt down from 10 ms. If the kernel send buffer turns out to
hold a standing queue, bounding `SO_SNDBUF` is the remaining knob.

**A hot shard pauses everyone.** If one shard is CPU-bound, its rx queue grows to the shared
budget and the receive threads pause for every flow. That is head-of-line blocking across shards. It
is the policy for now: benchmarks use enough flows per shard (`-P 32` and up at N = 8) that the
imbalance is small, and the per-shard depth and budget-full metrics show how often it happens.

This needs more thought later. "Lossless" only holds inside our process: a long pause overflows
the kernel's UDP receive buffer, which is exactly the burst loss across all flows behind today's
retransmits (see [Retransmits](#retransmits)). The proposed answer is a per-flow congestion signal
at the shard's input queue ([Later: per-shard queue
discipline](#later-per-shard-queue-discipline)), with the shared budget kept only as a memory
backstop.

**The crypto budget, when fused.** A shard seals its own packets, so `tx_queued` no longer counts
them. The budget then covers only seal jobs from the dataplane task (the slow path and other
overlays). Rx decrypt jobs still use the ring budget as today.

## smoltcp patches

We patch `third_party/smoltcp` whenever a patch gives a measurable gain for reasonable effort.
Each patch below lands as its own migration step, with the measurement that has to justify it.
Whether any go upstream is decided later.

| Patch | What it changes | Justified by | Effort |
|---|---|---|---|
| **Phase B: shared socket buffers** | `tcp::Socket`'s `tx_buffer` and `rx_buffer` (`socket/tcp.rs:509-511`, `SocketBuffer = RingBuffer<u8>` at `:102`) get split storage with atomic indices, so `StreamShared` uses them directly and the Phase A rings go away | `memcpy` share of shard cycles and Gbit/s per busy vCPU, against Phase A. Memory per stream (−512 KiB at 1 MiB buffers) | Large: about 1–2 weeks, mostly in `tcp.rs` and its tests |
| **Listener buffers on SYN** | A LISTEN socket holds no buffers; buffers are attached when a SYN arrives, before the window scale is chosen | Memory per listener (−2 MiB per shard at 1 MiB buffers), and allocation per accepted connection | Small: a few days |
| **Reassembly hook** | `Interface` hands a reassembled datagram back to the caller instead of dispatching it, so shard 0 can redirect it | Correctness for fragmented TCP on other shards (not throughput); counted by `tsrs_netstack_fragment_redirects` | Small: a day or two |
| **Changed-socket reporting** | `poll_ingress` reports the handles of sockets whose state or buffers changed | Shard time in the readers scan, at `-P 128` and above | Small to medium: a few days |

Phase B's access pattern is already SPSC-shaped:

- **tx:** the app appends into the unallocated region. smoltcp reads allocated bytes at an offset
  (for sending and retransmission) and dequeues them only on ACK.
- **rx:** smoltcp writes in-order and out-of-order data into the unallocated region
  (`write_unallocated` for the assembler) and enqueues it in order. The app reads and dequeues the
  allocated region.

smoltcp would need to snapshot `len()`/`window()` once per dispatch, because the other side
changes them concurrently. That is the same code as the window right-edge bug (see [Effect on the
retransmit findings](#effect-on-the-retransmit-findings)), so the Phase B patch must keep the
advertised right edge from retreating, and its tests should cover that. Phase B also overlaps
with the other session's copy work (see [Interactions](#interactions-with-concurrent-work)).

ECN support is a candidate patch for the later queue discipline; it's covered there.

## Later: per-shard queue discipline

The shared budget makes a hot shard pause every flow. The proposed longer-term answer is a
per-shard queue discipline in the FQ-CoDel family (RFC 8290) at the shard's input queue. It is a
later step, after N shards work and their imbalance has been measured; it doesn't change the
policy above until then.

### Where it goes

The shard's input queue (decrypted packets waiting for the shard) is the natural place:

- The drain appends to the shard's small bounded SPSC rx ring, as designed. Each packet is
  stamped with its enqueue time there (one clock read per `deliver` call, not per packet).
- At the start of each pass, the shard moves everything from the ring into a **shard-local,
  single-threaded FQ structure**: flow buckets keyed by the low bits of the flow hash that
  `shard_of` already computed (carried with the packet, so it isn't recomputed), deficit round
  robin between buckets with a quantum of one MTU, and CoDel on sojourn time per bucket. Non-TCP
  packets on shard 0 get buckets the same way.
- smoltcp's `RxToken`s are then served from the FQ structure instead of the ring.
- There is no cross-thread synchronization beyond the existing ring. The FQ structure, its
  timestamps and its drop state belong to the shard thread.

Since the ring empties into the FQ structure every pass, the ring itself never holds a standing
queue. The budget accounting moves with the packets: they count against the shared budget until
smoltcp consumes them, as now, but the budget is raised so CoDel acts long before it fills. The
global pause then only fires as a memory backstop, for example when a shard stops running.

A cheaper variant is CoDel per shard without flow queueing (one bucket). That gives most of the
cross-shard benefit, but not fairness among flows on the same shard, such as a small flow's
segments and SYNs queued behind a bulk flow.

### Why the receive side

A drop (or an ECN mark) at the input queue is a congestion signal to the remote TCP sender. The
heavy flows on a hot shard back off while other shards keep running. That replaces today's
global pause, and the kernel receive-buffer overflows it causes, with a per-flow signal aimed at
the flows actually causing the backlog.

On the transmit side the shard *is* the TCP sender, so local backpressure (stop emitting, as
Linux's TSQ does) is better than AQM: it keeps data in the socket buffer instead of dropping
packets we'd then retransmit. The design already has that (see [Backpressure and
queues](#backpressure-and-queues)), so the queue discipline is rx only.

### Interactions

- **Wasted decrypt.** A dropped packet has already been decrypted, because the flow is only
  visible inside the ciphertext. CoDel drop rates are a few packets per RTT per heavy flow, so
  the waste is negligible next to a kernel buffer overflow, which also wastes the sender's
  encrypt and the wire.
- **Loss shape suits NewReno.** CoDel spaces drops (one per interval at first, then
  interval/√count), so each heavy flow usually sees single losses. With our NewReno recovery
  (and SACK) a single loss repairs in about 1 RTT. The burst losses we see today from kernel
  buffer overflows take about 5.
- **Pure ACKs and SYNs** share the queue with data. They are small and cheap to process, so the
  first version exempts them from CoDel drops.
- **ECN.** smoltcp has no ECN today: it can parse the IP ECN field and the TCP ECE/CWR flags
  (`wire/ipv4.rs:284`, `wire/tcp.rs:116-117`), but it never sets ECT, negotiates ECN or reacts to
  ECE. A patch needs: ECE/CWR negotiation on SYN/SYN-ACK; ECT(0) on outgoing data, which means
  plumbing an ECN field from the TCP socket through `IpRepr` (emit currently writes 0,
  `wire/ipv4.rs:592`, `wire/ipv6.rs:632`); passing received CE marks up to the socket and
  echoing ECE until CWR; and a cwnd reduction on ECE, once per RTT, through the congestion
  controller, without a retransmit. Marking also needs the shard to rewrite the inner IP header's ECN bits (and the
  IPv4 checksum). Estimate: 400–600 lines with tests, about a week. Drops come first: they work
  with any sender, including Linux peers that don't negotiate ECN by default. ECN is a follow-up,
  justified if the drop-based version shows measurable retransmit cost.
- **RTT.** The standing 10 ms srtt today is queueing in our own pipeline. A CoDel target of about
  1 ms (with an interval around 10 ms on the rig) bounds the rx-side queue and so the RTT as
  well. The interval should track the path RTT, so real internet paths want something closer to
  fq_codel's 100 ms default; both are tuning parameters measured on the rig.
- **Metrics.** Per shard: sojourn time (histogram, or p50/p99 per summary interval), CoDel drops
  and marks, active buckets, and how often the memory backstop fired. Sojourn time is useful
  before CoDel lands, so the timestamp and histogram can come with step 3.

### Effort and placement

- FQ structure, DRR and CoDel per RFC 8290, shard-local: about 500–800 lines, 3–5 days with tests.
  Paused-clock tests cover CoDel's state machine deterministically.
- Rig tuning (target, interval, bucket count, budget size) at `-P 4/8/32/128`: 2–3 days.
- ECN, if wanted: about a week more, above.

It fits after step 3 (N shards) once the shard metrics show how often a hot shard holds the
budget, as step 7 in the plan below. Expected impact: little change in total throughput when
flows spread well, but lower srtt (toward the CoDel target instead of 10 ms), and most of the
kernel receive-buffer drops gone when they come from a hot shard. With few flows per shard
(`-P 4` over 8 shards) the cold shards stop waiting on the hot one; how much that gains depends
on the imbalance step 3 measures.

## Effect on the retransmit findings

The fixes from [smoltcp-issues.md](smoltcp-issues.md) are deferred until this work is done. This
is where the design touches each finding:

- **Receive-path stalls.** Today the rx path waits behind one busy netstack task. Sharding
  removes that serial stage: the rx thread only waits when a shard holds the shared budget full.
  Kernel `rcvbuf` drops (already in the run summary) are a measured output of every step, and
  should fall at steps 2–4. A hot shard can still cause them, which is what the queue
  discipline addresses.
- **Stretch ACKs and CUBIC.** smoltcp ACKs once per flow per egress pass, so segments per ACK is
  the number of a flow's segments taken in one pass. The shard's rx budget (64 packets per pass,
  shared by the shard's flows) sets that: with 4 flows per shard it could be about 16, up from
  5–6 today, which would cap cwnd lower still. Each step records segments per ACK per shard. If
  it rises and cwnd falls, either the shard calls egress more often for flows with many pending
  segments, or the CUBIC fix (credit bytes ACKed, not one MSS per ACK) is pulled forward. That
  fix is small, and pulling it forward is a call to make from the numbers.
- **Window right edge.** Sharding doesn't change window computation. Phase A's rx ring sits
  outside smoltcp. Phase B rewrites how smoltcp computes `window()` from a buffer the app drains
  concurrently, so it must keep the right edge from retreating, and is the natural place to fix
  the rounding bug.
- **Ordering.** Sharding doesn't reorder packets within a flow: one flow lives in one shard, its
  batch goes out in order through one `sendmmsg`, and the release ring keeps arrival order on
  receive. The per-shard `tcp_fast_retransmits` breakdown (from the per-shard recovery stats)
  shows whether retransmits correlate with a busy shard.

## Migration plan

Each step lands behind a knob whose default is the previous behaviour, until the rig shows the
step is a win. Every step records Gbit/s, srtt, retransmits, kernel `rcvbuf` drops, and (from
step 3) per-shard imbalance and segments per ACK.

| Step | Change | Knob | Measure on the rig | Expected |
|---|---|---|---|---|
| 0 | `ts_flowhash`: symmetric hash, IPv6 extension headers. `flow_worker` uses it | none (behaviour-neutral) | Same Gbit/s. `fast tx=100%` | No change. Fixes the extension header gap. |
| 1 | **Ring API on today's single netstack task.** `StreamShared`, dirty list, readers set. Data commands removed. Control path unchanged | `TS_RS_BENCH_NETSTACK_API=cmd\|ring` | `ns` task busy % and mean poll, the wrapper's share of the profile, allocations per second | Netstack cycles −25–35%, the busy share drops from 78% |
| 2 | **One shard on its own thread.** Fed by `ShardedOverlay::deliver` from the drain, tx straight into `dispatch_seal` with a budget-aware `ShardDevice`. Both relays and both pipes deleted | `TS_RS_BENCH_NETSTACK_SHARDS=0\|1` (0 = tokio task) | `ns_tx`/`ns_rx` peaks (should be gone), srtt, `rcvbuf` drops | srtt drops sharply. Throughput is at the one-core netstack limit (about 28–35G total) |
| R | **Receive threads.** One thread per socket in an `SO_REUSEPORT` group, classification from a lock-free view, dispatch straight to the workers. The dataplane task only sees the slow path. Independent of steps 1–4, so it can land in parallel | `TS_RS_BENCH_UDP_RX_THREADS=0\|N` (0 = today's tokio reader tasks) | Dataplane task poll and wait share, receive thread busy %, srtt, `rcvbuf` drops, and a multi-peer run to check spreading | The dataplane task drops off the per-packet path. srtt and `rcvbuf` drops fall further |
| 3 | **N shards.** `PortTable`, connect shard choice, replicated listeners, broadcast control, per-shard metrics including sojourn time. May run on dedicated threads with tx to worker `shard % workers`, if that's simpler to bring up | `TS_RS_BENCH_NETSTACK_SHARDS=N` | Scaling at N = 1/2/4/8, shard imbalance, budget-full time per shard, tsperf `-P 1/8/32/128`, connection-churn rate | Netstack no longer the limit. Crypto workers become it |
| 4 | **Fuse shards into crypto workers** (the end state). Run-to-completion tx. Default worker count becomes `cpus / 2`, at least 1, and the idle spin defaults to 0 below 4 CPUs. Then remove the tokio paths: see [Removing the tokio paths](#removing-the-tokio-paths) | `TS_RS_BENCH_NETSTACK_FUSED=0\|1` (removed once fused wins), `TS_RS_BENCH_CRYPTO_WORKERS` | Gbit/s per busy vCPU, `seal_pkts/seal_chunks` (should be about 64), per-worker busy, `-P 1` rate | Fewer cores than step 3 for the same throughput. `-P 1` at 8–10 Gbit/s |
| 5 | **smoltcp patches**, each separately: Phase B, listener buffers on SYN, reassembly hook, changed-socket reporting (see [smoltcp patches](#smoltcp-patches)) | one knob each where behaviour changes, e.g. `TS_RS_BENCH_NETSTACK_SHARED_BUF=0\|1` | The measurement listed for each patch | Phase B: one copy fewer in each direction. The rest: memory, correctness, and scan time |
| 6 | **Retransmit fixes** from [smoltcp-issues.md](smoltcp-issues.md) (CUBIC stretch-ACK credit, window right edge) | per fix | Retransmits, cwnd, `rcvbuf` drops | Designed there, not here |
| 7 | **Per-shard queue discipline** (CoDel, then FQ), replacing the global pause with per-flow drops; the shared budget stays as a backstop | `TS_RS_BENCH_NETSTACK_AQM=off\|codel\|fq_codel` | Sojourn p99, srtt, retransmits and `rcvbuf` drops at `-P 4` and `-P 32`, CoDel drop rate | srtt toward the CoDel target. Hot shards no longer stall other shards |

### Removing the tokio paths

Each tokio-hosted piece stays only as the A/B baseline for its step's knob. Once the rig shows
that the step wins, the piece is deleted, not kept as a fallback:

| Removed | When | Its tests and benches move to |
|---|---|---|
| Tokio reader tasks (`direct.rs` `udp_rx`) and the ingress reservations that feed the dataplane task | After step R wins: `TS_RS_BENCH_UDP_RX_THREADS=0` goes away | Receive-thread tests on real or fake sockets |
| The tokio-task netstack: `netstack::run`, `OverlayDev`, the relay/pipe wiring (`connect_relays`) and their knobs | After step 4 | Driving `OverlayShard::step(now)` with a fake clock |
| Inline crypto (`CryptoConfig::inline()`, AEAD on the dataplane task) | After step 4, when every host has at least 1 worker | One worker, or driving the worker step directly (`parallel_tests.rs`, `benches/async_tokio.rs`) |

After that, the dataplane task only handles the slow path: handshakes, disco, DERP, timers and
configuration.

Steps 1, 2 and R are each worth having on their own, even if sharding stalled. Step 5's patches
don't depend on each other and can land in any order after step 4 (Phase B could also land after
step 1, on a single shard).

### Tests

- **Flow hash (step 0).** Property tests: `tcp_shard(a, b) == tcp_shard(b, a)`. `flow_key` on a
  built packet agrees with `tcp_shard` on its endpoints, for v4, v6, v6 with each extension header
  type, and v6 with a Fragment header (→ `Home`). Every port `PortTable` picks for shard `s`
  classifies to `s` when built into a SYN *and* into the SYN-ACK. Distribution: 10⁵ random tuples
  over n = 1..64 within ±2% of uniform.
- **Rings and wakeups (step 1).** loom tests for `SpscBytes` plus the `dirty`/`WakerSlot` protocol:
  no lost wakeup when the app registers while the shard publishes, and none when the dirty flag
  is cleared while the app pushes. These go alongside `ts_dataplane/src/ring/loom_tests.rs`.
- **Cancel safety.** For `send`, `recv` and `accept` under `select!` with a timer that fires at
  random points: the received byte stream equals the sent stream minus exactly the bytes of calls
  that returned `Pending`.
- **Netstack integration, parameterized over shards ∈ {1, 4}.** The existing
  `ts_netstack_smoltcp/tests/*.rs` (`tcp.rs`, `tcp_ports.rs`, `tcp_sockets.rs`, `tcp_loss.rs`,
  `udp.rs`) run against a `piped_pair` with N shards per side. New cases:
  - 256 concurrent connects to a listener, all accepted exactly once, with per-shard counts
    within one of each other when both sides use the same N;
  - dropping a listener with streams queued in `accept`, half-open sockets on several shards, and
    a SYN in flight (no leaked sockets, the port is freed);
  - dropping a stream with unread rx data or unsent tx data, and dropping it mid-connect;
  - `set_ips` racing connects;
  - explicit `local_port` conflicts across shards, and ephemeral exhaustion with the fallback
    to any shard;
  - loopback connections to our own address;
  - a counter for "segment for unknown connection" per shard, asserted to be zero in all of
    these. That is the RST-on-misroute canary.
- **Time.** Shards expose `step(now)`, so the timer tests (RTO, TIME-WAIT, keepalive, and later
  CoDel) drive shards directly with a fake `Clock` and need no threads. Tokio paused time covers
  the app-facing futures, as `AGENTS.md` requires.
- **Rig.** Besides `ts-tcp-P-32-bidir`: `-P 1` (the single-flow rate), `-P 4` (worst
  imbalance), `-P 128`, and a connection-churn run (connects per second through the port search
  and cross-shard control).

## Interactions with concurrent work

- **Removing the netstack → dataplane relay hop.** Done before step 2 (`OverlayDev`, merged), so
  step 2 shrinks to replacing that direct hand-off with `ShardedOverlay`. Nothing conflicts, as long as the hand-off keeps its batching at the
  dataplane's 64.
- **Bounding work per poll.** The shard's loop budget (64 rx, 64 tx, one crypto job) is the same
  idea, and its constants carry over. Their measurements of poll length against throughput tell
  us where to set ours, and of segments per ACK how the budget affects CUBIC.
- **Cutting copies between the app and the netstack.** That work is in the code that step 1
  replaces (`netsock/tcp/stream.rs`, `socket_impl/tcp/stream.rs` `Recv`). Anything that cuts a copy
  *inside* smoltcp's buffer handling carries over to Phase B. Copies cut from the `Bytes` path are
  superseded.

None of the steps here depend on that work's outcome.

## Risks

- **Imbalance with few flows.** Outbound flows are balanced exactly. Inbound flows from a remote
  that isn't tailscale-rs with the same N are randomly placed: 4 flows over 8 shards land on
  distinct shards only 41% of the time. With the shared budget, a hot shard slows every flow.
  The shard metrics make this visible, and the queue discipline is the planned fix. Flow
  migration isn't possible, because smoltcp sockets can't move between shards.
- **Misrouting kills connections.** smoltcp answers a segment for an unknown connection with a
  RST. Any disagreement between the classifier and the port picker (for example an IPv6
  extension header case) is a correctness bug, not a performance one. Mitigations: one shared
  function, property tests, and the per-shard "unknown connection" counter on in release builds.
- **Many shards on large hosts.** With no cap, a 192-vCPU host gets 96 workers and shards. Costs
  that grow with N: listener replicas (fixed by buffers on SYN), `set_ips` and `listen` broadcasts
  waiting on N acks, about N probes per connect, and N spinning workers when idle. None look
  expensive at 96, but they are untested past 16 vCPUs; `TS_RS_BENCH_CRYPTO_WORKERS` is the
  override until there's a config interface.
- **smoltcp limits.**
  - `poll_egress` is O(sockets) per call. Sharding helps by dividing the sockets.
  - There's no per-socket readiness, hence the readers set until changed-socket reporting lands.
  - There are no SYN cookies. A SYN flood allocates full sockets, as today, now in N shards.
- **A shard panic.** Today a worker panic stalls the release ring (a known gap). A shard panic in
  a fused worker would do the same, and also strand its streams. Plan: `catch_unwind` around
  `OverlayShard::step`. On a panic, mark the shard dead, set `SHARD_GONE` on its streams (the app
  sees `ConnectionReset`), route its rx traffic to a drop counter, and keep the worker's crypto
  role running.
- **Memory.**
  - Per shard: an `Interface` (small), an rx queue bounded by the shared budget, the listener
    replicas above, and references to the `PortTable`s.
  - Per stream: Phase A adds 2 × `tcp_buffer_size / 4` of rings (512 KiB at 1 MiB buffers).
    Phase B adds nothing.
- **Latency.** The rx path gains a queue push and possibly an unpark (about 5–10 µs if the worker
  was parked, nothing while it spins). The app path loses a channel round trip and a task wakeup
  on the netstack side. Net latency should drop, and removing the egress pipe dominates.
- **Memory bandwidth.** At 50 Gbit/s per host, with about three copies per byte in each direction
  (kernel → user GRO, smoltcp, app) plus in-place AEAD, that's roughly 35–40 GB/s of copy traffic.
  It's not a known limit on c8gn, but it's worth watching with `perf stat` once step 4 runs.

## Expected gains

Per host at 25 Gbit/s full duplex, which is 50 Gbit/s through each stage:

| Stage | Measured at 21.8G (44bd7d6) | Linear to 50G, today's code | Sharded, at 50G (estimate) |
|---|---|---|---|
| Crypto workers (AEAD, filter, drain, GSO send) | 2.72 (4 × 68%) | 6.3 | 6.3 (AEAD alone 4.6) |
| Netstack | 0.67, on one task polled 78% of the time | 1.54, which one task can't reach | **1.2–1.4**, over 8 shards |
| Relays and pipes | about 0.1 | about 0.2 | 0 |
| Rx thread / dataplane task | about 0.2 | about 0.45 | about 0.45 |
| App (tsperf) | (not in this profile) | 1–1.5 | 1–1.5 |
| **Total (excluding softirq)** | | **about 9.5–10, with the netstack serialized** | **about 9–10, all parallel** |

How the netstack figure is reached:

- Today's 0.67 cores at 21.8G is about 0.031 cores per Gbit/s.
- The ring API removes most of the wrapper's 25%, and the kernel share that came from waking the
  netstack task and the relays. That leaves smoltcp (44%), a small wrapper remainder, and about
  half of the kernel share. The result is about 0.021–0.023 cores per Gbit/s, or 1.05–1.15 cores
  at 50G.
- Cross-core costs (cache misses on shared ring indices, wakeups, per-shard `poll_egress`) add
  15–25%.
- Phase B then takes out part of the 39% `memcpy`, which isn't counted above. So 1.2–1.4 is the
  conservative figure.

Fused, the worker threads carry 6.3 + 1.3 ≈ 7.6 cores of work. With the default of half the
CPUs, that's 8 workers on the rig at about 95% busy, which leaves little headroom at 25G full
duplex. The other 8 vCPUs carry the app, the rx thread and the underlay softirq. If the workers
saturate first, `TS_RS_BENCH_CRYPTO_WORKERS=10` is the experiment, at the cost of those other
stages' room.

### What becomes the next limit

1. **Crypto worker CPU**, with the netstack folded into the same threads. AEAD is 4.6 cores and
   can't shrink. The send side (about 0.75 cores of the measured 2.72 today, scaling to about
   1.7) can: larger GSO runs once shards hand 64-packet batches to `seal_chunk`, instead of
   today's 27-packet chunks.
2. **The single underlay flow.** One 5-tuple means one ENA rx queue, so one CPU's softirq does
   all of the receive GRO, plus one receive thread (the 4-tuple hash sends the flow to one socket
   in the group) and the serial release drain. At 25G that's
   probably about one core in softirq on a CPU we don't control. Pinning workers away from it
   matters. Multiple underlay flows per peer remain out of scope.
3. **Single-flow rate**: about one core of AEAD for sending, and one shard for TCP. Accepted (see
   [Single-flow rate](#single-flow-rate)).
4. **Memory bandwidth**, if the copy count stays at about 3 per direction.
