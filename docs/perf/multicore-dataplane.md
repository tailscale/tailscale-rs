# Multi-core dataplane: design

Status: draft. Last updated 2026-12-11.

This doc proposes how to spread `tailscale-rs`'s dataplane across cores. It covers the overall
architecture and migration order, then goes into detail on the first step: splitting `ts_tunnel`
so that crypto can run in parallel, and the receive reorder ring.

## Goal and constraints

- **Target: 25 Gbit/s full duplex to one peer**, over one underlay UDP flow, using ENA Express
  (SRD) on the c8gn rig.
- **One underlay 5-tuple per peer.** Using several flows per peer would need changes to disco and
  peer endpoint tracking. That is a separate, large project and out of scope here. On ENA Express,
  one flow can carry about 25 Gbit/s.
- **Inner MTU ≤ 8840 (IPv4 underlay) or ≤ 8820 (IPv6).** ENA Express only carries outer IP
  packets of about 8900 bytes or less. Bigger packets fall back to normal ENA, which is capped at
  about 8 Gbit/s per flow. With `udp_io` on one flow, an 8800-byte payload reached 24.6 Gbit/s
  with no loss, and an 8900-byte payload reached about 8 Gbit/s. Every rig baseline taken at an
  inner MTU of 8900 before 2026-12-10, including kernel WireGuard's 7.9 Gbit/s per tunnel, was
  running on the slower path.

## Status and next steps (2026-12-11)

Branch `smmckay/parallel-crypto`. Rig progress on `ts-tcp-P-32-bidir` (2× c8gn.4xlarge, inner MTU
8800, perf on unless noted; results in `tools/perf/results/`):

| Run | Commit | What changed | Total Gbit/s | Limit afterwards |
|---|---|---|---|---|
| `20261210T230026Z` | f0b95d5 | baseline: one dataplane task, 256 KiB buffers | 5.85 | the dataplane task, one core of AEAD |
| `20261211T024212Z` | 12c6ca0 | 4 crypto workers, release ring | 13.5 | self-inflicted `ingress_full` drops |
| `20261211T031413Z` | 03c0375 | ingress backpressure (reserve before reading); perf off | 16.3 | direct UDP actor (rx stuck behind tx in its mailbox) |
| `20261211T040403Z` | 5c20de7 | socket readers as their own tasks; 1 MiB buffers | 15.9 | direct UDP actor's per-packet `sendto` |
| `20261211T050925Z` | 66202ca | GSO sends from the crypto workers | 18.0 | netstack relays and copies |
| `20261211T151535Z` | 44bd7d6 | zero-copy batched relays, 64-packet chunk cap, GRO receive | 21.8 | the netstack task (78% of wall time) |
| `20261211T164204Z` | dc04e7f | netstack wins: relays removed, no rx checksum, retry fix, tx slabs | 23.5 | crypto workers (queues in front of them), netstack close behind |

At dc04e7f:
- **Netstack:** polled 76% of wall time, mean poll 430 µs. Its queues average only 4–15 packets.
- **Crypto workers:** 4 of them, 68–72% busy. The standing queue sits in front of them (release
  ring ~230–290 packets, crypto tx budget full on ~60% of steps).
- **Netstack transmit slabs:** allocating them fresh cost ~25% of the netstack on the rig
  (`calloc` plus page faults).

**Committed after dc04e7f, not yet measured on the rig:**
- the default worker count is half the CPUs, uncapped (8 on the rig);
- the netstack reuses spent transmit slabs.

**Next:**
1. A rig run at the current tip with the same settings as `164204Z`. If the workers were the
   limit, throughput should rise until the netstack approaches 100% (~30 Gbit/s at its current
   cost).
2. Netstack sharding, step 0 onward: see [sharded-netstack.md](sharded-netstack.md).
3. The smoltcp fixes in [smoltcp-issues.md](smoltcp-issues.md), after the netstack work.

**Reading runs:**
- The labels in results directory names have been wrong several times; trust `params.txt`.
- Summarize with `tools/perf/summarize-run.py`, and see `tools/perf/README.md` for the fields
  (`tasks`, `sock`, `udp … gro=`, peaks).
- Profile per task with `tools/perf/profile-tasks.py`. Its default patterns match the current
  code; for an older run, check that its task patterns still match.
- Account for losses with `tools/perf/retx-accounting.py`.
- `tsrs_task_*_scheduled_ns` overlaps poll time when a task is woken during its own poll. Use
  poll and idle time, and don't add up all three.

## Where we started

Profile of `ts-tcp-P-32-bidir` at an inner MTU of 8800, 256 KiB buffers (run
`20261210T230026Z-f0b95d51f2cd`):

- **5.85 Gbit/s total**, with 0 wire and ENA loss. The only drops are the dataplane's
  `ingress_full` (about 4.5K per host).
- **Throughput is window ÷ RTT:** 32 × 256 KiB ÷ 23 ms srtt = 2.92 Gbit/s per direction, against
  2.93 measured. The base RTT is well under 1 ms. By Little's law, the whole TCP window is queued
  inside our own pipeline.
- **The dataplane task is the serialization point.** It is about 90% busy (`idle=10%`, 0.8 cores,
  1.7 packets per step). aws-lc seal and open together are 68% of it, about 10.9 Gbit/s per core.
  The ceiling is one core of AEAD, shared by both directions.

Per-host cost at 5.85 Gbit/s, about 2.8 Gbit/s per core overall:

| Task | Cores | Notes |
|---|---|---|
| dataplane | 0.80 | 68% AEAD |
| netstack | 0.45 | `ts_netstack_smoltcp` wrapper 42%, smoltcp 21%, 30% unsymbolized |
| direct-udp | 0.45 | 70% kernel: one syscall per packet |
| tsperf app | 0.17 | `bytes` and `flume` copies |

## Architecture

```
               app TcpStream handles (each bound to one shard)
                                 │
  ┌──────────────┬───────────────┼────────────────┬─────────────┐
  │ worker 0     │ worker 1      │ ...            │ worker N-1  │  pinned OS threads
  │ smoltcp shard│ smoltcp shard │                │             │
  │  tx: build → reserve nonces → encrypt in place → GSO sendmmsg│→ shared UDP socket
  │  rx: ← shard rx ring         │                │             │
  │  + decrypt chunks from the pool               │             │
  └──────▲───────┴───────▲───────┴────────────────┴─────────────┘
         │ route by inner flow hash
   release (in order) ← decrypt chunks (any worker) ← rx thread: GRO recvmsg, classify
                                                         │
                         handshake / disco / DERP ───────┴─► existing tokio actors (slow path)
```

- **Transmit runs to completion on each shard.** smoltcp produces a batch, nonces are reserved
  with one `fetch_add` per peer, packets are encrypted in place, and the batch goes out with one
  GSO `sendmsg`. Nothing is handed between cores, and an inner flow stays in order because it
  lives in one shard.
- **Receive** uses one rx thread per socket, which does GRO and classifies packets. Decrypt chunks
  go to a worker pool and are released in arrival order. Each packet is then routed to the shard
  that owns its inner flow.
- **Queues stay short, and backpressure starts at the source.** A serial stage running near
  saturation turns the TCP window into milliseconds of queueing, plus drops. Rings hold at most a
  few hundred packets. A shard stops emitting when its tx ring is full, instead of letting packets
  be dropped downstream.
- **The control plane stays on tokio and kameo.** The hot path only talks to it through doorbells
  (see below).

Estimated budget at 25G full duplex (50 Gbit/s through each stage per host): crypto about 4.6
cores, netstack 2–3 (sharded, wrapper slimmed), UDP with GSO/GRO about 0.6, app 1–1.5. That is
about 10–11 of the rig's 16 vCPUs. Since the crypto workers send what they seal, the send half of
the UDP cost now lands on the worker cores, competing with AEAD time, rather than on a separate
stage.

### Migration order

Each step can be measured on its own, and the profile above predicts what it should do.

1. **Parallel crypto inside the current dataplane** (this doc). Covers the `ts_tunnel` split,
   atomic nonces, a bigger replay window, a decrypt worker pool and the release ring. Expected:
   about 2× (roughly 12G), with RTT back under 1 ms. The next ceilings are the netstack and
   direct-udp tasks, each about 13 Gbit/s total on one core.
2. **GSO/GRO underlay.** `udp_io` showed 25G in about 0.6 cores.
   - **Done: the receive path off the actor mailbox** (5c20de7). Each socket is read on its own
     task, which reserves ingress room and hands batches straight to the dataplane.
   - **Done: GSO sends from the crypto workers** (`ts_udp`, `UnderlaySink`; see below).
   - **Done: `recvmmsg` + GRO receive** (`ts_udp::Receiver`), with soft-limit reservations; see
     "Receiving with GRO" below.
3. **Sharded smoltcp**, with app handles that share an SPSC byte ring with their shard instead of
   sending a command per operation.

## Step 1 in detail

### Today's `ts_tunnel`

- **Send:** `BidiSession::encrypt` already takes `&self`. `NonceGenerator` is a `Mutex<u64>`, and
  its `batch(n)` already reserves a range.
- **Receive:** `ReceiveSession` holds the cipher, the replay window, `expiry`, a `SessionHandle`
  (whose `Drop` frees the session ID in `IdMap`), and a scheduler `Handle` for cleanup (cancelled
  on drop). `decrypt_one(&mut self)` does check, then open, then `window.set`.
- **Side effects of receiving data** (`Peer::recv_transport_data`): `queue_to_local`,
  `schedule_keepalive`, `maybe_start_handshake`, and for an unconfirmed responder session,
  `handshake.confirm` followed by `activate`.
- **Roaming:** none. The dataplane uses the source endpoint only to label metrics as DERP or
  direct.

### The split

Prototyped on `smmckay/tunnel-split` (4 commits on `smmckay/perf`). The shapes below are the ones
that were built.

```rust
/// Published, and read-only after creation. Workers hold `Arc`s across a chunk.
pub struct RecvKey {
    id: SessionId,
    peer: PeerId,
    cipher: LessSafeKey,             // cleansed by AWS-LC when the last Arc drops
    expiry: Instant,                 // checked against a caller-supplied `now`
    window: Mutex<ReplayWindow>,     // locked once per chunk, after decrypting
    peer_hot: Arc<PeerHot>,
}

/// No back-reference to `PeerHot`: `PeerHot.send` holds this key, so a back-reference would form
/// a cycle and the key would never be cleansed.
pub struct SendKey {
    id: SessionId,
    cipher: LessSafeKey,
    nonce: AtomicU64,                // fetch_add(n), limit-checked
    expiry: Instant,
    rotation_time: Option<Instant>,  // initiator only
}

/// Per-peer state: the hot path writes it, control reads it.
pub struct PeerHot {
    peer: PeerId,
    send: ArcSwapOption<SendKey>,
    rx_doorbell: AtomicBool,
    tx_doorbell: AtomicBool,
}

/// Owned by control. Each keeps its current place in `Session` / `ActiveSession`.
pub struct ReceiveSession {
    key: Arc<RecvKey>,
    session_handle: SessionHandle,   // Drop frees the ID and unpublishes the key
    _cleanup: Handle<Event>,
}
pub struct SendSession {
    key: Arc<SendKey>,
    peer: Arc<PeerHot>,              // Drop uninstalls `key` only if it is still current
}
```

Fast-path API, all `#[doc(hidden)]` because `ts_tunnel` is a published crate:

```rust
impl Endpoint {
    pub fn hot(&self) -> HotPath;
    pub fn process_doorbells(&mut self, now: Instant) -> EventResult;
}
impl HotPath { // Clone; each clone owns a cache-line-aligned atomic stats slot
    pub fn lookup_recv(&self, id: SessionId) -> Option<Arc<RecvKey>>;
    pub fn lookup_packet(&self, packet: &[u8]) -> Option<Arc<RecvKey>>;
    pub fn peer(&self, id: PeerId) -> Option<Arc<PeerHot>>;
    pub fn open_chunk(&self, key: &RecvKey, now: Instant, packets: &mut [PacketMut]) -> Vec<OpenResult>;
    pub fn seal_chunk(&self, peer: &PeerHot, now: Instant, packets: &mut [PacketMut]) -> Result<(), SealError>;
}
pub type OpenResult = Result<u64 /* counter */, DecryptError>;
pub enum SealError { NoSession, Expired, NoncesExhausted }
```

- **Session table:** `ArcSwap<HashMap<SessionId, Arc<RecvKey>>>`, copied on write, kept in
  `IdMap`'s shared state, and serialized by `IdMap`'s existing mutex. `SessionHandle::drop`
  unpublishes the key and frees the ID under one lock, so a reused ID can never briefly map to the
  old key. A peer table (`PeerId` → `Arc<PeerHot>`) uses the same scheme, so senders can find
  `PeerHot`.
- **Rotation needs no special case.** The old current receive session moves to `prev` and stays
  published. The old `prev` is dropped, which unpublishes it. Installing the new `SendKey` happens
  first, so the old `SendSession`'s drop does nothing.
- **Keys are built with their `PeerHot`.** `Handshake::finish`/`respond` and the session
  constructors take `&Arc<PeerHot>`.
- **Tentative responder sessions** stay in `Handshake::State::Responded` and are never published.
  `confirm` → `activate` publishes them.
- **`SessionHandle` and the cleanup `Handle` stay with control.** If they lived in the shared
  `Arc`, ID release and timer cancellation would depend on whichever chunk dropped the last
  reference.
- **`Endpoint` remains a complete reference implementation.** `ReceiveSession::decrypt` calls
  `RecvKey::open_chunk`, and `BidiSession::encrypt` shares the `SendKey` nonce counter. All
  existing tests therefore exercise the shared code. Apart from the replay stats split, the
  public API is unchanged.

Single-threaded benches (median):

| Bench | Before | After, slow path | Fast path |
|---|---|---|---|
| decrypt 64×1420 B | 91.85 µs | 91.91 µs | 90.47 µs |
| decrypt 64×8900 B | 433.1 µs | 432.9 µs | 431.6 µs |
| decrypt 1×64 B | 458 ns | 487 ns | 358 ns |
| encrypt 64×1420 B | 83.29 µs | 83.24 µs | 83.26 µs |

At chunk sizes, the fast path is within about 0.3% of the raw cipher. With 1-packet batches, the
slow path costs about 30 ns more: one `Vec<OpenResult>` allocation plus the mutex. If that
matters, results can go into a buffer the caller provides.

The prototype also found an existing bug, fixed on the branch: a keepalive timer that fired on an
expired session left a spent handle behind, and that peer never sent a keepalive again.

### Replay protection doesn't depend on order

The window is behind a mutex inside `RecvKey`. Workers check and set it right after
authenticating a chunk, in whatever order chunks finish. RFC 6479 windows already tolerate
reordering within their size, and the slow path can safely touch the same window during session
confirmation. The release ring therefore only controls *delivery order*, which is about keeping
TCP happy, not security. Contention is limited to two workers finishing chunks from one session
at the same moment.

**Window size:** grow `ReplayWindow::TOTAL_BITS` from 256 to 8192, which is 1 KiB per session and
about what the kernel uses. Tx shards reserve nonce ranges independently and send them on
different NIC queues, so wire order can differ from counter order by about shards × batch size
(for example 8 × 64 = 512). The current 192-packet window would drop those packets as replays,
and TCP would see unexplained loss. Count *too old* and *already seen* separately, so this problem
can't hide.

**Cost:** packets are checked against the window *after* decrypting, so a replayed or too-old
packet costs a full AEAD operation. Kernel WireGuard does the same. The old code checked before
decrypting. If that matters for DoS resistance, a cheap pre-check against an unlocked, possibly
stale view of the window can be added.

**Expiry:** `open_chunk` and `seal_chunk` check expiry against the `now` the caller passes in, so
callers can use a coarse clock. For up to `SESSION_CLEANUP_GRACE`, an expired key is still
published, and the fast path has to reject it itself (counted as `unknown_session`). A sealer
still holding an `Arc<SendKey>` after control retires it can keep using that key until hard
expiry. Forward secrecy still holds.

### Fast path vs. slow path

| Packet | Path |
|---|---|
| Type 4 data for a published `SessionId` that hasn't expired | Fast: rx thread → worker (open + window) → release ring |
| Handshake initiation, response or cookie | Slow: `Endpoint::recv`, unchanged |
| Type 4 data for an unpublished ID (tentative responder session) | Slow: `confirm` → `activate`, which publishes the key |
| Send with no `SendKey`, or an expired one | Slow: `Peer::send` (queue + handshake), unchanged |

Packets that arrive between `activate` and the publish go down the slow path and decrypt
correctly against the same `Arc<RecvKey>`. Slow-path runs take ring slots too (see the release
ring), so this doesn't reorder packets.

### Timers become doorbells

The hot path runs `if !bell.swap(true)` and, if the bell wasn't already rung, sends the `PeerId`
to control. Control handles it in `Endpoint::process_doorbells`.

- **Receive:** the rx bell tracks today's `send_another_keepalive` flag.
  - The first ring schedules the keepalive timer and clears the bell.
  - A second ring sets "send another" and leaves the bell rung.
  - When the timer fires, it reschedules and clears the bell.

  That is at most 2 notifications per peer per keepalive period, and the outcome is exactly what
  the slow path does. The slow path updates the bell too, so the two paths can be mixed.
  Rotation triggered by received data can now lag by up to one keepalive period (10 s). That is
  harmless next to 120 s rotation and 180 s expiry.
- **Send:** `seal_chunk` rings the tx bell when `now > rotation_time`. Control starts the
  handshake and leaves the bell rung while it is in flight, so it doesn't get a notification for
  every chunk. Installing a new `SendKey`, the final handshake timeout, or `cleanup_expired` with
  no handshake active resets the bell.
- **The channel must never drop a notification.** A dropped notification would leave the bell
  rung, and that peer would go silent for good. So the channel is an unbounded
  `std::sync::mpsc`. It is effectively bounded: each bell sends again only after control resets
  it, so at most 2 notifications per peer can be outstanding. The dataplane still needs a wakeup
  (a `Notify`, or an async receiver) so it calls `process_doorbells` promptly.

### The release ring

- **One ring per host for v1.** Producers (the rx threads, plus DERP) reserve slots with a
  `fetch_add` per chunk, so slot order is arrival order. Sources (DERP vs. direct, v4 vs. v6)
  never had a defined relative order, so none is lost.
- **Order means arrival order, not nonce order.** The wire already looks ordered: the SRD run had
  `ooo=0` in both directions. Resequencing by counter would need gap timeouts.
- **Chunk unit:** packets with the same receiver ID, taken from one receive batch, and at most
  `MAX_FAST_RUN` (64) of them. A batch comes from one underlay 5-tuple, but it can straddle a key
  rotation, so it has to be split by receiver ID before `open_chunk`. Without the cap, a GRO batch
  from one peer (16 messages × 7 jumbo datagrams) would be one chunk on one worker. A packet with a mismatched ID returns
  `WrongSession`. Never wait for a chunk to fill; a lone packet goes out as a chunk of one.
- **Slow-path data takes ring slots too.** A run of packets that goes to the slow path reserves
  the next slot and fills it inline. Without that, the first packet of a new session (confirmed on
  the slow path) would overtake packets from the old session still in the ring, at every rotation.
  With slots, per-flow order is exact.
- **Filtering happens on the workers, before the ring.** Unpadding, the source-address filter,
  the packet filter and routing are all stateless. Workers run them in parallel against an
  `ArcSwap` snapshot of the dataplane config. The serial drain only appends and sends.
- **Drain hand-off uses a counter of pending completions, updated with read-modify-write
  operations, not a `try_lock`'d flag.** The kernel-style flag relies on a SeqCst store/load
  pattern that loom can't verify, and loom flagged a lost wakeup in the first version. The
  counter is checked exhaustively by loom.
- **Backpressure:** when the ring is past its soft limit, the producer stops taking underlay
  batches, so bursts are absorbed by the bounded ingress queue and the kernel receive buffer
  instead of a new drop point. The ring has 2× the slots of its packet limit, so the rest of a
  batch that has already been taken never blocks partway through.
  - On the first rig run, the ingress queue *dropped* packets when full (11–16K drops per 30 s
    run, at a 512-packet limit). That kept TCP's congestion window below its buffer.
  - Direct UDP now reserves room in the ingress queue before it reads the socket
    (`UnderlayTx::reserve`). It reads at most that many datagrams, or with GRO that many
    messages (`reserve_soft`, see "Receiving with GRO"), and otherwise leaves them in the kernel
    buffer. The time spent waiting shows up as `rxwait` in the run summary. DERP still
    drops. In theory, when a downstream
  queue is full the drain drops the packet and counts it, because stalling would block every flow
  behind it. In step 1 the overlay (netstack) queue is unbounded, so there is nothing to drop at
  yet. Bounding it is part of step 3.
- **Ring size:** the default is 256 packets, which is a guess. At 12 Gbit/s, 256 × 8800 B is about
  1.5 ms of queue when full, and that matters for the RTT goal. Size it from
  `tsrs_queue_crypto_ring_pkts_peak` and `steps_ring_full` on the rig.
- **Buffers:** `PacketMut` is backed by `BytesMut`. Splitting a GRO buffer into segments uses
  reference counts and doesn't copy. As built, see "Receiving with GRO": messages under 32 KiB
  are copied out instead, so a slab is only pinned by datagrams that filled half of it.

### Smaller items

- `EndpointStats` is `&mut` today. The fast path keeps per-worker counters, and `take_stats`
  merges them.
- Workers never read the clock. Each job carries the `now` of the dataplane step that dispatched
  it, which is also the right time to judge expiry and rotation. No coarse-clock ticker is
  needed.
- If a session ID is unpublished and immediately reused, a late chunk still holds the old `Arc`
  and decrypts correctly. The existing TODO about not reusing recently abandoned IDs still
  applies.

### As built (`smmckay/parallel-crypto`)

- **Threads:** N worker OS threads (`ts-crypto-i`). Each waits on its own queue, spins for 50 µs,
  then parks. The existing dataplane tokio task acts as the rx thread, and it is the only thing
  that touches `Endpoint`.
- **Worker count:** no workers below 4 CPUs, otherwise half the CPUs. The cap of 4 it was built
  with was removed later, so the rig now gets 8. `TS_RS_BENCH_CRYPTO_WORKERS=0` runs the old code paths unchanged, for exact A/B
  comparisons.
- **Single producer:** DERP and direct traffic arrive on one channel into one task, so the ring
  has one producer in practice.
- **Transmit:** batches are split by inner flow hash across workers. Each worker seals with
  `seal_chunk` and then sends the packets itself through the transport's `UnderlaySink`, if it
  has one, or writes them to the underlay channel as before (DERP). Since dc40e6c, direct UDP
  registers a sink. Any `SealError` sends the packets back
  to the task, which uses `Endpoint::send`. The netstack sends one packet per batch, so the task
  coalesces up to 64 overlay batches per step. Even so, tx chunk size is just whatever is waiting
  when a step runs, so watch `seal_pkts / seal_chunks`.
- **Doorbells:** `Endpoint::set_doorbell_waker` triggers a tokio `Notify`, and the step calls
  `process_doorbells`.
- **In-process bench** (8 vCPU dev box, oversubscribed, 8800 B, 32 flows, one direction):

  | Workers | Gbit/s |
  |---|---|
  | 0 | 3.9 |
  | 1 | 8.5 |
  | 2 | 13.6 |
  | 4 | 18.0 |

- **Known gaps:**
  - A worker panic leaves its slot incomplete and stalls the ring.
  - The flow hash doesn't walk IPv6 extension headers.
  - Stats from workers are merged every 100 ms, because `take_stats` locks and walks every slot.
  - `open_chunk` allocates a `Vec` per chunk.
  - A worker blocked on a full socket also stops decrypting the chunks already queued for it.
    New chunks go to less loaded workers.

### Sending from the workers (dc40e6c)

The profile at 5c20de7 put the remaining serial send stage in the direct-UDP actor: one `sendto`
per packet, 0.45 cores, 85% kernel, mailbox at its cap of 64. Growing TCP buffers from 256 KiB to
1 MiB only grew the send-side queues.

- **`UnderlaySink`** (`ts_dataplane::async_tokio`): a transport can register a thread-safe sink
  with `DataPlane::set_underlay_sink`. Each crypto worker takes its own `UnderlaySinkWriter` and
  sends the packets it sealed synchronously, so one inner flow's packets leave in order. DERP has
  no sink and keeps using the queue.
- **`ts_udp`** (new crate, `crates/net/underlay/ts_udp`) does the sending:
  - It splits a batch into runs of equal-length packets. Each run becomes a GSO super-datagram,
    with one iovec per segment and no copying.
  - A run is at most 64 segments and 65000 bytes. At an 8800-byte MTU that's only 7 segments per
    super-datagram, so GSO saves about 7× in skbs and syscalls, not 64×.
  - Up to 64 super-datagrams go in one `sendmmsg`.
  - It falls back to plain `sendmmsg` for good when the socket can't do GSO. After `EMSGSIZE`, or
    `EINVAL` once GSO has worked, it resends only the super-datagram that failed.
- **Direct UDP's sink** sends on duplicates of the actor's sockets.
- **Backpressure:** on `EAGAIN` a worker waits (`poll` for writable, in slices of at most 50 ms);
  on `ENOBUFS` it sleeps briefly. It never drops. Packets count against the crypto tx budget
  until they're sent, so a full socket backs up into the netstack.
- **Ordering caveat:** the slow path (handshakes, keepalives, disco, packets queued during a
  handshake, packets that fell back from `seal_chunk`) still goes through the actor. The two
  paths aren't ordered against each other, so at session edges a few packets can be reordered on
  transmit. The receive ring has no such gap.
- **Knobs:**
  - `TS_RS_BENCH_DIRECT_TX_WORKERS=0` turns the sink off (the 5c20de7 path).
  - `TS_RS_BENCH_UDP_GSO=0` keeps worker sending but uses plain `sendmmsg`.
- **Metrics:** `tsrs_direct_tx_*` now covers the actor and the workers together. The
  `tx_worker_*` counters are the workers' part, and `tx_gso_{msgs,pkts,fallbacks}` cover GSO.
- **Loopback bench** (8 vCPU dev box), seal + send of 8800-byte packets, 4 workers: through the
  actor 14.2 Gbit/s, from the workers with GSO 18.0. With 1 worker, GSO from the worker (8.1) is
  slower than through the actor (8.7), because there's no longer a second thread sending in
  parallel.

### Receiving with GRO

The socket readers call `recvmmsg` with `UDP_GRO` on (`ts_udp::Receiver`), 16 messages per call by
default (`TS_RS_BENCH_UDP_RX_MSGS`). `TS_RS_BENCH_UDP_GRO=0` keeps the per-datagram reader.

- **Soft-limit reservations.** One GRO message holds an unknown number of datagrams until it's
  read, so `UnderlayTx::reserve_soft` grants permission for one read of up to N *messages*.
  Whatever that read returns is admitted, even past the ingress limit, and nothing that was read
  is dropped. No reservation of either kind is granted again until the queue is back under the
  limit. A read can overshoot by `messages × (segments − 1)` datagrams, at most `messages ×
  64 KiB` (1 MiB at 16 messages), once per socket task. The overshoot shows up as the
  `dp_ul_over` peak in the run summary (`tsrs_queue_underlay_ingress_over_pkts`).
- **Buffers.** Each message lands in its own 64 KiB `BytesMut`. Messages of 32 KiB or more are
  split into datagrams with `split_to`, which doesn't copy. Shorter ones (which includes every
  datagram GRO didn't coalesce) are copied out, and their slab is reused right away. A slab is
  therefore pinned only by datagrams that filled at least half of it. That's at most 2× their
  bytes while the whole message is alive, and 64 KiB per datagram if a consumer keeps just one.
  Split slabs are kept FIFO and reclaimed oldest-first with `try_reclaim`. A receiver holds at
  most `2 × messages × 64 KiB` (2 MiB at 16). Reuse measured the same as fresh allocation.
- **Loopback bench** (8 vCPU dev box), 64 × 8832-byte datagrams:
  - GRO: 211 Gbit/s in 1 syscall;
  - GRO with the datagrams dropped on another thread: 155;
  - plain `recvmmsg`: 89;
  - `recv_from`, about the old reader: 88, in 64 syscalls.

  The copy to user space dominates, so `recvmmsg` alone barely helps. GRO wins with fewer,
  larger copies and no second copy into a `PacketMut`. Loopback doesn't include the NIC's or
  softirq's share of GRO.
- **Metrics:**
  - New counters: `tsrs_direct_rx_{msgs,gro_msgs,gro_pkts,copied_msgs,slab_allocs,dropped,fallbacks,ingress_over_pkts}`.
  - `rx_pkts` still counts datagrams.
  - `rx_syscalls` now counts `recvmmsg` calls. A short read ends a batch, so there's no final
    would-block call per batch any more.

### Netstack wins (before sharding)

Measured with `crates/ts_runtime/benches/netstack_path.rs` (two in-process nodes over loopback
UDP; see `docs/benchmarks.md`) on the 8 vCPU dev box. Cost is the netstack task's poll time per KB
of payload received.

| Change | Effect |
|---|---|
| Don't verify receive checksums in the netstack (`Config::verify_rx_checksums`, off in the runtime; WireGuard already authenticated the packet). smoltcp took its checksum capabilities from a placeholder device, so the pipe's "ignored" setting never applied. | 7–9% of netstack cycles; 251 → 241 ns/KB |
| The netstack reads and writes the dataplane's channels directly (`OverlayDev`), flushing every 64 packets and at the end of each round of I/O. Both relay tasks are gone, and so is the tokio LIFO-slot wait behind the netstack's polls. | 246 → 221 ns/KB, plus the relays' ~28 ns/KB |
| Retry only blocked commands that can now complete. There were 36 failed send retries per successful send. | 226 → 202 ns/KB; mean poll 90 → 62 µs |
| A TCP send waits for room for the whole write, or a quarter of the buffer, instead of accepting a sliver. | 203 → 193 ns/KB |
| Carve transmitted packets from 64 KiB zeroed buffers instead of one allocation each. | 199 → 190 ns/KB; at MTU 1280, 485 → 400 |

Overall:
- MTU 8800, 32 streams: 18.5 → 21.5 Gbit/s (+16%), mean poll 160–190 → 70–85 µs.
- MTU 1280: 8.4 → 12.1 Gbit/s (+44%).

Knobs for A/B on the rig: `TS_RS_BENCH_NETSTACK_RELAYS=1` and `TS_RS_BENCH_VERIFY_RX_CHECKSUMS=1`
bring back the relays and checksum verification.

What's left in the netstack, about 0.32 cores per node at 17 Gbit/s locally:
- four payload copies (~47%): into the reassembly ring, into the send ring, out to `Bytes` on
  receive, and `emit_payload`;
- the transmit checksum (8%): smoltcp's `checksum::data` adds 16-bit pairs into a 32-bit sum, and
  summing 32-bit words into 64 bits measured about 2.2× faster on Graviton4;
- zeroing transmit buffers (7.6%);
- command handling (~12%).

The SPSC byte rings in the sharding design remove two of the copies per direction.

### Testing

- Existing `ts_tunnel` and `ts_dataplane` tests cover the slow path, which shares keys with the
  fast path.
- Fast-path tests should cover:
  - chunks completing out of order;
  - duplicate and too-old counters across chunks;
  - session rotation while chunks are in flight;
  - hard expiry;
  - packets taking the slow path during confirmation.
- Use loom (or an exhaustive interleaving test) for the drain hand-off.
- Use Tokio paused time for doorbell and timer behavior, as `AGENTS.md` requires.

## Open questions

- Pinned OS threads or tokio for the worker pool, and how workers wait (spin, then park). The ring
  should not depend on the answer.
- Whether `RecvKey`/`SendKey` become public API once the design is stable.
- **Copy-on-write tables cost O(n) per change.** Upserting N peers one at a time costs O(N²):
  about 5×10⁷ entry copies at 10k peers when a netmap arrives. Options are a batched update API,
  sharding the table by ID bits, or a concurrent map.
- **Refcount traffic:** `lookup_recv` and `PeerHot::send_key` clone an `Arc` per chunk.
  `HotPath::seal_chunk` holds an arc-swap guard instead. That's fine with 64-packet chunks, but
  worth re-checking with many threads.
