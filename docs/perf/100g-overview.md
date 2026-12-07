# 100 Gbps dataplane: project overview

Status: draft. Last updated 2026-12-07.

Detailed phase plans:

- [Phase 0: measurement and baselines](100g-phase-0.md)

## Goal

Get `tailscale-rs` to **100 Gbps full duplex between two nodes**: 100 Gbit/s in each direction at
the same time, over a direct UDP path.

On the current test rig (2× c8gn.4xlarge, which are capped at 50 Gbps by the instance network
allowance), the intermediate targets are:

1. Match kernel WireGuard on the same hardware: about 64 Gbit/s total (tx + rx).
2. Stretch: 50 Gbps full duplex, which is the rig's line rate.

### What we count

- **Total across many inner flows** (for example 32 TCP streams), not one stream. If work is
  spread by inner flow, packets stay in order, but any single inner flow is limited to roughly one
  core and one outer UDP flow.
- **Direct UDP path only.**
- **Throughput together with CPU.** Every result reports CPU use, and the main efficiency number
  is *Gbit/s per busy vCPU* (total throughput ÷ (average CPU × vCPU count)).
- **Two measurement points:**
  1. **Raw dataplane throughput** comes first. Synthetic packets are injected straight into the
     dataplane, skipping the netstack.
  2. **End to end through the in-process netstack sockets** (`Device::tcp_connect` and friends),
     which is how applications use `tailscale-rs`.

## Scope

Out of scope for this project:

| Item | Why |
|---|---|
| A TUN device | It limits where `tailscale-rs` can be deployed. End-to-end speed has to come from the in-process netstack (Phase 6). |
| Path-MTU discovery | Not needed for a prototype in a high-skill environment. The MTU is set by hand (Phase 5). |
| Interop with Go `tailscaled` | Only rs↔rs is in scope. No WireGuard or disco wire-format changes are planned, but Go peers aren't tested. |
| Crypto beyond aws-lc-rs | aws-lc-rs's ChaCha20-Poly1305 is the cipher for this project. |
| DERP performance | Direct UDP only. |

## Where we are today

### Data path

```text
app ⇄ netstack (smoltcp) ⇄ NetstackActor ⇄ async_tokio::DataPlane ⇄ DirectActor ⇄ UDP sockets
                                             (route, filter,          (kameo actor)
                                              encrypt/decrypt)
```

### Structural limits

| Limit | Where | Effect |
|---|---|---|
| A single dataplane task handles one batch at a time, under one `Mutex<CoreState>`. Routing, filtering, encryption and decryption for every peer and both directions all run there. | `crates/net/ts_dataplane/src/async_tokio.rs` (`step`) | Each node is limited to about one core of crypto for tx and rx combined. |
| `ts_tunnel::Endpoint::send/recv` take `&mut self`. | `crates/net/protocol/ts_tunnel/src/endpoint.rs` | The WireGuard state can't be shared across cores. |
| RustCrypto ChaCha20-Poly1305 runs at about 3.4 Gbit/s per core on Graviton4. | `crates/net/protocol/ts_tunnel/src/session.rs` | 2.5–3× slower than aws-lc-rs. |
| One syscall per packet in both directions, with tx going through an actor mailbox. | `crates/ts_runtime/src/direct.rs` | Syscall cost dominates at Mpps rates. |
| Copies and allocations on every packet. Each received datagram is copied into a new buffer (`PacketMut::from(&buf[..n])`). Prepending the header shifts the whole packet in memory (`PacketMut::grow_front`). The netstack actor copies in both directions. Each batch allocates new `Vec`s and `HashMap`s. | `direct.rs`, `ts_packet`, `netstack_actor.rs`, `ts_dataplane` | Memory bandwidth and allocator time spent on every packet. |
| One outer UDP flow per peer. | underlay router, `direct.rs` | Hits AWS's per-flow cap, and all of a peer's traffic lands on one network-card receive queue. |
| The replay window is only 192 packets wide (`TOTAL_BITS = 256`, minus one block). | `crates/net/protocol/ts_tunnel/src/replay.rs` | Rules out parallel or multi-flow receive; reordering would cause false drops. |
| A single smoltcp instance, driven by one task. Each socket read or write is a command round trip over a flume channel. The runtime hard-codes MTU 1280 and 64 KiB TCP buffers. | `ts_netstack_smoltcp`, `crates/ts_runtime/src/lib.rs` | About 6.5 Gbit/s at 1280 MTU even with no crypto. |
| Unbounded channels between all stages. | `async_tokio.rs` and actors | No backpressure: queues grow without bound under overload. |

### Measurements so far

**Component microbenchmarks**, one core, m8g.2xlarge (Graviton4 / Neoverse-V2):

| Component | 1280 B | 8900 B |
|---|---|---|
| ChaCha20-Poly1305, RustCrypto 0.10 (current) | 3.4 Gbit/s | 3.5 Gbit/s |
| ChaCha20-Poly1305, aws-lc-rs 1.19 | 8.5 Gbit/s | 10.5 Gbit/s |
| smoltcp TCP between two stacks, in-memory pipe, no crypto (4 tokio workers) | 6.5 Gbit/s | 16.5 Gbit/s |

**Rig baselines**, 2× c8gn.4xlarge, 32 streams, `iperf3 --bidir`:

| Run | Setup | MTU | A→B (Gbps) | B→A (Gbps) | Total | A CPU avg / max core | B CPU | Gbit/s per busy vCPU |
|---|---|---|---|---|---|---|---|---|
| 0 | No WireGuard | 9001 | 49.6 | 49.6 | 99.3 | 33% / 48% | — | 18.8 |
| 1 | Kernel WireGuard, 1 tunnel | 8921 | 7.9 | 7.9 | 15.8 | 30% / 63% | — | 3.3 |
| 2 | Kernel WireGuard, 8 tunnels | 8921 | 39.9 | 24.7 | 64.6 | 92% / 95% | saturated | 4.4 |
| 3 | Kernel WireGuard, 16 tunnels | 8921 | 43.6 | 20.7 | 64.3 | 91% / 93% | saturated | 4.4 |
| 4 | Kernel WireGuard, 8 tunnels | 1280 | 17.5 | 17.7 | 35.2 | 92% / 97% | ~90% | 2.4 |

What these runs show:

- **Run 0 is limited by AWS, not CPU.** The instance's bandwidth-allowance counters climbed by
  about 24M packets in each direction.
- **Kernel WireGuard is CPU-bound at about 64 Gbit/s total.** Going from 8 to 16 tunnels didn't
  raise the total.
- **One tunnel tops out at 7.9 Gbps per direction.** That's below AWS's 10 Gbps single-flow cap
  inside a placement group, which points at kernel WireGuard's single-peer path. Phase 0
  confirms this.
- **Saturated runs are lopsided (40/25).** Most likely, inbound softirq processing on the
  saturated host starves its own outbound sending.
- **Dropping the MTU to 1280 nearly halves throughput.** Per-packet cost dominates.
- **Kernel WireGuard does roughly 5.7 Gbit/s of encrypt plus decrypt per core** once TCP's share
  is subtracted. That's about half the raw aws-lc-rs rate, so a lean userspace dataplane could
  outperform it on this hardware.

### Budget

- **50G full duplex on c8gn.4xlarge.** That's 100 Gbit/s of encrypt plus decrypt per node:
  - about 9.5 vCPUs at aws-lc-rs speed;
  - plus about 5.3 vCPUs for TCP and the app (scaled from run 0's kernel TCP; smoltcp will
    likely cost more);
  - which is about 93% of 16 vCPUs, before any dataplane overhead.

  It needs about 1.55× kernel WireGuard's efficiency, so it's at the edge of possible.
- **100G full duplex.** 200 Gbit/s of encrypt plus decrypt per node is about 19–24 vCPUs of crypto
  alone. Because crypto beyond aws-lc-rs is out of scope, that's a hard minimum. It needs
  instances with 48–64 or more vCPUs and at least 200 Gbps of networking (for example, larger
  c8gn sizes; check the current specs).
- **Packet rates at 100 Gbit/s per direction:** about 9.8 Mpps at a 1280 MTU, and about 1.4 Mpps
  at 8900.

## Decisions

| # | Decision | Status | Outcome or recommendation | Needed by |
|---|---|---|---|---|
| 1 | Where throughput is measured | Decided | Raw dataplane injection first, then end to end through the in-process netstack. TUN is ruled out. | — |
| 2 | Multiple outer flows per peer | Decided | rs↔rs only. Go interop is out of scope. | — |
| 3 | Jumbo overlay MTU policy | Decided | A manual setting, with no path-MTU discovery. | — |
| 4 | Hot-path dependencies | Open | aws-lc-rs per its proposal (already in `Cargo.lock`). In Phase 2, evaluate `quinn-udp` against our own UDP GSO/GRO code. | Phases 1–2 |
| 5 | How to change smoltcp | Open | Decide once Phase 0 has profiled the netstack. Recommendation: send changes upstream where they fit smoltcp's embedded-first design, and keep a fork only for what doesn't. | Start of Phase 6 |

## Milestones

| Milestone | Target | Measured at | Rig | Phases |
|---|---|---|---|---|
| M0 | Harness, metrics and baselines in place; netstack bottlenecks profiled | — | c8gn.4xlarge | 0 |
| M1 | A single dataplane worker is crypto-bound (≥80% of its cycles in the cipher) | Raw injection | c8gn.4xlarge | 1–2 |
| M2 | Match kernel WireGuard: about 64 Gbit/s total | Raw injection | c8gn.4xlarge | 3–5 |
| M3 | Match kernel WireGuard end to end | Netstack TCP | c8gn.4xlarge | 6 |
| M4 | 50G full duplex (line rate), stretch | Netstack TCP | c8gn.4xlarge | all |
| M5 | 100G full duplex | Netstack TCP | ≥64 vCPU, ≥200 Gbps | all |

## Phases

There are two parallel tracks after Phase 0:

- **Dataplane track (Phases 1–5).** Phases 1 and 2 can run in parallel. Phase 3 design can start
  during Phases 1–2. Phase 4 builds on Phase 3's per-worker sockets. Phase 5 is small and can land
  at any time.
- **Netstack track (Phase 6).** This sits on the other side of the overlay transport, so it
  doesn't depend on the dataplane work. It's likely the largest and least certain phase. Start it
  right after Phase 0, driven by the netstack benchmarks.

### Phase 0: measurement and baselines

**Goal.** Make performance measurable and repeatable at every layer before optimizing anything.

**Why.** Every later phase's exit criteria are stated as numbers, and those numbers have to come
from somewhere. The smoltcp ceiling (about 6.5 Gbit/s at 1280 MTU) would hide dataplane
improvements in an end-to-end TCP test, so raw injection, which skips the netstack, is the first
measurement point.

**Work.**

- Rig runbook and scripts.
- Remaining reference baselines: the single-flow cap, the asymmetry check, a kernel WireGuard
  profile, and optionally Go `tailscaled` as a reference number.
- Microbenchmarks for `ts_tunnel`, `ts_dataplane` (sans-io and async), the netstack and its socket
  API, and UDP I/O.
- Counters for allocations and copies per packet.
- Dataplane metrics: per-stage counts, drop reasons, and DERP vs. direct.
- An in-process load generator with raw-injection, TCP and UDP modes.
- A profiling workflow, including profiles of the netstack to scope Phase 6.

**Exit.** Baselines recorded, open questions answered, and netstack bottlenecks identified. See the
[detailed plan](100g-phase-0.md).

### Phase 1: make a single pipeline lean

**Goal.** One dataplane worker spends nearly all its time in the cipher.

**Why.** Parallelizing a wasteful pipeline multiplies the waste and adds lock contention on top.

**Work.**

- Swap the transport-data cipher to aws-lc-rs (separate proposal:
  `docs/aws-lc-rs-wireguard-hot-path.md`, not yet landed).
- Allocate packets with reserved space at the front and back (as the Linux kernel does), so the
  WireGuard header, tag and padding are written in place rather than via `grow_front` /
  `grow_back`. Add a buffer pool.
- Remove the per-packet copy in `direct.rs` receive.
- Reuse scratch buffers in `DataPlane::process_*`, `SendResult`/`RecvResult` and the receive-side
  `into_group_map` grouping.
- Remove per-packet tracing spans (`#[instrument]` on `decrypt_one`, `trace_span!` per packet).
- Packet filter fast path: parse only the headers it needs and cache verdicts per flow, clearing
  the cache when the filter changes.

**Exit.**

- In the raw-injection test, a single worker is crypto-bound (≥80% of its cycles in the cipher).
- At steady state, no allocations per packet and no more than one copy per packet.

**Risks.**

- `ts_packet` and `ts_transport` are `no_std`, so the buffer pool has to work there too.
- Swapping the cipher needs known-answer tests and attention to zeroization (both covered in the
  proposal).

### Phase 2: batched UDP I/O

**Goal.** Syscall costs become a small fraction of the profile.

**Why.** `direct.rs` makes one `send_to` per packet, through an actor mailbox, and runs a
`try_recv_from` loop on receive. At 1–10 Mpps that alone uses several cores.

**Work.**

- UDP GSO (`UDP_SEGMENT`) on send.
- UDP GRO (`UDP_GRO`) plus `recvmmsg` on receive.
- Evaluate `quinn-udp` against our own implementation, weighed against the dependency policy in
  `CONTRIBUTING.md`.
- Move the fast path out of the kameo actor. The actor keeps endpoints, disco and STUN.
- Size the socket buffers.
- Keep working fallbacks for macOS and Windows.

**Exit.** Many packets per syscall at steady state (for example, at least 16 at jumbo MTU), and
UDP I/O under 15% of the cycles in the raw-injection test.

### Phase 3: multi-core dataplane

**Goal.** Throughput scales close to linearly with the number of workers.

**Why.** This is the biggest single limit. Today one task does all routing, filtering and crypto
for every peer in both directions.

**Work.**

- **Workers.** One worker per core or network-card queue. Each owns a `SO_REUSEPORT` UDP socket,
  an overlay queue and a buffer pool, and takes each batch from receive through decrypt and
  filter to delivery without handing it to another thread.
- **Split `ts_tunnel`.**
  - Handshakes, timers and peer configuration stay single-threaded.
  - The data path gets a mostly-read session table keyed by receiver index (ArcSwap or RCU
    style), with sessions that are `Send + Sync`.
- **Send side.** Replace the nonce counter's `std::sync::Mutex` with an atomic `fetch_add(n)`
  (nonces are already reserved in batches).
- **Receive side.** Widen the replay window to about 8K (it's a receiver-side choice, so it
  doesn't change the wire format) and make it lock-free, or keep the replay check in order per
  peer after decrypting in parallel.
- **Shared state.** Swap whole snapshots of routes, filters and peer state instead of locking
  `inner()`.
- **Queues.** Bounded queues with an explicit drop policy.
- **Overload fairness.** Give tx and rx fair per-batch budgets, so an overloaded node degrades
  evenly instead of starving one direction (the run 2 lopsidedness).
- **Flow placement.** Hash each inner 5-tuple to a worker so per-flow order is kept. Phase 6's
  netstack instances use the same hash.

**Exit.** In the raw-injection test, N workers deliver at least 0.8 × N × single-worker
throughput up to 12 workers on c8gn.4xlarge.

**Risks.** This is a large refactor of security-critical code. The concurrent replay window needs
property tests. Reordering hurts inner TCP.

### Phase 4: several outer UDP flows per peer

**Goal.** A single peer pair goes past AWS's per-flow cap and spreads load across receive queues.

**Why.** One tunnel reached 7.9 Gbps per direction, while 8 tunnels reached 64.6 Gbit/s total
(kernel WireGuard runs 1 and 2).

**Work.**

- Send from K local source ports (one per worker socket) to the peer.
- Map inner flows to outer flows consistently.
- Integrate with path discovery and the underlay router.
- The receiver already matches packets by session ID rather than source address
  (`Endpoint::recv`), so rs↔rs should work as is. Verify this.

**Exit.** One rs↔rs peer pair matches the multi-tunnel kernel WireGuard pattern, with at least
8 outer flows in use and receive queues evenly loaded.

### Phase 5: jumbo overlay MTU

**Goal.** Run with an overlay MTU of about 8900 bytes when both ends are configured for it.

**Why.** On kernel WireGuard, 1280 versus 8921 is 35.2 versus 64.6 Gbit/s. Jumbo also cuts the
packet rate about 7× and gives about 20% more crypto per core.

**Work.**

- Turn Phase 0's hidden MTU benchmark setting into a supported configuration option for the
  netstack and the dataplane. The runtime hard-codes 1280 today.
- Make every layer handle jumbo packets: dataplane padding, buffer pool sizes, UDP GSO segment
  sizes, and the netstack's maximum segment size.
- Document that both peers and the underlay path must support the configured MTU. A mismatch
  silently drops large packets, and there's no path-MTU discovery to catch it.

**Exit.** rs↔rs at 8900 works end to end through the setting, the default stays 1280, and the
change is in `CHANGELOG.md`.

### Phase 6: speed up the netstack

**Goal.** End-to-end TCP through the in-process netstack comes close to the raw-injection
throughput.

**Why.**

- TUN is ruled out, so the in-process netstack is the only path applications have.
- A single smoltcp instance reaches about 6.5 Gbit/s at a 1280 MTU and about 16.5 at 8900, with
  no crypto.
- 50G full duplex needs about 100 Gbit/s total per node, so the netstack has to scale across
  cores and cost much less per byte.

**Work.**

- **Profile first.** Phase 0 shows what dominates: per-segment processing, copies, command-channel
  round trips, or TCP behaviour (window, congestion control, recovery).
- **One netstack instance per worker.**
  - Inner flows are hashed the same way as the dataplane (Phase 3), so each connection lives on
    one instance and one core.
  - Needs listeners shared across instances.
  - Outbound connects need source ports chosen so the flow hashes to the local instance.
- **Fewer copies.** Remove the copies in `netstack_actor.rs`, and pass packet buffers between the
  dataplane and the netstack without copying.
- **A cheaper socket API.** Today each read or write is a command round trip over a flume channel
  to the netstack task. Batch commands, or move data through shared ring buffers with wakeups, so
  the command rate doesn't limit throughput.
- **TCP tuning for high bandwidth × delay.** Larger buffers (64 KiB today), window scaling, the
  choice of congestion control, and behaviour under the reordering that multi-core and
  multi-flow can cause.
- **Batching inside the stack.** Process runs of segments per poll rather than one at a time, and
  build large segments in a single pass where possible.
- **Choose where changes live** (Decision 5): upstream smoltcp or a fork.

**Exit.**

- TCP with 32 streams in both directions is within about 15% of the raw-injection result at the
  same operating point.
- Netstack throughput per core is recorded.

**Risks.**

- smoltcp is embedded-first (`no_std`, single-threaded, poll-based). Deep changes may not be
  accepted upstream, and a fork costs maintenance.
- TCP changes need strong tests for loss, reordering and retransmission.

## Cross-cutting requirements

- **Wire format.** No changes to the WireGuard or disco wire formats.
- **Security.** Crypto changes get known-answer tests and review. Replay window changes get
  property tests. Key material stays zeroized.
- **Portability.** `tailscale-rs` is deployed in many environments, so Linux-first optimizations
  (GSO/GRO, `SO_REUSEPORT`) keep working fallbacks on other platforms. `ts_packet`,
  `ts_transport` and the netstack crate's core stay `no_std` where they are today.
- **Backpressure and fairness under overload.**
- **Changelog.** User-facing changes, such as the MTU setting, go in `CHANGELOG.md`.

## Risks

- **smoltcp is the end-to-end limit.** Phase 6 is the largest and least certain phase, so it
  starts early and profiles first.
- **AWS specifics** (per-flow caps, bandwidth allowances, burst credits on "up to" sizes) may not
  carry over to other environments. Test on non-AWS hardware too if possible.
- **Reordering.** Combining multiple cores with multiple flows reorders packets, which hurts inner
  TCP, including in smoltcp.
- **Making `ts_tunnel` concurrent** is the riskiest change for correctness and security.
- **No path-MTU discovery.** A misconfigured MTU silently drops large packets. That's acceptable
  for the target environment, but it has to be documented.
- **Crypto sets a minimum core count.** With aws-lc-rs as the final cipher, 100G full duplex needs
  at least about 20–24 vCPUs of crypto per node on Graviton4. The M5 rig has to be sized for
  that.
