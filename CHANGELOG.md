# Changelog

Record breaking or significant changes here. All dates are UTC.

## Unreleased - December 2026

Put changes for the upcoming release here!

- Changed (ts_runtime): the netstack reuses the 64 KiB buffers it carves transmitted packets from
  once all their packets have been dropped, instead of allocating a fresh, zeroed one each time.
- Changed (ts_dataplane): the default crypto worker count is half the CPUs, with no upper limit
  (it was capped at 4); still none below 4 CPUs. `CryptoConfig::MAX_DEFAULT_WORKERS` is removed.
- Fixed (ts_netstack_smoltcp): `WakingPipeReceiver::try_recv` blocked until a packet arrived
  instead of returning `None` when the pipe was empty.
- Added (ts_netstack_smoltcp): `WakingPipeSender::send_bytes_async`, which hands over a `Bytes`
  without copying it. Packets the netstack transmits now carry `TX_SPARE_CAPACITY` (64) bytes of
  spare capacity, so a tunnel can add its header and trailer without reallocating.
- Added (ts_packet): `From<Bytes> for PacketMut` (no copy when the buffer isn't shared),
  `From<Packet> for Bytes` and `From<PacketMut> for Bytes`. `From<Vec<u8>> for PacketMut` no
  longer copies.
- Added (metrics): wall-clock accounting for the data path's tokio tasks, `tsrs_task_<task>_*`
  (`poll_ns`, `scheduled_ns`, `idle_ns`, `polls`, `scheduled`) for the netstack, its two relays
  and the dataplane, from `tokio-metrics` task monitors.
- Changed (ts_runtime): the netstack relays pass packets between the netstack and the dataplane
  without copying them, and the netstack-to-dataplane relay hands over up to 64 waiting packets
  per batch instead of one.
- Added (ts_dataplane): `async_tokio::UnderlaySink` and `UnderlaySinkWriter`, and
  `DataPlane::set_underlay_sink`. An underlay transport with a sink has the crypto workers send
  the packets they encrypt themselves, blocking while it's full, instead of queueing them for the
  transport's task. Everything the dataplane task sends still goes through the queue. New
  metrics: `tsrs_crypto_sink_pkts` and `tsrs_crypto_sink_batches`; `tsrs_crypto_send_ns` now
  includes time sending (and blocked) in sinks.
- Changed (ts_runtime): with crypto workers, direct UDP packets the workers encrypt are sent by
  the workers themselves, on duplicates of the direct UDP sockets, with UDP GSO and `sendmmsg`
  on Linux (new crate `ts_udp`), instead of one `sendto` per packet in the direct UDP actor. A
  full socket makes the worker wait rather than drop. The actor still sends everything else.
  `tsrs_direct_tx_*` counters now include the workers' sends; new counters split out the
  workers' share (`tx_worker_{batches,ns,blocked_ns,waits}`) and GSO (`tx_msgs`,
  `tx_gso_{msgs,pkts,fallbacks}`). `TS_RS_BENCH_DIRECT_TX_WORKERS=0` restores the old path, and
  `TS_RS_BENCH_UDP_GSO=0` turns GSO off.
- Added (ts_udp): `Receiver`, batched receives with `recvmmsg` and UDP GRO on Linux (plain
  `recvmmsg` without GRO, `recv_from` elsewhere). Coalesced messages are split into datagrams
  that share the 64 KiB receive buffer instead of being copied.
- Added (ts_dataplane): `UnderlayTx::reserve_soft`, an ingress reservation that admits every
  packet sent against it, for reads that return an unknown number of packets (UDP GRO). The
  queue can pass its limit by at most what one read returns beyond its room; nothing is
  dropped. `IngressReservation::is_soft` and `over_limit`, and the
  `tsrs_queue_underlay_ingress_over_pkts` gauge, report the overshoot.
- Changed (ts_runtime): direct UDP reads its sockets with `recvmmsg` and UDP GRO, up to 16
  messages per syscall, instead of one `recvfrom` per datagram, holding back with soft ingress
  reservations. `tsrs_direct_rx_syscalls` now counts `recvmmsg` calls, without the final
  would-block call per batch (a short read ends the batch). New counters:
  `tsrs_direct_rx_{msgs,gro_msgs,gro_pkts,copied_msgs,slab_allocs,dropped,fallbacks,ingress_over_pkts}`.
  `TS_RS_BENCH_UDP_GRO=0` restores the old reader, and `TS_RS_BENCH_UDP_RX_MSGS` sets the
  messages per call.
- **Breaking** (ts_netstack_smoltcp): `Config` has a new `verify_rx_checksums` field (default
  `true`). Turning it off makes the netstack accept received packets without checking their IPv4,
  TCP, UDP and ICMP checksums, for devices that already guarantee integrity; transmitted packets
  always get checksums.
- Changed (ts_runtime): the netstack no longer verifies the checksums of the packets it receives,
  which WireGuard has already authenticated. That was a second pass over every received byte.
  `TS_RS_BENCH_VERIFY_RX_CHECKSUMS=1` turns verification back on.
- Added (ts_netstack_smoltcp): `AsyncWakeDevice::flush`, called at the end of each round of I/O
  (each poll of `IoPoller`), for devices that batch the packets they transmit. The default does
  nothing.
- Changed (ts_runtime): the netstack task reads packets from the dataplane's overlay channel and
  sends to it itself, in batches of up to 64 (and at the end of each round of I/O), instead of
  through a pipe and a relay task each way. That removes two tasks, a copy-free but per-packet
  channel hop each way, and the wait for the relay to be scheduled (often behind the netstack
  task itself, in tokio's LIFO slot). `tsrs_task_relay_{down,up}_*` stay at zero;
  `tsrs_queue_netstack_egress_pkts` now counts packets the netstack has transmitted but not yet
  handed to the dataplane (at most 64), and `tsrs_queue_netstack_ingress_pkts` packets it has
  taken from the dataplane but not processed. `TS_RS_BENCH_NETSTACK_RELAYS=1` restores the relays.
- Changed (ts_netstack_smoltcp): a TCP send (`TcpStream::send`, `send_blocking`, `AsyncWrite`
  and `Write`, and `tcp::stream::Command::Send`) now waits until the socket's send buffer has
  room for all of the data, or for a quarter of the buffer if that's less, instead of going ahead
  as soon as there's room for one byte. With a full buffer, each ACK used to let through one
  segment's worth, at the cost of a command round trip and the caller copying the rest again.

- **Breaking** (ts_metrics): new `metrics::Gauge`, a level such as a queue depth, exported as
  `<name>` and `<name>_peak`. It takes atomic updates from many writers, and clones share one
  level. `MetricsRegistry::snapshot_and_reset_peaks` restarts the peaks for a periodic sampler;
  plain snapshots leave them alone. `snapshot::Kind` gains a `Gauge` variant, snapshots include
  gauge points, and `FullSnapshot::counter_points` returns only counters (the logtail exporter
  uses it). `MetricIdRegistry::id_for` takes the metric's `Kind`. `Registered::registry` returns
  a shard's registry.
- Added (metrics): queue depth gauges along the data path (`tsrs_queue_*`), dataplane step
  accounting (`tsrs_dataplane_*`: steps by kind, packets per step, and time idle, waiting on
  locks, processing and writing out), and direct UDP batch and timing counters
  (`tsrs_direct_{tx,rx}_batches`, `tx_ns`, `tx_blocked_ns`, `rx_ns`).
- Changed (ts_dataplane): WireGuard encryption and decryption of data on established sessions
  now run on a pool of dedicated crypto worker threads (`ts-crypto-N`), so the dataplane is no
  longer limited to one core of cipher throughput. By default there are half as many workers as
  CPUs, at most 4, and none below 4 CPUs. `async_tokio::DataPlane::with_crypto` takes a
  `CryptoConfig` (`workers: 0` keeps the old single-task behaviour); `DataPlane::new` uses the
  default. Received data is still delivered in arrival order. New metrics: `tsrs_crypto_*`
  (worker busy time, chunk sizes, fallbacks), `tsrs_network_{rx,tx}_{fast,slow}_pkts`, queue
  gauges `tsrs_queue_crypto_{ring,tx}_pkts` and `tsrs_queue_crypto_jobs`, and more step kinds.
  `ts_runtime` reads `TS_RS_BENCH_CRYPTO_{WORKERS,RING_PACKETS,TX_PACKETS,SPIN_US}`.
- Changed (ts_runtime): when the dataplane's underlay ingress queue is full, direct UDP stops
  reading its sockets until there is room, leaving datagrams in the kernel's receive buffer,
  instead of reading them and dropping them (`tsrs_network_drop_ingress_full`). DERP still drops.
  New metrics: `tsrs_direct_rx_backpressure_waits` and `tsrs_direct_rx_backpressure_ns`.
- Changed (ts_runtime): direct UDP reads each socket on its own task, linked to the actor, and
  hands datagrams straight to the dataplane. Receiving no longer waits behind send batches in the
  actor's mailbox, which on a busy link kept the socket from being drained.
- Added (ts_dataplane): `async_tokio::UnderlayTx::reserve` and `send_reserved`, and
  `IngressReservation`, for underlay transports that wait for room instead of dropping.
- Added (ts_tunnel, hidden): `Endpoint::set_doorbell_waker`, called when the fast path rings a
  doorbell.
- Added (ts_dataplane): `DataPlane::process_doorbells`, `DataPlane::set_clock` and
  `DataPlane::now`.
- Added (ts_netstack_smoltcp): `DepthObserver`, attached with `WakingPipe::unbounded_observed` or
  `piped_observed`, is told about every packet queued and taken in one direction of a pipe.

- Fixed (ts_netstack_smoltcp): a TCP connection could hang forever in FIN-WAIT-1 when its FIN was
  lost and three duplicate ACKs then arrived. The peer never saw EOF. smoltcp 0.14 is now patched
  through a vendored copy in `third_party/smoltcp` until the fix is upstream.
- Fixed (ts_netstack_smoltcp): a TCP receiver could lose the end of a stream. If the last segment's
  payload ran past the receive window, smoltcp kept the part that fit and accepted the FIN anyway,
  so the reader saw EOF with the remaining bytes missing. The vendored smoltcp now ignores such a
  FIN, and the sender retransmits the rest.
- Changed (ts_netstack_smoltcp): TCP sockets now use CUBIC congestion control (smoltcp's
  `socket-tcp-cubic` feature) with the `std` feature, and Reno without it, since CUBIC needs
  floating point from std. Previously smoltcp ran with no congestion control, so a sender kept
  its whole receive window in flight and resent all of it at once after a retransmission timeout.
- Fixed (Rust API): `Device::tcp_connect` picked a random local port without checking whether it
  was in use, so about one in eight batches of 65 connections reused a port, and the colliding
  connect hung forever. The netstack now picks a port no other connection on that address is
  using.
- **Breaking** (ts_netstack_smoltcp): `CreateSocket::tcp_connect{,_blocking}` take `local_ip` and
  `local_port: Option<u16>` instead of a local `SocketAddr`. With `None`, the netstack picks a free
  ephemeral port (49152–65535). With `Some`, a port already in use by a TCP socket on that address
  (connected, closing, or listening) fails with the new `BadRequestReason::AddrInUse` (or
  `NoFreePort` when the range is exhausted) instead of hanging. `tcp::stream::Command::Connect`
  and `Response::Connected` change to match, and `netcore::BadRequestReason` is now exported.
- **Breaking** (ts_netstack_smoltcp): new `NetstackControl::tcp_sockets` and
  `stack_control::Command::TcpSockets` list every TCP socket, including ones that have been dropped
  and are still closing, as `stack_control::TcpSocketInfo`. It's meant for debugging stuck
  connections, and includes smoltcp's sequence, window and timer state in `internals`. `netcore::Response` gains a `StackControl` variant for the reply.
- **Breaking** (ts_netstack_smoltcp): TCP loss recovery is now counted. The vendored smoltcp
  counts each socket's retransmission timeouts, fast retransmits, retransmitted segments and
  bytes, and out-of-order segments dropped for lack of reassembly space
  (`tcp::Socket::recovery_stats`). The new `NetstackControl::tcp_recovery_stats` and
  `stack_control::Command::TcpRecoveryStats` total them over every socket, including closed ones,
  and `stack_control::Response` gains a `TcpRecoveryStats` variant. `TcpSocketInfo` adds each
  socket's smoothed RTT, RTO, congestion window, bytes in flight, peer window and counters. The
  runtime exports the totals as `tsrs_netstack_tcp_*` metrics.
- **Breaking** (ts_netstack_smoltcp): `Config` has a new `tcp_min_rto` field, a lower bound on
  each TCP socket's retransmission timeout. `None` keeps smoltcp's 1 second.
- **Breaking** (Rust API): key state files' permissions are restricted to 0600 on unix and a
  comparable ACL on Windows. Existing files' permissions will be changed on access; if this fails
  but we're nonetheless able to read the file, a warning is emitted which will become a hard error
  in a future release.
- Added (Rust API): an unstable `bench-hooks` feature with a hidden `Device::raw_overlay` hook, used
  by the `tsperf` benchmark tool to inject packets into the dataplane without the netstack. It isn't
  a supported API and may change or go away.
- Added (Rust API): `Device::peers` lists all peers in the netmap.
- Changed (ts_runtime): the direct UDP underlay sockets request 7 MiB kernel send and receive
  buffers, as the Go client does, so bursts of large packets aren't dropped. On Linux, processes
  with `CAP_NET_ADMIN` get the full size; others are capped at `net.core.rmem_max` /
  `net.core.wmem_max`, and a warning is logged if that's far below the request.
- **Breaking** (ts_dataplane): the async dataplane's queues to and from underlay transports are
  now bounded by packets instead of growing without limit. That growth let an overloaded node use
  gigabytes of memory and stall all traffic behind the backlog.
  - Packets coming in from underlays are capped at 8192 waiting packets in total
    (`DataPlane::set_underlay_ingress_limit`). Packets beyond that are dropped and counted in
    `tsrs_network_drop_ingress_full`.
  - Packets going out are capped at 8192 per underlay transport
    (`DataPlane::set_underlay_egress_limit`). Packets beyond that are dropped and counted in
    `tsrs_network_drop_egress_full`.
  - `DataPlane::new_underlay_transport` returns an `UnderlayRx` and an `UnderlayTx` instead of
    plain channel halves. Their `recv` and `send` have the same signatures as before.
- Changed (ts_tunnel): WireGuard transport data is now encrypted and decrypted with aws-lc-rs's
  ChaCha20-Poly1305 instead of RustCrypto's, about 2.5-3x faster per core. The wire format is
  unchanged. ts_tunnel now depends on aws-lc-rs, which the `tailscale` crate already pulled in
  through rustls.
- Fixed (ts_tunnel): if a keepalive timer fired after its session had expired, that peer never
  scheduled a keepalive again, on any later session.
- **Breaking** (ts_tunnel): the WireGuard replay window grows from 192 to 8128 packets, so
  packets reordered by up to that many are still accepted. `EndpointStats::replay` is split into
  `replay_too_old` (counter fell behind the window) and `replay_duplicate`, and the
  `tsrs_network_drop_replay` metric is likewise split into `drop_replay_too_old` and
  `drop_replay_duplicate`.

## [0.7.1](https://github.com/tailscale/tailscale-rs/releases/tag/v0.7.1) - 2026-11-06

- Changed (ts_netstack_smoltcp): reverts change to cubic congestion control in smoltcp, which requires `std` for a few
  math functions, preventing publishing to crates.io.

## [0.7.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.7.0) - 2026-11-06

- Changed (all): tidied up the repo root by grouping crates into category-specific directories and consolidating some
  crates. [#425](https://github.com/tailscale/tailscale-rs/pull/425), [#426](https://github.com/tailscale/tailscale-rs/pull/426), [#429](https://github.com/tailscale/tailscale-rs/pull/429)
- Changed (ts_netstack_smoltcp): enabled cubic congestion control on TCP streams by default.
  [#438](https://github.com/tailscale/tailscale-rs/pull/438)
- Changed (ts_netmon): only export PlatformMon on supported platforms. Thanks to @YisHub for the report!
  [#467](https://github.com/tailscale/tailscale-rs/pull/467)
- Fixed (ts_netstack_smoltcp): accept TCP sockets in the half-closed state rather than dropping/closing them. Thanks to
  @kasper0406 for the report! [#475](https://github.com/tailscale/tailscale-rs/pull/475)
- Fixed (ts_python): passing both `keys` and a key file no longer generates and saves a new set of
  keys before saving the `keys` argument. [#472](https://github.com/tailscale/tailscale-rs/pull/472)
- Fixed (Rust API): return an error from `is_authorized` when the user's auth key is rejected by
  the control server. Resolves crashes and panics that would otherwise occur in this case.
  [#440](https://github.com/tailscale/tailscale-rs/pull/440)
- Fixed (ts_netstack_smoltcp): netstack futures now (configurably) cancel on drop, preventing futures like UDP recv
  from silently eating queued datagrams after cancellation. Thanks to @kasper0406 for the report!
  [#466](https://github.com/tailscale/tailscale-rs/pull/466)
- Fixed (ts_control_serde): Unicode escapes in `ResolverAddr` are now properly handled, which allows deserialization of
  DoH/DoT/etc URLs for NextDNS users with per-device configuration profiles. Thanks to @a1ecbr0wn for the report!
  [#418](https://github.com/tailscale/tailscale-rs/pull/418)

## [0.6.1](https://github.com/tailscale/tailscale-rs/releases/tag/v0.6.1) - 2026-09-17

- Fixed: a Trusted Publisher issue with the `ts_future_util` crate that prevented publishing `0.6.0` to crates.io.

## [0.6.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.6.0) - 2026-09-17

- **Security** (ts_tunnel): we've completed a third-party security audit of the cryptography in ts_tunnel, and this
  release remediates all security-relevant findings. A number of low-priority findings and "things to think about" are
  open in [GitHub Issues](https://github.com/tailscale/tailscale-rs/issues/162), but aren't security-relevant at the
  moment; as such, we're comfortable recommending `tailscale-rs` from a security perspective. We've removed the README
  security caveats and env var requirement (see below).
- **Breaking** (Rust API): changed the key types of `tailscale::keys::PersistState` to new "exportable" keys. This
  should require no changes to code if you're just serializing/deserializing `PersistStates` without touching the
  contents.
- **Breaking** (Rust API): removed support for the "old" stored key format. State files produced by v0.2 and that
  have not been loaded by a more recent version (up to v0.5 inclusive) will no longer load.
- **Breaking** (ts_keys): removed a number of methods and trait impls from key types, to make it harder to accidentally
  leak private keys through serialization and type-erasing conversions. In code that requires the ability to serialize
  private keys (e.g. state storage), a new `Export` wrapper type and corresponding `export()` methods on private and
  pair types allow code to explicitly opt into serializability.
- Changed (Rust API, lang bindings): the `TS_RS_EXPERIMENT` environment variable is no longer required to use the
  library. The library logs a warning during initialization, as a reminder that it's still work-in-progress software.
- Changed (ts_runtime): the overlay netstack is now configured with 64KiB TCP rx/tx buffers (up from 16KiB) and a deeper
  command channel queue, improving throughput for file downloads.
- Added (ts_netmon): support for macOS. This brings macOS support for direct peer-to-peer connections to parity with
  Linux and Windows. [#396](https://github.com/tailscale/tailscale-rs/pull/396)
- Fixed (ts_control_serde): `DerpMap::omit_default_regions` is now correctly deserialized from the control plane. Thanks
  to @valkum for the report! [#416](https://github.com/tailscale/tailscale-rs/pull/416)
- Updated MSRV to 1.97.

## [0.5.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.5.0) - 2026-08-14

- **Breaking** (Rust API, lang bindings, ts_control): Support for `ephemeral`
  config option. This was previously effectively hardcoded to `true`, the default is now `false` (tailscale-rs nodes are
  _not_ ephemeral unless you explicitly configure them to be).
  [#292](https://github.com/tailscale/tailscale-rs/pull/292).
- **Security** (C bindings): Don't log private keys in `ts_load_key_file`. Previously loaded keys were logged at INFO
  priority. These logs aren't persisted or streamed anywhere by default, so this is only a concern in non-default
  configurations. Users of the C bindings who persisted logs should provision new nodes with fresh keys and invalidate
  existing credentials.
- **Security** (ts_netmon, Windows): Fix use-after-free in Windows network monitoring code. During client shutdown,
  there is a short window in which network change notifications could fire with an already freed context pointer.
- **Security** (ts_control_serde): don't print authkeys when logging `RegistrationRequest`s. Previously when TRACE level
  logging was enabled, the client printed the authkey as part of logging the serialized registration request.
- **Security** (ts_keys): remove Debug/Display implementation for private keys to avoid inadvertent logging via
  Debug/Display impls of structs that carry private keys. Private keys now `Debug`-format themselves as `[redacted]` and
  do not have a `Display` impl. Private keys continue to have serde implementations for serializing to/from disk.
- **Security** (ts_elixir): don't print fields of the Keystate struct when inspected. Previously a GenServer crash would
  print the keystate in logs.
- **Security** (ts_tunnel): fix DoS in handshake logic, where an attacker could force handshakes to fail by racing an
  invalid response to the initiator. (#334)
- Fixed (ts_keys): Return an error when parsing a key string with invalid hex digits, rather than panic.
- Fixed (ts_tunnel): adjust session rotation logic to match the spec (#286)
- Fixed (ts_tunnel): don't yield empty decrypted keepalive packets to the caller (#287)

## [0.4.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.4.0) - 2026-07-08

- Added (Rust API): Experimental support for user-defined tailnet SSH servers using
  [`russh`](https://docs.rs/russh/latest/russh/) and (optionally)
  [`ratatui`](https://docs.rs/ratatui/latest/ratatui/).
  [#178](https://github.com/tailscale/tailscale-rs/pull/178).
- Added (ts_netmon): Monitor network interface changes across Linux and Windows (macOS coming in a future release).
  [#214](https://github.com/tailscale/tailscale-rs/pull/214).
- Added (ts_kv_store): Transactional KV store for future use by multiple components (peer tracker, control client,
  etc.).
  [#208](https://github.com/tailscale/tailscale-rs/pull/208).
  [#223](https://github.com/tailscale/tailscale-rs/pull/223).
  [#228](https://github.com/tailscale/tailscale-rs/pull/228).
  [#241](https://github.com/tailscale/tailscale-rs/pull/241).
  [#252](https://github.com/tailscale/tailscale-rs/pull/252).
  [#263](https://github.com/tailscale/tailscale-rs/pull/263).
  [#265](https://github.com/tailscale/tailscale-rs/pull/265).
- Added (ts_control*, ts_derp, ts_runtime): Handling of various peer change messages from the control plane.
  [#185](https://github.com/tailscale/tailscale-rs/pull/185).
  [#248](https://github.com/tailscale/tailscale-rs/pull/248).
- Added (ts_runtime): STUN protocol support and periodic STUN checks.
  [#234](https://github.com/tailscale/tailscale-rs/pull/234).
  [#244](https://github.com/tailscale/tailscale-rs/pull/244).
- Added (ts_tunnel): Cleanup of expired sessions that no longer receive traffic.
  [#264](https://github.com/tailscale/tailscale-rs/pull/264).
- Added (ts_python): Type stubs for the `tailscale-py` package, along with minor improvements to documentation.
  [#211](https://github.com/tailscale/tailscale-rs/pull/211).
  [#247](https://github.com/tailscale/tailscale-rs/pull/247).
- Fixed (ts_keys, ts_noise): Private key types are properly zeroized on drop and are now passed by reference rather than
  Copy.
  [#221](https://github.com/tailscale/tailscale-rs/pull/221).
  [#245](https://github.com/tailscale/tailscale-rs/pull/245).
  [#249](https://github.com/tailscale/tailscale-rs/pull/249).
  [#251](https://github.com/tailscale/tailscale-rs/pull/251).
- Fixed (ts_packetfilter_serde): `IpRange::Wildcard.iter_prefixes()` now covers the full `::/0`
  IPv6 address space. Thanks to @immanuwell for the report!
  [#212](https://github.com/tailscale/tailscale-rs/pull/212).
- Fixed (ts_netstack_smoltcp{_core}): Overlay network stack now returns an error on IP version mismatch between
  local/remote endpoints instead of panicking.
  [#213](https://github.com/tailscale/tailscale-rs/pull/213).
- Fixed (ts_netstack_smoltcp_core): TCP accept loop now correctly handles CLOSE_WAIT transitions and half-open sockets
  that transition back to the LISTEN state.
  [#200](https://github.com/tailscale/tailscale-rs/pull/200).
  [#239](https://github.com/tailscale/tailscale-rs/pull/239).
- Fixed (ts_runtime): DERP connectivity is now re-established after a control client reconnect.
  [#242](https://github.com/tailscale/tailscale-rs/pull/242).

## [0.3.3](https://github.com/tailscale/tailscale-rs/releases/tag/v0.3.3) - 2026-05-20

- Fixed: don't generate `tailscale.h` on publish.
  [#196](https://github.com/tailscale/tailscale-rs/pull/196).
- Fixed: Elixir CI/CD publishing infrastructure.
  [#197](https://github.com/tailscale/tailscale-rs/pull/197).

## [0.3.2](https://github.com/tailscale/tailscale-rs/releases/tag/v0.3.2) - 2026-05-20

Partial release; this version is tagged and published to PyPI, but was not published to crates.io or hex.pm.

- Fixed: removed `std` dependency from `ts_netstack_smoltcp_core`.
  [#194](https://github.com/tailscale/tailscale-rs/pull/194).

## [0.3.1](https://github.com/tailscale/tailscale-rs/releases/tag/v0.3.1) - 2026-05-20

Partial release; this version is tagged and published to PyPI, but was not published to crates.io or hex.pm.

- Fixed: Python CI/CD publishing infrastructure.
  [#191](https://github.com/tailscale/tailscale-rs/pull/191).
- Fixed: Rust CI/CD publishing infrastructure.
  [#193](https://github.com/tailscale/tailscale-rs/pull/193).

## [0.3.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.3.0) - 2026-05-19

Internal release; this version is tagged, but was not published to any package repositories.

- **Breaking** (Rust API): exports `config`, `netstack`, and `keys` modules and moves some functionality from the crate
  root to these modules. Replaces `load_key_file` with `Config::default_with_key_file`. Exports a few more types so
  fewer users will have to depend on internal crates.
  [#105](https://github.com/tailscale/tailscale-rs/pull/105).
- **Breaking** (Rust API, ts_netstack_smoltcp, ts_control): errors have been refactored, some minor changes to APIs
  around errors.
  [#154](https://github.com/tailscale/tailscale-rs/pull/154).
- Added (Rust API): load configuration options from environment variables. Adds `config::auth_key_from_env`
  and `config::Config::default_from_env`.
  [#97](https://github.com/tailscale/tailscale-rs/pull/97).
- Added (Rust API, Python, Elixir): `Device::self_node`.
  [#147](https://github.com/tailscale/tailscale-rs/pull/147).
- Added (Python and Elixir bindings): optional configuration parameters.
  [#140](https://github.com/tailscale/tailscale-rs/pull/140)
  and [#148](https://github.com/tailscale/tailscale-rs/pull/148).
- Fixed (ts_netstack_smoltcp): big improvement to TCP accept performance.
  [#141](https://github.com/tailscale/tailscale-rs/pull/141).
- Updated MSRV to 1.94.1.
  [#181](https://github.com/tailscale/tailscale-rs/pull/181).

## [0.2.0](https://github.com/tailscale/tailscale-rs/releases/tag/v0.2.0) - 2026-04-15

Initial public release.

## 0.1.0

Hello, world!
