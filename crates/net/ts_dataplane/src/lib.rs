#![doc = include_str!("../README.md")]

extern crate ts_disco_protocol as disco;

use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use ts_bart::RoutingTable;
use ts_metrics::{metric_set, registry::Registered};
use ts_packet::PacketMut;
use ts_packetfilter::{FilterExt, IpProto};
use ts_time::{Handle, Scheduler, TimeRange};
use ts_transport::{DerpEndpoint, DynEndpoint, PeerId};
use ts_tunnel::{Endpoint, HotPath, NodeKeyPair, PeerHot, RecvKey};

pub mod async_tokio;
pub mod overlay_router;
mod packet_ident;
mod ring;
pub mod underlay_router;

pub use packet_ident::{PacketIdent, PacketType};

metric_set! {
    /// Metrics written by the [`DataPlane`].
    ///
    /// Counters are updated once per batch. Mean batch size at a stage is its `_pkts` counter
    /// divided by the matching `_batches` counter.
    pub struct DataplaneMetrics: "network" {
        /// WireGuard packets received.
        pub rx_pkts_wg: Counter,
        /// Disco packets received.
        pub rx_pkts_disco: Counter,
        /// STUN packets received.
        pub rx_pkts_stun: Counter,

        /// Non-empty batches received from overlay transports.
        pub from_overlay_batches: Counter,
        /// Packets received from overlay transports.
        pub from_overlay_pkts: Counter,
        /// Bytes received from overlay transports.
        pub from_overlay_bytes: Counter,

        /// Batches delivered to overlay transports, one per transport per processing step.
        pub to_overlay_batches: Counter,
        /// Packets delivered to overlay transports, including loopback.
        pub to_overlay_pkts: Counter,
        /// Bytes delivered to overlay transports, including loopback.
        pub to_overlay_bytes: Counter,

        /// Data packets encrypted by WireGuard, including queued packets flushed after a
        /// handshake. Excludes handshake messages and keepalives.
        pub encrypted_pkts: Counter,
        /// Bytes (ciphertext, including WireGuard headers) of [`Self::encrypted_pkts`].
        pub encrypted_bytes: Counter,
        /// Packets successfully decrypted by WireGuard, excluding keepalives.
        pub decrypted_pkts: Counter,
        /// Bytes (plaintext, including padding) of [`Self::decrypted_pkts`].
        pub decrypted_bytes: Counter,

        /// WireGuard packets received that took the fast path: transport data for an established
        /// session, decrypted by a crypto worker. See [`async_tokio::CryptoConfig`].
        pub rx_fast_pkts: Counter,
        /// WireGuard packets received that took the slow path, through the WireGuard endpoint:
        /// handshakes, cookies, data for sessions that aren't established yet, and all data when
        /// there are no crypto workers.
        pub rx_slow_pkts: Counter,
        /// Outbound packets handed to a crypto worker to encrypt.
        pub tx_fast_pkts: Counter,
        /// Outbound packets sent through the WireGuard endpoint: those for peers without an
        /// established session, packets a crypto worker handed back (see
        /// `tsrs_crypto_seal_fallback_pkts`), and all packets when there are no crypto workers.
        pub tx_slow_pkts: Counter,

        /// Batches handed to direct (non-DERP) underlay transports.
        pub underlay_tx_direct_batches: Counter,
        /// Packets handed to direct (non-DERP) underlay transports.
        pub underlay_tx_direct_pkts: Counter,
        /// Bytes handed to direct (non-DERP) underlay transports.
        pub underlay_tx_direct_bytes: Counter,
        /// Batches handed to DERP underlay transports.
        pub underlay_tx_derp_batches: Counter,
        /// Packets handed to DERP underlay transports.
        pub underlay_tx_derp_pkts: Counter,
        /// Bytes handed to DERP underlay transports.
        pub underlay_tx_derp_bytes: Counter,

        /// Non-empty batches received from direct (non-DERP) underlay transports.
        pub underlay_rx_direct_batches: Counter,
        /// Packets received from direct (non-DERP) underlay transports, of any type.
        pub underlay_rx_direct_pkts: Counter,
        /// Bytes received from direct (non-DERP) underlay transports, of any type.
        pub underlay_rx_direct_bytes: Counter,
        /// Non-empty batches received from DERP underlay transports.
        pub underlay_rx_derp_batches: Counter,
        /// Packets received from DERP underlay transports, of any type.
        pub underlay_rx_derp_pkts: Counter,
        /// Bytes received from DERP underlay transports, of any type.
        pub underlay_rx_derp_bytes: Counter,

        /// Outbound packets queued in WireGuard because the peer has no session yet.
        ///
        /// Queued packets are sent if the handshake completes, so these aren't necessarily lost.
        pub drop_queued_no_session: Counter,
        /// Inbound packets dropped before processing because too many were already waiting for
        /// the dataplane. See [`async_tokio::UnderlayTx`].
        pub drop_ingress_full: Counter,
        /// Outbound packets dropped because too many were already waiting to be sent by their
        /// underlay transport. See [`async_tokio::UnderlayRx`].
        pub drop_egress_full: Counter,
        /// Inbound packets rejected because their WireGuard counter was already received.
        pub drop_replay_duplicate: Counter,
        /// Inbound packets rejected because their WireGuard counter is older than the replay
        /// window. Usually means reordering beyond the window size rather than an attack.
        pub drop_replay_too_old: Counter,
        /// Inbound packets that failed WireGuard decryption.
        pub drop_decrypt: Counter,
        /// Inbound packets whose receiver id matched no WireGuard session.
        pub drop_unknown_session: Counter,
        /// Inbound packets whose source address isn't allowed for the sending peer.
        pub drop_src_filter: Counter,
        /// Inbound packets rejected by the packet filter.
        pub drop_packet_filter: Counter,
        /// Packets with no route: at the outbound overlay router (including explicit drop routes
        /// and packets with no parseable destination), to an unknown WireGuard peer, at the
        /// outbound underlay router, or at the inbound overlay router.
        pub drop_no_route: Counter,
        /// Packets that couldn't be parsed: invalid WireGuard messages, and decrypted packets
        /// that aren't valid IP.
        pub drop_malformed: Counter,
    }
}

/// Sums the lengths of `packets`.
fn total_len(packets: &[PacketMut]) -> usize {
    packets.iter().map(PacketMut::len).sum()
}

/// Packet and byte totals for one stage of a batch, accumulated locally and added to the
/// metrics once.
#[derive(Default, Clone, Copy)]
struct Tally {
    batches: usize,
    pkts: usize,
    bytes: usize,
}

impl Tally {
    fn add(&mut self, packets: &[PacketMut]) {
        if packets.is_empty() {
            return;
        }
        self.batches += 1;
        self.pkts += packets.len();
        self.bytes += total_len(packets);
    }
}

/// Whether an underlay endpoint goes through DERP. Anything else counts as direct.
pub(crate) fn is_derp(ep: &DynEndpoint) -> bool {
    ep.downcast_ref::<DerpEndpoint>().is_some()
}

impl DataplaneMetrics {
    /// Records packets the outbound underlay router produced, by transport.
    fn record_underlay_tx(&self, out: &underlay_router::outbound::Result) -> usize {
        let mut direct = Tally::default();
        let mut derp = Tally::default();
        for ((_, ep), packets) in out {
            if is_derp(ep) {
                derp.add(packets);
            } else {
                direct.add(packets);
            }
        }

        self.underlay_tx_direct_batches.add(direct.batches);
        self.underlay_tx_direct_pkts.add(direct.pkts);
        self.underlay_tx_direct_bytes.add(direct.bytes);
        self.underlay_tx_derp_batches.add(derp.batches);
        self.underlay_tx_derp_pkts.add(derp.pkts);
        self.underlay_tx_derp_bytes.add(derp.bytes);

        direct.pkts + derp.pkts
    }

    /// Records packets delivered to overlay transports.
    fn record_to_overlay(&self, out: &overlay_router::inbound::Result) -> usize {
        let mut t = Tally::default();
        for packets in out.values() {
            t.add(packets);
        }
        self.to_overlay_batches.add(t.batches);
        self.to_overlay_pkts.add(t.pkts);
        self.to_overlay_bytes.add(t.bytes);
        t.pkts
    }

    /// Records the WireGuard endpoint's drop counts for the last batch.
    fn record_tunnel_stats(&self, stats: ts_tunnel::EndpointStats) {
        let ts_tunnel::EndpointStats {
            encrypted_pkts,
            encrypted_bytes,
            queued_no_session,
            unknown_peer,
            unknown_session,
            replay_too_old,
            replay_duplicate,
            decrypt_failed,
            malformed,
        } = stats;
        self.encrypted_pkts.add(encrypted_pkts as _);
        self.encrypted_bytes.add(encrypted_bytes as _);
        self.drop_queued_no_session.add(queued_no_session as _);
        self.drop_no_route.add(unknown_peer as _);
        self.drop_unknown_session.add(unknown_session as _);
        self.drop_replay_duplicate.add(replay_duplicate as _);
        self.drop_replay_too_old.add(replay_too_old as _);
        self.drop_decrypt.add(decrypt_failed as _);
        self.drop_malformed.add(malformed as _);
    }
}

/// Routes `batches` through the outbound underlay router, recording tx and no-route metrics.
pub(crate) fn route_to_underlay(
    router: &underlay_router::outbound::Router,
    metrics: &DataplaneMetrics,
    batches: impl IntoIterator<Item = (PeerId, Vec<PacketMut>)>,
) -> underlay_router::outbound::Result {
    let mut n_in = 0;
    let out = router.route(batches.into_iter().inspect(|(_, v)| n_in += v.len()));
    let n_out = metrics.record_underlay_tx(&out);
    metrics.drop_no_route.add(n_in - n_out);
    out
}

/// The read-only state decrypted packets are checked and routed against.
///
/// Both the slow path (in [`DataPlane`]) and the crypto workers (with a snapshot) use it, so
/// they treat packets identically.
pub(crate) struct InboundPolicy<'a> {
    pub(crate) src_filter_in: &'a ts_bart::Table<PeerId>,
    pub(crate) packet_filter: &'a (dyn ts_packetfilter::Filter + Send + Sync),
    pub(crate) or_in: &'a overlay_router::inbound::Router,
}

impl InboundPolicy<'_> {
    /// Unpad, source-filter, packet-filter and route decrypted packets, recording their metrics.
    ///
    /// Takes plaintext without keepalives (empty packets), as the WireGuard endpoint delivers it.
    pub(crate) fn deliver(
        &self,
        metrics: &DataplaneMetrics,
        to_local: impl IntoIterator<Item = (ts_tunnel::PeerId, Vec<PacketMut>)>,
    ) -> overlay_router::inbound::Result {
        let mut n_decrypted = 0;
        let mut decrypted_bytes = 0;
        // Separate counters, since each closure below needs its own mutable borrow.
        let mut n_malformed_unpad = 0;
        let mut n_malformed_src = 0;
        let mut n_malformed_pf = 0;
        let mut n_src_filtered = 0;
        let mut n_packet_filtered = 0;
        let mut n_filter_passed = 0;

        let to_local = to_local
            .into_iter()
            .filter_map(
                |(peer_id, mut packets)| -> Option<(ts_tunnel::PeerId, Vec<PacketMut>)> {
                    n_decrypted += packets.len();
                    decrypted_bytes +=
                        DataPlane::unpad_packets(&mut packets, &mut n_malformed_unpad);
                    if packets.is_empty() {
                        None
                    } else {
                        Some((peer_id, packets))
                    }
                },
            )
            .map(|(peer_id, mut packets)| -> Vec<PacketMut> {
                let _span = tracing::trace_span!(
                    "src_filter_inbound",
                    peer_id = ?peer_id,
                    n_packet = packets.len(),
                )
                .entered();

                packets.retain(|packet| {
                    let Some(src) = packet.get_src_addr() else {
                        tracing::trace!("does not look like ip packet");
                        n_malformed_src += 1;
                        return false;
                    };
                    let verdict = if let Some(allowed_peer) = self.src_filter_in.lookup(src) {
                        *allowed_peer == PeerId(peer_id.0)
                    } else {
                        tracing::trace!(remote_ip = %src, "unknown peer address");
                        false
                    };
                    tracing::trace!(?src, verdict);
                    if !verdict {
                        n_src_filtered += 1;
                    }
                    verdict
                });

                packets
            })
            .map(|mut v| {
                let _span =
                    tracing::trace_span!("packet_filter_inbound", n_packet = v.len()).entered();

                v.retain(|pkt| {
                    let Ok(pkt) = etherparse::SlicedPacket::from_ip(pkt.as_ref()) else {
                        tracing::trace!("does not look like ip packet");
                        n_malformed_pf += 1;
                        return false;
                    };

                    let (proto, src, dst) = match pkt.net {
                        Some(etherparse::NetSlice::Ipv4(ipv4)) => (
                            IpProto::new(ipv4.payload().ip_number.0 as _),
                            ipv4.header().source_addr().into(),
                            ipv4.header().destination_addr().into(),
                        ),
                        Some(etherparse::NetSlice::Ipv6(ipv6)) => (
                            IpProto::new(ipv6.payload().ip_number.0 as _),
                            ipv6.header().source_addr().into(),
                            ipv6.header().destination_addr().into(),
                        ),
                        _ => {
                            unreachable!("unexpected packet kind");
                        }
                    };

                    let (_src_port, dst_port) = match pkt.transport {
                        Some(etherparse::TransportSlice::Udp(udp)) => {
                            (udp.source_port(), udp.destination_port())
                        }
                        Some(etherparse::TransportSlice::Tcp(tcp)) => {
                            (tcp.source_port(), tcp.destination_port())
                        }
                        _ => (0, 0),
                    };

                    let info = ts_packetfilter::PacketInfo {
                        ip_proto: proto,
                        port: dst_port,
                        src,
                        dst,
                    };

                    // TODO(npry): wire in nodecaps
                    let caps = [];
                    let verdict = self.packet_filter.can_access(&info, caps);

                    tracing::trace!(?info, ?caps, verdict);

                    if !verdict {
                        n_packet_filtered += 1;
                    }
                    verdict
                });

                n_filter_passed += v.len();
                v
            });

        let to_local = self.or_in.route(to_local.flatten());

        let n_to_overlay = metrics.record_to_overlay(&to_local);
        metrics.decrypted_pkts.add(n_decrypted);
        metrics.decrypted_bytes.add(decrypted_bytes);
        metrics
            .drop_malformed
            .add(n_malformed_unpad + n_malformed_src + n_malformed_pf);
        metrics.drop_src_filter.add(n_src_filtered);
        metrics.drop_packet_filter.add(n_packet_filtered);
        metrics.drop_no_route.add(n_filter_passed - n_to_overlay);

        to_local
    }
}

/// A run of consecutive received WireGuard packets that take the same path.
pub(crate) enum WgRun {
    /// Transport data for one established session, for a crypto worker to decrypt.
    Fast(Arc<RecvKey>, Vec<PacketMut>),
    /// Anything else, for [`DataPlane::recv_slow`].
    Slow(Vec<PacketMut>),
}

/// Outbound packets for one peer with an established session, for a crypto worker to encrypt.
pub(crate) struct FastSeal {
    pub(crate) peer_id: PeerId,
    pub(crate) peer: Arc<PeerHot>,
    pub(crate) packets: Vec<PacketMut>,
}

/// The receiver ID of a WireGuard transport data message, read without validating the rest.
fn transport_receiver_id(packet: &[u8]) -> Option<u32> {
    // Type 4, three reserved zero bytes, then the little-endian receiver ID.
    match packet {
        [4, 0, 0, 0, a, b, c, d, ..] => Some(u32::from_le_bytes([*a, *b, *c, *d])),
        _ => None,
    }
}

/// Duration without traffic after which to remove a peer from the active map.
const PEER_EXPIRATION: Duration = Duration::from_secs(45);

/// Most packets in one fast-path run of received WireGuard data, and so in one decrypt chunk.
///
/// A GRO read from one peer can carry over a hundred jumbo datagrams with the same receiver ID.
/// As one chunk, it would all go to one crypto worker; split, it spreads across them, and the
/// release ring still delivers it in order.
pub(crate) const MAX_FAST_RUN: usize = 64;

/// A data plane subsystem that can be the subject of timer events.
pub enum Subsystem {
    /// The wireguard component.
    Wireguard,

    /// Peer activity garbage collection.
    PeerGc,
}

/// Transforms packets to make tailscale happen.
pub struct DataPlane {
    /// Wireguard encryption/decryption.
    pub wireguard: Endpoint,

    /// Outbound overlay router.
    pub or_out: overlay_router::outbound::Router,
    /// Outbound underlay router.
    pub ur_out: underlay_router::outbound::Router,

    /// Inbound source filter.
    pub src_filter_in: Arc<ts_bart::Table<PeerId>>,
    /// Inbound overlay router.
    pub or_in: overlay_router::inbound::Router,

    /// The packet filter.
    pub packet_filter: Arc<dyn ts_packetfilter::Filter + Send + Sync>,

    /// Per-peer timestamps of last outgoing data packets.
    ///
    /// Used to determine whether we should be running path discovery for this peer.
    pub active_peers: HashMap<PeerId, Instant>,

    /// Events queued for future processing.
    pub events: Scheduler<Subsystem>,

    /// Next event for the wireguard subsystem.
    pub wg_next: Option<Handle<Subsystem>>,

    /// Next event for the peer gc subsystem.
    pub peer_gc_next: Option<Handle<Subsystem>>,

    metrics: Registered<DataplaneMetrics>,

    /// [`Self::wireguard`]'s fast path, for finding which packets can use it.
    hot: HotPath,

    /// Where the dataplane gets the time. See [`Self::set_clock`].
    clock: Clock,
}

/// A source of the current time.
type Clock = Arc<dyn Fn() -> Instant + Send + Sync>;

impl DataPlane {
    /// Creates a new data plane for a wireguard node key.
    pub fn new(my_key: NodeKeyPair, metrics: Registered<DataplaneMetrics>) -> Self {
        let wireguard = Endpoint::new(my_key);
        DataPlane {
            hot: wireguard.hot(),
            wireguard,
            or_out: Default::default(),
            ur_out: Default::default(),
            src_filter_in: Default::default(),
            or_in: Default::default(),
            events: Default::default(),
            packet_filter: Arc::new(ts_packetfilter::DropAllFilter),
            active_peers: Default::default(),
            wg_next: None,
            peer_gc_next: None,
            metrics,
            clock: Arc::new(Instant::now),
        }
    }

    /// Get the time from `clock` rather than [`Instant::now`]: for running on a clock that's
    /// controlled elsewhere, such as tokio's (which tests can pause and advance).
    pub fn set_clock(&mut self, clock: impl Fn() -> Instant + Send + Sync + 'static) {
        self.clock = Arc::new(clock);
    }

    /// The current time, from the dataplane's clock.
    pub fn now(&self) -> Instant {
        (self.clock)()
    }

    /// Pad `packets` to a 16-byte boundary, as required by `ts_tunnel`.
    fn pad_packets(packets: &mut Vec<PacketMut>) {
        const PAD_ALIGN: usize = 16;
        for p in packets {
            let m = p.len() % PAD_ALIGN;
            if m != 0 {
                p.grow_back(PAD_ALIGN - m);
            }
        }
    }

    /// Remove padding from `packets`.
    ///
    /// Packets which do not superficially match the structure of an IPv4 or IPv6 packet are
    /// removed from `packets` and counted in `malformed`. Returns the total length of `packets`
    /// before unpadding.
    fn unpad_packets(packets: &mut Vec<PacketMut>, malformed: &mut usize) -> usize {
        let mut bytes = 0;
        packets.retain_mut(|packet| {
            bytes += packet.len();
            if let Some(sz) = packet.get_ip_len() {
                packet.resize(sz);
                true
            } else {
                *malformed += 1;
                false
            }
        });
        bytes
    }

    /// Processes packets originating from the local device.
    #[tracing::instrument(level = "trace", skip_all, fields(n_packets = packets.len()))]
    pub fn process_outbound(&mut self, packets: Vec<PacketMut>) -> OutboundResult {
        self.process_outbound_inner(packets, false).0
    }

    /// [`Self::process_outbound`], except that packets for peers with an established session are
    /// returned for a crypto worker to encrypt instead of being encrypted here.
    pub(crate) fn process_outbound_split(
        &mut self,
        packets: Vec<PacketMut>,
    ) -> (OutboundResult, Vec<FastSeal>) {
        self.process_outbound_inner(packets, true)
    }

    fn process_outbound_inner(
        &mut self,
        packets: Vec<PacketMut>,
        split: bool,
    ) -> (OutboundResult, Vec<FastSeal>) {
        let n_in = packets.len();
        if n_in > 0 {
            self.metrics.from_overlay_batches.inc();
            self.metrics.from_overlay_pkts.add(n_in);
            self.metrics.from_overlay_bytes.add(total_len(&packets));
        }

        let overlay_router::outbound::Result {
            to_wireguard,
            loopback,
        } = self.or_out.route(packets);

        let n_loopback = self.metrics.record_to_overlay(&loopback);

        let now = self.now();

        let mut n_to_wireguard = 0;
        let mut fast = vec![];
        let mut n_fast = 0;
        let to_wireguard = to_wireguard
            .into_iter()
            .filter_map(|(id, mut packets)| {
                self.active_peers.insert(id, now);
                n_to_wireguard += packets.len();
                Self::pad_packets(&mut packets);
                let tunnel_id = ts_tunnel::PeerId(id.0);
                if split && let Some(peer) = self.fast_sender(tunnel_id, now) {
                    n_fast += packets.len();
                    fast.push(FastSeal {
                        peer_id: id,
                        peer,
                        packets,
                    });
                    return None;
                }
                Some((tunnel_id, packets))
            })
            .collect::<Vec<_>>();

        self.metrics
            .drop_no_route
            .add(n_in - n_to_wireguard - n_loopback);
        self.metrics.tx_fast_pkts.add(n_fast);

        // Everything went to the fast path: skip the endpoint. The workers' counts reach the
        // metrics through `record_tunnel_stats`, which the caller runs from time to time.
        let to_peers = if split && to_wireguard.is_empty() {
            Default::default()
        } else {
            self.send_slow(now, to_wireguard)
        };

        self.ensure_events(now);

        (OutboundResult { to_peers, loopback }, fast)
    }

    /// The fast-path state of `peer`, if it has a send key that's currently usable.
    fn fast_sender(&self, peer: ts_tunnel::PeerId, now: Instant) -> Option<Arc<PeerHot>> {
        let hot = self.hot.peer(peer)?;
        hot.send_key()
            .is_some_and(|key| !key.expired(now))
            .then_some(hot)
    }

    /// Encrypt padded packets through the WireGuard endpoint, and route the result.
    fn send_slow(
        &mut self,
        now: Instant,
        to_wireguard: Vec<(ts_tunnel::PeerId, Vec<PacketMut>)>,
    ) -> underlay_router::outbound::Result {
        self.metrics
            .tx_slow_pkts
            .add(to_wireguard.iter().map(|(_, p)| p.len()).sum());

        let ts_tunnel::SendResult {
            to_peers: encrypted,
        } = self.wireguard.send(now, to_wireguard);

        self.record_tunnel_stats();

        route_to_underlay(
            &self.ur_out,
            &self.metrics,
            encrypted.into_iter().map(|(k, v)| (PeerId(k.0), v)),
        )
    }

    /// Send packets a crypto worker couldn't encrypt (the session it was given expired or went
    /// away) through the WireGuard endpoint, which queues them and handshakes as needed.
    ///
    /// `packets` are already padded, as [`Self::process_outbound_split`] returned them.
    pub(crate) fn send_fallback(
        &mut self,
        peer: PeerId,
        packets: Vec<PacketMut>,
    ) -> underlay_router::outbound::Result {
        let now = self.now();
        let to_peers = self.send_slow(now, vec![(ts_tunnel::PeerId(peer.0), packets)]);
        self.ensure_events(now);
        to_peers
    }

    /// Add the WireGuard endpoint's counts, including the crypto workers', to the metrics.
    pub(crate) fn record_tunnel_stats(&mut self) {
        self.metrics
            .record_tunnel_stats(self.wireguard.take_stats());
    }

    /// The WireGuard endpoint's fast path.
    pub(crate) fn hot(&self) -> &HotPath {
        &self.hot
    }

    /// Act on doorbells rung by crypto workers: schedule keepalives and start rotation
    /// handshakes, as the WireGuard endpoint would have if it had sent or received the same
    /// packets itself. Returns the handshake packets to send.
    ///
    /// Only needed with crypto workers (see [`async_tokio::CryptoConfig`]); harmless otherwise.
    pub fn process_doorbells(&mut self) -> underlay_router::outbound::Result {
        let now = self.now();
        let res = self.wireguard.process_doorbells(now);
        let to_peers = res
            .to_peers
            .into_iter()
            .map(|(id, pkts)| (PeerId(id.0), pkts))
            .inspect(|(id, _)| {
                self.active_peers.insert(*id, now);
            })
            .collect::<Vec<_>>();
        let to_peers = route_to_underlay(&self.ur_out, &self.metrics, to_peers);
        self.ensure_events(now);
        to_peers
    }

    /// Processes packets received from elsewhere.
    ///
    /// Underlay metrics count these packets as received over a direct (non-DERP) transport. Use
    /// [`DataPlane::process_inbound_from`] to attribute them to the transport they came from.
    pub fn process_inbound(
        &mut self,
        packets: impl IntoIterator<Item = PacketMut>,
    ) -> InboundResult {
        self.process_inbound_inner(false, packets)
    }

    /// Processes packets received from elsewhere via the underlay endpoint `from`.
    ///
    /// Identical to [`DataPlane::process_inbound`], except that underlay metrics are attributed
    /// to `from`'s transport type (direct or DERP).
    pub fn process_inbound_from(
        &mut self,
        from: &DynEndpoint,
        packets: impl IntoIterator<Item = PacketMut>,
    ) -> InboundResult {
        self.process_inbound_inner(is_derp(from), packets)
    }

    fn process_inbound_inner(
        &mut self,
        derp: bool,
        packets: impl IntoIterator<Item = PacketMut>,
    ) -> InboundResult {
        let (wireguard, disco, stun) = self.classify_inbound(derp, packets);
        let (to_local, to_peers) = self.recv_slow(wireguard);

        InboundResult {
            to_local,
            to_peers,
            disco,
            stun,
        }
    }

    /// Split received packets into WireGuard, disco and STUN, recording underlay metrics.
    pub(crate) fn classify_inbound(
        &mut self,
        derp: bool,
        packets: impl IntoIterator<Item = PacketMut>,
    ) -> (Vec<PacketMut>, Vec<PacketMut>, Vec<PacketMut>) {
        let mut rx_bytes = 0;
        let (wireguard, disco, stun) = packets.into_iter().fold(
            (vec![], vec![], vec![]),
            |(mut wg, mut disco, mut stun), pkt| {
                rx_bytes += pkt.len();
                let ident = PacketIdent::identify(pkt.as_ref());

                match ident.ty {
                    PacketType::Disco => {
                        disco.push(pkt);
                    }
                    PacketType::StunBinding => {
                        stun.push(pkt);
                    }
                    PacketType::Wireguard | PacketType::Unknown => wg.push(pkt),
                }

                (wg, disco, stun)
            },
        );

        let rx_pkts = wireguard.len() + disco.len() + stun.len();
        if rx_pkts > 0 {
            let (batches, pkts, bytes) = if derp {
                (
                    &self.metrics.underlay_rx_derp_batches,
                    &self.metrics.underlay_rx_derp_pkts,
                    &self.metrics.underlay_rx_derp_bytes,
                )
            } else {
                (
                    &self.metrics.underlay_rx_direct_batches,
                    &self.metrics.underlay_rx_direct_pkts,
                    &self.metrics.underlay_rx_direct_bytes,
                )
            };
            batches.inc();
            pkts.add(rx_pkts);
            bytes.add(rx_bytes);
        }

        self.metrics.rx_pkts_wg.add(wireguard.len());
        self.metrics.rx_pkts_disco.add(disco.len());
        self.metrics.rx_pkts_stun.add(stun.len());

        (wireguard, disco, stun)
    }

    /// Split received WireGuard packets into runs for the fast and slow paths, keeping their
    /// order. Transport data for an established, unexpired session is fast; everything else is
    /// slow. Each run has one receiver ID, and fast runs are at most [`MAX_FAST_RUN`] long.
    pub(crate) fn split_fast(&self, wireguard: Vec<PacketMut>) -> Vec<WgRun> {
        let now = self.now();
        let mut runs: Vec<WgRun> = vec![];
        let mut n_fast = 0;
        for packet in wireguard {
            let id = transport_receiver_id(packet.as_ref());
            // Most packets continue the previous run, so check that before looking anything up.
            if let (Some(id), Some(WgRun::Fast(key, run))) = (id, runs.last_mut())
                && u32::from(key.id()) == id
            {
                n_fast += 1;
                if run.len() < MAX_FAST_RUN {
                    run.push(packet);
                } else {
                    // A new run (so a new ring slot and chunk) with the same key, so one peer's
                    // large batch is decrypted by several workers and still released in order.
                    let key = key.clone();
                    runs.push(WgRun::Fast(key, vec![packet]));
                }
                continue;
            }
            let key = id
                .and_then(|_| self.hot.lookup_packet(packet.as_ref()))
                .filter(|key| !key.expired(now));
            match (key, runs.last_mut()) {
                (Some(key), _) => {
                    n_fast += 1;
                    runs.push(WgRun::Fast(key, vec![packet]));
                }
                (None, Some(WgRun::Slow(run))) => run.push(packet),
                (None, _) => runs.push(WgRun::Slow(vec![packet])),
            }
        }
        // `recv_slow` counts the slow ones.
        self.metrics.rx_fast_pkts.add(n_fast);
        runs
    }

    /// Process received WireGuard packets through the WireGuard endpoint: decrypt, filter and
    /// route data, and answer handshakes. Returns packets for overlay and underlay transports.
    pub(crate) fn recv_slow(
        &mut self,
        wireguard: Vec<PacketMut>,
    ) -> (
        overlay_router::inbound::Result,
        underlay_router::outbound::Result,
    ) {
        self.metrics.rx_slow_pkts.add(wireguard.len());

        let ts_tunnel::RecvResult { to_local, to_peers } =
            self.wireguard.recv(self.now(), wireguard);

        self.record_tunnel_stats();

        let to_local = InboundPolicy {
            src_filter_in: &self.src_filter_in,
            packet_filter: &*self.packet_filter,
            or_in: &self.or_in,
        }
        .deliver(&self.metrics, to_local);

        let now = self.now();

        let to_peers = to_peers
            .into_iter()
            .map(|(k, v)| (ts_transport::PeerId(k.0), v))
            .inspect(|(id, _)| {
                self.active_peers.insert(*id, now);
            })
            .collect::<Vec<_>>();
        let to_peers = route_to_underlay(&self.ur_out, &self.metrics, to_peers);

        self.ensure_events(now);

        (to_local, to_peers)
    }

    /// Return the next time at which [`DataPlane::process_events`] must be called.
    ///
    /// [`DataPlane::process_outbound`], [`DataPlane::process_inbound`] and
    /// [`DataPlane::process_events`] may all update the next event time. Callers should prefer
    /// calling `next_event` as needed to get a correct result, rather than store the returned
    /// value.
    pub fn next_event(&self) -> Option<Instant> {
        self.events.next_dispatch()
    }

    /// Process all queued events that are due for processing.
    ///
    /// Must be called at least as often as dictated by [`DataPlane::next_event`] for the
    /// data plane to function correctly. It is harmless to call it more frequently.
    pub fn process_events(&mut self) -> underlay_router::outbound::Result {
        let mut to_peers = HashMap::new();
        let now = self.now();
        let mut should_gc = false;

        for event in self.events.dispatch(now) {
            match event {
                Subsystem::Wireguard => {
                    let res = self.wireguard.dispatch_events(now);
                    to_peers.extend(
                        res.to_peers
                            .into_iter()
                            .map(|(id, pkts)| (ts_transport::PeerId(id.0), pkts))
                            .inspect(|(id, _)| {
                                self.active_peers.insert(*id, now);
                            }),
                    );
                }
                Subsystem::PeerGc => should_gc = true,
            }
        }

        if should_gc {
            let _span =
                tracing::trace_span!("peer gc", n_active_peers_pre = self.active_peers.len())
                    .entered();

            self.active_peers.retain(|id, &mut last_traffic| {
                let elapsed = now - last_traffic;
                let keep = elapsed < PEER_EXPIRATION;

                if !keep {
                    tracing::trace!(peer_id = %id, ?elapsed, "peer expired");
                }

                keep
            });

            tracing::trace!(n_active_peers_post = self.active_peers.len());

            // remove so ensure_peer_gc sees there's no pending event and reschedules it
            self.peer_gc_next = None;
        }

        let to_peers = route_to_underlay(&self.ur_out, &self.metrics, to_peers);
        self.ensure_events(now);

        to_peers
    }

    fn ensure_events(&mut self, now: Instant) {
        self.ensure_wg();
        self.ensure_peer_gc(now);
    }

    fn ensure_wg(&mut self) {
        self.wg_next = self
            .wireguard
            .next_event()
            .map(|tr| self.events.add(tr, Subsystem::Wireguard));
    }

    fn ensure_peer_gc(&mut self, now: Instant) {
        if self.active_peers.is_empty() {
            self.peer_gc_next = None;
        } else if self.peer_gc_next.is_none() {
            self.peer_gc_next = Some(self.events.add(
                TimeRange::new_around(now + Duration::from_secs(10), Duration::from_millis(2500)),
                Subsystem::PeerGc,
            ));
        }
    }
}

/// The result of processing outbound packets.
pub struct OutboundResult {
    /// Packets to be sent into underlay transports for transmission.
    pub to_peers: underlay_router::outbound::Result,

    /// Packets to be looped back and delivered to overlay transports.
    pub loopback: overlay_router::inbound::Result,
}

/// The result of processing inbound packets.
pub struct InboundResult {
    /// Decrypted packets to be delivered to overlay transports.
    pub to_local: overlay_router::inbound::Result,
    /// Encrypted packets to be sent to wireguard peers by the underlay.
    pub to_peers: underlay_router::outbound::Result,

    /// Encrypted disco packets to be handled externally.
    pub disco: Vec<PacketMut>,

    /// STUN packets to be handled externally.
    pub stun: Vec<PacketMut>,
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use ts_metrics::registry::MetricsRegistry;
    use ts_packetfilter::{PacketInfo, filter::CapIter};
    use ts_transport::{OverlayTransportId, UnderlayTransportId};
    use ts_tunnel::PeerConfig;

    use super::*;

    const A_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
    const B_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
    /// Each node knows the other as peer 1.
    const PEER: PeerId = PeerId(1);
    const OVERLAY: OverlayTransportId = OverlayTransportId(0);

    struct AllowAll;

    impl ts_packetfilter::Filter for AllowAll {
        fn match_for(&self, _: &PacketInfo, _: CapIter) -> Option<&str> {
            Some("allow")
        }
    }

    struct Node {
        dp: DataPlane,
        registry: MetricsRegistry,
    }

    impl Node {
        fn new(key: NodeKeyPair, peer_key: ts_tunnel::NodePublicKey, peer_ip: Ipv4Addr) -> Self {
            let registry = MetricsRegistry::default();
            let mut dp = DataPlane::new(key, registry.register());

            dp.wireguard.upsert_peer(PeerConfig::new(
                ts_tunnel::PeerId(PEER.0),
                peer_key,
                [0; 32],
            ));

            let mut routes = ts_bart::Table::default();
            routes.insert(
                ipnet::IpNet::from(ipnet::Ipv4Net::new(peer_ip, 32).unwrap()),
                overlay_router::outbound::RouteAction::Wireguard(PEER),
            );
            dp.or_out.swap(routes);
            dp.ur_out.table.insert(
                PEER,
                (
                    UnderlayTransportId(0),
                    DynEndpoint::udp((peer_ip, 41641).into()),
                ),
            );

            Node { dp, registry }
        }

        fn metric(&self, name: &str) -> u64 {
            let name = format!("tsrs_network_{name}");
            self.registry
                .snapshot()
                .points()
                .iter()
                .find(|p| self.registry.get_metric_name(p.id) == Some(name.as_str()))
                .map(|p| p.value)
                .unwrap_or_else(|| panic!("no metric {name}"))
        }

        /// Delivers everything in `batches` to this node, as if received over a direct path.
        fn recv(&mut self, batches: underlay_router::outbound::Result) -> InboundResult {
            let ep = DynEndpoint::udp((B_IP, 41641).into());
            self.dp
                .process_inbound_from(&ep, batches.into_values().flatten())
        }
    }

    fn udp_packet(src: Ipv4Addr, dst: Ipv4Addr, payload: &[u8]) -> PacketMut {
        let builder =
            etherparse::PacketBuilder::ipv4(src.octets(), dst.octets(), 64).udp(1234, 5678);
        let mut buf = Vec::with_capacity(builder.size(payload.len()));
        builder.write(&mut buf, payload).unwrap();
        PacketMut::from(buf.as_slice())
    }

    fn pair() -> (Node, Node) {
        let (a_key, b_key) = (NodeKeyPair::random(), NodeKeyPair::random());
        let a = Node::new(a_key.clone(), b_key.public, B_IP);
        let b = Node::new(b_key, a_key.public, A_IP);
        (a, b)
    }

    /// Sends one packet from `a` to `b` over an established session. Returns the encrypted batch
    /// addressed to `b`, undelivered.
    fn encrypt_a_to_b(a: &mut Node, payload: &[u8]) -> underlay_router::outbound::Result {
        let out = a.dp.process_outbound(vec![udp_packet(A_IP, B_IP, payload)]);
        assert_eq!(
            a.metric("drop_queued_no_session"),
            1,
            "session should be up"
        );
        out.to_peers
    }

    #[test]
    fn outbound_no_route_and_batches() {
        let (mut a, _b) = pair();

        let pkts = vec![
            udp_packet(A_IP, Ipv4Addr::new(8, 8, 8, 8), b"x"),
            udp_packet(A_IP, Ipv4Addr::new(8, 8, 4, 4), b"y"),
        ];
        let bytes = total_len(&pkts) as u64;
        let out = a.dp.process_outbound(pkts);
        assert!(out.to_peers.is_empty());

        assert_eq!(a.metric("from_overlay_batches"), 1);
        assert_eq!(a.metric("from_overlay_pkts"), 2);
        assert_eq!(a.metric("from_overlay_bytes"), bytes);
        assert_eq!(a.metric("drop_no_route"), 2);
        assert_eq!(a.metric("encrypted_pkts"), 0);
    }

    #[test]
    fn handshake_queue_and_inbound_drops() {
        let (mut a, mut b) = pair();

        // No session yet: the packet is queued and a handshake initiation goes out.
        let out =
            a.dp.process_outbound(vec![udp_packet(A_IP, B_IP, b"first")]);
        assert_eq!(a.metric("drop_queued_no_session"), 1);
        assert_eq!(a.metric("underlay_tx_direct_batches"), 1);
        assert_eq!(a.metric("underlay_tx_direct_pkts"), 1);
        assert_eq!(a.metric("underlay_tx_derp_pkts"), 0);

        // Finish the handshake; a flushes its queue. b has no source filter entry for a.
        let resp = b.recv(out.to_peers);
        let data = a.recv(resp.to_peers).to_peers;
        assert_eq!(a.metric("encrypted_pkts"), 1);
        let res = b.recv(data);
        assert!(res.to_local.is_empty());
        assert_eq!(b.metric("underlay_rx_direct_batches"), 2);
        assert_eq!(b.metric("underlay_rx_direct_pkts"), 2);
        assert_eq!(b.metric("decrypted_pkts"), 1);
        assert_eq!(b.metric("drop_src_filter"), 1);

        // Allow a's address from a: now the packet filter (drop all by default) rejects it.
        let mut src = ts_bart::Table::default();
        src.insert(
            ipnet::IpNet::from(ipnet::Ipv4Net::new(A_IP, 32).unwrap()),
            PEER,
        );
        b.dp.src_filter_in = Arc::new(src);
        let data = encrypt_a_to_b(&mut a, b"second");
        assert_eq!(a.metric("encrypted_pkts"), 2);
        b.recv(data);
        assert_eq!(b.metric("drop_packet_filter"), 1);

        // Allow everything through the filter: no inbound overlay route yet.
        b.dp.packet_filter = Arc::new(AllowAll);
        let data = encrypt_a_to_b(&mut a, b"third");
        b.recv(data);
        assert_eq!(b.metric("drop_no_route"), 1);

        // Add the route: the packet is delivered, and a replayed copy is rejected.
        let mut routes = ts_bart::Table::default();
        routes.insert(
            ipnet::IpNet::from(ipnet::Ipv4Net::new(B_IP, 32).unwrap()),
            overlay_router::inbound::RouteAction::ToOverlay(OVERLAY),
        );
        b.dp.or_in.swap(routes);
        let data = encrypt_a_to_b(&mut a, b"fourth");
        let res = b.recv(data.clone());
        assert_eq!(res.to_local[&OVERLAY].len(), 1);
        assert_eq!(b.metric("to_overlay_batches"), 1);
        assert_eq!(b.metric("to_overlay_pkts"), 1);
        assert_eq!(
            b.metric("to_overlay_bytes"),
            total_len(&res.to_local[&OVERLAY]) as u64
        );

        b.recv(data.clone());
        assert_eq!(b.metric("drop_replay_duplicate"), 1);
        assert_eq!(b.metric("drop_replay_too_old"), 0);

        // Corrupt the ciphertext of a fresh packet.
        let mut data = encrypt_a_to_b(&mut a, b"fifth");
        for pkts in data.values_mut() {
            for p in pkts {
                let last = p.len() - 1;
                p.as_mut()[last] ^= 0xff;
            }
        }
        b.recv(data);
        assert_eq!(b.metric("drop_decrypt"), 1);

        // A transport data message for a session b doesn't have.
        let mut bogus = PacketMut::new(32);
        bogus.as_mut()[0] = 4;
        bogus.as_mut()[4..8].copy_from_slice(&0xdead_beefu32.to_le_bytes());
        b.dp.process_inbound([bogus]);
        assert_eq!(b.metric("drop_unknown_session"), 1);

        assert_eq!(b.metric("drop_malformed"), 0);
        assert_eq!(b.metric("decrypted_pkts"), 4);
        assert_eq!(a.metric("encrypted_pkts"), 5);
    }
}
