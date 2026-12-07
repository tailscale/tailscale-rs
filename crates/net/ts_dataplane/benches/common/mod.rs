//! Shared setup for the `ts_dataplane` benchmarks.
//!
//! Builds two sans-io [`DataPlane`]s ("A" and "B") wired back to back, with a completed
//! WireGuard handshake between them, plus the packets and packet filters the benchmarks push
//! through them. Bench files include this with `mod common;`.
//!
//! - [`Case`] / [`cases`]: the benchmark parameter matrix (payload, batch, filter, peers).
//! - [`Pair::new`]: two connected dataplanes with `n_peers` peers configured on each side.
//! - [`configure_a`] / [`configure_b`]: the per-side configuration [`Pair::new`] applies, for
//!   benches that construct the dataplanes some other way (e.g. inside `async_tokio::DataPlane`).
//! - [`Pair::packets`]: a batch of cleartext IPv4/UDP packets from A to B.
//! - [`Pair::step`]: `process_outbound` on A, then `process_inbound` on B (the timed work).
//! - [`alloc`]: allocation counting around the timed work (C6).
//!
//! Only one peer on each side is real; the rest are configured (WireGuard peer, routes, source
//! filter, underlay endpoint) but never handshake, so the 1000-peer cases measure the cost of
//! larger per-peer tables, not of spreading traffic across peers.

#![allow(dead_code)]

pub mod alloc;

use std::{
    fmt,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
};

use ts_bart::RoutingTable;
use ts_dataplane::{
    DataPlane, DataplaneMetrics, InboundResult, overlay_router, underlay_router::outbound,
};
use ts_metrics::registry::MetricsRegistry;
use ts_packet::PacketMut;
use ts_packetfilter::{
    CheckingFilter, DstMatch, Filter, FilterStorageExt, HashbrownFilter, IpProto, PacketInfo, Rule,
    SrcMatch, filter::CapIter,
};
use ts_transport::{DynEndpoint, OverlayTransportId, PeerId, UnderlayTransportId};
use ts_tunnel::{NodeKeyPair, PeerConfig};

/// Payload sizes to benchmark: the full IP packet length, in bytes.
pub const PAYLOADS: [usize; 3] = [64, 1280, 8900];
/// Number of packets handed to the dataplane per call.
pub const BATCHES: [usize; 2] = [1, 64];
/// Number of peers configured on each dataplane.
pub const PEERS: [usize; 2] = [1, 1000];
/// Packet filters to benchmark.
pub const FILTERS: [FilterKind; 2] = [FilterKind::AllowAll, FilterKind::Rules];

/// Overlay (tailnet) address of dataplane A.
pub const A_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
/// Overlay (tailnet) address of dataplane B.
pub const B_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);

/// UDP source port of the generated packets.
pub const SRC_PORT: u16 = 40000;
/// UDP destination port of the generated packets (iperf3), allowed by [`realistic_rules`].
pub const DST_PORT: u16 = 5201;

/// The peer id each side uses for the other, real, side.
pub const LIVE_PEER: PeerId = PeerId(1);
/// Overlay transport that B delivers received packets to.
pub const OVERLAY: OverlayTransportId = OverlayTransportId(1);
/// Underlay transport both sides send encrypted packets to.
pub const UNDERLAY: UnderlayTransportId = UnderlayTransportId(1);

const IPV4_UDP_HEADERS: usize = 20 + 8;

/// Which packet filter B applies to inbound packets.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum FilterKind {
    /// [`AllowAllFilter`]: accepts every packet.
    AllowAll,
    /// The filter type `ts_runtime` uses (`CheckingFilter<HashbrownFilter, BartFilter>`),
    /// loaded with [`realistic_rules`].
    Rules,
}

impl fmt::Display for FilterKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FilterKind::AllowAll => "allow_all",
            FilterKind::Rules => "rules",
        })
    }
}

/// A packet filter that accepts every packet.
#[derive(Debug, Copy, Clone, Default)]
pub struct AllowAllFilter;

impl Filter for AllowAllFilter {
    fn match_for(&self, _info: &PacketInfo, _caps: CapIter) -> Option<&str> {
        Some("allow-all")
    }

    fn matches(&self, _info: &PacketInfo, _caps: CapIter) -> bool {
        true
    }
}

/// The filter type `ts_runtime` installs in the dataplane.
pub type RuntimeFilter = CheckingFilter<HashbrownFilter, ts_bart_packetfilter::BartFilter>;

/// One point in the benchmark parameter matrix.
#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub struct Case {
    /// Full IP packet length, in bytes.
    pub payload: usize,
    /// Packets per batch.
    pub batch: usize,
    /// The packet filter on B.
    pub filter: FilterKind,
    /// Peers configured on each side.
    pub peers: usize,
}

impl Case {
    /// Cleartext IP bytes per batch, for [`divan::counter::BytesCount`].
    pub fn bytes_per_batch(&self) -> usize {
        self.payload * self.batch
    }
}

impl fmt::Display for Case {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "payload={}/batch={}/filter={}/peers={}",
            self.payload, self.batch, self.filter, self.peers
        )
    }
}

/// The full parameter matrix: every combination of [`PAYLOADS`], [`BATCHES`], [`FILTERS`] and
/// [`PEERS`].
pub fn cases() -> Vec<Case> {
    itertools::iproduct!(PAYLOADS, BATCHES, FILTERS, PEERS)
        .map(|(payload, batch, filter, peers)| Case {
            payload,
            batch,
            filter,
            peers,
        })
        .collect()
}

/// Overlay address of extra (non-live) peer `id`.
fn extra_peer_ip(id: u32) -> Ipv4Addr {
    let [_, _, hi, lo] = id.to_be_bytes();
    Ipv4Addr::new(100, 65, hi, lo)
}

/// Underlay endpoint for peer `id`.
fn underlay_endpoint(id: u32) -> DynEndpoint {
    let [_, _, hi, lo] = id.to_be_bytes();
    DynEndpoint::udp(SocketAddr::from(([192, 0, 2, hi], 41641 + lo as u16)))
}

fn host(ip: Ipv4Addr) -> ipnet::IpNet {
    ipnet::Ipv4Net::from(ip).into()
}

/// A rule set shaped like a compiled tailnet policy, as seen by B.
///
/// Source prefixes cover every configured peer, so its size scales with `n_peers`. The rule
/// that admits the benchmark traffic (UDP to [`DST_PORT`]) is not the first one.
pub fn realistic_rules(n_peers: usize) -> Vec<Rule> {
    let all_protos = vec![IpProto::TCP, IpProto::UDP, IpProto::ICMP, IpProto::ICMPV6];
    let all_peers = std::iter::once(host(A_IP))
        .chain((2..=n_peers as u32).map(|id| host(extra_peer_ip(id))))
        .collect::<Vec<_>>();
    let me = vec![host(B_IP)];
    let any = vec!["0.0.0.0/0".parse().unwrap(), "::/0".parse().unwrap()];
    let src = |pfxs: Vec<ipnet::IpNet>| SrcMatch { pfxs, caps: vec![] };
    let dst = |ports: std::ops::RangeInclusive<u16>, ips: &Vec<ipnet::IpNet>| DstMatch {
        ports,
        ips: ips.clone(),
    };

    vec![
        // group:admin -> *:*
        Rule {
            src: src((1..=10)
                .map(|i| host(Ipv4Addr::new(100, 80, 0, i)))
                .collect()),
            protos: all_protos.clone(),
            dst: vec![dst(0..=65535, &any)],
        },
        // autogroup:member -> tag:server:22,80,443
        Rule {
            src: src(all_peers.clone()),
            protos: vec![IpProto::TCP],
            dst: vec![dst(22..=22, &me), dst(80..=80, &me), dst(443..=443, &me)],
        },
        // tag:monitoring -> tag:server:9100
        Rule {
            src: src(vec!["100.90.0.0/24".parse().unwrap()]),
            protos: vec![IpProto::TCP],
            dst: vec![dst(9100..=9100, &me)],
        },
        // tag:ci -> tag:server:8000-8999
        Rule {
            src: src(vec!["100.100.0.0/16".parse().unwrap()]),
            protos: vec![IpProto::TCP, IpProto::UDP],
            dst: vec![dst(8000..=8999, &me)],
        },
        // node capability grant
        Rule {
            src: SrcMatch {
                pfxs: vec![],
                caps: vec!["tailscale.com/cap/bench".into()],
            },
            protos: all_protos.clone(),
            dst: vec![dst(0..=65535, &me)],
        },
        // autogroup:member -> tag:server:5201 (the benchmark traffic)
        Rule {
            src: src(all_peers.clone()),
            protos: vec![IpProto::TCP, IpProto::UDP],
            dst: vec![dst(DST_PORT..=DST_PORT, &me)],
        },
        // ping from anyone in the tailnet
        Rule {
            src: src(vec!["100.64.0.0/10".parse().unwrap()]),
            protos: vec![IpProto::ICMP, IpProto::ICMPV6],
            dst: vec![dst(0..=65535, &me)],
        },
    ]
}

/// Build the packet filter B uses for `kind`.
pub fn make_filter(kind: FilterKind, n_peers: usize) -> Arc<dyn Filter + Send + Sync> {
    match kind {
        FilterKind::AllowAll => Arc::new(AllowAllFilter),
        FilterKind::Rules => {
            let mut filter = RuntimeFilter::default();
            filter.insert(
                ts_packetfilter::DEFAULT_RULESET_NAME,
                realistic_rules(n_peers),
            );
            Arc::new(filter)
        }
    }
}

/// Build one IPv4/UDP packet from `src` to `dst` with a total IP length of `len` bytes.
///
/// # Panics
///
/// If `len` is too small to hold the IPv4 and UDP headers.
pub fn udp_packet(src: Ipv4Addr, dst: Ipv4Addr, len: usize) -> PacketMut {
    let payload_len = len
        .checked_sub(IPV4_UDP_HEADERS)
        .expect("packet too small for headers");
    let payload = (0..payload_len).map(|i| i as u8).collect::<Vec<_>>();

    let mut buf = Vec::with_capacity(len);
    etherparse::PacketBuilder::ipv4(src.octets(), dst.octets(), 64)
        .udp(SRC_PORT, DST_PORT)
        .write(&mut buf, &payload)
        .unwrap();
    assert_eq!(buf.len(), len);

    PacketMut::from(buf)
}

/// Flatten an underlay routing result into the packets on the wire.
pub fn wire_packets(res: outbound::Result) -> Vec<PacketMut> {
    res.into_values().flatten().collect()
}

/// Count the packets delivered to overlay transports.
pub fn delivered(res: &overlay_router::inbound::Result) -> usize {
    res.values().map(Vec::len).sum()
}

/// Two dataplanes, A and B, connected back to back with a completed handshake.
pub struct Pair {
    /// The sending side.
    pub a: DataPlane,
    /// The receiving side.
    pub b: DataPlane,
    /// Registry holding both dataplanes' metrics.
    pub metrics: MetricsRegistry,
}

impl Pair {
    /// Build both dataplanes with `n_peers` peers each, install `filter` on B, and complete a
    /// WireGuard handshake between A and B.
    ///
    /// # Panics
    ///
    /// If `n_peers` is zero or the handshake doesn't complete.
    pub fn new(n_peers: usize, filter: FilterKind) -> Self {
        assert!(n_peers >= 1, "need at least the live peer");

        let metrics = MetricsRegistry::default();
        let key_a = NodeKeyPair::random();
        let key_b = NodeKeyPair::random();

        let mut a = DataPlane::new(key_a.clone(), metrics.register::<DataplaneMetrics>());
        let mut b = DataPlane::new(key_b.clone(), metrics.register::<DataplaneMetrics>());

        configure_a(&mut a, key_b.public, n_peers, UNDERLAY);
        configure_b(&mut b, key_a.public, n_peers, filter, OVERLAY, UNDERLAY);

        let mut pair = Pair { a, b, metrics };
        pair.handshake();
        pair
    }

    /// Run the handshake by sending one packet from A to B and shuttling messages between the
    /// two until both sides go quiet.
    fn handshake(&mut self) {
        let probe = udp_packet(A_IP, B_IP, 64);
        let mut a_to_b = wire_packets(self.a.process_outbound(vec![probe]).to_peers);
        let mut got = 0;

        for _ in 0..8 {
            if a_to_b.is_empty() {
                break;
            }

            let res = self.b.process_inbound(std::mem::take(&mut a_to_b));
            got += delivered(&res.to_local);
            let b_to_a = wire_packets(res.to_peers);
            if b_to_a.is_empty() {
                break;
            }

            let res = self.a.process_inbound(b_to_a);
            a_to_b = wire_packets(res.to_peers);
        }

        assert_eq!(got, 1, "handshake did not deliver the probe packet");

        // Make sure a full batch goes straight through without any further handshaking.
        let batch = self.packets(1280, 64);
        let res = self.step(batch);
        assert_eq!(
            delivered(&res.to_local),
            64,
            "post-handshake batch not delivered"
        );
        assert!(res.to_peers.is_empty(), "unexpected packets from B to A");
    }

    /// A batch of `batch` IPv4/UDP packets from A to B, each `payload` bytes long.
    pub fn packets(&self, payload: usize, batch: usize) -> Vec<PacketMut> {
        let pkt = udp_packet(A_IP, B_IP, payload);
        vec![pkt; batch]
    }

    /// Encrypt `packets` on A and decrypt them on B: the work each benchmark iteration times.
    pub fn step(&mut self, packets: Vec<PacketMut>) -> InboundResult {
        let out = self.a.process_outbound(packets);
        self.b.process_inbound(out.to_peers.into_values().flatten())
    }
}

/// Configure `a` as the sending side: the live peer (`b_key`, routed via `underlay`), plus
/// `n_peers - 1` extra peers, and overlay routes to all of them.
///
/// Shared by the sans-io [`Pair`] and benches that wrap the dataplane (e.g. `async_tokio`),
/// which pass in the transport ids they allocated.
pub fn configure_a(
    a: &mut DataPlane,
    b_key: ts_tunnel::NodePublicKey,
    n_peers: usize,
    underlay: UnderlayTransportId,
) {
    configure_peers(a, b_key, n_peers, underlay);

    let mut or_out = ts_bart::Table::default();
    for id in 1..=n_peers as u32 {
        let ip = if id == LIVE_PEER.0 {
            B_IP
        } else {
            extra_peer_ip(id)
        };
        or_out.insert(
            host(ip),
            overlay_router::outbound::RouteAction::Wireguard(PeerId(id)),
        );
    }
    a.or_out.swap(or_out);
}

/// Configure `b` as the receiving side: the live peer (`a_key`, routed via `underlay`), plus
/// `n_peers - 1` extra peers, the source filter for all of them, an inbound route delivering
/// [`B_IP`] to `overlay`, and the packet filter for `filter`.
///
/// See [`configure_a`].
pub fn configure_b(
    b: &mut DataPlane,
    a_key: ts_tunnel::NodePublicKey,
    n_peers: usize,
    filter: FilterKind,
    overlay: OverlayTransportId,
    underlay: UnderlayTransportId,
) {
    configure_peers(b, a_key, n_peers, underlay);

    let mut src_filter = ts_bart::Table::default();
    for id in 1..=n_peers as u32 {
        let ip = if id == LIVE_PEER.0 {
            A_IP
        } else {
            extra_peer_ip(id)
        };
        src_filter.insert(host(ip), PeerId(id));
    }
    b.src_filter_in = Arc::new(src_filter);

    let mut or_in = ts_bart::Table::default();
    or_in.insert(
        host(B_IP),
        overlay_router::inbound::RouteAction::ToOverlay(overlay),
    );
    b.or_in.swap(or_in);

    b.packet_filter = make_filter(filter, n_peers);
}

/// Add the live peer (`live_key`) and `n_peers - 1` extra peers with random keys to `dp`.
fn configure_peers(
    dp: &mut DataPlane,
    live_key: ts_tunnel::NodePublicKey,
    n_peers: usize,
    underlay: UnderlayTransportId,
) {
    assert!(n_peers >= 1, "need at least the live peer");

    let psk = [0; 32];
    configure_peer(dp, LIVE_PEER, live_key, psk, underlay);
    for id in 2..=n_peers as u32 {
        configure_peer(dp, PeerId(id), NodeKeyPair::random().public, psk, underlay);
    }
}

/// Add a peer to `dp`: its WireGuard config and underlay route.
///
/// Overlay routes and the source filter are set separately, since they're replaced wholesale.
fn configure_peer(
    dp: &mut DataPlane,
    id: PeerId,
    key: ts_tunnel::NodePublicKey,
    psk: [u8; 32],
    underlay: UnderlayTransportId,
) {
    let prev = dp
        .wireguard
        .upsert_peer(PeerConfig::new(ts_tunnel::PeerId(id.0), key, psk));
    assert!(prev.is_none());
    dp.ur_out
        .table
        .insert(id, (underlay, underlay_endpoint(id.0)));
}
