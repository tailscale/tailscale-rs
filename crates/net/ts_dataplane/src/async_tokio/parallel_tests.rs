//! Dataplane-level tests of the crypto workers: the same traffic through dataplanes with and
//! without workers must come out the same.

use std::{
    collections::{BTreeMap, HashSet},
    net::Ipv4Addr,
    sync::{
        Arc, Mutex as StdMutex,
        atomic::{AtomicU64, AtomicUsize},
    },
    time::Duration,
};

use ts_bart::RoutingTable;
use ts_metrics::registry::MetricsRegistry;
use ts_packetfilter::{PacketInfo, filter::CapIter};
use ts_tunnel::PeerConfig;

use super::*;
use crate::overlay_router;

const A_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
const B_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
/// Each node knows the other as peer 1.
const PEER: PeerId = PeerId(1);

struct AllowAll;

impl ts_packetfilter::Filter for AllowAll {
    fn match_for(&self, _: &PacketInfo, _: CapIter) -> Option<&str> {
        Some("allow")
    }
}

/// One side of a [`Pair`].
struct Node {
    dp: Arc<DataPlane>,
    registry: MetricsRegistry,
    overlay_id: OverlayTransportId,
    overlay_in: Tx<FromOverlay>,
    overlay_out: Rx<ToOverlay>,
    _side: (Rx<DiscoBatch>, Rx<StunBatch>, watch::Receiver<ActivePeers>),
}

impl Node {
    fn metric(&self, name: &str) -> u64 {
        self.registry
            .snapshot()
            .points()
            .iter()
            .filter(|p| self.registry.get_metric_name(p.id) == Some(name))
            .map(|p| p.value)
            .sum()
    }

    fn send(&self, packets: Vec<PacketMut>) {
        self.overlay_in.send((self.overlay_id, packets)).unwrap();
    }
}

/// What went from one node to the other, through its forwarder or its sink.
struct Wire {
    /// Receiver IDs of transport data messages.
    receiver_ids: StdMutex<HashSet<u32>>,
    /// Keepalives (empty transport data messages), with the virtual time they were sent.
    keepalives: StdMutex<Vec<Duration>>,
    /// Handshake initiations.
    initiations: AtomicUsize,
    /// Transport data messages with a payload that went through the forwarder (the transport's
    /// queue).
    queued_data: AtomicUsize,
    /// Packets that went through the sink, if the sending node has one. All are data.
    sink_pkts: AtomicUsize,
    /// Times the sink gave up waiting because the dataplane was stopping.
    sink_stops: AtomicUsize,
    /// While set, the forwarder holds batches back, and the sink blocks.
    held: watch::Sender<bool>,
}

impl Wire {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            receiver_ids: StdMutex::default(),
            keepalives: StdMutex::default(),
            initiations: AtomicUsize::new(0),
            queued_data: AtomicUsize::new(0),
            sink_pkts: AtomicUsize::new(0),
            sink_stops: AtomicUsize::new(0),
            held: watch::Sender::new(false),
        })
    }

    fn hold(&self, hold: bool) {
        self.held.send_replace(hold);
    }

    fn record(&self, packets: &[PacketMut], t0: Instant, sink: bool) {
        for p in packets {
            match p.as_ref() {
                [1, ..] => {
                    self.initiations.fetch_add(1, Ordering::Relaxed);
                }
                [4, 0, 0, 0, a, b, c, d, ..] => {
                    let id = u32::from_le_bytes([*a, *b, *c, *d]);
                    self.receiver_ids.lock().unwrap().insert(id);
                    // Header and tag only: an empty plaintext.
                    if p.len() == 32 {
                        self.keepalives.lock().unwrap().push(t0.elapsed());
                    } else if !sink {
                        self.queued_data.fetch_add(1, Ordering::Relaxed);
                    }
                }
                _ => {}
            }
            if sink {
                assert!(
                    p.len() > 32 && p.as_ref()[0] == 4,
                    "only fast-path data goes through the sink"
                );
                self.sink_pkts.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

/// A sink that hands packets straight to the other node, as a socket would, blocking while its
/// wire is held.
struct TestSink(Arc<SinkInner>);

struct SinkInner {
    to: UnderlayTx,
    to_id: UnderlayTransportId,
    wire: Arc<Wire>,
    t0: Instant,
}

impl UnderlaySink for TestSink {
    fn writer(&self) -> Box<dyn UnderlaySinkWriter> {
        Box::new(TestSink(self.0.clone()))
    }
}

impl UnderlaySinkWriter for TestSink {
    fn send(
        &mut self,
        ep: &DynEndpoint,
        packets: Vec<PacketMut>,
        stop: &dyn Fn() -> bool,
    ) -> Result<(), Vec<PacketMut>> {
        let s = &*self.0;
        while *s.wire.held.borrow() {
            if stop() {
                s.wire.sink_stops.fetch_add(1, Ordering::Relaxed);
                return Err(packets);
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        s.wire.record(&packets, s.t0, true);
        s.to.send((s.to_id, ep.clone(), packets)).map_err(|e| e.0.2)
    }
}

/// Two dataplanes connected back to back over in-memory underlays, with their run loops and
/// forwarders running as tasks.
struct Pair {
    a: Node,
    b: Node,
    a_to_b: Arc<Wire>,
    b_to_a: Arc<Wire>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Drop for Pair {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

async fn node(
    config: CryptoConfig,
    key: NodeKeyPair,
    peer_key: ts_tunnel::NodePublicKey,
    my_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
) -> (Node, UnderlayTransportId, UnderlayRx, UnderlayTx) {
    let registry = MetricsRegistry::default();
    let (dp, disco, stun, active) = DataPlane::with_crypto(key, registry.register(), config);
    let (overlay_id, overlay_in, overlay_out) = dp.new_overlay_transport().await;
    let (underlay_id, underlay_out, underlay_in) = dp.new_underlay_transport().await;
    {
        let mut inner = dp.inner().await;
        inner.wireguard.upsert_peer(PeerConfig::new(
            ts_tunnel::PeerId(PEER.0),
            peer_key,
            [0; 32],
        ));

        let host = |ip: Ipv4Addr| ipnet::IpNet::from(ipnet::Ipv4Net::new(ip, 32).unwrap());
        let mut out = ts_bart::Table::default();
        out.insert(
            host(peer_ip),
            overlay_router::outbound::RouteAction::Wireguard(PEER),
        );
        inner.or_out.swap(out);
        let mut inbound = ts_bart::Table::default();
        inbound.insert(
            host(my_ip),
            overlay_router::inbound::RouteAction::ToOverlay(overlay_id),
        );
        inner.or_in.swap(inbound);
        let mut src = ts_bart::Table::default();
        src.insert(host(peer_ip), PEER);
        inner.src_filter_in = Arc::new(src);
        inner.packet_filter = Arc::new(AllowAll);
        inner.ur_out.table.insert(
            PEER,
            (underlay_id, DynEndpoint::udp((peer_ip, 41641).into())),
        );
    }
    let node = Node {
        dp: Arc::new(dp),
        registry,
        overlay_id,
        overlay_in,
        overlay_out,
        _side: (disco, stun, active),
    };
    (node, underlay_id, underlay_out, underlay_in)
}

/// Move batches from one node's underlay output to the other's input, recording what passes.
async fn forward(
    mut from: UnderlayRx,
    to: UnderlayTx,
    to_id: UnderlayTransportId,
    wire: Arc<Wire>,
    t0: Instant,
) {
    let mut held = wire.held.subscribe();
    while let Some((ep, packets)) = from.recv().await {
        // Can't fail: `wire` holds the sender.
        let _held = held.wait_for(|h| !h).await;
        wire.record(&packets, t0, false);
        if to.send((to_id, ep, packets)).is_err() {
            return;
        }
    }
}

async fn pair(workers: usize) -> Pair {
    let config = CryptoConfig {
        workers,
        ..CryptoConfig::default()
    };
    pair_with(config.clone(), config).await
}

async fn pair_with(config_a: CryptoConfig, config_b: CryptoConfig) -> Pair {
    pair_with_sinks(config_a, config_b, (false, false)).await
}

/// [`pair_with`], with A's and B's workers sending through a [`TestSink`] where `sinks` says so.
async fn pair_with_sinks(
    config_a: CryptoConfig,
    config_b: CryptoConfig,
    sinks: (bool, bool),
) -> Pair {
    let (key_a, key_b) = (NodeKeyPair::random(), NodeKeyPair::random());
    let (a, a_id, a_out, a_in) = node(config_a, key_a.clone(), key_b.public, A_IP, B_IP).await;
    let (b, b_id, b_out, b_in) = node(config_b, key_b, key_a.public, B_IP, A_IP).await;
    let (a_to_b, b_to_a) = (Wire::new(), Wire::new());
    let t0 = Instant::now();
    for (on, from, from_id, to, to_id, wire) in [
        (sinks.0, &a, a_id, &b_in, b_id, &a_to_b),
        (sinks.1, &b, b_id, &a_in, a_id, &b_to_a),
    ] {
        if on {
            let sink = TestSink(Arc::new(SinkInner {
                to: to.clone(),
                to_id,
                wire: wire.clone(),
                t0,
            }));
            assert!(
                from.dp
                    .set_underlay_sink(from_id, Some(Arc::new(sink)))
                    .await
            );
        }
    }
    let tasks = vec![
        tokio::spawn(run(a.dp.clone())),
        tokio::spawn(run(b.dp.clone())),
        tokio::spawn(forward(a_out, b_in, b_id, a_to_b.clone(), t0)),
        tokio::spawn(forward(b_out, a_in, a_id, b_to_a.clone(), t0)),
    ];
    Pair {
        a,
        b,
        a_to_b,
        b_to_a,
        tasks,
    }
}

/// The kinds of inner flow in the workload: their worker hashing differs.
#[derive(Clone, Copy, Debug)]
enum Proto {
    Udp(u16),
    Tcp(u16),
    Icmp(u16),
}

const FLOWS: [Proto; 6] = [
    Proto::Udp(1000),
    Proto::Udp(1001),
    Proto::Udp(1002),
    Proto::Tcp(2000),
    Proto::Tcp(2001),
    Proto::Icmp(7),
];

/// A packet of flow `flow` carrying sequence number `seq` in its last bytes. Lengths vary, so
/// padding and unpadding are exercised.
fn packet(src: Ipv4Addr, dst: Ipv4Addr, flow: usize, seq: u32) -> PacketMut {
    let mut payload = vec![0xab; seq as usize % 37];
    payload.extend_from_slice(&(flow as u16).to_be_bytes());
    payload.extend_from_slice(&seq.to_be_bytes());
    let ip = etherparse::PacketBuilder::ipv4(src.octets(), dst.octets(), 64);
    let mut buf = vec![];
    match FLOWS[flow] {
        Proto::Udp(port) => {
            let b = ip.udp(port, 5000);
            b.write(&mut buf, &payload).unwrap();
        }
        Proto::Tcp(port) => {
            let b = ip.tcp(port, 5001, seq, 1000);
            b.write(&mut buf, &payload).unwrap();
        }
        Proto::Icmp(id) => {
            let b = ip.icmpv4_echo_request(id, seq as u16);
            b.write(&mut buf, &payload).unwrap();
        }
    }
    PacketMut::from(buf.as_slice())
}

/// Each flow's sequence numbers, in delivery order.
type Delivered = BTreeMap<u16, Vec<u32>>;

fn record(into: &mut Delivered, packets: &[PacketMut]) {
    for p in packets {
        let b = p.as_ref();
        let tail = &b[b.len() - 6..];
        let flow = u16::from_be_bytes([tail[0], tail[1]]);
        let seq = u32::from_be_bytes([tail[2], tail[3], tail[4], tail[5]]);
        into.entry(flow).or_default().push(seq);
    }
}

/// Wait (in real time) until `node` has delivered `n` more packets, recording them.
async fn collect(node: &mut Node, into: &mut Delivered, n: usize) {
    let mut got = 0;
    while got < n {
        let batch = tokio::time::timeout(Duration::from_secs(10), node.overlay_out.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out with {got} of {n} packets"))
            .expect("dataplane stopped");
        got += batch.len();
        record(into, &batch);
    }
    assert_eq!(got, n, "more packets than sent");
}

/// Send `per_flow` packets of every flow from `node`, starting at sequence number `from`, in
/// batches of mixed sizes (mostly one packet, as the netstack sends).
fn send_phase(node: &Node, src: Ipv4Addr, dst: Ipv4Addr, from: u32, per_flow: u32) -> usize {
    let mut batch = vec![];
    let mut n = 0;
    for seq in from..from + per_flow {
        for flow in 0..FLOWS.len() {
            batch.push(packet(src, dst, flow, seq));
            n += 1;
            if seq % 5 != 0 || batch.len() >= 8 {
                node.send(core::mem::take(&mut batch));
            }
        }
    }
    if !batch.is_empty() {
        node.send(batch);
    }
    n
}

/// What one run of [`mixed_workload`] observed.
#[derive(Debug, PartialEq)]
struct Outcome {
    at_b: Delivered,
    at_a: Delivered,
}

/// Bidirectional traffic over several flows: packets queued before the handshake (slow path),
/// then steady traffic, then a key rotation mid-stream, then more traffic on the new session.
async fn mixed_workload(workers: usize) -> (Outcome, Pair) {
    mixed_workload_on(pair(workers).await).await
}

/// [`mixed_workload`] on a given pair.
async fn mixed_workload_on(mut p: Pair) -> (Outcome, Pair) {
    // The dataplanes' clock: real time plus an offset the test moves to make rotation due, so
    // timers stay far in the (real) future and nothing but traffic drives the sessions.
    let offset = Arc::new(AtomicU64::new(0));
    for node in [&p.a, &p.b] {
        let offset = offset.clone();
        node.dp.inner().await.set_clock(move || {
            std::time::Instant::now() + Duration::from_secs(offset.load(Ordering::Relaxed))
        });
    }
    let (mut at_a, mut at_b) = (Delivered::new(), Delivered::new());

    // Before any session: queued by the endpoint, flushed after the handshake.
    let n = send_phase(&p.a, A_IP, B_IP, 0, 5);
    collect(&mut p.b, &mut at_b, n).await;

    // Steady traffic both ways.
    let n_ab = send_phase(&p.a, A_IP, B_IP, 5, 150);
    let n_ba = send_phase(&p.b, B_IP, A_IP, 0, 150);
    collect(&mut p.b, &mut at_b, n_ab).await;
    collect(&mut p.a, &mut at_a, n_ba).await;
    assert_eq!(p.a_to_b.receiver_ids.lock().unwrap().len(), 1);

    // Rotation is due: A's next send starts a handshake while traffic keeps flowing.
    offset.store(125, Ordering::Relaxed);
    let mut n_ab = 0;
    let mut n_ba = 0;
    for round in 0..10 {
        n_ab += send_phase(&p.a, A_IP, B_IP, 155 + round * 20, 20);
        n_ba += send_phase(&p.b, B_IP, A_IP, 150 + round * 20, 20);
        tokio::task::yield_now().await;
    }
    collect(&mut p.b, &mut at_b, n_ab).await;
    collect(&mut p.a, &mut at_a, n_ba).await;

    // And on the new session.
    let n_ab = send_phase(&p.a, A_IP, B_IP, 355, 50);
    let n_ba = send_phase(&p.b, B_IP, A_IP, 350, 50);
    collect(&mut p.b, &mut at_b, n_ab).await;
    collect(&mut p.a, &mut at_a, n_ba).await;

    assert!(p.a_to_b.initiations.load(Ordering::Relaxed) >= 2);
    assert!(
        p.a_to_b.receiver_ids.lock().unwrap().len() >= 2,
        "A should have rotated onto a new session"
    );

    (Outcome { at_b, at_a }, p)
}

/// Every flow delivered exactly its sequence numbers, in order.
fn check_in_order(d: &Delivered, per_flow: u32) {
    assert_eq!(d.len(), FLOWS.len());
    for (flow, seqs) in d {
        assert_eq!(
            *seqs,
            (0..per_flow).collect::<Vec<_>>(),
            "flow {flow} out of order or incomplete"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn workers_deliver_the_same_packets_in_the_same_order() {
    let (inline, p0) = mixed_workload(0).await;
    let (parallel, p4) = mixed_workload(4).await;

    check_in_order(&inline.at_b, 405);
    check_in_order(&inline.at_a, 400);
    assert_eq!(inline, parallel);

    // The inline dataplane did it all on the slow path; the parallel one mostly on the fast
    // path, with handshakes and session confirmation on the slow path.
    for node in [&p0.a, &p0.b] {
        assert_eq!(node.metric("tsrs_network_rx_fast_pkts"), 0);
        assert_eq!(node.metric("tsrs_network_tx_fast_pkts"), 0);
        assert_eq!(node.metric("tsrs_crypto_workers"), 0);
    }
    for node in [&p4.a, &p4.b] {
        assert_eq!(node.metric("tsrs_crypto_workers"), 4);
        assert!(node.metric("tsrs_network_rx_fast_pkts") > 0);
        assert!(node.metric("tsrs_network_rx_slow_pkts") > 0);
        assert!(node.metric("tsrs_network_tx_fast_pkts") > 0);
        assert!(node.metric("tsrs_crypto_open_chunks") > 0);
        assert!(node.metric("tsrs_crypto_seal_chunks") > 0);
    }
    // Nothing was lost or rejected in either.
    for node in [&p0.a, &p0.b, &p4.a, &p4.b] {
        check_no_drops(node);
    }
}

/// Nothing was lost or rejected.
fn check_no_drops(node: &Node) {
    for drop in [
        "drop_ingress_full",
        "drop_egress_full",
        "drop_replay_duplicate",
        "drop_replay_too_old",
        "drop_decrypt",
        "drop_unknown_session",
        "drop_src_filter",
        "drop_packet_filter",
        "drop_no_route",
        "drop_malformed",
    ] {
        assert_eq!(node.metric(&format!("tsrs_network_{drop}")), 0, "{drop}");
    }
}

/// Workers sending through sinks deliver the same packets in the same order as the inline
/// dataplane. Only fast-path data goes through a sink: handshakes, keepalives and data the
/// dataplane task sends itself (here, what was queued before the first handshake) go through the
/// transport's queue. A node without a sink queues everything.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sinks_deliver_the_same_packets_in_the_same_order() {
    let (inline, _p0) = mixed_workload(0).await;
    let config = CryptoConfig {
        workers: 4,
        ..CryptoConfig::default()
    };
    for sinks in [(true, true), (false, true)] {
        let pair = pair_with_sinks(config.clone(), config.clone(), sinks).await;
        let (outcome, p) = mixed_workload_on(pair).await;
        assert_eq!(inline, outcome, "sinks {sinks:?}");

        for (node, wire, sink) in [(&p.a, &p.a_to_b, sinks.0), (&p.b, &p.b_to_a, sinks.1)] {
            let sink_pkts = wire.sink_pkts.load(Ordering::Relaxed) as u64;
            assert_eq!(node.metric("tsrs_crypto_sink_pkts"), sink_pkts);
            if sink {
                // Unless a session expires under a worker (none does here), every packet sealed
                // on the fast path goes through the sink.
                assert!(sink_pkts > 0);
                assert_eq!(node.metric("tsrs_crypto_seal_fallback_pkts"), 0);
                assert_eq!(node.metric("tsrs_crypto_seal_pkts"), sink_pkts);
            } else {
                assert_eq!(sink_pkts, 0);
            }
            check_no_drops(node);
        }
        // The handshakes went through the queue, and so did the data A queued before the first
        // one, which its dataplane task sent.
        assert!(p.a_to_b.initiations.load(Ordering::Relaxed) >= 2);
        assert!(p.a_to_b.queued_data.load(Ordering::Relaxed) >= 5 * FLOWS.len());
        if sinks.1 {
            assert_eq!(p.b_to_a.queued_data.load(Ordering::Relaxed), 0);
        }
    }
}

/// A sink that blocks pushes back on the dataplane: once the tx budget is full of packets
/// waiting for blocked workers, the dataplane stops reading its overlay. Nothing is dropped,
/// and everything arrives in order once the sink unblocks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_sink_pushes_back_without_drops() {
    let small = CryptoConfig {
        workers: 2,
        tx_packets: 8,
        ..CryptoConfig::default()
    };
    let mut p = pair_with_sinks(small, CryptoConfig::inline(), (true, false)).await;
    let mut at_b = Delivered::new();
    p.a.send(vec![packet(A_IP, B_IP, 0, 0)]);
    collect(&mut p.b, &mut at_b, 1).await;

    p.a_to_b.hold(true);
    let n = 300;
    for seq in 1..=n {
        p.a.send(vec![packet(A_IP, B_IP, (seq % 3) as usize, seq)]);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    // The workers hold at most the budget (plus the batch that reached it); the rest waits in
    // the overlay queue.
    assert!(p.a.metric("tsrs_dataplane_steps_tx_full") > 0);
    let peak = p.a.metric("tsrs_queue_crypto_tx_pkts_peak");
    assert!(
        (1..=8 + OVERLAY_COALESCE_PKTS as u64).contains(&peak),
        "peak {peak}"
    );
    assert!(p.a.metric("tsrs_dataplane_overlay_down_pkts") < u64::from(n));

    p.a_to_b.hold(false);
    collect(&mut p.b, &mut at_b, n as usize).await;
    for (flow, seqs) in &at_b {
        let want: Vec<u32> = (0..=n).filter(|s| s % 3 == u32::from(*flow)).collect();
        assert_eq!(*seqs, want, "flow {flow}");
    }
    assert_eq!(p.a_to_b.sink_pkts.load(Ordering::Relaxed), n as usize);
    check_no_drops(&p.a);
    check_no_drops(&p.b);
}

/// Once a transport's sink is removed, workers queue for the transport again, and let go of
/// their writers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removed_sink_is_no_longer_used() {
    let config = CryptoConfig {
        workers: 2,
        ..CryptoConfig::default()
    };
    let mut p = pair_with_sinks(config, CryptoConfig::inline(), (true, false)).await;
    let mut at_b = Delivered::new();
    let send = |p: &Pair, seqs: core::ops::Range<u32>| {
        for seq in seqs {
            p.a.send(vec![packet(A_IP, B_IP, (seq % 3) as usize, seq)]);
        }
    };
    // The first packet waits for the handshake (the endpoint only queues so many).
    send(&p, 0..1);
    collect(&mut p.b, &mut at_b, 1).await;
    send(&p, 1..50);
    collect(&mut p.b, &mut at_b, 49).await;
    let via_sink = p.a_to_b.sink_pkts.load(Ordering::Relaxed);
    assert!(via_sink > 0);

    let sink = |p: &Pair| {
        p.a.dp
            .crypto
            .as_ref()
            .unwrap()
            .shared
            .snapshot
            .load()
            .underlay
            .values()
            .find_map(|q| q.sink.clone())
            .unwrap()
    };
    let weak = Arc::downgrade(&sink(&p));
    let a_id =
        *p.a.dp
            .core_state
            .lock()
            .await
            .underlay_transports
            .keys()
            .next()
            .unwrap();
    assert!(p.a.dp.set_underlay_sink(a_id, None).await);
    send(&p, 50..100);
    collect(&mut p.b, &mut at_b, 50).await;
    assert_eq!(p.a_to_b.sink_pkts.load(Ordering::Relaxed), via_sink);
    for (flow, seqs) in &at_b {
        let want: Vec<u32> = (0..100).filter(|s| s % 3 == u32::from(*flow)).collect();
        assert_eq!(*seqs, want, "flow {flow}");
    }
    // The workers that sealed since have dropped their writers. With two workers and three
    // flows, both did.
    assert_eq!(weak.strong_count(), 0, "writers still held");
}

/// A worker blocked in a sink gives up when the dataplane is dropped, rather than keeping the
/// drop (which joins the workers) waiting forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_sink_stops_at_shutdown() {
    let config = CryptoConfig {
        workers: 1,
        ..CryptoConfig::default()
    };
    let mut p = pair_with_sinks(config, CryptoConfig::inline(), (true, false)).await;
    let mut at_b = Delivered::new();
    p.a.send(vec![packet(A_IP, B_IP, 0, 0)]);
    collect(&mut p.b, &mut at_b, 1).await;

    p.a_to_b.hold(true);
    p.a.send(vec![packet(A_IP, B_IP, 0, 1)]);
    let wire = p.a_to_b.clone();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(wire.sink_stops.load(Ordering::Relaxed), 0);

    // Drop every handle on A's dataplane: the pair's, and (once aborted) its run task's. The
    // last one stops and joins the worker, which has to give up on the sink for that to finish.
    drop(p);
    tokio::time::timeout(Duration::from_secs(10), async {
        while wire.sink_stops.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("worker still blocked in the sink");
    assert_eq!(wire.sink_stops.load(Ordering::Relaxed), 1);
}

/// Run the dataplanes until nothing more happens, without letting tokio's paused clock advance
/// on its own: yielding keeps the runtime busy, and the short sleeps give worker threads time.
async fn settle() {
    for _ in 0..40 {
        tokio::task::yield_now().await;
        std::thread::sleep(Duration::from_micros(100));
    }
}

/// Advance tokio's paused clock by `by`, in steps, settling after each.
async fn advance(by: Duration) {
    let step = Duration::from_millis(250);
    let mut left = by;
    while !left.is_zero() {
        let d = left.min(step);
        tokio::time::advance(d).await;
        left -= d;
        settle().await;
    }
}

/// Wait for `node` to deliver one packet, without letting the clock advance.
async fn deliver_one(node: &mut Node) {
    for _ in 0..10_000 {
        if let Ok(batch) = node.overlay_out.try_recv() {
            assert_eq!(batch.len(), 1);
            return;
        }
        settle().await;
    }
    panic!("packet not delivered");
}

/// The keepalives each side sent, by virtual time, for traffic only from A to B.
async fn keepalive_timeline(workers: usize) -> (Vec<Duration>, Vec<Duration>, u64) {
    let mut p = pair(workers).await;

    // Handshake, and B confirms the session on the slow path, scheduling a keepalive.
    p.a.send(vec![packet(A_IP, B_IP, 0, 0)]);
    deliver_one(&mut p.b).await;
    advance(Duration::from_secs(20)).await;

    // Data on the established session: with workers, B decrypts it on the fast path, whose
    // doorbell must have B's endpoint schedule a keepalive just as receiving it would.
    p.a.send(vec![packet(A_IP, B_IP, 0, 1)]);
    deliver_one(&mut p.b).await;
    advance(Duration::from_secs(20)).await;

    let b_to_a = p.b_to_a.keepalives.lock().unwrap().clone();
    let a_to_b = p.a_to_b.keepalives.lock().unwrap().clone();
    let doorbell_steps = p.b.metric("tsrs_dataplane_steps_doorbell");
    (b_to_a, a_to_b, doorbell_steps)
}

#[tokio::test(start_paused = true)]
async fn doorbells_preserve_keepalives() {
    let (inline_b, inline_a, inline_bells) = keepalive_timeline(0).await;
    let (parallel_b, parallel_a, parallel_bells) = keepalive_timeline(4).await;

    // B sends a keepalive about 10s after each packet it receives, since it sends no data.
    let secs = |v: &[Duration]| v.iter().map(Duration::as_secs).collect::<Vec<_>>();
    assert_eq!(inline_b.len(), 2, "{:?}", secs(&inline_b));
    assert!((9..=12).contains(&inline_b[0].as_secs()));
    assert!((29..=32).contains(&inline_b[1].as_secs()));

    // The same with workers, to within the timer's slack.
    assert_eq!(secs(&parallel_b), secs(&inline_b));
    assert_eq!(secs(&parallel_a), secs(&inline_a));
    assert_eq!(inline_bells, 0);
    assert!(parallel_bells >= 1);
}

/// With the ring full, the dataplane stops taking underlay batches rather than dropping: they
/// wait in the ingress queue until the workers catch up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_ring_pushes_back_without_drops() {
    let small = CryptoConfig {
        workers: 2,
        ring_packets: 4,
        ..CryptoConfig::default()
    };
    let mut p = pair_with(CryptoConfig::inline(), small).await;
    let mut at_b = Delivered::new();
    p.a.send(vec![packet(A_IP, B_IP, 0, 0)]);
    collect(&mut p.b, &mut at_b, 1).await;

    // Hold A's packets, then release them all at once into B's ingress queue.
    p.a_to_b.hold(true);
    let n = 300;
    for seq in 1..=n {
        p.a.send(vec![packet(A_IP, B_IP, (seq % 3) as usize, seq)]);
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    p.a_to_b.hold(false);
    collect(&mut p.b, &mut at_b, n as usize).await;

    for (flow, seqs) in &at_b {
        let want: Vec<u32> = (0..=n).filter(|s| s % 3 == u32::from(*flow)).collect();
        assert_eq!(*seqs, want, "flow {flow}");
    }
    assert_eq!(p.b.metric("tsrs_network_drop_ingress_full"), 0);
    // Batches are single packets, so the ring never goes past its limit.
    let peak = p.b.metric("tsrs_queue_crypto_ring_pkts_peak");
    assert!((1..=4).contains(&peak), "peak {peak}");
}

/// One large batch from a peer is decrypted as several chunks of at most `MAX_FAST_RUN`, so it
/// spreads across workers, and still arrives in order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_batches_split_into_bounded_chunks() {
    let workers = CryptoConfig {
        workers: 2,
        ..CryptoConfig::default()
    };
    let mut p = pair_with(CryptoConfig::inline(), workers).await;
    let mut at_b = Delivered::new();
    p.a.send(vec![packet(A_IP, B_IP, 0, 0)]);
    collect(&mut p.b, &mut at_b, 1).await;
    let chunks_before = p.b.metric("tsrs_crypto_open_chunks");

    // One overlay batch at A becomes one underlay batch for B.
    let n = 3 * crate::MAX_FAST_RUN as u32 + 8;
    p.a_to_b.hold(true);
    p.a.send((1..=n).map(|seq| packet(A_IP, B_IP, 0, seq)).collect());
    tokio::time::sleep(Duration::from_millis(50)).await;
    p.a_to_b.hold(false);
    collect(&mut p.b, &mut at_b, n as usize).await;

    assert_eq!(at_b[&0], (0..=n).collect::<Vec<_>>());
    let chunks = p.b.metric("tsrs_crypto_open_chunks") - chunks_before;
    assert_eq!(chunks, 4, "chunks for one batch of {n}");
}

async fn run(dp: Arc<DataPlane>) {
    match dp.run().await {}
}
