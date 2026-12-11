//! TCP throughput through the runtime's whole netstack path, between two nodes in one process.
//!
//! Each node is what `ts_runtime` builds for a device, minus control: a netstack connected to an
//! async [`DataPlane`] by [`ts_runtime::netstack_io::connect`] (the code the netstack actor
//! uses), with crypto workers that send through a [`UnderlaySink`] on a loopback UDP socket
//! (UDP GSO), and a reader that receives with `recvmmsg` and UDP GRO behind soft ingress
//! reservations, as direct UDP does. The nodes have a WireGuard session between them.
//!
//! `--streams` TCP connections carry data from B to A (and as many from A to B with `--bidir`).
//! The report covers the time after `--warmup`: payload throughput, process CPU, and for each
//! node how busy its monitored tasks were (`ts_runtime`'s task metrics: the netstack task, and
//! the relays where there are any) plus the dataplane's step accounting.
//!
//! ```sh
//! cargo bench -p ts_runtime --bench netstack_path -- --help
//! cargo bench -p ts_runtime --bench netstack_path -- --streams 16 --bidir
//! ```
//!
//! Other netstack settings are the runtime's, including its `TS_RS_BENCH_*` overrides.
//!
//! Everything shares one machine, so on a small one the result depends on scheduling: run it
//! several times, and compare against a baseline run in the same conditions.

use std::{
    collections::BTreeMap,
    net::{Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::{Duration, Instant},
};

use clap::Parser;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::Mutex,
};
use ts_bart::RoutingTable;
use ts_dataplane::{
    DataplaneMetrics,
    async_tokio::{
        CryptoConfig, DataPlane, UnderlayRx, UnderlaySink, UnderlaySinkWriter, UnderlayTx,
    },
    overlay_router,
};
use ts_metrics::registry::MetricsRegistry;
use ts_netstack_smoltcp::{
    netcore::{self, NetstackControl},
    netsock::CreateSocket,
};
use ts_packet::PacketMut;
use ts_packetfilter::{Filter, PacketInfo, filter::CapIter};
use ts_transport::{DynEndpoint, OverlayTransportId, PeerId, UnderlayTransportId};
use ts_tunnel::{NodeKeyPair, PeerConfig};

/// TCP throughput through two in-process nodes' netstack paths.
#[derive(clap::Parser, Debug, Clone)]
struct Args {
    /// TCP connections per direction.
    #[arg(short = 'P', long, default_value_t = 8)]
    streams: usize,
    /// Also send from A to B.
    #[arg(long)]
    bidir: bool,
    /// Seconds to measure, after the warmup.
    #[arg(short, long, default_value_t = 5.0)]
    time: f64,
    /// Seconds to run before measuring.
    #[arg(long, default_value_t = 1.0)]
    warmup: f64,
    /// Netstack MTU.
    #[arg(long, default_value_t = 8800)]
    mtu: usize,
    /// TCP socket buffer size, bytes.
    #[arg(long, default_value_t = 1 << 20)]
    tcp_buffer: usize,
    /// Size of each application write, bytes.
    #[arg(short = 'l', long, default_value_t = 128 << 10)]
    len: usize,
    /// Tokio worker threads.
    #[arg(long, default_value_t = 4)]
    workers: usize,
    /// Crypto worker threads per node.
    #[arg(long, default_value_t = 1)]
    crypto_workers: usize,
    /// Passed by `cargo bench` to `harness = false` benches; ignored.
    #[arg(long, hide = true)]
    bench: bool,
    /// Bench name filters passed through by `cargo bench`; ignored.
    #[arg(hide = true)]
    _filters: Vec<String>,
}

const A_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
const B_IP: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 2);
const PORT: u16 = 5201;
/// The peer id each node uses for the other.
const PEER: PeerId = PeerId(1);

fn main() {
    let args = Args::parse();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.workers)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(run(args));
}

async fn run(args: Args) {
    let (key_a, key_b) = (NodeKeyPair::random(), NodeKeyPair::random());
    let sock_a = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let sock_b = StdUdpSocket::bind("127.0.0.1:0").unwrap();
    let (addr_a, addr_b) = (sock_a.local_addr().unwrap(), sock_b.local_addr().unwrap());

    let a = Node::new(
        &args,
        "a",
        key_a.clone(),
        sock_a,
        A_IP,
        (key_b.public, B_IP, addr_b),
    )
    .await;
    let b = Node::new(
        &args,
        "b",
        key_b,
        sock_b,
        B_IP,
        (key_a.public, A_IP, addr_a),
    )
    .await;

    let received = Arc::new(AtomicU64::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let mut tasks = vec![];
    for (from, to, to_ip) in [(&b, &a, A_IP), (&a, &b, B_IP)]
        .into_iter()
        .take(if args.bidir { 2 } else { 1 })
    {
        let listener = to
            .channel
            .tcp_listen(SocketAddr::from((to_ip, PORT)))
            .await
            .unwrap();
        for _ in 0..args.streams {
            let conn = from
                .channel
                .tcp_connect(from.ip.into(), None, SocketAddr::from((to_ip, PORT)))
                .await
                .unwrap();
            let accepted = listener.accept().await.unwrap();
            tasks.push(tokio::spawn(send(conn, args.len, stop.clone())));
            tasks.push(tokio::spawn(recv(accepted, args.len, received.clone())));
        }
    }

    tokio::time::sleep(Duration::from_secs_f64(args.warmup)).await;
    let start = Snapshot::take(&received, &[&a, &b]).await;
    tokio::time::sleep(Duration::from_secs_f64(args.time)).await;
    let end = Snapshot::take(&received, &[&a, &b]).await;
    stop.store(true, Relaxed);

    report(&args, &start, &end);
    std::process::exit(0);
}

/// One node: a netstack, its dataplane and its UDP underlay.
struct Node {
    ip: Ipv4Addr,
    name: &'static str,
    channel: netcore::Channel,
    metrics: MetricsRegistry,
    /// Watches the dataplane task, as the runtime's task metrics do.
    dataplane: tokio_metrics::TaskMonitor,
    _keep: Box<dyn std::any::Any + Send + Sync>,
}

impl Node {
    async fn new(
        args: &Args,
        name: &'static str,
        key: NodeKeyPair,
        sock: StdUdpSocket,
        ip: Ipv4Addr,
        (peer_key, peer_ip, peer_addr): (ts_tunnel::NodePublicKey, Ipv4Addr, SocketAddr),
    ) -> Self {
        let metrics = MetricsRegistry::default();
        let (dp, disco, stun, active) = DataPlane::with_crypto(
            key,
            metrics.register::<DataplaneMetrics>(),
            CryptoConfig {
                workers: args.crypto_workers,
                ..CryptoConfig::default()
            },
        );
        let dp = Arc::new(dp);
        let (ov_id, up, down) = dp.new_overlay_transport().await;
        let (ul_id, ul_rx, ul_tx) = dp.new_underlay_transport().await;
        configure(
            &mut *dp.inner().await,
            (peer_key, peer_ip, peer_addr),
            ip,
            ov_id,
            ul_id,
        );

        sock.set_nonblocking(true).unwrap();
        // As the runtime asks for its direct UDP sockets (it can also force past the sysctl cap).
        let sref = socket2::SockRef::from(&sock);
        sref.set_recv_buffer_size(7 << 20).unwrap();
        sref.set_send_buffer_size(7 << 20).unwrap();
        let sink = Arc::new(Sink(ts_udp::Socket::new(
            socket2::SockRef::from(&sock).try_clone().unwrap().into(),
            ts_udp::Mode::Gso,
        )));
        assert!(dp.set_underlay_sink(ul_id, Some(sink.clone())).await);
        let sock = Arc::new(tokio::net::UdpSocket::from_std(sock).unwrap());

        let io = ts_runtime::netstack_io::connect(
            netcore::Config {
                mtu: args.mtu,
                tcp_buffer_size: args.tcp_buffer,
                tcp_min_rto: Some(Duration::from_millis(200)),
                ..ts_runtime::netstack_io::runtime_config()
            },
            ov_id,
            up,
            Arc::new(Mutex::new(down)),
            &metrics,
        );
        for task in io.tasks {
            tokio::spawn(task);
        }
        io.channel.set_ips([ip.into()]).await.unwrap();

        let dataplane = tokio_metrics::TaskMonitor::new();
        {
            let dp = dp.clone();
            tokio::spawn(dataplane.instrument(async move { match dp.run().await {} }));
        }
        tokio::spawn(udp_tx(ul_rx, sink));
        tokio::spawn(udp_rx(sock, ul_tx, ul_id));

        Self {
            ip,
            name,
            channel: io.channel,
            metrics,
            dataplane,
            _keep: Box::new((dp, io.queues, disco, stun, active)),
        }
    }
}

/// Point `dp` at its one peer, and deliver traffic for `ip` to the netstack.
fn configure(
    dp: &mut ts_dataplane::DataPlane,
    (peer_key, peer_ip, peer_addr): (ts_tunnel::NodePublicKey, Ipv4Addr, SocketAddr),
    ip: Ipv4Addr,
    overlay: OverlayTransportId,
    underlay: UnderlayTransportId,
) {
    let host = |ip: Ipv4Addr| ipnet::IpNet::from(ipnet::Ipv4Net::from(ip));
    dp.wireguard.upsert_peer(PeerConfig::new(
        ts_tunnel::PeerId(PEER.0),
        peer_key,
        [0; 32],
    ));
    dp.ur_out
        .table
        .insert(PEER, (underlay, DynEndpoint::udp(peer_addr)));

    let mut or_out = ts_bart::Table::default();
    or_out.insert(
        host(peer_ip),
        overlay_router::outbound::RouteAction::Wireguard(PEER),
    );
    dp.or_out.swap(or_out);

    let mut src_filter = ts_bart::Table::default();
    src_filter.insert(host(peer_ip), PEER);
    dp.src_filter_in = Arc::new(src_filter);

    let mut or_in = ts_bart::Table::default();
    or_in.insert(
        host(ip),
        overlay_router::inbound::RouteAction::ToOverlay(overlay),
    );
    dp.or_in.swap(or_in);

    dp.packet_filter = Arc::new(AllowAll);
}

struct AllowAll;

impl Filter for AllowAll {
    fn match_for(&self, _info: &PacketInfo, _caps: CapIter) -> Option<&str> {
        Some("allow-all")
    }

    fn matches(&self, _info: &PacketInfo, _caps: CapIter) -> bool {
        true
    }
}

/// Sends what the crypto workers encrypt, as direct UDP's sink does.
struct Sink(ts_udp::Socket);

impl UnderlaySink for Sink {
    fn writer(&self) -> Box<dyn UnderlaySinkWriter> {
        Box::new(SinkWriter {
            sock: ts_udp::Socket::new(
                socket2::SockRef::from(self.0.get_ref())
                    .try_clone()
                    .unwrap()
                    .into(),
                self.0.mode(),
            ),
            sender: ts_udp::Sender::new(),
        })
    }
}

struct SinkWriter {
    sock: ts_udp::Socket,
    sender: ts_udp::Sender,
}

impl UnderlaySinkWriter for SinkWriter {
    fn send(
        &mut self,
        ep: &DynEndpoint,
        packets: Vec<PacketMut>,
        stop: &dyn Fn() -> bool,
    ) -> Result<(), Vec<PacketMut>> {
        let Some(addr) = ep.as_udp() else {
            return Err(packets);
        };
        let mut stats = ts_udp::SendStats::default();
        match self
            .sender
            .send(&self.sock, addr, &packets, stop, &mut stats)
        {
            Ok(()) => Ok(()),
            Err(ts_udp::Stopped { sent }) => Err(packets.into_iter().skip(sent).collect()),
        }
    }
}

/// Send what the dataplane task queues for the underlay (handshakes, keepalives).
async fn udp_tx(mut rx: UnderlayRx, sink: Arc<Sink>) {
    let mut writer = sink.writer();
    while let Some((ep, packets)) = rx.recv().await {
        drop(tokio::task::block_in_place(|| {
            writer.send(&ep, packets, &|| false)
        }));
    }
}

/// Read the socket with `recvmmsg` and GRO, behind soft ingress reservations, as direct UDP does.
async fn udp_rx(sock: Arc<tokio::net::UdpSocket>, ingress: UnderlayTx, id: UnderlayTransportId) {
    let mut receiver =
        ts_udp::Receiver::new(socket2::SockRef::from(&*sock), ts_udp::RecvMode::Gro, 16);
    let mut out = vec![];
    loop {
        if sock.readable().await.is_err() {
            return;
        }
        let Some(mut reservation) = ingress.reserve_soft(receiver.max_msgs()).await else {
            return;
        };
        let cap = reservation.len();
        let mut stats = ts_udp::RecvStats::default();
        let res = sock.try_io(tokio::io::Interest::READABLE, || {
            let got = receiver.recv(socket2::SockRef::from(&*sock), cap, &mut out, &mut stats)?;
            if got < cap {
                return Err(std::io::ErrorKind::WouldBlock.into());
            }
            Ok(())
        });
        let full = res.is_ok();
        let mut batch = vec![];
        let mut from = None;
        for (src, d) in out.drain(..) {
            if from.is_some_and(|f| f != src) {
                drop(ingress.send_reserved(
                    &mut reservation,
                    (
                        id,
                        DynEndpoint::udp(from.unwrap()),
                        core::mem::take(&mut batch),
                    ),
                ));
            }
            from = Some(src);
            batch.push(PacketMut::from(d));
        }
        if let Some(src) = from {
            drop(ingress.send_reserved(&mut reservation, (id, DynEndpoint::udp(src), batch)));
        }
        if full {
            tokio::task::yield_now().await;
        }
    }
}

async fn send(
    mut conn: ts_netstack_smoltcp::netsock::TcpStream,
    len: usize,
    stop: Arc<AtomicBool>,
) {
    let buf = vec![0xa5; len];
    while !stop.load(Relaxed) {
        if conn.write(&buf).await.is_err() {
            return;
        }
    }
}

async fn recv(
    mut conn: ts_netstack_smoltcp::netsock::TcpStream,
    len: usize,
    received: Arc<AtomicU64>,
) {
    let mut buf = vec![0; len.max(64 << 10)];
    loop {
        match conn.read(&mut buf).await {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                received.fetch_add(n as u64, Relaxed);
            }
        }
    }
}

/// Counters at one moment.
struct Snapshot {
    at: Instant,
    received: u64,
    cpu: Duration,
    /// Each node's metrics, by name.
    nodes: Vec<(&'static str, BTreeMap<String, u64>)>,
}

impl Snapshot {
    async fn take(received: &AtomicU64, nodes: &[&Node]) -> Self {
        let at = Instant::now();
        let received = received.load(Relaxed);
        let cpu = process_cpu();
        let mut out = vec![];
        for n in nodes {
            let m = &n.metrics;
            let mut named: BTreeMap<String, u64> = m
                .snapshot()
                .points()
                .into_iter()
                .map(|p| (m.get_metric_name(p.id).unwrap().to_owned(), p.value))
                .collect();
            let dp = n.dataplane.cumulative();
            named.insert("dp_polls".into(), dp.total_poll_count);
            named.insert(
                "dp_poll_ns".into(),
                dp.total_poll_duration.as_nanos() as u64,
            );
            named.insert("dp_scheduled".into(), dp.total_scheduled_count);
            named.insert(
                "dp_scheduled_ns".into(),
                dp.total_scheduled_duration.as_nanos() as u64,
            );
            if let Ok(tcp) = n.channel.tcp_recovery_stats().await {
                named.insert(
                    "tcp_retransmitted_segments".into(),
                    tcp.retransmitted_segments,
                );
                named.insert("tcp_rto_expirations".into(), tcp.rto_expirations);
            }
            out.push((n.name, named));
        }
        Self {
            at,
            received,
            cpu,
            nodes: out,
        }
    }
}

fn report(args: &Args, start: &Snapshot, end: &Snapshot) {
    let secs = end.at.duration_since(start.at).as_secs_f64();
    let bytes = end.received - start.received;
    let gbps = bytes as f64 * 8.0 / secs / 1e9;
    let cpu = (end.cpu - start.cpu).as_secs_f64() / secs;
    println!(
        "streams={} bidir={} mtu={} len={} workers={} crypto_workers={}",
        args.streams, args.bidir, args.mtu, args.len, args.workers, args.crypto_workers
    );
    println!(
        "throughput {gbps:.2} Gbit/s  cpu {cpu:.2} cores  {:.2} Gbit/s per core",
        gbps / cpu
    );

    for ((name, s), (_, e)) in start.nodes.iter().zip(&end.nodes) {
        let d = |k: &str| {
            e.get(k)
                .copied()
                .unwrap_or(0)
                .saturating_sub(s.get(k).copied().unwrap_or(0)) as f64
        };
        let mut line = format!("  {name}:");
        for task in ["netstack", "relay_down", "relay_up"] {
            let polls = d(&format!("tsrs_task_{task}_polls"));
            if polls == 0.0 {
                continue;
            }
            let poll_ns = d(&format!("tsrs_task_{task}_poll_ns"));
            let sched = d(&format!("tsrs_task_{task}_scheduled"));
            let sched_ns = d(&format!("tsrs_task_{task}_scheduled_ns"));
            line += &format!(
                " {task} busy={:.0}% ({:.0} ns/KB) poll={:.0}us wait={:.0}us;",
                100.0 * poll_ns / 1e9 / secs,
                poll_ns / (bytes as f64 / 1e3),
                poll_ns / polls / 1e3,
                if sched > 0.0 {
                    sched_ns / sched / 1e3
                } else {
                    0.0
                },
            );
        }
        let idle = d("tsrs_dataplane_idle_ns");
        let step_ns = d("tsrs_dataplane_step_ns");
        line += &format!(
            " dataplane busy={:.0}% wait={:.0}us ov_pkts/step={:.1}",
            100.0 * (step_ns - idle) / 1e9 / secs,
            d("dp_scheduled_ns") / d("dp_scheduled").max(1.0) / 1e3,
            d("tsrs_dataplane_overlay_down_pkts") / d("tsrs_dataplane_steps_overlay_down").max(1.0),
        );
        println!("{line}");
        let peak = |k: &str| e.get(&format!("{k}_peak")).copied().unwrap_or(0);
        println!(
            "     peaks: ns_tx={} ns_rx={} relay={} dp_ov={} seal={} ring={}  tcp retx={} rto={}",
            peak("tsrs_queue_netstack_egress_pkts"),
            peak("tsrs_queue_netstack_ingress_pkts"),
            peak("tsrs_queue_overlay_up_batches"),
            peak("tsrs_queue_overlay_down_batches"),
            peak("tsrs_queue_crypto_tx_pkts"),
            peak("tsrs_queue_crypto_ring_pkts"),
            d("tcp_retransmitted_segments"),
            d("tcp_rto_expirations"),
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn process_cpu() -> Duration {
    Duration::ZERO
}

#[cfg(target_os = "linux")]
fn process_cpu() -> Duration {
    let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
    // SAFETY: getrusage writes a whole `rusage` to the pointer it is given.
    let usage = unsafe {
        libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr());
        usage.assume_init()
    };
    let tv = |t: libc::timeval| Duration::new(t.tv_sec as u64, t.tv_usec as u32 * 1000);
    tv(usage.ru_utime) + tv(usage.ru_stime)
}
