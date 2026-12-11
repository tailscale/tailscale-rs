//! Seal-and-send throughput: jumbo packets through one dataplane's crypto workers and out of a
//! real loopback UDP socket, by how the sealed packets reach the socket.
//!
//! Two [`DataPlane`]s handshake over in-memory underlays, as in `crypto_workers`. Then A's
//! sealed packets go to a loopback socket that nobody reads (the kernel drops them once its
//! buffer is full), and each iteration sends [`PACKETS`] single-packet batches over [`FLOWS`]
//! inner flows and waits until all of them have been handed to the kernel. The case is how:
//!
//! - `actor`: the workers queue packets for the transport's task, which sends each with
//!   `send_to` on a tokio socket, as the direct UDP actor does.
//! - `sendto`, `sendmmsg`, `gso`: the workers send through an [`UnderlaySink`] themselves,
//!   with that [`ts_udp::Mode`].
//!
//! The const parameter is the worker count. On loopback the receive path (including splitting
//! GSO super-datagrams) runs in the sender's syscall, so the socket's share is overstated in
//! every case. The machine is shared by the workers, the dataplane task and the senders.
//!
//! ```sh
//! cargo bench -p ts_dataplane --bench crypto_send -- --bytes-format decimal
//! ```
//!
//! With `--bytes-format decimal`, the bytes counter ×8 is Gbit/s of cleartext.

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use divan::{Bencher, counter::BytesCount};
use tokio::{sync::Notify, task::JoinHandle};
use ts_dataplane::{
    DataplaneMetrics,
    async_tokio::{
        CryptoConfig, DataPlane, FromOverlay, Tx, UnderlayRx, UnderlaySink, UnderlaySinkWriter,
        UnderlayTx,
    },
};
use ts_metrics::registry::MetricsRegistry;
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, OverlayTransportId, UnderlayTransportId};
use ts_tunnel::NodeKeyPair;

mod common;

use common::{A_IP, B_IP, FilterKind, configure_a, configure_b, udp_packet};

/// Inner packet size: the largest that keeps the outer packet within ENA Express's limit.
const PAYLOAD: usize = 8800;
/// Packets per iteration.
const PACKETS: usize = 512;
/// Inner flows the packets are spread over (round robin).
const FLOWS: u16 = 32;
/// Tokio worker threads.
const RUNTIME_THREADS: usize = 2;

fn main() {
    divan::main();
}

#[divan::bench(consts = [1, 4], args = ["actor", "sendto", "sendmmsg", "gso"], sample_count = 30)]
fn seal_send_8800<const WORKERS: usize>(bencher: Bencher, how: &str) {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(RUNTIME_THREADS)
        .enable_all()
        .build()
        .unwrap();
    let mode = match how {
        "actor" => None,
        "sendto" => Some(ts_udp::Mode::SendTo),
        "sendmmsg" => Some(ts_udp::Mode::Sendmmsg),
        "gso" => Some(ts_udp::Mode::Gso),
        _ => unreachable!(),
    };
    let mut bench = rt.block_on(SendBench::new(WORKERS, mode));
    let template: Vec<PacketMut> = (0..PACKETS)
        .map(|i| {
            let mut p = udp_packet(A_IP, B_IP, PAYLOAD);
            let port = 40000 + (i as u16 % FLOWS);
            p.as_mut()[20..22].copy_from_slice(&port.to_be_bytes());
            p
        })
        .collect();

    rt.block_on(bench.round(template.clone()));
    bencher
        .counter(BytesCount::new(PAYLOAD * PACKETS))
        .with_inputs(|| template.clone())
        .bench_local_values(|packets| rt.block_on(bench.round(packets)));
}

/// Data packets A has handed to the kernel, and a wakeup for each batch.
#[derive(Default)]
struct Sent {
    pkts: AtomicUsize,
    notify: Notify,
}

impl Sent {
    fn add(&self, n: usize) {
        self.pkts.fetch_add(n, Ordering::Relaxed);
        self.notify.notify_one();
    }
}

/// Sends every batch to one loopback address, whatever its endpoint.
struct LoopbackSink {
    sock: Arc<ts_udp::Socket>,
    dst: SocketAddr,
    sent: Arc<Sent>,
}

impl UnderlaySink for LoopbackSink {
    fn writer(&self) -> Box<dyn UnderlaySinkWriter> {
        Box::new(LoopbackWriter {
            sock: self.sock.clone(),
            dst: self.dst,
            sent: self.sent.clone(),
            sender: ts_udp::Sender::new(),
            stats: ts_udp::SendStats::default(),
        })
    }
}

struct LoopbackWriter {
    sock: Arc<ts_udp::Socket>,
    dst: SocketAddr,
    sent: Arc<Sent>,
    sender: ts_udp::Sender,
    stats: ts_udp::SendStats,
}

impl UnderlaySinkWriter for LoopbackWriter {
    fn send(
        &mut self,
        _: &DynEndpoint,
        packets: Vec<PacketMut>,
        stop: &dyn Fn() -> bool,
    ) -> Result<(), Vec<PacketMut>> {
        if self
            .sender
            .send(&self.sock, self.dst, &packets, stop, &mut self.stats)
            .is_err()
        {
            return Err(packets);
        }
        self.sent.add(packets.len());
        Ok(())
    }
}

struct SendBench {
    a_in: Tx<FromOverlay>,
    a_overlay: OverlayTransportId,
    sent: Arc<Sent>,
    tasks: Vec<JoinHandle<()>>,
    _keep: Vec<Box<dyn std::any::Any>>,
}

impl Drop for SendBench {
    fn drop(&mut self) {
        for t in &self.tasks {
            t.abort();
        }
    }
}

impl SendBench {
    async fn new(workers: usize, mode: Option<ts_udp::Mode>) -> Self {
        let metrics = MetricsRegistry::default();
        let (key_a, key_b) = (NodeKeyPair::random(), NodeKeyPair::random());
        let config = CryptoConfig {
            workers,
            ..CryptoConfig::default()
        };
        let (a, a_disco, a_stun, a_active) = DataPlane::with_crypto(
            key_a.clone(),
            metrics.register::<DataplaneMetrics>(),
            config.clone(),
        );
        let (b, b_disco, b_stun, b_active) = DataPlane::with_crypto(
            key_b.clone(),
            metrics.register::<DataplaneMetrics>(),
            config,
        );
        let (a, b) = (Arc::new(a), Arc::new(b));
        let (a_overlay, a_in, a_out_overlay) = a.new_overlay_transport().await;
        let (a_ul, a_ul_out, a_ul_in) = a.new_underlay_transport().await;
        let (b_overlay, _b_in, mut b_out) = b.new_overlay_transport().await;
        let (b_ul, b_ul_out, b_ul_in) = b.new_underlay_transport().await;
        configure_a(&mut *a.inner().await, key_b.public, 1, a_ul);
        configure_b(
            &mut *b.inner().await,
            key_a.public,
            1,
            FilterKind::AllowAll,
            b_overlay,
            b_ul,
        );

        let rx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dst = rx.local_addr().unwrap();
        let tx = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sent = Arc::new(Sent::default());
        // Until the handshake is done, A's queue goes to B; then to the socket.
        let handshaken = Arc::new(Notify::new());
        let tasks = vec![
            tokio::spawn(run(a.clone())),
            tokio::spawn(run(b.clone())),
            tokio::spawn(forward_then_send(
                a_ul_out,
                b_ul_in,
                b_ul,
                handshaken.clone(),
                tx,
                dst,
                sent.clone(),
            )),
            tokio::spawn(forward(b_ul_out, a_ul_in, a_ul)),
        ];

        a_in.send((a_overlay, vec![udp_packet(A_IP, B_IP, 64)]))
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), b_out.recv())
            .await
            .expect("handshake did not complete")
            .unwrap();
        handshaken.notify_one();

        if let Some(mode) = mode {
            let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            sock.set_nonblocking(true).unwrap();
            let sink = LoopbackSink {
                sock: Arc::new(ts_udp::Socket::new(sock, mode)),
                dst,
                sent: sent.clone(),
            };
            assert!(a.set_underlay_sink(a_ul, Some(Arc::new(sink))).await);
        }

        Self {
            a_in,
            a_overlay,
            sent,
            tasks,
            _keep: vec![
                Box::new(a_out_overlay),
                Box::new(b_out),
                Box::new(rx),
                Box::new((a_disco, a_stun, a_active)),
                Box::new((b_disco, b_stun, b_active)),
                Box::new(metrics),
            ],
        }
    }

    /// Send every packet as its own batch, and wait until A has sent them all.
    async fn round(&mut self, packets: Vec<PacketMut>) {
        let target = self.sent.pkts.load(Ordering::Relaxed) + packets.len();
        for p in packets {
            self.a_in.send((self.a_overlay, vec![p])).unwrap();
        }
        while self.sent.pkts.load(Ordering::Relaxed) < target {
            let _ =
                tokio::time::timeout(Duration::from_millis(1), self.sent.notify.notified()).await;
        }
    }
}

async fn run(dp: Arc<DataPlane>) {
    match dp.run().await {}
}

async fn forward(mut from: UnderlayRx, to: UnderlayTx, to_id: UnderlayTransportId) {
    while let Some((ep, packets)) = from.recv().await {
        if to.send((to_id, ep, packets)).is_err() {
            return;
        }
    }
}

/// A's transport task: forward to B until the handshake is done, then send each packet on
/// `sock`, as the direct UDP actor does.
async fn forward_then_send(
    mut from: UnderlayRx,
    to: UnderlayTx,
    to_id: UnderlayTransportId,
    handshaken: Arc<Notify>,
    sock: tokio::net::UdpSocket,
    dst: SocketAddr,
    sent: Arc<Sent>,
) {
    let mut done = core::pin::pin!(handshaken.notified());
    loop {
        tokio::select! {
            () = &mut done => break,
            msg = from.recv() => {
                let Some((ep, packets)) = msg else { return };
                if to.send((to_id, ep, packets)).is_err() {
                    return;
                }
            }
        }
    }
    while let Some((_, packets)) = from.recv().await {
        for p in &packets {
            if let Err(e) = sock.send_to(p.as_ref(), dst).await {
                panic!("send: {e}");
            }
        }
        // Data only: keepalives may go this way too.
        sent.add(packets.iter().filter(|p| p.len() > 32).count());
    }
}
