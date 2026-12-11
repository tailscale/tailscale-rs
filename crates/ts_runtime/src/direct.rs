//! Direct UDP transport actor.
//!
//! This is an involved wrapper around a [`UdpSocket`] to make it function as an underlay transport.
//! Technically, it's actually two sockets, an IPv4 and an IPv6 (if available). Both are bound
//! to the unspecified address for their network type (`0.0.0.0` or `::`), and the socket to use to
//! send a packet is determined by its address type.
//!
//! The primary function of this actor is just to bridge UDP tx/rx to its dataplane queues. But
//! also, because it's the actor that holds the UDP socket(s) (and hence knows the ports each is
//! bound on), it's additionally responsible for reporting this node's UDP endpoints on the bus (the
//! control actor reports these to control, and the path discovery actor uses this to set its
//! `CallMeMaybe` endpoints). It just aggregates the netmon and stun discovered addresses to
//! (combining the netmon addresses with the local port) to make this report.
//!
//! No disco concerns are directly handled by this actor; these are done in [`disco`][crate::disco]
//! (incoming `CallMeMaybe` and `Ping`s from peers) and [`path_discoverer`][crate::path_discoverer]
//! (PD for outgoing traffic). Other parts of the system can trigger underlay packets to be sent
//! by this actor directly via [`dataplane::SendUnderlay`][crate::dataplane::SendUnderlay] (only to
//! be used when absolutely necessary, i.e. disco).

use std::{
    borrow::Borrow,
    collections::HashMap,
    io,
    io::ErrorKind,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use bytes::BytesMut;
use futures::Stream;
use futures_util::StreamExt;
use itertools::Itertools;
use kameo::{
    actor::{ActorRef, Spawn, WeakActorRef},
    error::ActorStopReason,
    message::{Context, Message, StreamMessage},
};
use tokio::{io::Interest, net::UdpSocket};
use ts_bart::RoutingTable;
use ts_control::{Endpoint, EndpointType};
use ts_dataplane::async_tokio::{
    IngressReservation, ToUnderlay, UnderlaySink, UnderlaySinkWriter, UnderlayTx,
};
use ts_metrics::{
    metric_set,
    registry::{MetricsRegistry, Registered},
};
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, UnderlayTransportId};

use crate::{
    Task,
    bench_settings::DirectRx,
    dataplane::DataplaneActor,
    disco::SendDisco,
    env::Env,
    netmon,
    stunner::StunAddress,
    task_metrics::{Monitored, monitored},
};

pub struct DirectActor {
    transport_id: UnderlayTransportId,

    sock4: Arc<UdpSocket>,
    sock6: Option<Arc<UdpSocket>>,

    stun_addr: Option<SocketAddr>,
    addrs_v4: Vec<Endpoint>,
    addrs_v6: Vec<Endpoint>,

    reachable: ts_bart::Table<()>,

    /// What the crypto workers send through, if they do; closed when the actor stops.
    sink: Option<Arc<SinkSockets>>,

    env: Env,

    metrics: Registered<DirectMetrics>,
    queues: Registered<DirectQueueMetrics>,
}

metric_set! {
    /// Metrics written by the [`DirectActor`], its receive tasks, and the crypto workers sending
    /// through its [`DirectSink`]. Each writes its own shard, so these are sums over all of them.
    ///
    /// Sends come from two places: the actor (everything the dataplane task queues for it, which
    /// is all of it with `TS_RS_BENCH_DIRECT_TX_WORKERS=0`), and the crypto workers, which send
    /// what they encrypt themselves. The `tx_` counters cover both; the `tx_worker_` ones are the
    /// workers' share. So `tx_ns` over wall time is the cores spent sending direct UDP, which can
    /// exceed one.
    ///
    /// Packets per syscall in each direction is `_pkts` divided by `_syscalls`, and per batch is
    /// `_pkts` divided by `_batches`. Time not in the actor's `tx_ns` or `rx_ns` is the actor idle
    /// or handling other messages; time in `tx_ns` but not `tx_blocked_ns` is spent in syscalls and
    /// overhead.
    struct DirectMetrics: "direct" {
        /// Batches of datagrams to send: from the dataplane to the actor, or from a crypto worker.
        tx_batches: Counter,
        /// Time spent sending `tx_batches`, including `tx_blocked_ns`.
        tx_ns: Counter,
        /// Time spent waiting for a socket to have room after a send would have blocked (or, for
        /// workers, sleeping after `ENOBUFS`).
        tx_blocked_ns: Counter,
        /// Of `tx_batches`, those a crypto worker sent.
        tx_worker_batches: Counter,
        /// Of `tx_ns`, time crypto workers spent sending.
        tx_worker_ns: Counter,
        /// Of `tx_blocked_ns`, time crypto workers spent waiting.
        tx_worker_blocked_ns: Counter,
        /// Times a crypto worker found a socket full and waited (or slept after `ENOBUFS`).
        tx_worker_waits: Counter,
        /// Messages the kernel accepted: datagrams, or GSO super-datagrams that it splits into
        /// several. `tx_pkts` divided by this is datagrams per message.
        tx_msgs: Counter,
        /// GSO super-datagrams sent (by crypto workers).
        tx_gso_msgs: Counter,
        /// Datagrams sent in `tx_gso_msgs`. Divided by `tx_gso_msgs`, segments per
        /// super-datagram.
        tx_gso_pkts: Counter,
        /// GSO super-datagrams the kernel refused and that were resent as plain datagrams. The
        /// first on a socket that can't do GSO switches it to plain `sendmmsg` for good.
        tx_gso_fallbacks: Counter,
        /// Batches of received datagrams handed to the dataplane.
        rx_batches: Counter,
        /// Time spent handing `rx_batches` to the dataplane.
        rx_ns: Counter,
        /// Receive syscalls (`recvmmsg`, or `recvfrom` with `TS_RS_BENCH_UDP_GRO=0` or off Linux),
        /// including ones that found nothing to read. With `recvfrom`, that's the final one of
        /// every batch; with `recvmmsg`, only wakeups that found nothing at all, since a call that
        /// returns less than it asked for ends the batch.
        rx_syscalls: Counter,
        /// Datagrams received, counting each one of a GRO message.
        rx_pkts: Counter,
        /// Messages received: datagrams, or GRO messages that the kernel coalesced from several.
        /// `rx_pkts` divided by this is datagrams per message; `rx_msgs` divided by `rx_syscalls`
        /// is messages per syscall.
        rx_msgs: Counter,
        /// Of `rx_msgs`, GRO messages that held more than one datagram.
        rx_gro_msgs: Counter,
        /// Datagrams in `rx_gro_msgs`. Divided by `rx_gro_msgs`, segments per coalesced message.
        rx_gro_pkts: Counter,
        /// Messages under 32 KiB, copied out of their receive buffer rather than shared with it
        /// (every message without GRO; see `ts_udp`).
        rx_copied_msgs: Counter,
        /// 64 KiB receive buffers allocated because none was free to reuse: the datagrams cut
        /// from the oldest were still in the pipeline.
        rx_slab_allocs: Counter,
        /// Messages dropped on receipt: too big for a receive buffer, or with an unreadable source
        /// address. Never expected.
        rx_dropped: Counter,
        /// Times a socket's reader fell back to a simpler way of reading than it asked for: no
        /// UDP GRO in the kernel (plain `recvmmsg`), or no `recvmmsg` (`recvfrom`).
        rx_fallbacks: Counter,
        /// Datagrams handed to the dataplane while its ingress queue was past its limit. With
        /// GRO a read is admitted whole, so the queue can overshoot by what one read returns
        /// beyond the room it reserved; see `tsrs_queue_underlay_ingress_over_pkts`.
        rx_ingress_over_pkts: Counter,
        /// Bytes received.
        rx_bytes: Counter,
        /// Receive errors, other than would-block.
        rx_errors: Counter,
        /// Receive wakeups that had to wait for room in the dataplane's ingress queue before
        /// reading the socket. While waiting, datagrams stay in the kernel's receive buffer.
        rx_backpressure_waits: Counter,
        /// Time spent in `rx_backpressure_waits`.
        rx_backpressure_ns: Counter,
        /// Send syscalls (`sendto` from the actor; `sendmmsg`, or `sendto` off Linux, from
        /// workers), including failed ones and ones that would block.
        tx_syscalls: Counter,
        /// Datagrams sent.
        tx_pkts: Counter,
        /// Bytes sent.
        tx_bytes: Counter,
        /// Datagrams dropped because sending them failed.
        tx_errors: Counter,
    }
}

metric_set! {
    /// Depth of the [`DirectActor`]'s mailbox, also exported with a `_peak` suffix.
    struct DirectQueueMetrics: "queue" {
        /// Messages waiting in the actor's mailbox (send batches from the dataplane, plus control
        /// messages), read as each send batch is handled. The mailbox is bounded, so a full one
        /// stalls the dataplane's egress queue. Received datagrams don't pass through it.
        direct_mailbox_msgs: Gauge,
    }
}

#[derive(Clone, Debug)]
pub struct NewEndpoints(pub Arc<[Endpoint]>);

/// Datagrams from one receive wakeup, grouped by sender, plus the counts needed for metrics.
struct RxBatch {
    by_sender: HashMap<SocketAddr, Vec<PacketMut>>,
    /// What reading the batch took. Without GRO, only `syscalls`, `msgs`, `pkts` and `bytes`.
    stats: ts_udp::RecvStats,
    /// Room in the dataplane's ingress queue for this batch, if the reader reserved it.
    reservation: Option<IngressReservation>,
    /// Time spent waiting for that room, if the reader had to wait.
    backpressure: Option<Duration>,
}
struct UdpTx(ToUnderlay);

/// The direct transport's sockets, for crypto workers to send on from their own threads.
///
/// They're duplicates of the actor's sockets (same port, same kernel buffers), so sends from
/// here and from the actor are indistinguishable on the wire. Which one a datagram goes out on is
/// chosen as the actor chooses: IPv4 destinations on the IPv4 socket, IPv6 ones on the IPv6
/// socket, if there is one.
struct SinkSockets {
    sock4: ts_udp::Socket,
    sock6: Option<ts_udp::Socket>,
    /// Set when the actor stops. Workers then give their packets back to the dataplane, which
    /// queues them for the (gone) actor, and stop waiting for room in the sockets.
    closed: AtomicBool,
    registry: MetricsRegistry,
}

impl SinkSockets {
    /// Duplicates of `sock4` and `sock6`, or `None` (logged) if they can't be duplicated.
    fn new(
        sock4: &UdpSocket,
        sock6: Option<&UdpSocket>,
        gso: bool,
        registry: &MetricsRegistry,
    ) -> Option<Arc<Self>> {
        let mode = if gso {
            ts_udp::Mode::Gso
        } else {
            ts_udp::Mode::Sendmmsg
        };
        let dup = |sock: &UdpSocket| match socket2::SockRef::from(sock).try_clone() {
            Ok(dup) => Some(ts_udp::Socket::new(dup.into(), mode)),
            Err(e) => {
                tracing::error!(error = %e, "can't duplicate direct udp socket; the actor sends everything");
                None
            }
        };
        let sock6 = match sock6 {
            Some(sock) => Some(dup(sock)?),
            None => None,
        };
        Some(Arc::new(Self {
            sock4: dup(sock4)?,
            sock6,
            closed: AtomicBool::new(false),
            registry: registry.clone(),
        }))
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
    }
}

/// [`UnderlaySink`] for the direct transport: each crypto worker sends on the sockets with its
/// own [`DirectSinkWriter`].
struct DirectSink(Arc<SinkSockets>);

impl UnderlaySink for DirectSink {
    fn writer(&self) -> Box<dyn UnderlaySinkWriter> {
        Box::new(DirectSinkWriter {
            sockets: self.0.clone(),
            sender: ts_udp::Sender::new(),
            metrics: self.0.registry.register(),
        })
    }
}

/// One crypto worker's sending state, with its own metrics shard.
struct DirectSinkWriter {
    sockets: Arc<SinkSockets>,
    sender: ts_udp::Sender,
    metrics: Registered<DirectMetrics>,
}

impl UnderlaySinkWriter for DirectSinkWriter {
    fn send(
        &mut self,
        ep: &DynEndpoint,
        mut packets: Vec<PacketMut>,
        stop: &dyn Fn() -> bool,
    ) -> Result<(), Vec<PacketMut>> {
        let sockets = &*self.sockets;
        if sockets.closed.load(Ordering::Relaxed) {
            return Err(packets);
        }
        // Whatever the actor wouldn't send either goes back to it, so it handles (and logs)
        // them as it always has.
        let Some(addr) = ep.as_udp() else {
            return Err(packets);
        };
        let sock = if addr.is_ipv4() {
            &sockets.sock4
        } else {
            match &sockets.sock6 {
                Some(sock) => sock,
                None => return Err(packets),
            }
        };

        let start = Instant::now();
        let stop = || stop() || sockets.closed.load(Ordering::Relaxed);
        let mut stats = ts_udp::SendStats::default();
        let res = self.sender.send(sock, addr, &packets, &stop, &mut stats);
        let ns = elapsed_ns(start);

        let m = &*self.metrics;
        m.tx_batches.inc();
        m.tx_worker_batches.inc();
        m.tx_ns.add(ns);
        m.tx_worker_ns.add(ns);
        let blocked = stats.blocked.as_nanos() as usize;
        m.tx_blocked_ns.add(blocked);
        m.tx_worker_blocked_ns.add(blocked);
        m.tx_worker_waits.add(stats.waits as usize);
        m.tx_syscalls.add(stats.syscalls as usize);
        m.tx_msgs.add(stats.msgs as usize);
        m.tx_pkts.add(stats.pkts as usize);
        m.tx_bytes.add(stats.bytes as usize);
        m.tx_gso_msgs.add(stats.gso_msgs as usize);
        m.tx_gso_pkts.add(stats.gso_pkts as usize);
        m.tx_gso_fallbacks.add(stats.gso_fallbacks as usize);
        m.tx_errors.add(stats.errors as usize);
        if let Some(e) = stats.last_error {
            tracing::error!(error = %e, failed = stats.errors, n_pkts = packets.len(), "sending packets");
        }
        if stats.gso_fallbacks > 0 {
            tracing::warn!(mode = ?sock.mode(), "udp gso send failed, resent without gso");
        }

        match res {
            Ok(()) => Ok(()),
            Err(ts_udp::Stopped { sent }) => {
                packets.drain(..sent);
                Err(packets)
            }
        }
    }
}

impl DirectActor {
    async fn publish_endpoints(&self) -> Result<(), crate::Error> {
        self.env
            .publish(NewEndpoints(
                self.addrs_v4
                    .iter()
                    .copied()
                    .chain(self.addrs_v6.iter().copied())
                    .chain(self.stun_addr.into_iter().map(|addr| Endpoint {
                        endpoint: addr,
                        ty: EndpointType::Stun,
                    }))
                    .collect(),
            ))
            .await
    }

    /// Sends one datagram, recording metrics.
    ///
    /// Equivalent to [`UdpSocket::send_to`], but separates the time spent waiting for the socket
    /// to become writable.
    async fn send_to(&self, sock: &UdpSocket, buf: &[u8], addr: SocketAddr) -> io::Result<usize> {
        let res = loop {
            self.metrics.tx_syscalls.inc();
            match sock.try_send_to(buf, addr) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => {
                    let start = Instant::now();
                    let ready = sock.writable().await;
                    self.metrics.tx_blocked_ns.add(elapsed_ns(start));
                    if let Err(e) = ready {
                        break Err(e);
                    }
                }
                res => break res,
            }
        };
        match &res {
            Ok(n) => {
                self.metrics.tx_msgs.inc();
                self.metrics.tx_pkts.inc();
                self.metrics.tx_bytes.add(*n);
            }
            Err(_) => self.metrics.tx_errors.inc(),
        }
        res
    }

    /// Record the mailbox depth.
    fn record_mailbox(&self, slf: &ActorRef<Self>) {
        let mailbox = slf.mailbox_sender();
        if let Some(max) = mailbox.max_capacity() {
            self.queues
                .direct_mailbox_msgs
                .set(max.saturating_sub(mailbox.capacity().unwrap_or(max)));
        }
    }

    fn sock(&self, ipv4: bool) -> Option<&UdpSocket> {
        if ipv4 {
            Some(self.sock4.as_ref())
        } else {
            self.sock6.as_deref()
        }
    }
}

impl kameo::Actor for DirectActor {
    type Args = Env;
    type Error = crate::Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let (id, rx, tx) = env
            .ask::<DataplaneActor, _>(None, crate::dataplane::NewUnderlayTransport, true)
            .await?;

        let buffer_size = crate::bench_settings::underlay_socket_buffer_size();

        let sock4 = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        if let Some(size) = buffer_size {
            crate::sockbuf::configure(&sock4, size, "udp4");
        }
        let sock4 = Arc::new(sock4);
        tracing::debug!(transport_id = ?id, local_addr = %sock4.local_addr().unwrap(), "direct udp4 socket bound");

        let rx_settings = crate::bench_settings::direct_rx();
        Task::spawn_link(
            &slf,
            monitored(
                Monitored::DirectRx,
                env.metrics.register(),
                udp_rx_task(
                    sock4.clone(),
                    tx.clone(),
                    id,
                    rx_settings,
                    env.metrics.register(),
                ),
            ),
        )
        .await;

        let sock6 = UdpSocket::bind("[::]:0").await.ok().map(Arc::new);
        if let Some(sock6) = sock6.as_ref() {
            if let Some(size) = buffer_size {
                crate::sockbuf::configure(sock6, size, "udp6");
            }
            tracing::debug!(transport_id = ?id, local_addr = %sock6.local_addr().unwrap(), "direct udp6 socket bound");
            Task::spawn_link(
                &slf,
                monitored(
                    Monitored::DirectRx,
                    env.metrics.register(),
                    udp_rx_task(
                        sock6.clone(),
                        tx.clone(),
                        id,
                        rx_settings,
                        env.metrics.register(),
                    ),
                ),
            )
            .await;
        } else {
            tracing::debug!("could not bind ipv6 direct");
        }

        let tx_settings = crate::bench_settings::direct_tx();
        let sink = if tx_settings.workers {
            SinkSockets::new(&sock4, sock6.as_deref(), tx_settings.gso, &env.metrics)
        } else {
            None
        };
        if let Some(sink) = &sink {
            tracing::debug!(transport_id = ?id, mode = ?sink.sock4.mode(), "crypto workers send direct udp");
            env.ask::<DataplaneActor, _>(
                None,
                crate::dataplane::SetUnderlaySink {
                    underlay_id: id,
                    sink: Some(Arc::new(DirectSink(sink.clone()))),
                },
                true,
            )
            .await?;
        }

        let from_dataplane = futures_util::stream::unfold(rx, async |mut rx| {
            rx.recv().await.map(|msg| (UdpTx(msg), rx))
        });
        slf.attach_stream(from_dataplane.boxed(), (), ());

        env.subscribe::<StunAddress>(&slf).await?;
        env.subscribe::<Arc<netmon::State>>(&slf).await?;
        env.subscribe::<SendDisco>(&slf).await?;

        env.register(None, &slf).await?;

        Ok(Self {
            transport_id: id,
            metrics: env.metrics.register(),
            queues: env.metrics.register(),
            sock4,
            sock6,
            env,
            stun_addr: None,
            addrs_v4: vec![],
            addrs_v6: vec![],
            reachable: Default::default(),
            sink,
        })
    }

    async fn on_stop(
        &mut self,
        _: WeakActorRef<Self>,
        reason: ActorStopReason,
    ) -> Result<(), Self::Error> {
        if let Some(sink) = &self.sink {
            sink.close();
        }
        tracing::warn!(transport_id = ?self.transport_id, ?reason, "direct actor stopped");
        Ok(())
    }
}

#[kameo::messages]
impl DirectActor {
    #[message]
    pub async fn send_stun(&self, buf: BytesMut, ep: SocketAddr) -> io::Result<()> {
        let sock = match (ep.is_ipv4(), self.sock6.as_deref()) {
            (true, _) => self.sock4.as_ref(),
            (false, Some(x)) => x,
            (false, None) => {
                return Err(io::ErrorKind::AddrNotAvailable.into());
            }
        };

        self.send_to(sock, &buf, ep).await.map(|_| ())
    }
}

/// Most datagrams [`udp_rx`] reads into one batch.
///
/// Without a cap, a socket that refills as fast as it's drained (a large kernel buffer and a fast
/// sender) is never seen empty, so the batch grows without bound. That held millions of packets and
/// gigabytes of memory in one batch, and starved the dataplane while it grew.
const MAX_RX_BATCH: usize = 128;

/// Read datagrams from `sock` and hand them straight to the dataplane, until it goes away.
///
/// This runs as its own task, linked to the actor, rather than as a stream attached to the actor.
/// Received batches then never wait in the actor's mailbox behind its send batches: on the rig, a
/// mailbox full of sends kept the reader from draining the socket, and the kernel buffer
/// overflowed even with the dataplane keeping up.
async fn udp_rx_task(
    sock: Arc<UdpSocket>,
    tx: UnderlayTx,
    transport_id: UnderlayTransportId,
    settings: DirectRx,
    metrics: Registered<DirectMetrics>,
) {
    const ACCEPTABLE_ERR: &[io::ErrorKind] = {
        use io::ErrorKind::*;
        &[NetworkDown, NetworkUnreachable, HostUnreachable, TimedOut]
    };

    let mut batches: core::pin::Pin<Box<dyn Stream<Item = io::Result<RxBatch>> + Send>> =
        if settings.gro {
            Box::pin(udp_rx_mmsg(sock, Some(tx.clone()), settings.msgs))
        } else {
            Box::pin(udp_rx(sock, Some(tx.clone())))
        };
    while let Some(batch) = batches.next().await {
        match batch {
            Ok(batch) => {
                if forward_rx(batch, &tx, transport_id, &metrics).is_err() {
                    tracing::warn!("dataplane gone, stopping udp rx");
                    return;
                }
            }
            Err(e) if ACCEPTABLE_ERR.contains(&e.kind()) => {
                metrics.rx_errors.inc();
                tracing::error!(error = %e, "udp receive error");
            }
            Err(e) => {
                metrics.rx_errors.inc();
                tracing::error!(error = %e, "unrecoverable error, die");
                // Kills the linked actor too, as when this ran inside it.
                panic!("unrecoverable udp receive error: {e}");
            }
        }
    }
    tracing::warn!("udp rx stream shut down");
}

/// Hand one received batch to the dataplane and record it. Fails if the dataplane has gone away.
fn forward_rx(
    batch: RxBatch,
    tx: &UnderlayTx,
    transport_id: UnderlayTransportId,
    metrics: &DirectMetrics,
) -> Result<(), ()> {
    let RxBatch {
        by_sender,
        stats,
        mut reservation,
        backpressure,
    } = batch;

    let start = Instant::now();
    metrics.rx_syscalls.add(stats.syscalls as usize);
    metrics.rx_msgs.add(stats.msgs as usize);
    metrics.rx_pkts.add(stats.pkts as usize);
    metrics.rx_bytes.add(stats.bytes as usize);
    metrics.rx_gro_msgs.add(stats.gro_msgs as usize);
    metrics.rx_gro_pkts.add(stats.gro_pkts as usize);
    metrics.rx_copied_msgs.add(stats.copied_msgs as usize);
    metrics.rx_slab_allocs.add(stats.slab_allocs as usize);
    metrics.rx_dropped.add(stats.dropped as usize);
    metrics.rx_fallbacks.add(stats.fallbacks as usize);
    if let Some(waited) = backpressure {
        metrics.rx_backpressure_waits.inc();
        metrics.rx_backpressure_ns.add(waited.as_nanos() as usize);
    }

    for (ep, pkts) in by_sender {
        tracing::trace!(who = %ep, n_pkts = pkts.len(), "udp rx batch (by sender)");

        let msg = (transport_id, DynEndpoint::udp(ep), pkts);
        match reservation.as_mut() {
            Some(r) => tx.send_reserved(r, msg),
            None => tx.send(msg),
        }
        .map_err(|_| ())?;
    }
    if let Some(r) = &reservation {
        metrics.rx_ingress_over_pkts.add(r.over_limit());
    }
    metrics.rx_batches.inc();
    metrics.rx_ns.add(elapsed_ns(start));
    Ok(())
}

/// Read datagrams from `sock` in batches.
///
/// With `ingress`, each batch first reserves room in the dataplane's ingress queue and reads at
/// most that many datagrams. A dataplane that falls behind then leaves datagrams in the kernel's
/// receive buffer, instead of having them read and then dropped. The stream ends if the dataplane
/// goes away.
fn udp_rx(
    sock: impl Borrow<UdpSocket>,
    ingress: Option<UnderlayTx>,
) -> impl Stream<Item = io::Result<RxBatch>> {
    // Required capacity to receive a UDP datagram. Any smaller and data may technically be dropped
    // with a large MTU or a large fragmented packet. The receive buffer below always has this size.
    const REQUIRED_CAPACITY: usize = u16::MAX as _;

    // Receive buffer continuously reused for incoming packets.
    let buf = vec![0u8; REQUIRED_CAPACITY];

    futures_util::stream::try_unfold((sock, buf, ingress), async |(sock, mut buf, ingress)| {
        let mut v = vec![];
        let mut syscalls = 0;
        let mut bytes = 0;
        let mut reservation = None;
        let mut backpressure = None;

        // Batch receive: wait until any packets are available from the socket, then read until we
        // exhaust the underlying buffer and see a wouldblock, or the batch is full.
        let full = {
            let sock = sock.borrow();
            sock.readable().await?;

            // Reserve after the socket is readable, so an idle socket doesn't hold room that
            // other transports could use.
            let mut cap = MAX_RX_BATCH;
            if let Some(ingress) = &ingress {
                let start = Instant::now();
                let Some(r) = ingress.reserve(MAX_RX_BATCH).await else {
                    return Ok(None);
                };
                if r.waited() {
                    backpressure = Some(start.elapsed());
                }
                cap = r.len();
                reservation = Some(r);
            }

            loop {
                if v.len() == cap {
                    break true;
                }

                syscalls += 1;
                let (n, who) = match sock.try_recv_from(&mut buf) {
                    Ok((n, who)) => (n, who),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        break false;
                    }
                    Err(e) => return Err(e),
                };

                bytes += n;
                v.push((who, PacketMut::from(&buf[..n])));
            }
        };

        // `try_recv_from` doesn't count against tokio's cooperative budget, and with packets still
        // waiting `readable` returns at once, so this loop could otherwise run without yielding and
        // starve tasks queued behind it on this worker (such as the dataplane).
        if full {
            tokio::task::yield_now().await;
        }

        tracing::trace!(n_pkts = v.len(), "udp rx batch");

        if let Some(r) = reservation.as_mut() {
            r.shrink_to(v.len());
        }

        let batch = RxBatch {
            stats: ts_udp::RecvStats {
                syscalls: syscalls as u64,
                msgs: v.len() as u64,
                pkts: v.len() as u64,
                bytes: bytes as u64,
                ..Default::default()
            },
            by_sender: v.into_iter().into_group_map(),
            reservation,
            backpressure,
        };

        Ok(Some((batch, (sock, buf, ingress))))
    })
}

/// [`udp_rx`] with `recvmmsg` and UDP GRO ([`ts_udp::Receiver`]), where the platform has them:
/// one syscall per batch, of up to `max_msgs` messages, each of which may hold many datagrams.
///
/// Each batch takes a [soft](UnderlayTx::reserve_soft) reservation in the dataplane's ingress
/// queue and reads at most as many messages as it has room for datagrams. Everything read is
/// admitted, so the queue can pass its limit by what the batch's messages held beyond one
/// datagram each, at most `max_msgs` × 64 KiB per socket; once it's past the limit, no socket
/// reads again until the dataplane brings it back under.
///
/// Datagrams that GRO coalesced share their receive buffer (see `ts_udp` for the memory bound);
/// the rest are copied, as [`udp_rx`] does.
fn udp_rx_mmsg<S: Borrow<UdpSocket>>(
    sock: S,
    ingress: Option<UnderlayTx>,
    max_msgs: usize,
) -> impl Stream<Item = io::Result<RxBatch>> {
    let receiver = ts_udp::Receiver::new(
        socket2::SockRef::from(sock.borrow()),
        ts_udp::RecvMode::Gro,
        max_msgs,
    );
    let fell_back = receiver.mode() != ts_udp::RecvMode::Gro;
    if fell_back {
        tracing::warn!(mode = ?receiver.mode(), "udp gro unavailable");
    }
    let state = (sock, receiver, ingress, Vec::new(), fell_back);

    futures_util::stream::try_unfold(
        state,
        async |(sock, mut receiver, ingress, mut out, fell_back)| {
            let mut stats = ts_udp::RecvStats::default();
            if fell_back {
                stats.fallbacks += 1;
            }
            let mut reservation = None;
            let mut backpressure = None;

            let full = {
                let sock = sock.borrow();
                sock.readable().await?;

                // Reserve after the socket is readable, so an idle socket doesn't hold room that
                // other transports could use.
                let mut cap = receiver.max_msgs();
                if let Some(ingress) = &ingress {
                    let start = Instant::now();
                    let Some(r) = ingress.reserve_soft(cap).await else {
                        return Ok(None);
                    };
                    if r.waited() {
                        backpressure = Some(start.elapsed());
                    }
                    cap = r.len();
                    reservation = Some(r);
                }

                let mode = receiver.mode();
                let mut drained = false;
                let res = sock.try_io(Interest::READABLE, || {
                    let got =
                        receiver.recv(socket2::SockRef::from(sock), cap, &mut out, &mut stats)?;
                    if got < cap {
                        // The socket is empty. Saying so clears its readiness, saving the syscall
                        // that would otherwise find that out on the next wakeup. What was read is
                        // already in `out`.
                        drained = true;
                        return Err(ErrorKind::WouldBlock.into());
                    }
                    Ok(())
                });
                match res {
                    Ok(()) => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => drained = true,
                    Err(e) => return Err(e),
                }
                if receiver.mode() != mode {
                    tracing::warn!(mode = ?receiver.mode(), "udp recvmmsg unavailable");
                }
                !drained
            };

            // As in `udp_rx`: don't starve the tasks queued behind this one.
            if full {
                tokio::task::yield_now().await;
            }

            tracing::trace!(n_pkts = out.len(), n_msgs = stats.msgs, "udp rx batch");

            if let Some(r) = reservation.as_mut() {
                r.shrink_to(out.len());
            }

            let batch = RxBatch {
                by_sender: out
                    .drain(..)
                    .map(|(src, d)| (src, PacketMut::from(d)))
                    .into_group_map(),
                stats,
                reservation,
                backpressure,
            };

            Ok(Some((batch, (sock, receiver, ingress, out, false))))
        },
    )
}

impl Message<SendDisco> for DirectActor {
    type Reply = ();

    async fn handle(
        &mut self,
        SendDisco { ep, buf }: SendDisco,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(ep) = ep.as_udp() else {
            return;
        };

        let Some(sock) = self.sock(ep.is_ipv4()) else {
            tracing::trace!(?ep, "can't send disco, no ipv6");
            return;
        };

        if let Err(e) = self.send_to(sock, &buf, ep).await {
            tracing::warn!(?ep, error = %e, ?sock, "sending disco msg");
        } else {
            tracing::trace!(?ep, "sent disco msg");
        }
    }
}

fn elapsed_ns(start: Instant) -> usize {
    start.elapsed().as_nanos() as usize
}

const CGNAT_RANGE: ipnet::Ipv4Net = ipnet::Ipv4Net::new_assert(Ipv4Addr::new(100, 64, 0, 0), 10);
const TS_IP6_ULA: ipnet::Ipv6Net =
    ipnet::Ipv6Net::new_assert(Ipv6Addr::new(0xfd7a, 0x115c, 0xa1e0, 0, 0, 0, 0, 0), 48);

fn is_tailscale(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => CGNAT_RANGE.contains(v4),
        IpAddr::V6(v6) => TS_IP6_ULA.contains(v6),
    }
}

impl Message<Arc<netmon::State>> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<netmon::State>, _ctx: &mut Context<Self, Self::Reply>) {
        self.addrs_v4.clear();
        self.addrs_v6.clear();
        self.reachable.clear();

        for (_id, addr) in msg.up_addrs() {
            let ip = addr.addr();

            let invalid = match ip {
                IpAddr::V4(v4) => {
                    v4.is_broadcast()
                        || v4.is_loopback()
                        || v4.is_unspecified()
                        || v4.is_documentation()
                        || v4.is_multicast()
                }
                IpAddr::V6(v6) => v6.is_multicast() || v6.is_unspecified() || v6.is_loopback(),
            };

            if invalid {
                continue;
            }

            // NOTE(npry): this might be overly defensive -- while it probably makes sense to avoid
            // nesting our traffic through a VPN tun device if possible, this does cut off a
            // potential connectivity path, and we don't actually know for sure that it's tailscale.
            // Notionally, it's better to connect through another tailnet (via tailscaled) or a
            // 3rd-party VPN than not at all, but it may also make debugging horrible and this is
            // likely an edge case, so skip for the time being.
            if is_tailscale(&ip) {
                continue;
            }

            let Some(port) = self
                .sock(ip.is_ipv4())
                .map(|x| x.local_addr().unwrap().port())
            else {
                continue;
            };

            let sockaddr = SocketAddr::new(ip, port);

            let ty = match ip {
                IpAddr::V4(x) => {
                    if x.is_link_local() || x.is_private() {
                        EndpointType::Local
                    } else {
                        EndpointType::Unknown
                    }
                }
                IpAddr::V6(x) => {
                    if x.is_unique_local() || x.is_unicast_link_local() {
                        EndpointType::Local
                    } else {
                        EndpointType::Unknown
                    }
                }
            };

            let ep = Endpoint {
                ty,
                endpoint: sockaddr,
            };

            if ep.endpoint.is_ipv4() {
                self.addrs_v4.push(ep);
            } else if self.sock6.is_some() {
                self.addrs_v6.push(ep);
            }

            self.reachable.insert(addr, ());
        }

        self.publish_endpoints().await.unwrap()
    }
}

impl Message<StunAddress> for DirectActor {
    type Reply = ();

    async fn handle(&mut self, msg: StunAddress, _ctx: &mut Context<Self, Self::Reply>) {
        self.stun_addr = Some(msg.addr);
        self.publish_endpoints().await.unwrap()
    }
}

impl Message<StreamMessage<UdpTx, (), ()>> for DirectActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<UdpTx, (), ()>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let (ep_info, pkts) = match msg {
            StreamMessage::Next(msg) => msg.0,
            StreamMessage::Finished(_) => {
                tracing::warn!("udp tx stream shut down, closing");
                ctx.stop();
                return;
            }
            _ => return,
        };

        if pkts.is_empty() {
            return;
        }

        let Some(addr) = ep_info.as_udp() else {
            tracing::warn!(?ep_info, "invalid endpoint info for udp direct");
            return;
        };

        let Some(sock) = self.sock(addr.is_ipv4()) else {
            tracing::debug!("trying to send ipv6 traffic without ipv6 connectivity");
            return;
        };

        tracing::trace!(?ep_info, selected_addr = %addr, n_pkts = pkts.len(), "udp tx batch");

        self.record_mailbox(ctx.actor_ref());
        let start = Instant::now();
        for pkt in pkts {
            if let Err(e) = self.send_to(sock, &pkt, addr).await {
                tracing::error!(error = %e, "sending packet");
            }
        }
        self.metrics.tx_batches.inc();
        self.metrics.tx_ns.add(elapsed_ns(start));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(registry: &MetricsRegistry, name: &str) -> u64 {
        registry
            .snapshot()
            .points()
            .iter()
            .filter(|p| registry.get_metric_name(p.id) == Some(name))
            .map(|p| p.value)
            .sum()
    }

    /// A worker's sends through the sink go out on the actor's sockets, chosen by address
    /// family, arrive in order, and are counted. What it can't send goes back.
    #[tokio::test]
    async fn sink_sends_on_the_actor_sockets() {
        let registry = MetricsRegistry::default();
        let sock4 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock6 = UdpSocket::bind("[::1]:0").await.ok();
        let sink = SinkSockets::new(&sock4, sock6.as_ref(), true, &registry).unwrap();
        let mut writer = DirectSink(sink.clone()).writer();

        let batch = |n: usize| -> Vec<PacketMut> {
            (0..n)
                .map(|i| PacketMut::from(vec![i as u8; 1200]))
                .collect()
        };
        let never = || false;
        for (rx_addr, sock) in [("127.0.0.1:0", Some(&sock4)), ("[::1]:0", sock6.as_ref())] {
            let Some(sock) = sock else { continue };
            let rx = std::net::UdpSocket::bind(rx_addr).unwrap();
            rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let ep = DynEndpoint::udp(rx.local_addr().unwrap());
            writer.send(&ep, batch(20), &never).unwrap();
            let mut buf = [0u8; 2048];
            for i in 0..20 {
                let (n, from) = rx.recv_from(&mut buf).unwrap();
                assert_eq!((n, buf[0]), (1200, i as u8));
                // From the actor's socket: the same port.
                assert_eq!(from.port(), sock.local_addr().unwrap().port());
            }
        }
        // Tests always count metrics: the dev-dependency on ts_metrics enables its `metrics`
        // feature.
        let sent = if sock6.is_some() { 40 } else { 20 };
        assert_eq!(named(&registry, "tsrs_direct_tx_pkts"), sent);
        assert_eq!(named(&registry, "tsrs_direct_tx_bytes"), sent * 1200);
        assert_eq!(named(&registry, "tsrs_direct_tx_errors"), 0);
        assert_eq!(named(&registry, "tsrs_direct_tx_worker_batches"), sent / 20);
        if sink.sock4.mode() == ts_udp::Mode::Gso {
            assert_eq!(named(&registry, "tsrs_direct_tx_gso_pkts"), sent);
            assert_eq!(named(&registry, "tsrs_direct_tx_msgs"), sent / 20);
        }

        // Not UDP, or IPv6 without an IPv6 socket: back to the dataplane, for the actor.
        let derp = DynEndpoint::derp(ts_keys::NodePublicKey::from_bytes([1; 32]));
        assert_eq!(writer.send(&derp, batch(3), &never).unwrap_err().len(), 3);
        let v4_only = SinkSockets::new(&sock4, None, true, &registry).unwrap();
        let v6 = DynEndpoint::udp("[::1]:9".parse().unwrap());
        let err = DirectSink(v4_only).writer().send(&v6, batch(2), &never);
        assert_eq!(err.unwrap_err().len(), 2);

        // Once the actor has stopped, nothing more is sent.
        sink.close();
        let v4 = DynEndpoint::udp("127.0.0.1:9".parse().unwrap());
        assert_eq!(writer.send(&v4, batch(4), &never).unwrap_err().len(), 4);
        assert_eq!(named(&registry, "tsrs_direct_tx_pkts"), sent);
    }

    /// How a test reads: [`udp_rx`] (`TS_RS_BENCH_UDP_GRO=0`), or [`udp_rx_mmsg`] with this many
    /// messages per call.
    #[derive(Debug, Clone, Copy)]
    enum Reader {
        RecvFrom,
        Mmsg(usize),
    }

    impl Reader {
        fn stream(
            self,
            sock: UdpSocket,
            ingress: Option<UnderlayTx>,
        ) -> core::pin::Pin<Box<dyn Stream<Item = io::Result<RxBatch>> + Send>> {
            match self {
                Self::RecvFrom => Box::pin(udp_rx(sock, ingress)),
                Self::Mmsg(n) => Box::pin(udp_rx_mmsg(sock, ingress, n)),
            }
        }

        /// The most datagrams a batch of single-datagram messages holds.
        fn cap(self) -> usize {
            match self {
                Self::RecvFrom => MAX_RX_BATCH,
                Self::Mmsg(n) => n,
            }
        }
    }

    /// A receiving socket with room for every datagram a test sends, even with stock sysctls, so
    /// the kernel doesn't drop any.
    async fn rx_socket(addr: &str) -> Option<UdpSocket> {
        let rx = UdpSocket::bind(addr).await.ok()?;
        crate::sockbuf::configure(&rx, 1 << 20, "test");
        Some(rx)
    }

    /// A socket with more datagrams waiting than fit in one batch is read in capped batches.
    #[tokio::test]
    async fn udp_rx_batches_are_capped() {
        for reader in [Reader::RecvFrom, Reader::Mmsg(16)] {
            let rx = rx_socket("127.0.0.1:0").await.unwrap();
            let tx = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let to = rx.local_addr().unwrap();

            let cap = reader.cap();
            let total = cap * 2 + 5;
            for i in 0..total {
                tx.send_to(&(i as u32).to_be_bytes(), to).unwrap();
            }

            let mut stream = reader.stream(rx, None);
            let mut sizes = vec![];
            // Read until the socket has been quiet for a moment; a hang here would mean the cap
            // broke the stream.
            while let Ok(Some(batch)) =
                tokio::time::timeout(std::time::Duration::from_millis(200), stream.next()).await
            {
                sizes.push(batch.unwrap().stats.pkts as usize);
            }

            assert_eq!(sizes.first(), Some(&cap), "{reader:?} batches: {sizes:?}");
            assert!(
                sizes.iter().all(|&n| n <= cap),
                "{reader:?} batches: {sizes:?}"
            );
            // Every datagram was read, so the stream kept reading after full batches.
            assert_eq!(
                sizes.iter().sum::<usize>(),
                total,
                "{reader:?} batches: {sizes:?}"
            );
        }
    }

    /// A dataplane with an ingress limit, and the sending half of an underlay transport.
    async fn dataplane(
        limit: usize,
    ) -> (
        ts_dataplane::async_tokio::DataPlane,
        UnderlayTransportId,
        UnderlayTx,
        MetricsRegistry,
    ) {
        use ts_dataplane::async_tokio::DataPlane;

        let registry = MetricsRegistry::default();
        let (dp, _disco, _stun, _active) =
            DataPlane::new(ts_tunnel::NodeKeyPair::random(), registry.register());
        dp.set_underlay_ingress_limit(limit);
        let (id, _to_underlay, tx) = dp.new_underlay_transport().await;
        (dp, id, tx, registry)
    }

    /// Received datagrams the dataplane dropped because its ingress queue was full.
    fn ingress_drops(registry: &MetricsRegistry) -> u64 {
        registry
            .snapshot()
            .points()
            .iter()
            .find(|p| registry.get_metric_name(p.id) == Some("tsrs_network_drop_ingress_full"))
            .map_or(0, |p| p.value)
    }

    /// With the dataplane's ingress queue full, the reader stops reading the socket, so the
    /// datagrams wait in the kernel instead of being read and dropped.
    #[tokio::test]
    async fn udp_rx_waits_for_dataplane_room() {
        const LIMIT: usize = 10;

        for reader in [Reader::RecvFrom, Reader::Mmsg(64)] {
            let (dp, id, tx, registry) = dataplane(LIMIT).await;

            let rx = rx_socket("127.0.0.1:0").await.unwrap();
            let sender = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let to = rx.local_addr().unwrap();
            let total = LIMIT * 2 + 5;
            for i in 0..total {
                sender.send_to(&(i as u32).to_be_bytes(), to).unwrap();
            }

            let mut stream = reader.stream(rx, Some(tx.clone()));
            let mut next = async || stream.next().await.unwrap().unwrap();
            let metrics: Registered<DirectMetrics> = registry.register();
            let forward = |batch: RxBatch| {
                assert!(batch.reservation.is_some());
                forward_rx(batch, &tx, id, &metrics).unwrap();
            };

            // The first batch is capped by the room in the dataplane, not by the batch size.
            let batch = next().await;
            assert_eq!((batch.stats.pkts, batch.backpressure), (LIMIT as u64, None));
            forward(batch);

            // The queue is full, so the reader waits rather than reading more.
            let wait = Duration::from_millis(50);
            assert!(
                tokio::time::timeout(wait, next()).await.is_err(),
                "{reader:?}"
            );

            // Once the dataplane takes the queued packets, reading resumes, and the wait is
            // reported.
            dp.step().await;
            let batch = next().await;
            assert_eq!(batch.stats.pkts, LIMIT as u64);
            assert!(batch.backpressure.is_some());
            forward(batch);
            dp.step().await;
            let batch = next().await;
            assert_eq!(batch.stats.pkts as usize, total - 2 * LIMIT);
            forward(batch);
            dp.step().await;

            // Nothing was dropped along the way.
            assert_eq!(ingress_drops(&registry), 0, "{reader:?}");
        }
    }

    /// Datagram `i` of a test: its index, then filler, `len` bytes in all.
    fn datagram(i: usize, len: usize) -> Vec<u8> {
        let mut d = (i as u32).to_be_bytes().to_vec();
        d.resize(len, i as u8);
        d
    }

    /// Send runs of datagrams with GSO, with small lone datagrams (like disco) between them.
    /// Returns every datagram, in order.
    fn send_mixed(tx: &ts_udp::Socket, to: SocketAddr) -> Vec<Vec<u8>> {
        let mut all = vec![];
        let mut sender = ts_udp::Sender::new();
        let mut stats = ts_udp::SendStats::default();
        for (run, len) in [(7, 8832), (5, 1200), (7, 8832)] {
            let packets: Vec<_> = (0..run).map(|i| datagram(all.len() + i, len)).collect();
            sender
                .send(tx, to, &packets, &|| false, &mut stats)
                .unwrap();
            all.extend(packets);
            let disco = datagram(all.len(), 60);
            tx.get_ref().send_to(&disco, to).unwrap();
            all.push(disco);
        }
        all
    }

    /// With GRO, coalesced datagrams and lone ones mixed in arrive intact, in order and from the
    /// right source, over IPv4 and IPv6.
    #[tokio::test]
    async fn udp_rx_gro_delivers_mixed_datagrams_in_order() {
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            let Some(rx) = rx_socket(addr).await else {
                continue;
            };
            let to = rx.local_addr().unwrap();
            let mut stream = Reader::Mmsg(64).stream(rx, None);
            let tx =
                ts_udp::Socket::new(std::net::UdpSocket::bind(addr).unwrap(), ts_udp::Mode::Gso);
            let src = tx.get_ref().local_addr().unwrap();
            let want = send_mixed(&tx, to);

            let mut got = vec![];
            let mut stats = ts_udp::RecvStats::default();
            while got.len() < want.len() {
                let batch = tokio::time::timeout(Duration::from_secs(5), stream.next())
                    .await
                    .expect("datagrams missing")
                    .unwrap()
                    .unwrap();
                for (from, pkts) in batch.by_sender {
                    assert_eq!(from, src, "{addr}");
                    got.extend(pkts.into_iter().map(|p| p.to_vec()));
                }
                stats.gro_msgs += batch.stats.gro_msgs;
                stats.msgs += batch.stats.msgs;
            }
            assert_eq!(got, want, "{addr}");
            if tx.mode() == ts_udp::Mode::Gso && cfg!(target_os = "linux") {
                // Loopback keeps GSO runs whole for a GRO socket: 3 runs, 3 lone datagrams.
                assert_eq!((stats.msgs, stats.gro_msgs), (6, 3), "{addr}");
            }
        }
    }

    /// With GRO, a read that holds more datagrams than the reservation had room for is admitted
    /// whole, past the ingress limit; nothing is dropped, and nothing more is read until the
    /// dataplane brings the queue back under its limit.
    #[tokio::test]
    async fn udp_rx_gro_overshoots_the_ingress_limit_boundedly() {
        const LIMIT: usize = 4;
        const RUN: usize = 12;

        let (dp, id, tx, registry) = dataplane(LIMIT).await;
        let rx = rx_socket("127.0.0.1:0").await.unwrap();
        let to = rx.local_addr().unwrap();
        let mut stream = Reader::Mmsg(64).stream(rx, Some(tx.clone()));
        let sock = ts_udp::Socket::new(
            std::net::UdpSocket::bind("127.0.0.1:0").unwrap(),
            ts_udp::Mode::Gso,
        );
        if sock.mode() != ts_udp::Mode::Gso || !cfg!(target_os = "linux") {
            eprintln!("skipping: no gso");
            return;
        }
        let metrics: Registered<DirectMetrics> = registry.register();
        let mut sender = ts_udp::Sender::new();
        let mut send_stats = ts_udp::SendStats::default();
        // A run of RUN 5000-byte datagrams: one GSO send, and one GRO message.
        let mut send_run = || {
            let packets: Vec<_> = (0..RUN).map(|i| datagram(i, 5000)).collect();
            sender
                .send(&sock, to, &packets, &|| false, &mut send_stats)
                .unwrap();
        };
        let wait = Duration::from_millis(50);

        // Three messages, all read at once since there's room for 4 reads: 36 datagrams for 4
        // datagrams of room, all admitted.
        for _ in 0..3 {
            send_run();
        }
        let batch = tokio::time::timeout(Duration::from_secs(5), stream.next())
            .await
            .expect("datagrams missing")
            .unwrap()
            .unwrap();
        assert_eq!((batch.stats.msgs, batch.stats.pkts), (3, 3 * RUN as u64));
        assert!(batch.reservation.as_ref().unwrap().is_soft());
        forward_rx(batch, &tx, id, &metrics).unwrap();

        // Past the limit, the reader waits, leaving the next message in the kernel.
        send_run();
        assert!(tokio::time::timeout(wait, stream.next()).await.is_err());

        // Under it again, it reads, and is told it waited.
        dp.step().await;
        let batch = stream.next().await.unwrap().unwrap();
        assert_eq!((batch.stats.msgs, batch.stats.pkts), (1, RUN as u64));
        assert!(batch.backpressure.is_some());
        forward_rx(batch, &tx, id, &metrics).unwrap();
        dp.step().await;

        // Over by 32 then 8: at most each read's messages beyond one datagram each.
        if cfg!(feature = "metrics") {
            assert_eq!(named(&registry, "tsrs_direct_rx_ingress_over_pkts"), 32 + 8);
            assert_eq!(named(&registry, "tsrs_direct_rx_gro_msgs"), 4);
            assert_eq!(
                named(&registry, "tsrs_queue_underlay_ingress_over_pkts_peak"),
                32
            );
            assert_eq!(named(&registry, "tsrs_queue_underlay_ingress_over_pkts"), 0);
        }
        assert_eq!(ingress_drops(&registry), 0);
    }
}
