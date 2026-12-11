//! How packets move between the netstack and the dataplane.
//!
//! Not a supported API: public only so that benchmarks can build the runtime's netstack path
//! without the rest of the runtime. It may change at any time.

use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::{Arc, LazyLock},
    task::{Context, Poll},
    time::Instant,
};

use bytes::BytesMut;
use netstack::{
    HasChannel,
    netcore::Channel,
    smoltcp::phy::{DeviceCapabilities, Medium},
};
use tokio::sync::{Mutex, OwnedMutexGuard};
use ts_dataplane::async_tokio::{FromOverlay, Rx, ToOverlay, Tx};
use ts_metrics::{
    metric_set,
    metrics::Gauge,
    registry::{MetricsRegistry, Registered},
};
use ts_packet::PacketMut;
use ts_transport::OverlayTransportId;

use crate::task_metrics::{Monitored, monitored};

/// Most packets the netstack-to-dataplane relay hands over in one batch, matching how many the
/// dataplane coalesces per step.
const RELAY_BATCH: usize = 64;

metric_set! {
    /// Depths of the queues between the netstack and the dataplane. Each is also exported with a
    /// `_peak` suffix.
    pub struct NetstackQueueMetrics: "queue" {
        /// Packets the netstack has sent that haven't been handed to the dataplane yet: those the
        /// netstack is collecting into a batch, or with relays, those the relay hasn't taken.
        pub netstack_egress_pkts: Gauge,
        /// Packets from the dataplane that the netstack hasn't processed yet: the rest of the
        /// batch it's working through, or with relays, those relayed into its pipe.
        pub netstack_ingress_pkts: Gauge,
        /// Batches from the dataplane waiting in its channel, read before each one is taken.
        pub overlay_up_batches: Gauge,
    }
}

/// Reports a netstack pipe's depth to a gauge.
struct PipeDepth(Gauge);

impl netstack::DepthObserver for PipeDepth {
    fn pushed(&self, n: usize) {
        self.0.add(n);
    }

    fn popped(&self, n: usize) {
        self.0.sub(n);
    }
}

/// A task to spawn.
pub type BoxTask = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

/// A netstack connected to an overlay transport, not yet running.
pub struct NetstackIo {
    /// The netstack's command channel.
    pub channel: Channel,
    /// The queue gauges. Hold this for as long as the gauges should stay registered.
    pub queues: Registered<NetstackQueueMetrics>,
    /// The tasks that run the netstack and move its packets. Spawn every one; if any of them
    /// ends, the netstack is no longer connected.
    pub tasks: Vec<BoxTask>,
}

/// The netstack configuration the runtime uses, with any `TS_RS_BENCH_*` overrides from the
/// environment applied.
pub fn runtime_config() -> netstack::netcore::Config {
    crate::bench_settings::netstack_config()
}

/// Build a netstack with `config`, connected to the dataplane's overlay transport `id`: it sends
/// to the dataplane on `up` and receives from it on `down`.
///
/// `down` is locked for as long as the tasks run, so that a supervisor can hand it to a new
/// netstack once the old tasks are dropped.
pub fn connect(
    config: netstack::netcore::Config,
    id: OverlayTransportId,
    up: Tx<FromOverlay>,
    down: Arc<Mutex<Rx<ToOverlay>>>,
    metrics: &MetricsRegistry,
) -> NetstackIo {
    if crate::bench_settings::netstack_relays() {
        connect_relays(config, id, up, down, metrics)
    } else {
        connect_direct(config, id, up, down, metrics)
    }
}

/// [`connect`] through the netstack's own [`WakingPipe`][netstack::WakingPipe], with a relay task
/// for each direction between the pipe and the dataplane's channels.
fn connect_relays(
    config: netstack::netcore::Config,
    id: OverlayTransportId,
    up: Tx<FromOverlay>,
    down: Arc<Mutex<Rx<ToOverlay>>>,
    metrics: &MetricsRegistry,
) -> NetstackIo {
    let queues = metrics.register::<NetstackQueueMetrics>();
    let overlay_up_depth = queues.overlay_up_batches.clone();

    let (
        mut netstack,
        netstack::WakingPipe {
            rx: mut netstack_down_rx,
            tx: netstack_down_tx,
        },
    ) = netstack::piped_observed(
        config,
        Some(Arc::new(PipeDepth(queues.netstack_egress_pkts.clone()))),
        Some(Arc::new(PipeDepth(queues.netstack_ingress_pkts.clone()))),
    );
    let channel = netstack.command_channel();

    let run = monitored(Monitored::Netstack, metrics.register(), async move {
        netstack.run_tokio().await;
    });

    // Netstack to dataplane. Takes every packet waiting (up to RELAY_BATCH) per wakeup, so the
    // dataplane gets real batches, and hands the netstack's buffers over without copying them.
    let relay_down = monitored(Monitored::RelayDown, metrics.register(), async move {
        while let Some(first) = netstack_down_rx.recv_async().await {
            let mut batch = Vec::with_capacity(RELAY_BATCH);
            batch.push(PacketMut::from(first));
            while batch.len() < RELAY_BATCH
                && let Some(buf) = netstack_down_rx.try_recv()
            {
                batch.push(PacketMut::from(buf));
            }
            if up.send((id, batch)).is_err() {
                break;
            }
        }

        tracing::warn!("netstack downlink shut down!");
    });

    let relay_up = monitored(Monitored::RelayUp, metrics.register(), async move {
        // The same channel may be handed to another netstack if this one's owner is restarted.
        // Hold the lock for as long as this future lives; dropping it releases the channel.
        let mut netstack_down = down.lock().await;

        loop {
            overlay_up_depth.set(netstack_down.len());
            let Some(bufs) = netstack_down.recv().await else {
                break;
            };
            for buf in bufs {
                let buf: PacketMut = buf;
                netstack_down_tx.send_bytes_async(buf.into()).await;
            }
        }

        tracing::warn!("netstack uplink shut down!");
    });

    NetstackIo {
        channel,
        queues,
        tasks: vec![Box::pin(run), Box::pin(relay_down), Box::pin(relay_up)],
    }
}

/// [`connect`] with an [`OverlayDev`]: the netstack task reads the dataplane's channel and writes
/// to it itself, with no relay tasks in between.
fn connect_direct(
    config: netstack::netcore::Config,
    id: OverlayTransportId,
    up: Tx<FromOverlay>,
    down: Arc<Mutex<Rx<ToOverlay>>>,
    metrics: &MetricsRegistry,
) -> NetstackIo {
    let queues = metrics.register::<NetstackQueueMetrics>();
    let mtu = config.mtu;
    let mut core = netstack::CoreStack::new(config, now());
    let channel = core.command_channel();

    let gauges = Gauges {
        egress: queues.netstack_egress_pkts.clone(),
        ingress: queues.netstack_ingress_pkts.clone(),
        overlay_up: queues.overlay_up_batches.clone(),
    };
    let run = monitored(Monitored::Netstack, metrics.register(), async move {
        // The same channel may be handed to another netstack if this one's owner is restarted.
        // Hold the lock for as long as this future lives; dropping it releases the channel.
        let down = down.lock_owned().await;
        let mut dev = OverlayDev {
            id,
            up,
            out: Vec::with_capacity(TX_BATCH),
            slabs: TxSlabs::default(),
            down,
            inbox: Vec::new().into_iter(),
            mtu,
            gauges,
        };
        netstack::run(&mut core, &mut dev, now, tokio::time::sleep).await;
    });

    NetstackIo {
        channel,
        queues,
        tasks: vec![Box::pin(run)],
    }
}

/// The netstack's clock.
fn now() -> netstack::smoltcp::time::Instant {
    static START: LazyLock<Instant> = LazyLock::new(Instant::now);
    netstack::smoltcp::time::Instant::from_micros(START.elapsed().as_micros() as i64)
}

/// Most packets [`OverlayDev`] collects before handing them to the dataplane, matching how many
/// the dataplane coalesces per step.
const TX_BATCH: usize = 64;

/// Size of the buffers [`OverlayDev`] carves transmitted packets from, so that it allocates once
/// per buffer rather than once per packet: 7 packets at an 8800-byte MTU, more at smaller ones.
///
/// A packet's memory is freed by whichever thread drops it last (usually a crypto worker after
/// sending it), so per-packet allocations of jumbo packets mean a malloc and a cross-thread free
/// for each, both taking the allocator's locks. A buffer stays allocated until all its packets
/// are dropped, which happens at about the same time since they're sent together.
const TX_SLAB: usize = 64 << 10;

/// Most spent [`TX_SLAB`]s an [`OverlayDev`] keeps for reuse.
///
/// A slab can be reused once every packet carved from it has been dropped, usually right after
/// the crypto workers send them. The oldest is checked first; if it's still in use a new slab is
/// allocated, and past this many the oldest is let go.
const TX_SLAB_POOL: usize = 64;

/// The slabs an [`OverlayDev`] carves transmitted packets from, reusing spent ones.
///
/// Allocating every slab fresh cost about a quarter of the netstack's time on the rig: glibc kept
/// handing out new pages, and the kernel zeroed each one on first touch (`calloc`, page faults).
#[derive(Default)]
struct TxSlabs {
    /// The slab being carved, if one has been allocated.
    current: Option<BytesMut>,
    /// The remains of spent slabs, oldest first.
    spent: VecDeque<BytesMut>,
    /// Slabs allocated rather than reused, for tests.
    allocs: usize,
}

impl TxSlabs {
    /// `need` bytes of zeroed memory for one packet.
    fn carve(&mut self, need: usize) -> BytesMut {
        let current = match &mut self.current {
            Some(current) if current.len() >= need => current,
            _ => self.next(need),
        };
        current.split_to(need)
    }

    /// Retire the current slab and start a zeroed one of at least `need` bytes, reusing the
    /// oldest spent slab if all its packets are gone.
    fn next(&mut self, need: usize) -> &mut BytesMut {
        if let Some(mut old) = self.current.take() {
            old.clear();
            self.spent.push_back(old);
            if self.spent.len() > TX_SLAB_POOL {
                self.spent.pop_front();
            }
        }
        let len = TX_SLAB.max(need);
        let reusable = self
            .spent
            .front_mut()
            .is_some_and(|oldest| oldest.try_reclaim(len));
        let slab = match self.spent.pop_front() {
            Some(mut slab) if reusable => {
                // Zero it again: smoltcp doesn't write every byte of a packet (padding after a
                // TCP option list's end, for one), and this memory held earlier packets.
                slab.resize(len, 0);
                slab
            }
            oldest => {
                // Still in use: keep it for later.
                if let Some(oldest) = oldest {
                    self.spent.push_front(oldest);
                }
                self.allocs += 1;
                BytesMut::zeroed(len)
            }
        };
        self.current.insert(slab)
    }
}

/// The queue gauges an [`OverlayDev`] keeps.
struct Gauges {
    /// Transmitted packets not yet sent to the dataplane (`netstack_egress_pkts`).
    egress: Gauge,
    /// Packets taken from the dataplane that the netstack hasn't processed yet
    /// (`netstack_ingress_pkts`).
    ingress: Gauge,
    /// Batches waiting in the dataplane's channel, read when the device takes the next one
    /// (`overlay_up_batches`).
    overlay_up: Gauge,
}

/// A netstack device on the dataplane's overlay channels.
///
/// Received packets are taken straight from the dataplane's channel. Transmitted ones are
/// collected and sent to the dataplane in batches of up to [`TX_BATCH`], and whenever the
/// netstack finishes a round of I/O ([`AsyncWakeDevice::flush`]).
///
/// [`AsyncWakeDevice::flush`]: netstack::netcore::AsyncWakeDevice::flush
struct OverlayDev {
    id: OverlayTransportId,
    up: Tx<FromOverlay>,
    /// Transmitted packets not yet sent to the dataplane.
    out: Vec<PacketMut>,
    /// Zeroed memory that transmitted packets are carved from; see [`TX_SLAB`].
    slabs: TxSlabs,
    down: OwnedMutexGuard<Rx<ToOverlay>>,
    /// The rest of the batch last taken from `down`.
    inbox: std::vec::IntoIter<PacketMut>,
    mtu: usize,
    gauges: Gauges,
}

impl OverlayDev {
    /// Make sure `inbox` has a packet, taking the next batch from the dataplane if it's empty.
    /// With `cx`, registers for a wakeup when there's none.
    fn refill(&mut self, cx: Option<&mut Context<'_>>) -> bool {
        if self.inbox.len() > 0 {
            return true;
        }
        self.gauges.overlay_up.set(self.down.len());
        let batch = match cx {
            Some(cx) => match self.down.poll_recv(cx) {
                Poll::Ready(Some(batch)) => batch,
                // With the dataplane gone, nothing more will arrive.
                Poll::Ready(None) | Poll::Pending => return false,
            },
            None => match self.down.try_recv() {
                Ok(batch) => batch,
                Err(_) => return false,
            },
        };
        self.gauges.ingress.add(batch.len());
        self.inbox = batch.into_iter();
        self.inbox.len() > 0
    }
}

/// Send the packets in `out` to the dataplane.
fn flush(id: OverlayTransportId, up: &Tx<FromOverlay>, out: &mut Vec<PacketMut>, gauges: &Gauges) {
    if out.is_empty() {
        return;
    }
    let batch = core::mem::replace(out, Vec::with_capacity(TX_BATCH));
    gauges.egress.sub(batch.len());
    if up.send((id, batch)).is_err() {
        tracing::warn!("netstack packets dropped: dataplane gone");
    }
}

impl netstack::netcore::AsyncWakeDevice for OverlayDev {
    fn poll_rx(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.get_mut().refill(Some(cx)) {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }

    fn poll_tx(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        // The dataplane's channel is unbounded.
        Poll::Ready(())
    }

    fn flush(self: Pin<&mut Self>) {
        let dev = self.get_mut();
        flush(dev.id, &dev.up, &mut dev.out, &dev.gauges);
    }
}

impl netstack::smoltcp::phy::Device for OverlayDev {
    type RxToken<'a> = RxToken;
    type TxToken<'a> = TxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: netstack::smoltcp::time::Instant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        if !self.refill(None) {
            return None;
        }
        let packet = self.inbox.next()?;
        self.gauges.ingress.sub(1);
        Some((
            RxToken(packet),
            TxToken {
                id: self.id,
                up: &self.up,
                out: &mut self.out,
                slabs: &mut self.slabs,
                gauges: &self.gauges,
            },
        ))
    }

    fn transmit(
        &mut self,
        _timestamp: netstack::smoltcp::time::Instant,
    ) -> Option<Self::TxToken<'_>> {
        Some(TxToken {
            id: self.id,
            up: &self.up,
            out: &mut self.out,
            slabs: &mut self.slabs,
            gauges: &self.gauges,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        // Informational: the netstack takes its capabilities from its own configuration.
        let mut caps = DeviceCapabilities::default();
        caps.max_transmission_unit = self.mtu;
        caps.medium = Medium::Ip;
        caps
    }
}

struct RxToken(PacketMut);

impl netstack::smoltcp::phy::RxToken for RxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(self.0.as_ref())
    }
}

struct TxToken<'a> {
    id: OverlayTransportId,
    up: &'a Tx<FromOverlay>,
    out: &'a mut Vec<PacketMut>,
    slabs: &'a mut TxSlabs,
    gauges: &'a Gauges,
}

impl netstack::smoltcp::phy::TxToken for TxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        // Spare capacity so that the dataplane can add WireGuard's header, padding and tag
        // without reallocating.
        let need = len + netstack::TX_SPARE_CAPACITY;
        let mut packet = self.slabs.carve(need);
        packet.truncate(len);
        let ret = f(&mut packet);
        self.out.push(PacketMut::from(packet));
        self.gauges.egress.add(1);
        if self.out.len() >= TX_BATCH {
            flush(self.id, self.up, self.out, self.gauges);
        }
        ret
    }
}

#[cfg(test)]
mod tests {
    use core::{net::SocketAddr, time::Duration};

    use netstack::{
        CreateSocket,
        netcore::{AsyncWakeDevice, NetstackControl},
        smoltcp::{
            phy::{ChecksumCapabilities, Device, TxToken as _},
            wire::{IpProtocol, Ipv4Address, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr},
        },
    };
    use tokio::sync::mpsc;

    use super::*;

    /// Spent slabs are reused once their packets are gone, and come back zeroed.
    #[test]
    fn tx_slabs_are_reused_and_zeroed() {
        const NEED: usize = 8800 + netstack::TX_SPARE_CAPACITY;
        let per_slab = TX_SLAB / NEED;
        let mut slabs = TxSlabs::default();

        // Fill the first slab with packets that leave garbage behind, then drop them.
        let first: Vec<BytesMut> = (0..per_slab).map(|_| slabs.carve(NEED)).collect();
        let first_ptr = first[0].as_ptr();
        for mut p in first {
            p.fill(0xff);
        }
        assert_eq!(slabs.allocs, 1);

        // The next packet needs a new slab: the first one is free again, so it's reused.
        let p = slabs.carve(NEED);
        assert_eq!(slabs.allocs, 1, "the spent slab should be reused");
        assert_eq!(p.as_ptr(), first_ptr);
        assert!(p.iter().all(|&b| b == 0), "a reused slab must be zeroed");

        // While a packet from a slab is alive, that slab isn't reused.
        let rest: Vec<BytesMut> = (1..per_slab).map(|_| slabs.carve(NEED)).collect();
        let next = slabs.carve(NEED);
        assert_eq!(slabs.allocs, 2, "a slab in use must not be reused");
        drop((p, rest, next));
    }

    const LOCAL: SocketAddr = SocketAddr::new(
        core::net::IpAddr::V4(core::net::Ipv4Addr::new(100, 64, 0, 1)),
        1000,
    );
    const REMOTE: SocketAddr = SocketAddr::new(
        core::net::IpAddr::V4(core::net::Ipv4Addr::new(100, 64, 0, 2)),
        2000,
    );

    fn v4(addr: SocketAddr) -> Ipv4Address {
        match addr.ip() {
            core::net::IpAddr::V4(ip) => ip,
            core::net::IpAddr::V6(_) => unreachable!(),
        }
    }

    /// An IPv4/UDP packet from [`REMOTE`] to [`LOCAL`].
    fn udp_packet(payload: &[u8]) -> PacketMut {
        let udp = UdpRepr {
            src_port: REMOTE.port(),
            dst_port: LOCAL.port(),
        };
        let ip = Ipv4Repr {
            src_addr: v4(REMOTE),
            dst_addr: v4(LOCAL),
            next_header: IpProtocol::Udp,
            payload_len: udp.header_len() + payload.len(),
            hop_limit: 64,
        };
        let caps = ChecksumCapabilities::default();
        let mut buf = vec![0; ip.buffer_len() + ip.payload_len];
        let mut pkt = Ipv4Packet::new_unchecked(&mut buf);
        ip.emit(&mut pkt, &caps);
        udp.emit(
            &mut UdpPacket::new_unchecked(pkt.payload_mut()),
            &v4(REMOTE).into(),
            &v4(LOCAL).into(),
            payload.len(),
            |b| b.copy_from_slice(payload),
            &caps,
        );
        PacketMut::from(buf)
    }

    /// A netstack connected without relays, its dataplane-side channels and the queue gauges.
    struct Harness {
        channel: Channel,
        id: OverlayTransportId,
        from_netstack: Rx<FromOverlay>,
        to_netstack: Tx<ToOverlay>,
        queues: Registered<NetstackQueueMetrics>,
        _tasks: Vec<tokio::task::JoinHandle<()>>,
    }

    async fn harness() -> Harness {
        let id = OverlayTransportId::from(7);
        let (up, from_netstack) = mpsc::unbounded_channel();
        let (to_netstack, down) = mpsc::unbounded_channel();
        let NetstackIo {
            channel,
            queues,
            tasks,
        } = connect_direct(
            Default::default(),
            id,
            up,
            Arc::new(Mutex::new(down)),
            &MetricsRegistry::default(),
        );
        let tasks = tasks.into_iter().map(tokio::spawn).collect();
        channel.set_ips([LOCAL.ip()]).await.unwrap();
        Harness {
            channel,
            id,
            from_netstack,
            to_netstack,
            queues,
            _tasks: tasks,
        }
    }

    /// Packets from the dataplane reach the netstack's sockets, in order.
    #[tokio::test]
    async fn receives_from_dataplane() {
        let h = harness().await;
        let sock = h.channel.udp_bind(LOCAL).await.unwrap();

        h.to_netstack
            .send(vec![udp_packet(b"one"), udp_packet(b"two")])
            .unwrap();
        h.to_netstack.send(vec![udp_packet(b"three")]).unwrap();

        for want in [&b"one"[..], b"two", b"three"] {
            let (from, got) = tokio::time::timeout(Duration::from_secs(5), sock.recv_from_bytes())
                .await
                .unwrap()
                .unwrap();
            assert_eq!((from, &got[..]), (REMOTE, want));
        }
        assert_eq!(h.queues.netstack_ingress_pkts.get(), 0);
    }

    /// Packets the netstack transmits reach the dataplane, tagged with the transport id and with
    /// room for WireGuard's overhead, without waiting for a full batch.
    #[tokio::test]
    async fn transmits_to_dataplane() {
        let mut h = harness().await;
        let sock = h.channel.udp_bind(LOCAL).await.unwrap();

        sock.send_to(REMOTE, b"hello").await.unwrap();

        let (id, batch) = tokio::time::timeout(Duration::from_secs(5), h.from_netstack.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(id, h.id);
        assert_eq!(batch.len(), 1);
        let pkt = &batch[0];
        assert!(pkt.capacity() >= pkt.len() + netstack::TX_SPARE_CAPACITY);
        let ip = Ipv4Packet::new_checked(pkt.as_ref()).unwrap();
        assert_eq!(
            UdpPacket::new_checked(ip.payload()).unwrap().payload(),
            b"hello"
        );
        assert_eq!(h.queues.netstack_egress_pkts.get(), 0);
    }

    /// The device hands transmitted packets over every [`TX_BATCH`] packets, and the rest when
    /// flushed.
    #[test]
    fn transmit_batches_are_capped() {
        let id = OverlayTransportId::from(7);
        let (up, mut from_dev) = mpsc::unbounded_channel();
        let (_to_dev, down) = mpsc::unbounded_channel();
        let queues = MetricsRegistry::default().register::<NetstackQueueMetrics>();
        let mut dev = OverlayDev {
            id,
            up,
            out: vec![],
            slabs: TxSlabs::default(),
            down: Arc::new(Mutex::new(down)).try_lock_owned().unwrap(),
            inbox: Vec::new().into_iter(),
            mtu: 1280,
            gauges: Gauges {
                egress: queues.netstack_egress_pkts.clone(),
                ingress: queues.netstack_ingress_pkts.clone(),
                overlay_up: queues.overlay_up_batches.clone(),
            },
        };
        let now = netstack::smoltcp::time::Instant::ZERO;

        for i in 0..TX_BATCH + 3 {
            dev.transmit(now).unwrap().consume(20, |b| b.fill(i as u8));
        }
        let (got_id, first) = from_dev.try_recv().unwrap();
        assert_eq!((got_id, first.len()), (id, TX_BATCH));
        assert!(from_dev.try_recv().is_err());
        assert_eq!(queues.netstack_egress_pkts.get(), 3);

        Pin::new(&mut dev).flush();
        let (_, rest) = from_dev.try_recv().unwrap();
        assert_eq!(rest.len(), 3);
        assert_eq!(rest[2].as_ref(), [(TX_BATCH + 2) as u8; 20]);
        assert_eq!(queues.netstack_egress_pkts.get(), 0);

        // Nothing to flush: nothing sent.
        Pin::new(&mut dev).flush();
        assert!(from_dev.try_recv().is_err());
    }
}
