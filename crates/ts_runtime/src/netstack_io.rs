//! How packets move between the netstack and the dataplane.
//!
//! Not a supported API: public only so that benchmarks can build the runtime's netstack path
//! without the rest of the runtime. It may change at any time.

use std::{future::Future, pin::Pin, sync::Arc};

use netstack::{HasChannel, netcore::Channel};
use tokio::sync::Mutex;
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
        /// Packets the netstack has sent that the relay to the dataplane hasn't taken yet.
        pub netstack_egress_pkts: Gauge,
        /// Packets relayed from the dataplane that the netstack hasn't taken yet.
        pub netstack_ingress_pkts: Gauge,
        /// Batches from the dataplane waiting for the relay to the netstack, read from the channel
        /// before each receive.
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
