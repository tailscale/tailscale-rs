use std::{sync::Arc, time::Duration};

use kameo::{
    actor::{ActorRef, Spawn},
    message::{Context, Message},
};
use netstack::{
    netcore::{Channel, NetstackControl},
    smoltcp::socket::tcp::RecoveryStats,
};
use tokio::{sync::Mutex, time::MissedTickBehavior};
use ts_dataplane::async_tokio::{FromOverlay, Rx, ToOverlay, Tx};
use ts_metrics::{metric_set, registry::Registered};
use ts_transport::OverlayTransportId;

use crate::{Error, env::Env, netstack_io::NetstackQueueMetrics, task::Task};

/// How often the netstack's TCP counters are copied into the metrics.
const SYNC_TCP_METRICS_INTERVAL: Duration = Duration::from_secs(5);

pub struct NetstackActor {
    channel: Channel,
    metrics: Registered<NetstackMetrics>,
    /// Held so the queue gauges stay registered; the netstack's tasks hold clones.
    _queues: Registered<NetstackQueueMetrics>,
    /// The netstack's TCP totals when they were last copied into `metrics`.
    synced_tcp: RecoveryStats,
}

metric_set! {
    /// TCP loss recovery totals over every netstack socket, open or closed. The netstack keeps
    /// these itself; [`SyncTcpMetrics`] copies them here.
    struct NetstackMetrics: "netstack" {
        /// Retransmission timer expirations.
        tcp_rto_expirations: Counter,
        /// Fast retransmits, each triggered by three duplicate ACKs.
        tcp_fast_retransmits: Counter,
        /// Segments that resent data (or a SYN or FIN) already sent once.
        tcp_retransmitted_segments: Counter,
        /// Bytes of sequence space resent.
        tcp_retransmitted_bytes: Counter,
        /// Out-of-order segments dropped, without an ACK, because the reassembly buffer had no
        /// room for another hole.
        tcp_dropped_out_of_order: Counter,
    }
}

impl kameo::Actor for NetstackActor {
    type Args = (
        Env,
        netstack::netcore::Config,
        OverlayTransportId,
        Tx<FromOverlay>,
        Arc<Mutex<Rx<ToOverlay>>>,
    );
    type Error = Error;

    async fn on_start(
        (env, config, id, netstack_up, netstack_down): Self::Args,
        slf: ActorRef<Self>,
    ) -> Result<Self, Self::Error> {
        env.subscribe::<Arc<ts_control::StateUpdate>>(&slf).await?;

        let crate::netstack_io::NetstackIo {
            channel,
            queues,
            tasks,
        } = crate::netstack_io::connect(config, id, netstack_up, netstack_down, &env.metrics);
        for task in tasks {
            Task::spawn_link(&slf, task).await;
        }

        env.scheduler
            .tell(
                kameo_actors::scheduler::SetInterval::new(
                    slf.downgrade(),
                    SYNC_TCP_METRICS_INTERVAL,
                    SyncTcpMetrics,
                )
                .set_missed_tick_behaviour(MissedTickBehavior::Skip),
            )
            .await?;

        env.register(None, &slf).await?;

        Ok(Self {
            channel,
            metrics: env.metrics.register(),
            _queues: queues,
            synced_tcp: RecoveryStats::default(),
        })
    }
}

/// Copy the netstack's TCP loss recovery totals into the metrics.
#[derive(Debug, Copy, Clone)]
pub struct SyncTcpMetrics;

impl Message<SyncTcpMetrics> for NetstackActor {
    type Reply = ();

    async fn handle(&mut self, _: SyncTcpMetrics, _ctx: &mut Context<Self, Self::Reply>) {
        let now = match self.channel.tcp_recovery_stats().await {
            Ok(now) => now,
            Err(e) => {
                tracing::debug!(error = %e, "reading netstack tcp stats");
                return;
            }
        };
        let last = core::mem::replace(&mut self.synced_tcp, now);
        let delta = |now: u64, last: u64| now.saturating_sub(last) as usize;
        let m = &self.metrics;
        m.tcp_rto_expirations
            .add(delta(now.rto_expirations, last.rto_expirations));
        m.tcp_fast_retransmits
            .add(delta(now.fast_retransmits, last.fast_retransmits));
        m.tcp_retransmitted_segments.add(delta(
            now.retransmitted_segments,
            last.retransmitted_segments,
        ));
        m.tcp_retransmitted_bytes
            .add(delta(now.retransmitted_octets, last.retransmitted_octets));
        m.tcp_dropped_out_of_order
            .add(delta(now.dropped_out_of_order, last.dropped_out_of_order));
    }
}

/// Get a netstack command channel.
#[derive(Debug, Copy, Clone)]
pub struct GetChannel;

impl Message<GetChannel> for NetstackActor {
    type Reply = (Channel,);

    async fn handle(
        &mut self,
        _: GetChannel,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        (self.channel.clone(),)
    }
}

impl Message<Arc<ts_control::StateUpdate>> for NetstackActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: Arc<ts_control::StateUpdate>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let Some(self_node) = &msg.node else {
            return;
        };

        tracing::debug!(new_tailnet_ips = ?self_node.tailnet_address);

        if let Err(e) = self
            .channel
            .set_ips([
                self_node.tailnet_address.ipv4.addr().into(),
                self_node.tailnet_address.ipv6.addr().into(),
            ])
            .await
        {
            tracing::error!(error = %e, "setting netstack ips");
        }
    }
}
