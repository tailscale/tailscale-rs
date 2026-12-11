#![doc = include_str!("../README.md")]

extern crate ts_netstack_smoltcp as netstack;

use std::sync::Arc;

use kameo::message::Context;
use tokio::sync::Mutex;

use crate::{
    control_runner::ControlRunner, dataplane::DataplaneActor, env::RegForwarded,
    multiderp::Multiderp, netstack_actor::NetstackActor, peer_tracker::PeerTracker,
};

mod bench_settings;
/// Control runner.
pub mod control_runner;
mod dataplane;
mod derp_latency;
mod direct;
mod disco;
mod env;
mod error;
mod kv;
mod metrics;
mod multiderp;
mod netmon;
mod netstack_actor;
#[doc(hidden)]
pub mod netstack_io;
mod packetfilter;
mod path_discoverer;
pub mod peer_tracker;
pub mod raw_overlay;
mod registry;
mod retained_bus;
mod route_updater;
mod sockbuf;
mod src_filter;
mod stunner;
mod task;
mod task_metrics;

pub(crate) use env::Env;
pub use error::{Error, ErrorKind};
pub use kameo::actor::{ActorRef, Spawn};
pub use registry::Registry;
pub use task::{ErasedTask, Task};

/// The runtime for a tailscale device.
pub struct Runtime {
    env: Env,
}

/// Configuration for starting a [`Runtime`].
#[derive(Debug, Clone)]
pub struct Config {
    /// The control configuration to use.
    pub control_config: ts_control::Config,
    /// The auth key to use to connect to the control server.
    pub auth_key: Option<String>,
    /// The keys to use.
    pub keys: ts_keys::NodeState,

    /// Whether to export metrics. See `tailscale::Config` for more information.
    #[cfg(feature = "metrics")]
    pub export_metrics: bool,
    /// Enabled cargo features. See `tailscale::Config` for more information.
    #[cfg(feature = "metrics")]
    pub crate_features: String,
}

impl kameo::Actor for Runtime {
    type Error = Error;
    type Args = Config;

    async fn on_start(config: Config, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let env = Env::new(config.keys);

        env.bus.link(&slf).await;
        env.scheduler.link(&slf).await;
        env.registry.link(&slf).await;

        #[cfg(feature = "console")]
        {
            // Runs detached.
            if let Err(e) =
                kameo::console::serve((core::net::Ipv4Addr::new(127, 0, 0, 1), 9999)).await
            {
                tracing::error!(error = %e, "console died");
            };
        }

        #[cfg(feature = "metrics")]
        if config.export_metrics {
            metrics::LogtailExporter::supervise(
                &slf,
                metrics::Args {
                    env: env.clone(),
                    crate_features: config.crate_features.clone(),
                    logtail_id: (&*env.keys).into(),
                },
            )
            .spawn()
            .await;
        }

        DataplaneActor::supervise(&slf, env.clone()).spawn().await;

        let (netstack_id, netstack_up, netstack_down) = env
            .ask::<DataplaneActor, _>(None, dataplane::NewOverlayTransport, true)
            .await?;

        disco::Disco::supervise(&slf, env.clone()).spawn().await;

        Multiderp::supervise(&slf, env.clone()).spawn().await;
        direct::DirectActor::supervise(&slf, env.clone())
            .spawn()
            .await;

        route_updater::RouteUpdater::supervise(&slf, (env.clone(), netstack_id))
            .spawn()
            .await;
        packetfilter::PacketfilterUpdater::supervise(&slf, env.clone())
            .spawn()
            .await;
        src_filter::SourceFilterUpdater::supervise(&slf, env.clone())
            .spawn()
            .await;
        stunner::Stunner::supervise(&slf, env.clone()).spawn().await;
        path_discoverer::PathDiscoverer::supervise(&slf, env.clone())
            .spawn()
            .await;

        if let Some(mon) = ts_netmon::platform_mon() {
            netmon::NetmonActor::supervise(&slf, (env.clone(), Arc::new(mon)))
                .spawn()
                .await;
        }

        PeerTracker::supervise(&slf, env.clone()).spawn().await;

        NetstackActor::supervise(
            &slf,
            (
                env.clone(),
                bench_settings::netstack_config(),
                netstack_id,
                netstack_up,
                Arc::new(Mutex::new(netstack_down)),
            ),
        )
        .spawn()
        .await;

        control_runner::DialerActor::supervise(&slf, env.clone())
            .spawn()
            .await;

        ControlRunner::supervise(
            &slf,
            control_runner::Params {
                config: config.control_config,
                auth_key: config.auth_key,
                env: env.clone(),
            },
        )
        .spawn()
        .await;

        // Actors we forward messages for:
        env.wait::<ControlRunner>(None).await?;
        env.wait::<NetstackActor>(None).await?;
        env.wait::<PeerTracker>(None).await?;

        Ok(Self { env })
    }
}

#[cfg(feature = "metrics")]
#[kameo::messages]
impl Runtime {
    /// Returns a name->value snapshot of all counters tracked by the runtime. Gauges are left
    /// out, since differences between snapshots of them are meaningless; see
    /// [`GaugeSnapshot`].
    #[message]
    pub async fn metrics_snapshot(&self) -> std::collections::BTreeMap<String, u64> {
        // The netstack keeps its TCP counters itself; bring the metrics up to date first.
        if let Err(e) = self
            .env
            .ask::<NetstackActor, _>(None, netstack_actor::SyncTcpMetrics, false)
            .await
        {
            tracing::debug!(error = %e, "syncing netstack tcp metrics");
        }

        self.named(self.env.metrics.snapshot().counter_points())
    }

    /// Returns a name->value snapshot of every gauge (such as queue depths) tracked by the
    /// runtime, and restarts their peaks. Each `_peak` value is the highest level since the
    /// previous call, so only one caller should poll this.
    #[message]
    pub async fn gauge_snapshot(&self) -> std::collections::BTreeMap<String, u64> {
        let mut points = self.env.metrics.snapshot_and_reset_peaks().points();
        points.retain(|p| p.kind == ts_metrics::snapshot::Kind::Gauge);
        self.named(points)
    }
}

#[cfg(feature = "metrics")]
impl Runtime {
    fn named(
        &self,
        points: Vec<ts_metrics::snapshot::Point>,
    ) -> std::collections::BTreeMap<String, u64> {
        points
            .into_iter()
            .map(|p| {
                (
                    self.env.metrics.get_metric_name(p.id).unwrap().to_owned(),
                    p.value,
                )
            })
            .collect()
    }
}

/// Attach a synthetic overlay transport to the dataplane, for benchmarks.
///
/// Inbound traffic for `inbound` (normally some of this node's own addresses) is routed to the new
/// transport instead of the netstack. The override lasts for the lifetime of the runtime.
#[derive(Debug, Clone)]
pub struct AttachRawOverlay {
    /// Prefixes whose inbound traffic goes to the new transport.
    pub inbound: Vec<ipnet::IpNet>,
}

impl kameo::message::Message<AttachRawOverlay> for Runtime {
    type Reply = Result<raw_overlay::RawOverlay, Error>;

    async fn handle(
        &mut self,
        msg: AttachRawOverlay,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let (id, tx, rx) = self
            .env
            .ask::<DataplaneActor, _>(None, dataplane::NewOverlayTransport, true)
            .await?;

        self.env
            .ask::<route_updater::RouteUpdater, _>(
                None,
                route_updater::AddInboundOverride {
                    prefixes: msg.inbound,
                    transport: id,
                },
                true,
            )
            .await?;

        Ok(raw_overlay::RawOverlay { id, tx, rx })
    }
}

macro_rules! forward {
    ($actor:ty, $($msg:ty),* $(,)?) => {
        $(
            pub use $msg;

            impl kameo::message::Message<$msg> for Runtime {
                type Reply = RegForwarded<$actor, $msg>;

                async fn handle(
                    &mut self,
                    msg: $msg,
                    ctx: &mut Context<Self, Self::Reply>,
                ) -> RegForwarded<$actor, $msg> {
                    self.env.forward(ctx, None, msg).await
                }
            }
        )*
    };
}

forward!(NetstackActor, netstack_actor::GetChannel);
forward!(
    ControlRunner,
    control_runner::Ipv4,
    control_runner::Ipv6,
    control_runner::SelfNode,
    control_runner::AuthUrl,
);
forward!(
    PeerTracker,
    peer_tracker::PeerByName,
    peer_tracker::PeerByTailnetIp,
    peer_tracker::PeerByAcceptedRoute,
    peer_tracker::Peers,
);
