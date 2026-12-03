#![cfg(feature = "metrics")]

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use kameo::{
    actor::ActorRef,
    message::{Context, Message},
};
use tokio::time::MissedTickBehavior;
use ts_control::StateUpdate;
use ts_logtail::{
    client::LogtailClient,
    id::LogtailPrivateId,
    model::{LogEntry, MetricsExportType},
};
use ts_metrics_core::{
    registry::MetricsRegistry,
    snapshot::FullSnapshot
};
use crate::env::Env;

const NAME_REPORT_INTERVAL: Duration = Duration::from_hours(1);

pub struct LogtailExporter {
    last_name_report: Instant,
    metrics: MetricsRegistry,
    prev_snapshot: FullSnapshot,
    logtail_client: LogtailClient,
}

#[derive(Clone)]
pub struct Args {
    pub env: Env,
    pub crate_features: String,
    pub logtail_id: LogtailPrivateId,
}

impl kameo::Actor for LogtailExporter {
    type Args = Args;
    type Error = crate::error::Error;

    async fn on_start(args: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        args.env
            .scheduler
            .tell(
                kameo_actors::scheduler::SetInterval::new(
                    slf.downgrade(),
                    Duration::from_secs(15),
                    Tick,
                )
                .set_missed_tick_behaviour(MissedTickBehavior::Skip),
            )
            .await?;

        let collection = "tailnode.log.tailscale.io";

        Ok(LogtailExporter {
            last_name_report: Instant::now() - NAME_REPORT_INTERVAL,
            metrics: args.env.metrics.clone(),
            prev_snapshot: args.env.metrics.snapshot(),
            logtail_client: LogtailClient::new(
                collection,
                args.logtail_id,
                args.crate_features.as_str(),
            ),
        })
    }
}

#[derive(Copy, Clone)]
struct Tick;

impl Message<Tick> for LogtailExporter {
    type Reply = ();

    async fn handle(&mut self, _: Tick, _: &mut Context<Self, Self::Reply>) {
        let cur_snapshot = self.metrics.snapshot();
        let export_type = if self.last_name_report.elapsed() >= NAME_REPORT_INTERVAL {
            MetricsExportType::FULL
        } else {
            MetricsExportType::DELTA
        };

        let Some(le) = LogEntry::with_metrics(export_type, self.metrics.clone(), &self.prev_snapshot, &cur_snapshot)
        else {
            return;
        };
        if self.logtail_client.post_log_entry(&le).await.is_err() {
            return;
        }

        self.prev_snapshot = cur_snapshot;
        if export_type == MetricsExportType::FULL {
            self.last_name_report = Instant::now();
        }
    }
}

impl Message<Arc<StateUpdate>> for LogtailExporter {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<StateUpdate>, _ctx: &mut Context<Self, Self::Reply>) {
        let Some(log_auth_tokens) = &msg.log_auth_tokens else {
            return;
        };
        let Some(log_auth_token) = log_auth_tokens.iter().last() else {
            return;
        };
        self.logtail_client.update_auth_token(log_auth_token);
    }
}
