use std::{
    fmt::{Debug, Formatter},
    sync::Arc,
};

use futures_util::StreamExt;
use kameo::{
    actor::{ActorRef, Spawn},
    message::{Context, Message, StreamMessage},
};
use ts_dataplane::async_tokio::{
    ActivePeers, DiscoBatch, FromOverlay, Rx, StunBatch, ToOverlay, Tx, UnderlayRx, UnderlaySink,
    UnderlayTx,
};
use ts_disco_protocol::{Packet, Plaintext};
use ts_packet::PacketMut;
use ts_transport::{DynEndpoint, OverlayTransportId, UnderlayTransportId};
use ts_util::fmt::{AsHexExt, HexCase};

use crate::{
    Error, Task,
    env::Env,
    packetfilter::PacketFilterState,
    peer_tracker::PeerState,
    route_updater::{PeerRouteUpdate, SelfRouteUpdate},
    src_filter::SourceFilterState,
    task_metrics::{Monitored, monitored},
};

const KV_OWNER: ts_kv_store::Owner = ts_kv_store::Owner("dataplane");

pub struct DataplaneActor {
    dataplane: Arc<ts_dataplane::async_tokio::DataPlane>,
    env: Env,
}

#[kameo::messages]
impl DataplaneActor {
    #[message]
    pub async fn new_overlay_transport(
        &self,
    ) -> (OverlayTransportId, Tx<FromOverlay>, Rx<ToOverlay>) {
        self.dataplane.new_overlay_transport().await
    }

    #[message]
    pub async fn new_underlay_transport(&self) -> (UnderlayTransportId, UnderlayRx, UnderlayTx) {
        self.dataplane.new_underlay_transport().await
    }

    /// Send a message directly to an underlay transport, bypassing the routing layer.
    #[message]
    pub async fn send_underlay(
        &self,
        underlay_id: UnderlayTransportId,
        endpoint: DynEndpoint,
        bufs: Vec<PacketMut>,
    ) -> bool {
        self.dataplane
            .send_underlay(underlay_id, endpoint, bufs)
            .await
    }

    /// Have crypto workers send what they encrypt for an underlay transport through `sink`.
    /// See [`ts_dataplane::async_tokio::DataPlane::set_underlay_sink`].
    #[message]
    pub async fn set_underlay_sink(
        &self,
        underlay_id: UnderlayTransportId,
        sink: Option<Arc<dyn UnderlaySink>>,
    ) -> bool {
        self.dataplane.set_underlay_sink(underlay_id, sink).await
    }
}

pub type DiscoPacket = yoke::Yoke<&'static Packet<Plaintext>, ts_packet::Packet>;

#[derive(Clone)]
pub struct IncomingDiscoMsg {
    pub transport: UnderlayTransportId,
    pub sender: DynEndpoint,
    pub packet: DiscoPacket,
}

impl Debug for IncomingDiscoMsg {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        self.packet.get().fmt(f)
    }
}

impl AsRef<Packet<Plaintext>> for IncomingDiscoMsg {
    fn as_ref(&self) -> &Packet<Plaintext> {
        self.packet.get()
    }
}

struct DiscoInternal(DiscoBatch);

#[derive(Debug, Clone)]
#[expect(dead_code)]
pub struct IncomingStunMsg {
    pub transport: UnderlayTransportId,
    pub sender: DynEndpoint,
    pub pkt: ts_packet::Packet,
}

struct StunInternal(StunBatch);

impl kameo::Actor for DataplaneActor {
    type Args = Env;
    type Error = Error;

    async fn on_start(env: Self::Args, slf: ActorRef<Self>) -> Result<Self, Self::Error> {
        let (dataplane, disco, stun, active_peers) =
            ts_dataplane::async_tokio::DataPlane::with_crypto(
                env.keys.node_keys.clone(),
                env.metrics.register(),
                crate::bench_settings::crypto_config(),
            );

        if let Some(limit) = crate::bench_settings::underlay_ingress_limit() {
            dataplane.set_underlay_ingress_limit(limit);
        }
        if let Some(limit) = crate::bench_settings::underlay_egress_limit() {
            dataplane.set_underlay_egress_limit(limit);
        }
        let dataplane = Arc::new(dataplane);

        slf.attach_stream(
            tokio_stream::wrappers::UnboundedReceiverStream::new(disco).map(DiscoInternal),
            (),
            (),
        );

        slf.attach_stream(
            tokio_stream::wrappers::UnboundedReceiverStream::new(stun).map(StunInternal),
            (),
            (),
        );

        slf.attach_stream(
            tokio_stream::wrappers::WatchStream::new(active_peers),
            (),
            (),
        );

        env.subscribe::<PeerRouteUpdate>(&slf).await?;
        env.subscribe::<SelfRouteUpdate>(&slf).await?;
        env.subscribe::<PacketFilterState>(&slf).await?;
        env.subscribe::<SourceFilterState>(&slf).await?;
        env.subscribe::<Arc<PeerState>>(&slf).await?;

        let task_dataplane = dataplane.clone();

        Task::spawn_link(
            &slf,
            monitored(Monitored::Dataplane, env.metrics.register(), async move {
                task_dataplane.run().await;
            }),
        )
        .await;

        tracing::trace!("dataplane running");
        env.register(None, &slf).await?;

        Ok(Self { dataplane, env })
    }
}

impl Message<StreamMessage<DiscoInternal, (), ()>> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<DiscoInternal, (), ()>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let (transport_id, ep, bufs) = match msg {
            StreamMessage::Next(pkt) => pkt.0,
            _ => return,
        };

        for mut buf in bufs {
            let pkt = tracing::debug_span!(
                "disco_ingest",
                ?transport_id,
                ?ep,
                sender_disco = tracing::field::Empty
            )
            .in_scope::<_, Option<IncomingDiscoMsg>>(|| {
                let pkt = match Packet::from_encrypted_bytes_mut(buf.as_mut()) {
                    Ok(pkt) => pkt,
                    Err(e) => {
                        tracing::error!(error = %e, "parsing disco message:\n{}",
                            buf.iter().hexdump_string(HexCase::Lower)
                        );
                        return None;
                    }
                };

                tracing::Span::current()
                    .record("sender_disco", tracing::field::display(pkt.sender_pubkey()));

                if let Err(e) = pkt.decrypt_in_place(&self.env.keys.disco_keys.private) {
                    tracing::error!(error = %e, "decrypting disco message");
                    return None;
                };

                let pkt = yoke::Yoke::<&'static Packet<Plaintext>, _>::try_attach_to_cart(
                    buf.freeze(),
                    // SAFETY: we just parsed this from the same buffer, so type/version are set correctly.
                    |buf| unsafe { Packet::from_bytes_unchecked(buf) },
                )
                .unwrap();

                let pkt = IncomingDiscoMsg {
                    transport: transport_id,
                    sender: ep.clone(),
                    packet: pkt,
                };

                tracing::trace!(?pkt, "decrypted disco message");

                Some(pkt)
            });

            if let Some(pkt) = pkt {
                self.env.publish_noretain(pkt).await.unwrap();
            }
        }
    }
}

impl Message<StreamMessage<StunInternal, (), ()>> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<StunInternal, (), ()>,
        _ctx: &mut Context<Self, Self::Reply>,
    ) {
        let (transport_id, ep, pkts) = match msg {
            StreamMessage::Next(pkt) => pkt.0,
            _ => return,
        };

        for pkt in pkts {
            self.env
                .publish_noretain(IncomingStunMsg {
                    transport: transport_id,
                    pkt: pkt.freeze(),
                    sender: ep.clone(),
                })
                .await
                .unwrap();
        }
    }
}

impl Message<StreamMessage<ActivePeers, (), ()>> for DataplaneActor {
    type Reply = ();

    async fn handle(
        &mut self,
        msg: StreamMessage<ActivePeers, (), ()>,
        ctx: &mut Context<Self, Self::Reply>,
    ) {
        let peers = match msg {
            StreamMessage::Next(pkt) => pkt,
            StreamMessage::Finished(_) => {
                // TODO(npry): apply to all stream msg handlers
                tracing::warn!("active peers stream died, killing dataplane");
                ctx.stop();
                return;
            }
            StreamMessage::Started(_) => {
                return;
            }
        };

        tracing::debug!(active_peers = ?peers, "new active_peers");

        self.env.publish(peers).await.unwrap();
    }
}

impl Message<PeerRouteUpdate> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: PeerRouteUpdate, _ctx: &mut Context<Self, Self::Reply>) {
        tracing::trace!("applying peer route update");

        let dp = &mut *self.dataplane.inner().await;
        dp.or_out.swap(msg.inner.overlay_out_routes.clone());

        dp.ur_out.table = msg.inner.underlay_routes.clone();
    }
}

impl Message<SelfRouteUpdate> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: SelfRouteUpdate, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let dp = &mut *self.dataplane.inner().await;
            dp.or_in.swap(msg.overlay_in_routes.as_ref().clone());
        }

        tracing::trace!("applied self route update");
    }
}

impl Message<PacketFilterState> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: PacketFilterState, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let dp = &mut *self.dataplane.inner().await;
            dp.packet_filter = msg.0;
        }

        tracing::trace!("applied new packet filter");
    }
}

impl Message<SourceFilterState> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: SourceFilterState, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let dp = &mut *self.dataplane.inner().await;
            dp.src_filter_in = msg.0;
        }

        tracing::trace!("applied new source filter");
    }
}

impl Message<Arc<PeerState>> for DataplaneActor {
    type Reply = ();

    async fn handle(&mut self, msg: Arc<PeerState>, _ctx: &mut Context<Self, Self::Reply>) {
        {
            let mut dp = self.dataplane.inner().await;
            let wg = &mut dp.wireguard;
            let peers = &self.env.kv_store().begin_ro_transaction(KV_OWNER).Peers;

            for &upsert in &msg.upserts {
                peers.with(&upsert, |node| {
                    wg.upsert_peer(ts_tunnel::PeerConfig::new(
                        ts_tunnel::PeerId(upsert.0),
                        node.node_key,
                        [0u8; 32],
                    ));
                });
            }

            for delete in &msg.deletions {
                wg.remove_peer(ts_tunnel::PeerId(delete.0));
            }
        }

        tracing::trace!("applied new peer state");
    }
}
