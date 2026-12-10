//! `tsperf server`: accepts tests from clients, one at a time.

use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use tokio::{
    io::AsyncReadExt,
    sync::{OnceCell, mpsc, watch},
    task::JoinSet,
    time::Instant,
};

use crate::{
    Result, SETUP_TIMEOUT,
    cpu::CpuMark,
    load::{self, DatagramSend, Inflight, RecvCounters},
    metrics_delta, metrics_delta_at,
    net::{BoxConn, Net},
    pipeline,
    proto::{self, Hello, Mode, Msg, Params, Results, StreamStats},
    raw::{self, RawPort},
    setup_step,
    tcpinfo::{self, Sampler, StreamId},
};

/// How long to wait for a test's TCP data streams to connect.
const DATA_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// After the client's `Done`, how long TCP receives may stay open before we dump the sockets.
const DONE_EOF_GRACE: Duration = Duration::from_secs(1);

/// How long to wait for the client to close the control connection after sending results.
const RESULTS_LINGER: Duration = Duration::from_secs(5);

/// A test's data stream: its id, whether the server sends on it, the client's endpoint and the
/// connection.
type DataConn = (u32, bool, SocketAddr, BoxConn);

struct State {
    net: Net,
    /// Data streams for the running test, by cookie.
    pending: Mutex<HashMap<u64, mpsc::UnboundedSender<DataConn>>>,
    /// Held while a test runs.
    busy: tokio::sync::Mutex<()>,
    raw: OnceCell<Arc<RawPort>>,
    one_off: bool,
    done: tokio::sync::Notify,
}

pub async fn run(net: Net, port: u16, one_off: bool) -> Result<()> {
    let listener = net.listen(port).await?;
    tracing::info!(addr = %listener.local_addr()?, kernel = net.is_kernel(), "tsperf server listening");

    let state = Arc::new(State {
        net,
        pending: Default::default(),
        busy: Default::default(),
        raw: OnceCell::new(),
        one_off,
        done: Default::default(),
    });

    loop {
        let (conn, addr) = tokio::select! {
            res = listener.accept() => match res {
                Ok(x) => x,
                Err(e) => {
                    tracing::error!(error = %e, "accept");
                    continue;
                }
            },
            _ = state.done.notified() => return Ok(()),
        };

        let state = state.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(&state, conn, addr).await {
                tracing::error!(remote = %addr, error = %e, "connection failed");
            }
        });
    }
}

async fn handle_conn(state: &Arc<State>, mut conn: BoxConn, addr: SocketAddr) -> Result<()> {
    match proto::read_frame::<_, Hello>(&mut conn).await? {
        Hello::Data {
            cookie,
            stream,
            reverse,
        } => {
            let tx = state.pending.lock().unwrap().get(&cookie).cloned();
            match tx {
                Some(tx) => {
                    if tx.send((stream, reverse, addr, conn)).is_err() {
                        tracing::warn!(remote = %addr, cookie, "data stream for a finished test");
                    }
                }
                None => tracing::warn!(remote = %addr, cookie, "data stream for unknown test"),
            }
            Ok(())
        }
        Hello::Control => {
            let Ok(_guard) = state.busy.try_lock() else {
                proto::write_frame(
                    &mut conn,
                    &Msg::Error {
                        message: "server is busy running another test".into(),
                    },
                )
                .await?;
                return Ok(());
            };

            tracing::info!(remote = %addr, "control connection");
            let res = run_test(state, &mut conn, addr).await;
            if let Err(e) = &res {
                proto::write_frame(
                    &mut conn,
                    &Msg::Error {
                        message: e.to_string(),
                    },
                )
                .await
                .ok();
            }
            if state.one_off {
                state.done.notify_one();
            }
            res
        }
    }
}

/// Removes the test's entry from `pending` when dropped.
struct PendingGuard<'a>(&'a State, u64);

impl Drop for PendingGuard<'_> {
    fn drop(&mut self) {
        self.0.pending.lock().unwrap().remove(&self.1);
    }
}

/// Detaches the raw sink from a test's counters when dropped.
struct RawGuard<'a>(Option<&'a RawPort>);

impl Drop for RawGuard<'_> {
    fn drop(&mut self) {
        if let Some(raw) = self.0 {
            raw.clear_receiver();
        }
    }
}

async fn run_test(state: &Arc<State>, ctrl: &mut BoxConn, client: SocketAddr) -> Result<()> {
    let net = &state.net;

    // Answer pings (the client's direct-path check) until the parameters arrive. The client pings
    // every 200 ms while it checks, so a long gap means it's gone.
    let params: Params = loop {
        let msg = setup_step(
            "waiting for test parameters",
            SETUP_TIMEOUT,
            proto::read_msg(ctrl),
        )
        .await?;
        match msg {
            Msg::Ping => {
                setup_step(
                    "answering a ping",
                    SETUP_TIMEOUT,
                    proto::write_frame(ctrl, &Msg::Pong),
                )
                .await?
            }
            Msg::Params(p) => break p,
            other => return Err(proto::unexpected(&other, "params").into()),
        }
    };
    tracing::info!(?params, "starting test");

    let magic = params.cookie as u32;
    let (data_tx, mut data_rx) = mpsc::unbounded_channel();
    state.pending.lock().unwrap().insert(params.cookie, data_tx);
    let _pending = PendingGuard(state, params.cookie);

    let raw = match params.mode {
        Mode::Raw => Some(
            state
                .raw
                .get_or_try_init(|| raw::attach(net))
                .await?
                .clone(),
        ),
        _ => None,
    };

    let mut udp_socks = vec![];
    if params.mode == Mode::Udp && params.forward {
        for _ in 0..params.streams {
            udp_socks.push(net.bind_udp(client.ip(), 0).await?);
        }
    }

    let ready = Msg::Ready {
        server_udp_ports: udp_socks
            .iter()
            .map(|s| s.local_port())
            .collect::<std::io::Result<_>>()?,
        server_raw_addr: raw.as_ref().map(|r| r.addr.into()),
    };
    setup_step(
        "sending ready",
        SETUP_TIMEOUT,
        proto::write_frame(ctrl, &ready),
    )
    .await?;

    // The client opens its TCP data streams before sending `Start`, each within SETUP_TIMEOUT.
    // Allow for a few slow ones, but not for a hang.
    let start = setup_step(
        "waiting for the client to start",
        SETUP_TIMEOUT * 2,
        proto::read_msg(ctrl),
    )
    .await?;
    match start {
        Msg::Start => {}
        other => return Err(proto::unexpected(&other, "start").into()),
    }

    let metrics_start = net.metrics().await;
    let cpu = CpuMark::now();
    let start = Instant::now();
    let deadline = start + Duration::from_secs_f64(params.duration_secs);
    let finish_deadline = deadline + load::FINISH_TIMEOUT;
    let cutoff_snapshot = net.metrics_at(deadline + load::DRAIN);
    let pipeline_sampler = pipeline::Sampler::start(net, start);

    let mut receivers: JoinSet<std::io::Result<StreamStats>> = JoinSet::new();
    let mut senders: JoinSet<std::io::Result<StreamStats>> = JoinSet::new();
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut counters = None;
    let mut sampler = None;
    let _raw_guard = RawGuard(raw.as_deref());

    let inflight = match params.mode {
        Mode::Tcp => None,
        _ if params.reverse => Inflight::start(net, params.max_inflight).await,
        _ => None,
    };
    let dgram = DatagramSend {
        magic,
        len: params.len,
        rate_bps: params.rate_bps / u64::from(params.streams),
        start,
        deadline,
        inflight: inflight.clone(),
    };

    match params.mode {
        Mode::Tcp => {
            let expected = params.streams as usize
                * (usize::from(params.forward) + usize::from(params.reverse));
            let mut got = 0;
            let mut streams = HashMap::new();
            while got < expected {
                let (id, reverse, addr, conn) =
                    tokio::time::timeout(DATA_CONNECT_TIMEOUT, data_rx.recv())
                        .await
                        .map_err(|_| format!("only {got} of {expected} data streams connected"))?
                        .ok_or("data stream channel closed")?;
                got += 1;
                streams.insert(
                    addr,
                    StreamId {
                        stream: id,
                        reverse,
                    },
                );

                let (len, rate) = (params.len, dgram.rate_bps);
                if reverse {
                    senders.spawn(load::tcp_send(conn, id, len, rate, start, deadline));
                } else {
                    receivers.spawn(load::tcp_recv(conn, id, len, start, finish_deadline));
                }
            }
            sampler = Sampler::start(net, streams, true, start);
        }
        Mode::Udp => {
            if params.forward {
                let c = RecvCounters::new(magic, params.streams, start, deadline);
                for sock in udp_socks {
                    let (c, stop) = (c.clone(), stop_rx.clone());
                    receivers.spawn(async move {
                        load::udp_recv(sock, c, stop).await;
                        Ok(StreamStats::default())
                    });
                }
                counters = Some(c);
            }
            if params.reverse {
                if params.client_udp_ports.len() != params.streams as usize {
                    return Err("client sent the wrong number of udp ports".into());
                }
                for (id, &port) in params.client_udp_ports.iter().enumerate() {
                    let sock = net.bind_udp(client.ip(), 0).await?;
                    let to = SocketAddr::new(client.ip(), port);
                    let p = dgram.clone();
                    senders.spawn(async move { Ok(load::udp_send(sock, to, id as u32, p).await) });
                }
            }
        }
        Mode::Raw => {
            let raw = raw.as_ref().expect("raw port attached above");
            if params.forward {
                let c = RecvCounters::new(magic, params.streams, start, deadline);
                raw.set_receiver(c.clone());
                counters = Some(c);
            }
            if params.reverse {
                let Some(IpAddr::V6(dst)) = params.client_raw_addr else {
                    return Err("client sent no IPv6 address for raw mode".into());
                };
                for id in 0..params.streams {
                    let (raw, p) = (raw.clone(), dgram.clone());
                    let batch = params.batch;
                    senders.spawn(async move { Ok(raw.send(dst, id, batch, p).await) });
                }
            }
        }
    }

    let mut sent = collect(senders).await?;
    sent.sort_by_key(|s| s.id);
    if let Some(inflight) = &inflight {
        inflight.stop();
    }

    // The client sends `Done` once it has stopped sending and finished receiving. If it doesn't
    // (say the control connection is stuck behind a backlog), report what we have anyway: the
    // client may still be listening.
    let error = match tokio::time::timeout_at(finish_deadline, proto::read_msg(ctrl)).await {
        Ok(Ok(Msg::Done { sent: _ })) => None,
        Ok(Ok(other)) => return Err(proto::unexpected(&other, "done").into()),
        Ok(Err(e)) => return Err(e.into()),
        Err(_) => {
            tracing::warn!("timed out waiting for the client to finish; sending partial results");
            net.dump_tcp_sockets("the client never finished").await;
            Some("server timed out waiting for the client to finish".to_string())
        }
    };

    let _ = stop_tx.send(true);
    let tcp_received = collect(receivers);
    tokio::pin!(tcp_received);
    // The client has stopped sending, so its FINs should be here by now. If a receive is still
    // open, dump the sockets while the stream is stuck, in case the run is cut short before the
    // finish deadline.
    let tcp_received = match tokio::time::timeout(DONE_EOF_GRACE, &mut tcp_received).await {
        Ok(r) => r?,
        Err(_) => {
            if error.is_none() {
                net.dump_tcp_sockets("a tcp receive is still open after the client finished")
                    .await;
            }
            tcp_received.await?
        }
    };
    // TCP receivers only run this long if a stream never saw EOF. (If `Done` never came, the
    // sockets were already dumped above.)
    if params.mode == Mode::Tcp && error.is_none() && Instant::now() >= finish_deadline {
        net.dump_tcp_sockets("a tcp receive never saw EOF").await;
    }
    let mut received = match counters {
        Some(c) => c.stats(),
        None => tcp_received,
    };
    received.sort_by_key(|s| s.id);
    let tcp_samples = tcpinfo::finish(sampler).await;
    let pipeline_samples = pipeline::finish(pipeline_sampler).await;

    let cpu = cpu.usage();
    let metrics_cutoff = metrics_delta_at(&metrics_start, cutoff_snapshot).await;
    let metrics = match (metrics_start, net.metrics().await) {
        (Some(a), Some(b)) => Some(metrics_delta(&a, &b)),
        _ => None,
    };

    proto::write_frame(
        ctrl,
        &Msg::Results(Results {
            received,
            sent,
            metrics,
            metrics_cutoff,
            cpu,
            settings: crate::settings(),
            error,
            tcp_samples,
            pipeline_samples,
        }),
    )
    .await?;

    // Writes complete once the netstack has buffered them, not once they're delivered, and a
    // one-off server shuts the device down as soon as we return. Wait for the client to hang up
    // (it does so after reading the results) so they actually reach it.
    let mut buf = [0u8; 64];
    let _ = tokio::time::timeout(RESULTS_LINGER, async {
        while ctrl.read(&mut buf).await.is_ok_and(|n| n > 0) {}
    })
    .await;

    tracing::info!("test finished");
    Ok(())
}

async fn collect(mut set: JoinSet<std::io::Result<StreamStats>>) -> Result<Vec<StreamStats>> {
    let mut out = vec![];
    while let Some(res) = set.join_next().await {
        out.push(res??);
    }
    Ok(out)
}
