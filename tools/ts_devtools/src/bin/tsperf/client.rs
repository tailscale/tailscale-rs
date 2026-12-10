//! `tsperf client`: runs one test against a server and reports the results.

use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use tokio::{sync::watch, task::JoinSet, time::Instant};

use crate::{
    ClientArgs, Result, SETUP_TIMEOUT,
    cpu::CpuMark,
    load::{self, DatagramSend, Inflight, RecvCounters},
    metrics_delta, metrics_delta_at,
    net::{BoxConn, Net},
    pipeline,
    proto::{self, Hello, Mode, Msg, Params, StreamStats},
    raw,
    report::Report,
    setup_step,
    tcpinfo::{self, Sampler, StreamId},
};

/// How long to wait for the server's results past the finish deadline. The server can take until
/// [`load::FINISH_TIMEOUT`] after the test deadline to finish its own TCP receives, so we wait
/// for that plus this, which must be longer than its 5 s linger and long enough for a backlogged
/// control connection to drain.
const RESULTS_TIMEOUT: Duration = Duration::from_secs(30);

/// How long to keep retrying the peer lookup while the netmap arrives.
const PEER_LOOKUP_TIMEOUT: Duration = Duration::from_secs(30);

/// Consecutive clean ping rounds needed before the path counts as direct.
const DIRECT_ROUNDS: u32 = 3;

const METRIC_TX_DIRECT: &str = "tsrs_network_underlay_tx_direct_pkts";
const METRIC_RX_DIRECT: &str = "tsrs_network_underlay_rx_direct_pkts";
const METRIC_TX_DERP: &str = "tsrs_network_underlay_tx_derp_pkts";

pub async fn run(net: Net, args: &ClientArgs) -> Result<Report> {
    if args.mode == Mode::Raw && net.is_kernel() {
        return Err("raw mode needs tailscale-rs; it can't run with --kernel".into());
    }

    let server = resolve(&net, &args.server, args.port).await?;
    tracing::info!(%server, "connecting");

    let mut ctrl = setup_step(
        "connecting to the server",
        SETUP_TIMEOUT,
        net.connect(server),
    )
    .await?;
    setup_step(
        "sending hello",
        SETUP_TIMEOUT,
        proto::write_frame(&mut ctrl, &Hello::Control),
    )
    .await?;

    let direct = match &net {
        Net::Ts(_) if !args.allow_derp => {
            wait_direct(
                &net,
                &mut ctrl,
                Duration::from_secs_f64(args.direct_timeout),
            )
            .await?;
            Some(true)
        }
        _ => None,
    };

    let mode = args.mode;
    let (forward, reverse) = match (args.bidir, args.reverse) {
        (true, _) => (true, true),
        (false, true) => (false, true),
        (false, false) => (true, false),
    };
    let len = args.len.unwrap_or(match mode {
        Mode::Tcp => 128 << 10,
        Mode::Udp | Mode::Raw => 1200,
    });
    if mode.is_datagram() && len < load::HEADER_LEN {
        return Err(format!("-l must be at least {} for {mode:?}", load::HEADER_LEN).into());
    }

    let cookie: u64 = rand::random();
    let magic = cookie as u32;

    let raw = match mode {
        Mode::Raw => Some(raw::attach(&net).await?),
        _ => None,
    };

    let mut rev_udp = vec![];
    if mode == Mode::Udp && reverse {
        for _ in 0..args.streams {
            rev_udp.push(net.bind_udp(server.ip(), 0).await?);
        }
    }

    let params = Params {
        cookie,
        mode,
        streams: args.streams,
        duration_secs: args.time,
        len,
        rate_bps: args.bitrate.0,
        forward,
        reverse,
        batch: args.batch,
        max_inflight: args.max_inflight,
        client_udp_ports: rev_udp
            .iter()
            .map(|s| s.local_port())
            .collect::<std::io::Result<_>>()?,
        client_raw_addr: raw.as_ref().map(|r| r.addr.into()),
    };
    setup_step(
        "sending test parameters",
        SETUP_TIMEOUT,
        proto::write_frame(&mut ctrl, &Msg::Params(params.clone())),
    )
    .await?;

    let ready = setup_step(
        "waiting for the server to be ready",
        SETUP_TIMEOUT,
        proto::read_msg(&mut ctrl),
    )
    .await?;
    let (server_udp_ports, server_raw_addr) = match ready {
        Msg::Ready {
            server_udp_ports,
            server_raw_addr,
        } => (server_udp_ports, server_raw_addr),
        other => return Err(proto::unexpected(&other, "ready").into()),
    };

    // Open TCP data streams before starting, so connection setup isn't timed.
    let mut fwd_tcp = vec![];
    let mut rev_tcp = vec![];
    let mut tcp_streams = HashMap::new();
    if mode == Mode::Tcp {
        for (dir_reverse, enabled) in [(false, forward), (true, reverse)] {
            if !enabled {
                continue;
            }
            for stream in 0..args.streams {
                let dir = if dir_reverse { "reverse" } else { "forward" };
                let step = format!("opening {dir} data stream {stream}");
                let conn = async {
                    let (mut conn, local) = net.connect_local(server).await?;
                    let hello = Hello::Data {
                        cookie,
                        stream,
                        reverse: dir_reverse,
                    };
                    proto::write_frame(&mut conn, &hello).await?;
                    std::io::Result::Ok((conn, local))
                };
                let (conn, local) = setup_step(step, SETUP_TIMEOUT, conn).await?;
                tcp_streams.insert(
                    local,
                    StreamId {
                        stream,
                        reverse: dir_reverse,
                    },
                );
                if dir_reverse {
                    rev_tcp.push((stream, conn));
                } else {
                    fwd_tcp.push((stream, conn));
                }
            }
        }
    }

    let metrics_start = setup_step("reading metrics", SETUP_TIMEOUT, async {
        Ok::<_, std::io::Error>(net.metrics().await)
    })
    .await?;
    let cpu = CpuMark::now();
    setup_step(
        "sending start",
        SETUP_TIMEOUT,
        proto::write_frame(&mut ctrl, &Msg::Start),
    )
    .await?;
    let start = Instant::now();
    let start_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64());
    let deadline = start + Duration::from_secs_f64(args.time);
    let finish_deadline = deadline + load::FINISH_TIMEOUT;
    let cutoff_snapshot = net.metrics_at(deadline + load::DRAIN);
    let sampler = Sampler::start(&net, tcp_streams, false, start);
    let pipeline_sampler = pipeline::Sampler::start(&net, start);

    let inflight = match mode {
        Mode::Tcp => None,
        _ if forward => Inflight::start(&net, args.max_inflight).await,
        _ => None,
    };
    let dgram = DatagramSend {
        magic,
        len,
        rate_bps: args.bitrate.0 / u64::from(args.streams),
        start,
        deadline,
        inflight: inflight.clone(),
    };

    let mut senders: JoinSet<std::io::Result<StreamStats>> = JoinSet::new();
    let mut tcp_receivers: JoinSet<std::io::Result<StreamStats>> = JoinSet::new();
    let mut udp_receivers = JoinSet::new();
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut counters = None;

    match mode {
        Mode::Tcp => {
            for (id, conn) in fwd_tcp {
                senders.spawn(load::tcp_send(
                    conn,
                    id,
                    len,
                    dgram.rate_bps,
                    start,
                    deadline,
                ));
            }
            for (id, conn) in rev_tcp {
                tcp_receivers.spawn(load::tcp_recv(conn, id, len, start, finish_deadline));
            }
        }
        Mode::Udp => {
            if forward {
                if server_udp_ports.len() != args.streams as usize {
                    return Err("server sent the wrong number of udp ports".into());
                }
                for (id, &port) in server_udp_ports.iter().enumerate() {
                    let sock = net.bind_udp(server.ip(), 0).await?;
                    let to = SocketAddr::new(server.ip(), port);
                    let p = dgram.clone();
                    senders.spawn(async move { Ok(load::udp_send(sock, to, id as u32, p).await) });
                }
            }
            if reverse {
                let c = RecvCounters::new(magic, args.streams, start, deadline);
                for sock in rev_udp {
                    udp_receivers.spawn(load::udp_recv(sock, c.clone(), stop_rx.clone()));
                }
                counters = Some(c);
            }
        }
        Mode::Raw => {
            let raw = raw.as_ref().expect("raw port attached above");
            if reverse {
                let c = RecvCounters::new(magic, args.streams, start, deadline);
                raw.set_receiver(c.clone());
                counters = Some(c);
            }
            if forward {
                let Some(IpAddr::V6(dst)) = server_raw_addr else {
                    return Err("server sent no IPv6 address for raw mode".into());
                };
                for id in 0..args.streams {
                    let (raw, p, batch) = (raw.clone(), dgram.clone(), args.batch);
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

    let mut received = collect(tcp_receivers).await?;
    // TCP receivers only run this long if a stream never saw EOF.
    if mode == Mode::Tcp && Instant::now() >= finish_deadline {
        net.dump_tcp_sockets("a tcp receive never saw EOF").await;
    }
    if mode.is_datagram() {
        // Give stragglers time to arrive, on both sides: the server stops counting once it gets
        // our `Done`.
        tokio::time::sleep_until(deadline + load::DRAIN).await;
    }
    if let Some(c) = &counters {
        let _ = stop_tx.send(true);
        while udp_receivers.join_next().await.is_some() {}
        if let Some(raw) = &raw {
            raw.clear_receiver();
        }
        received = c.stats();
    }
    received.sort_by_key(|s| s.id);
    let tcp_samples = tcpinfo::finish(sampler).await;
    let pipeline_samples = pipeline::finish(pipeline_sampler).await;

    let cpu = cpu.usage();
    let metrics_cutoff = metrics_delta_at(&metrics_start, cutoff_snapshot).await;
    let metrics = match (metrics_start, net.metrics().await) {
        (Some(a), Some(b)) => Some(metrics_delta(&a, &b)),
        _ => None,
    };

    // From here on, failures still produce a report with whatever we have.
    let results = async {
        proto::write_frame(&mut ctrl, &Msg::Done { sent: sent.clone() }).await?;
        match tokio::time::timeout_at(
            finish_deadline + RESULTS_TIMEOUT,
            proto::read_msg(&mut ctrl),
        )
        .await
        .map_err(|_| "timed out waiting for the server's results")??
        {
            Msg::Results(r) => Ok(r),
            other => Err(proto::unexpected(&other, "results").into()),
        }
    }
    .await;
    let (results, error) = match results {
        Ok(r) => {
            let error = r.error.clone();
            (Some(r), error)
        }
        Err(e) => {
            let e: Box<dyn core::error::Error + Send + Sync> = e;
            tracing::error!(error = %e, "no results from the server; reporting partial results");
            (None, Some(format!("no results from the server: {e}")))
        }
    };

    Ok(Report {
        server,
        params,
        kernel: net.is_kernel(),
        start_unix,
        direct,
        fwd_sent: sent,
        fwd_received: results.as_ref().map(|r| r.received.clone()),
        rev_sent: results.as_ref().map(|r| r.sent.clone()),
        rev_received: received,
        local_cpu: cpu,
        remote_cpu: results.as_ref().and_then(|r| r.cpu),
        local_metrics: metrics,
        remote_metrics: results.as_ref().and_then(|r| r.metrics.clone()),
        local_metrics_cutoff: metrics_cutoff,
        remote_metrics_cutoff: results.as_ref().and_then(|r| r.metrics_cutoff.clone()),
        local_settings: crate::settings(),
        local_tcp_samples: tcp_samples,
        remote_tcp_samples: results.as_ref().and_then(|r| r.tcp_samples.clone()),
        local_pipeline_samples: pipeline_samples,
        remote_pipeline_samples: results.as_ref().and_then(|r| r.pipeline_samples.clone()),
        remote_settings: results.map(|r| r.settings).unwrap_or_default(),
        error,
    })
}

/// Find the server's address: a peer name or tailnet IP for tailscale-rs, a host or IP for
/// `--kernel`.
async fn resolve(net: &Net, server: &str, port: u16) -> Result<SocketAddr> {
    if let Ok(addr) = server.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(ip) = server.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }

    let Some(dev) = net.device() else {
        return tokio::net::lookup_host((server, port))
            .await?
            .next()
            .ok_or_else(|| format!("{server}: no addresses").into());
    };

    let give_up = Instant::now() + PEER_LOOKUP_TIMEOUT;
    loop {
        if let Some(peer) = dev.peer_by_name(server).await? {
            return Ok(SocketAddr::new(
                peer.tailnet_address.ipv4.addr().into(),
                port,
            ));
        }
        if Instant::now() > give_up {
            let mut names: Vec<_> = dev.peers().await?.into_iter().map(|p| p.hostname).collect();
            names.sort();
            let seen = if names.is_empty() {
                "it has no peers".to_string()
            } else {
                format!("its peers are: {}", names.join(", "))
            };
            return Err(format!("no peer named {server:?} in the netmap; {seen}").into());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Wait until traffic to the server goes over a direct path, not DERP.
///
/// Pings the server over the control connection and checks the dataplane counters: a round
/// counts as direct if packets went out and came in directly and none went out over DERP.
async fn wait_direct(net: &Net, ctrl: &mut BoxConn, timeout: Duration) -> Result<()> {
    let give_up = Instant::now() + timeout;
    let mut clean = 0;

    loop {
        let before = net
            .metrics()
            .await
            .ok_or("no metrics; can't check the path")?;
        let pong = setup_step("pinging the server", SETUP_TIMEOUT, async {
            proto::write_frame(ctrl, &Msg::Ping).await?;
            proto::read_msg(ctrl).await
        })
        .await?;
        match pong {
            Msg::Pong => {}
            other => return Err(proto::unexpected(&other, "pong").into()),
        }
        let after = net
            .metrics()
            .await
            .ok_or("no metrics; can't check the path")?;

        let delta = |name: &str| {
            after
                .get(name)
                .copied()
                .unwrap_or(0)
                .saturating_sub(before.get(name).copied().unwrap_or(0))
        };

        if delta(METRIC_TX_DIRECT) > 0 && delta(METRIC_RX_DIRECT) > 0 && delta(METRIC_TX_DERP) == 0
        {
            clean += 1;
            if clean >= DIRECT_ROUNDS {
                tracing::info!("direct path is up");
                return Ok(());
            }
        } else {
            clean = 0;
        }

        if Instant::now() > give_up {
            return Err(format!(
                "no direct path to the server after {timeout:?} (pass --allow-derp to run anyway)"
            )
            .into());
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

async fn collect(mut set: JoinSet<std::io::Result<StreamStats>>) -> Result<Vec<StreamStats>> {
    let mut out = vec![];
    while let Some(res) = set.join_next().await {
        out.push(res??);
    }
    Ok(out)
}

/// Total packets sent over DERP during the test, from a metrics delta.
pub fn derp_tx(metrics: &BTreeMap<String, u64>) -> u64 {
    metrics.get(METRIC_TX_DERP).copied().unwrap_or(0)
}
