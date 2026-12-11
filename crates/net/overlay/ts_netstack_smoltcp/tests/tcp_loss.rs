//! TCP recovery from lost segments.
//!
//! Two netstacks are connected through a middlebox that forwards packets between them and can drop
//! chosen ones. Benchmarks over a slightly lossy link saw connections that never finished opening
//! (a lost SYN) and streams that never saw EOF (a lost FIN); these tests check that each is
//! retransmitted and the connection completes.

use core::{net::SocketAddr, time::Duration};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

use ts_netstack_smoltcp::{
    Netstack, WakingPipe, WakingPipeDev,
    netcore::{Channel, HasChannel, NetstackControl},
    netsock::CreateSocket,
};

/// How long a step may take. smoltcp's first retransmission is after about a second, so a lost
/// segment that is retransmitted completes well within this.
const STEP_TIMEOUT: Duration = Duration::from_secs(10);

const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_ACK: u8 = 0x10;

/// The TCP flags of an IPv4 packet, if it's TCP.
fn tcp_flags(pkt: &[u8]) -> Option<u8> {
    let ihl = usize::from(pkt.first()? & 0x0f) * 4;
    (*pkt.get(9)? == 6).then_some(*pkt.get(ihl + 13)?)
}

/// Decides which packets in one direction to drop.
type Filter = Box<dyn FnMut(&[u8]) -> bool + Send>;

/// Drop the first `n` packets in this direction for which `pred` holds, counting drops in
/// `dropped`.
fn drop_first(
    n: usize,
    dropped: Arc<AtomicUsize>,
    pred: impl Fn(u8) -> bool + Send + 'static,
) -> Filter {
    Box::new(move |pkt| {
        let hit = tcp_flags(pkt).is_some_and(&pred) && dropped.load(Ordering::Relaxed) < n;
        if hit {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
        hit
    })
}

fn keep_all() -> Filter {
    Box::new(|_| false)
}

/// Forward packets from `from` to `to` forever, `delay` after they arrive, except those `filter`
/// drops.
fn forward(
    mut from: WakingPipe,
    to: ts_netstack_smoltcp::WakingPipeSender,
    mut filter: Filter,
    delay: Duration,
) {
    if delay.is_zero() {
        std::thread::spawn(move || {
            while let Some(pkt) = from.rx.recv() {
                if !filter(&pkt) {
                    to.send(&pkt);
                }
            }
        });
        return;
    }
    let (line_tx, line_rx) = std::sync::mpsc::channel::<(std::time::Instant, _)>();
    std::thread::spawn(move || {
        while let Some(pkt) = from.rx.recv() {
            if !filter(&pkt)
                && line_tx
                    .send((std::time::Instant::now() + delay, pkt))
                    .is_err()
            {
                return;
            }
        }
    });
    std::thread::spawn(move || {
        for (at, pkt) in line_rx {
            std::thread::sleep(at.saturating_duration_since(std::time::Instant::now()));
            to.send(&pkt);
        }
    });
}

/// Start client and server netstacks (as tokio tasks, as the runtime does) connected through a
/// middlebox applying `to_server` and `to_client`. Returns their command channels.
async fn connect_through(to_server: Filter, to_client: Filter) -> (Channel, Channel) {
    connect_through_with(to_server, to_client, 1500, Default::default()).await
}

/// [`connect_through`] with a device `mtu` and netstack `config`.
async fn connect_through_with(
    to_server: Filter,
    to_client: Filter,
    mtu: usize,
    config: ts_netstack_smoltcp::netcore::Config,
) -> (Channel, Channel) {
    let (client_ch, server_ch, _) =
        connect_through_injecting(to_server, to_client, mtu, config, Duration::ZERO).await;
    (client_ch, server_ch)
}

/// [`connect_through_with`], with the middlebox delaying each packet by `delay`, also returning a
/// sender that injects packets into the server's side of the middlebox.
async fn connect_through_injecting(
    to_server: Filter,
    to_client: Filter,
    mtu: usize,
    config: ts_netstack_smoltcp::netcore::Config,
    delay: Duration,
) -> (Channel, Channel, ts_netstack_smoltcp::WakingPipeSender) {
    let (client_end, mid_client) = WakingPipe::new(None);
    let (mid_server, server_end) = WakingPipe::new(None);

    let (client_tx, server_tx) = (mid_client.tx.clone(), mid_server.tx.clone());
    let inject = server_tx.clone();
    forward(mid_client, server_tx, to_server, delay);
    forward(mid_server, client_tx, to_client, delay);

    let dev = |pipe| WakingPipeDev {
        pipe,
        mtu,
        medium: smoltcp::phy::Medium::Ip,
    };
    let config = ts_netstack_smoltcp::netcore::Config { mtu, ..config };
    let client = Netstack::new(dev(client_end), config.clone());
    let server = Netstack::new(dev(server_end), config);
    let (client_ch, server_ch) = (client.command_channel(), server.command_channel());
    client.spawn_tokio();
    server.spawn_tokio();

    client_ch.set_ips([CLIENT.ip()]).await.unwrap();
    server_ch.set_ips([SERVER.ip()]).await.unwrap();
    (client_ch, server_ch, inject)
}

const CLIENT: SocketAddr = SocketAddr::new(
    core::net::IpAddr::V4(core::net::Ipv4Addr::new(100, 64, 0, 2)),
    32768,
);
const SERVER: SocketAddr = SocketAddr::new(
    core::net::IpAddr::V4(core::net::Ipv4Addr::new(100, 64, 0, 1)),
    80,
);

async fn step<T>(what: &str, fut: impl Future<Output = T>) -> T {
    tokio::time::timeout(STEP_TIMEOUT, fut)
        .await
        .unwrap_or_else(|_| panic!("timed out after {STEP_TIMEOUT:?}: {what}"))
}

/// The client's first SYN is lost; the connection still opens.
#[tokio::test(flavor = "multi_thread")]
async fn connect_survives_lost_syn() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let syn = |f| f & TCP_SYN != 0 && f & TCP_ACK == 0;
    let (client_ch, server_ch) =
        connect_through(drop_first(1, dropped.clone(), syn), keep_all()).await;

    let listener = server_ch.tcp_listen(SERVER).await.unwrap();
    let accept = tokio::spawn(async move { listener.accept().await });

    let conn = step(
        "connecting",
        client_ch.tcp_connect(CLIENT.ip(), Some(CLIENT.port()), SERVER),
    )
    .await
    .unwrap();
    let _server_conn = step("accepting", accept).await.unwrap().unwrap();
    assert_eq!(dropped.load(Ordering::Relaxed), 1, "the SYN wasn't dropped");
    drop(conn);
}

/// The server's first FIN is lost; the client still sees EOF after all the data.
#[tokio::test(flavor = "multi_thread")]
async fn eof_survives_lost_fin() {
    let dropped = Arc::new(AtomicUsize::new(0));
    let fin = |f| f & TCP_FIN != 0;
    let (client_ch, server_ch) =
        connect_through(keep_all(), drop_first(1, dropped.clone(), fin)).await;

    let listener = server_ch.tcp_listen(SERVER).await.unwrap();
    let accept = tokio::spawn(async move { listener.accept().await });
    let client = step(
        "connecting",
        client_ch.tcp_connect(CLIENT.ip(), Some(CLIENT.port()), SERVER),
    )
    .await
    .unwrap();
    let server = step("accepting", accept).await.unwrap().unwrap();

    step("sending", server.send(b"response")).await.unwrap();
    drop(server);

    let mut got = vec![];
    let mut buf = [0u8; 64];
    loop {
        let n = step("reading until EOF", client.recv(&mut buf))
            .await
            .unwrap();
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    assert_eq!(got, b"response");
    assert_eq!(dropped.load(Ordering::Relaxed), 1, "the FIN wasn't dropped");
}

/// The server's FIN is lost after all its data is acknowledged, and then three duplicates of the
/// client's last ACK arrive. That arms smoltcp's fast retransmit with nothing left in the send
/// buffer; the server must still retransmit the FIN, so the client sees EOF.
///
/// Unpatched smoltcp 0.14 fails this: `dispatch` stops the retransmit timer for the fast
/// retransmit, but `seq_to_transmit` only honors one when there's unsent data, so the FIN is never
/// resent and the connection hangs in FIN-WAIT-1. The copy in `third_party/smoltcp` fixes it.
#[tokio::test(flavor = "multi_thread")]
async fn eof_survives_lost_fin_then_dup_acks() {
    let fin_dropped = Arc::new(AtomicUsize::new(0));
    let last_ack = Arc::new(std::sync::Mutex::new(None::<Vec<u8>>));
    let record_acks: Filter = {
        let last_ack = last_ack.clone();
        Box::new(move |pkt| {
            if tcp_flags(pkt) == Some(TCP_ACK) {
                *last_ack.lock().unwrap() = Some(pkt.to_vec());
            }
            false
        })
    };
    let fin = |f| f & TCP_FIN != 0;
    let (client_ch, server_ch, inject) = connect_through_injecting(
        record_acks,
        drop_first(1, fin_dropped.clone(), fin),
        1500,
        Default::default(),
        Duration::ZERO,
    )
    .await;

    let listener = server_ch.tcp_listen(SERVER).await.unwrap();
    let accept = tokio::spawn(async move { listener.accept().await });
    let client = step(
        "connecting",
        client_ch.tcp_connect(CLIENT.ip(), Some(CLIENT.port()), SERVER),
    )
    .await
    .unwrap();
    let server = step("accepting", accept).await.unwrap().unwrap();

    // Deliver and acknowledge the data before closing, so the FIN travels alone.
    step("sending", server.send(b"response")).await.unwrap();
    let mut buf = [0u8; 64];
    let n = step("reading the data", client.recv(&mut buf))
        .await
        .unwrap();
    assert_eq!(&buf[..n], b"response");
    tokio::time::sleep(Duration::from_millis(100)).await;

    drop(server);
    step("dropping the FIN", async {
        while fin_dropped.load(Ordering::Relaxed) == 0 {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await;
    let ack = last_ack
        .lock()
        .unwrap()
        .clone()
        .expect("the client sent an ACK");
    for _ in 0..3 {
        inject.send(&ack);
    }

    let n = step("reading until EOF", client.recv(&mut buf))
        .await
        .unwrap();
    assert_eq!(n, 0, "expected EOF");
}

/// Drop the `i`th packet (counting from 0) in this direction, recording it in `dropped`.
fn drop_nth(i: usize, dropped: Arc<std::sync::Mutex<Option<u8>>>) -> Filter {
    let mut seen = 0;
    Box::new(move |pkt| {
        let hit = seen == i;
        seen += 1;
        if hit {
            *dropped.lock().unwrap() = tcp_flags(pkt);
        }
        hit
    })
}

/// Bytes the server sends: more than the TCP send buffer, so the close is queued behind data, as
/// in the benchmarks.
const TRANSFER: usize = 256 << 10;

/// Connect, have the server send [`TRANSFER`] bytes and close, and read them to EOF.
async fn exchange(client_ch: Channel, server_ch: Channel) -> Result<(), String> {
    let t = |what: &'static str| move |_| what.to_string();
    let listener = server_ch
        .tcp_listen(SERVER)
        .await
        .map_err(|e| e.to_string())?;
    let accept = tokio::spawn(async move { listener.accept().await });
    let client = tokio::time::timeout(
        STEP_TIMEOUT,
        client_ch.tcp_connect(CLIENT.ip(), Some(CLIENT.port()), SERVER),
    )
    .await
    .map_err(t("connect timed out"))?
    .map_err(|e| e.to_string())?;
    let server = tokio::time::timeout(STEP_TIMEOUT, accept)
        .await
        .map_err(t("accept timed out"))?
        .unwrap()
        .map_err(|e| e.to_string())?;

    tokio::spawn(async move {
        let data = vec![0xa5u8; TRANSFER];
        let mut sent = 0;
        while sent < data.len() {
            sent += server.send(&data[sent..]).await.unwrap();
        }
        drop(server);
    });

    let mut got = 0;
    let mut buf = vec![0u8; 64 << 10];
    loop {
        let n = tokio::time::timeout(STEP_TIMEOUT, client.recv(&mut buf))
            .await
            .map_err(|_| format!("read timed out after {got} bytes"))?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        got += n;
    }
    if got != TRANSFER {
        return Err(format!("EOF after {got} of {TRANSFER} bytes"));
    }
    Ok(())
}

/// Drop each packet of a short transfer in turn, in each direction, and check that the transfer
/// still completes and the client sees EOF. Uses the runtime's netstack settings at a jumbo MTU.
#[tokio::test(flavor = "multi_thread")]
async fn every_single_loss_is_recovered() {
    const MTU: usize = 8900;
    let config = || ts_netstack_smoltcp::netcore::Config {
        tcp_buffer_size: 64 << 10,
        command_channel_capacity: Some(128),
        ..Default::default()
    };

    // Count the packets in each direction of a clean run.
    let (to_server, to_client) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let count = |n: Arc<AtomicUsize>| -> Filter {
        Box::new(move |_| {
            n.fetch_add(1, Ordering::Relaxed);
            false
        })
    };
    let (c, s) = connect_through_with(
        count(to_server.clone()),
        count(to_client.clone()),
        MTU,
        config(),
    )
    .await;
    exchange(c, s).await.expect("clean run");
    // Let the final ACKs through before reading the counts.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let counts = [
        to_server.load(Ordering::Relaxed),
        to_client.load(Ordering::Relaxed),
    ];
    // The counts vary a little with timing (ACKs can be coalesced).
    assert!(
        counts.iter().all(|&n| n >= 5) && counts.iter().sum::<usize>() >= 30,
        "too few packets to be a useful sweep: {counts:?}"
    );
    eprintln!("dropping each of {counts:?} packets (to server, to client) in turn");

    let mut runs = tokio::task::JoinSet::new();
    for (dir, &n) in ["to server", "to client"].iter().zip(&counts) {
        for i in 0..n {
            let dropped = Arc::new(std::sync::Mutex::new(None));
            let (up, down) = match *dir {
                "to server" => (drop_nth(i, dropped.clone()), keep_all()),
                _ => (keep_all(), drop_nth(i, dropped.clone())),
            };
            runs.spawn(async move {
                let (c, s) = connect_through_with(up, down, MTU, config()).await;
                let res = exchange(c, s).await;
                (*dir, i, *dropped.lock().unwrap(), res)
            });
        }
    }

    let mut failures = vec![];
    while let Some(r) = runs.join_next().await {
        let (dir, i, flags, res) = r.unwrap();
        if let Err(e) = res {
            failures.push(format!("{dir} packet {i} (flags {flags:#04x?}): {e}"));
        }
    }
    failures.sort();
    assert!(
        failures.is_empty(),
        "{} of {} single losses weren't recovered (packets per direction: {counts:?}):\n{}",
        failures.len(),
        counts.iter().sum::<usize>(),
        failures.join("\n")
    );
}

/// Drop each packet with probability `p`, deterministically from `seed`.
fn drop_random(p: f64, mut seed: u64, dropped: Arc<AtomicUsize>) -> Filter {
    Box::new(move |_| {
        // xorshift64*
        seed ^= seed >> 12;
        seed ^= seed << 25;
        seed ^= seed >> 27;
        let r = seed.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 11;
        let hit = (r as f64) < p * (1u64 << 53) as f64;
        if hit {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
        hit
    })
}

/// One TCP segment's header fields, for tracing: `(client port, server port)` and a summary.
fn tcp_summary(pkt: &[u8], to_server: bool) -> Option<((u16, u16), String)> {
    let ihl = usize::from(pkt.first()? & 0x0f) * 4;
    if *pkt.get(9)? != 6 {
        return None;
    }
    let be16 = |i: usize| Some(u16::from_be_bytes([*pkt.get(i)?, *pkt.get(i + 1)?]));
    let be32 = |i: usize| Some(u32::from_be_bytes(pkt.get(i..i + 4)?.try_into().ok()?));
    let tcp = ihl;
    let (src, dst) = (be16(tcp)?, be16(tcp + 2)?);
    let data_off = usize::from(pkt.get(tcp + 12)? >> 4) * 4;
    let len = usize::from(be16(2)?).saturating_sub(ihl + data_off);
    let flags = *pkt.get(tcp + 13)?;
    let names: String = [
        (TCP_SYN, 'S'),
        (TCP_FIN, 'F'),
        (0x04, 'R'),
        (0x08, 'P'),
        (TCP_ACK, '.'),
    ]
    .iter()
    .filter(|(bit, _)| flags & bit != 0)
    .map(|&(_, c)| c)
    .collect();
    let ports = if to_server { (src, dst) } else { (dst, src) };
    let summary = format!(
        "{} [{names}] seq={} ack={} len={len} win={}",
        if to_server { "c>s" } else { "s>c" },
        be32(tcp + 4)?,
        be32(tcp + 8)?,
        be16(tcp + 14)?,
    );
    Some((ports, summary))
}

/// One flow's most recent packets, oldest first.
type FlowLog = std::collections::VecDeque<String>;

/// The last packets of each flow through the middlebox, keyed by `(client port, server port)`.
#[derive(Clone)]
struct Trace {
    start: std::time::Instant,
    flows: Arc<std::sync::Mutex<std::collections::HashMap<(u16, u16), FlowLog>>>,
}

impl Trace {
    /// Packets kept per flow.
    const DEPTH: usize = 64;

    fn new() -> Self {
        Trace {
            start: std::time::Instant::now(),
            flows: Default::default(),
        }
    }

    /// Wrap `filter` to record every packet it sees in this direction, and whether it dropped it.
    fn record(&self, to_server: bool, mut filter: Filter) -> Filter {
        let trace = self.clone();
        Box::new(move |pkt| {
            let dropped = filter(pkt);
            if let Some((flow, summary)) = tcp_summary(pkt, to_server) {
                let ms = trace.start.elapsed().as_secs_f64() * 1e3;
                let mark = if dropped { " DROPPED" } else { "" };
                let mut flows = trace.flows.lock().unwrap();
                let log = flows.entry(flow).or_default();
                if log.len() == Self::DEPTH {
                    log.pop_front();
                }
                log.push_back(format!("{ms:10.3}ms {summary}{mark}"));
            }
            dropped
        })
    }

    /// The recorded packets for the flow from client port `port`.
    fn flow(&self, port: u16) -> Vec<String> {
        let flows = self.flows.lock().unwrap();
        flows
            .get(&(port, SERVER.port()))
            .map(|log| log.iter().cloned().collect())
            .unwrap_or_default()
    }
}

/// Both netstacks' view of the TCP socket on client port `port`, one line per stack.
async fn socket_state(client_ch: &Channel, server_ch: &Channel, port: u16) -> Vec<String> {
    let mut out = vec![];
    for (side, ch) in [("client", client_ch), ("server", server_ch)] {
        match ch.tcp_sockets().await {
            Ok(sockets) => out.extend(
                sockets
                    .iter()
                    .filter(|s| {
                        [s.local, s.remote]
                            .iter()
                            .any(|e| e.is_some_and(|e| e.ip() == CLIENT.ip() && e.port() == port))
                    })
                    .map(|s| format!("{side}: {s}")),
            ),
            Err(e) => out.push(format!("{side}: listing sockets failed: {e}")),
        }
    }
    out
}

/// The benchmark's shape: many streams in both directions at once over a slightly lossy link,
/// each sending for a while, then closing. Every stream must connect, and every reader must see
/// EOF after all its data.
///
/// Slow, so ignored by default. `TCP_LOSS_SEEDS` (default 4) sets how many seeds to try,
/// `TCP_LOSS_P` (default 0.002) the loss rate per packet, `TCP_LOSS_STREAMS` (default 32)
/// the streams in each direction, and `TCP_LOSS_GRACE` (default 10) how many seconds after the
/// senders stop each reader may wait for EOF.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn many_lossy_streams() {
    let env = |k: &str, d: f64| {
        std::env::var(k)
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(d)
    };
    let (seeds, p, streams) = (
        env("TCP_LOSS_SEEDS", 4.0) as u64,
        env("TCP_LOSS_P", 0.002),
        env("TCP_LOSS_STREAMS", 32.0) as u16,
    );
    let grace = Duration::from_secs_f64(env("TCP_LOSS_GRACE", STEP_TIMEOUT.as_secs_f64()));
    // Drive the streams the way tsperf does: tokio's AsyncWrite/AsyncRead, with each sender's
    // in-flight write cancelled by its deadline.
    let io_traits = std::env::var("TCP_LOSS_IO_TRAITS").is_ok();
    const MTU: usize = 8900;
    const SEND_FOR: Duration = Duration::from_secs(3);

    let mut failures = vec![];
    for seed in 1..=seeds {
        let dropped = Arc::new(AtomicUsize::new(0));
        let config = || ts_netstack_smoltcp::netcore::Config {
            tcp_buffer_size: 64 << 10,
            command_channel_capacity: Some(128),
            ..Default::default()
        };
        let trace = Trace::new();
        let (client_ch, server_ch) = connect_through_with(
            trace.record(true, drop_random(p, seed * 2 + 1, dropped.clone())),
            trace.record(false, drop_random(p, seed * 2 + 2, dropped.clone())),
            MTU,
            config(),
        )
        .await;
        let listener = Arc::new(server_ch.tcp_listen(SERVER).await.unwrap());

        // Open every stream first, as tsperf does. Even ids: client sends; odd: server sends.
        let mut pairs = vec![];
        for id in 0..streams * 2 {
            let local = SocketAddr::new(CLIENT.ip(), 40000 + id);
            let accept = {
                let l = listener.clone();
                tokio::spawn(async move { l.accept().await })
            };
            let connected = tokio::time::timeout(
                STEP_TIMEOUT,
                client_ch.tcp_connect(local.ip(), Some(local.port()), SERVER),
            )
            .await;
            let client = match connected {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    failures.push(format!("seed {seed} stream {id}: connect failed: {e}"));
                    break;
                }
                Err(_) => {
                    failures.push(format!("seed {seed} stream {id}: connect timed out"));
                    break;
                }
            };
            let server = match tokio::time::timeout(STEP_TIMEOUT, accept).await {
                Ok(Ok(Ok(s))) => s,
                _ => {
                    failures.push(format!(
                        "seed {seed} stream {id}: accept failed or timed out"
                    ));
                    break;
                }
            };
            pairs.push((id, client, server));
        }

        let mut readers = tokio::task::JoinSet::new();
        for (id, client, server) in pairs {
            let (tx, rx) = if id % 2 == 0 {
                (client, server)
            } else {
                (server, client)
            };
            let sent = Arc::new(AtomicUsize::new(0));
            let counter = sent.clone();
            tokio::spawn(async move {
                let until = tokio::time::Instant::now() + SEND_FOR;
                if io_traits {
                    use tokio::io::AsyncWriteExt;
                    let mut tx = tx;
                    let data = vec![0xa5u8; 128 << 10];
                    let send = async {
                        loop {
                            let n = tx.write(&data).await.unwrap();
                            counter.fetch_add(n, Ordering::Relaxed);
                        }
                    };
                    tokio::select! {
                        () = send => {}
                        () = tokio::time::sleep_until(until) => {}
                    }
                    tx.shutdown().await.ok();
                    drop(tx);
                    return;
                }
                let data = vec![0xa5u8; 64 << 10];
                while tokio::time::Instant::now() < until {
                    match tokio::time::timeout_at(until, tx.send(&data)).await {
                        Ok(Ok(n)) => counter.fetch_add(n, Ordering::Relaxed),
                        _ => break,
                    };
                }
                drop(tx);
            });
            readers.spawn(async move {
                let mut got = 0;
                let mut buf = vec![0u8; 64 << 10];
                let deadline = tokio::time::Instant::now() + SEND_FOR + grace;
                let mut rx = rx;
                let res = loop {
                    let read = async {
                        if io_traits {
                            use tokio::io::AsyncReadExt;
                            rx.read(&mut buf).await.map_err(|e| e.to_string())
                        } else {
                            rx.recv(&mut buf).await.map_err(|e| e.to_string())
                        }
                    };
                    match tokio::time::timeout_at(deadline, read).await {
                        Ok(Ok(0)) => break Ok(()),
                        Ok(Ok(n)) => got += n,
                        Ok(Err(e)) => break Err(format!("recv error: {e}")),
                        Err(_) => break Err("no EOF".to_string()),
                    }
                };
                let sent = sent.load(Ordering::Relaxed);
                (
                    id,
                    res.and_then(|()| {
                        (got == sent)
                            .then_some(())
                            .ok_or(format!("EOF after {got} of {sent} bytes"))
                    }),
                    got,
                    sent,
                )
            });
        }
        while let Some(r) = readers.join_next().await {
            let (id, res, got, sent) = r.unwrap();
            if let Err(e) = res {
                let dir = if id % 2 == 0 {
                    "to server"
                } else {
                    "to client"
                };
                failures.push(format!(
                    "seed {seed} stream {id} ({dir}): {e} (got {got} of {sent})"
                ));
                // Show how a stream went wrong: each stack's socket state, and the last packets
                // of the flow.
                {
                    let port = 40000 + id;
                    let mut detail = socket_state(&client_ch, &server_ch, port).await;
                    detail.push(format!("last {} packets:", Trace::DEPTH));
                    detail.extend(trace.flow(port));
                    eprintln!(
                        "seed {seed} stream {id} ({dir}) failed:\n  {}",
                        detail.join("\n  ")
                    );
                }
            }
        }
        eprintln!(
            "seed {seed}: {} packets dropped",
            dropped.load(Ordering::Relaxed)
        );
    }

    assert!(
        failures.is_empty(),
        "{} failures:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The TCP window field of an IPv4 packet, if it's TCP.
fn tcp_window(pkt: &[u8]) -> Option<u16> {
    let ihl = usize::from(pkt.first()? & 0x0f) * 4;
    (*pkt.get(9)? == 6).then(|| u16::from_be_bytes([pkt[ihl + 14], pkt[ihl + 15]]))
}

/// Drop the first `n` window updates: packets reopening a window after a zero-window advert.
fn drop_window_updates(n: usize, dropped: Arc<AtomicUsize>) -> Filter {
    let mut closed = false;
    Box::new(move |pkt| {
        let Some(win) = tcp_window(pkt) else {
            return false;
        };
        if win == 0 {
            closed = true;
            return false;
        }
        let hit = closed && dropped.load(Ordering::Relaxed) < n;
        closed = false;
        if hit {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
        hit
    })
}

/// The client stops reading until its window is closed, the server closes with data still
/// buffered, and the client's window update is lost. The server must probe the zero window,
/// finish sending and send its FIN, so the client reads everything and sees EOF.
#[tokio::test(flavor = "multi_thread")]
async fn eof_survives_lost_window_update_after_close() {
    // The filter only recognizes a window update right after a zero-window advert, so one loss.
    for lost in [1] {
        let dropped = Arc::new(AtomicUsize::new(0));
        let config = ts_netstack_smoltcp::netcore::Config {
            tcp_buffer_size: 64 << 10,
            ..Default::default()
        };
        let (client_ch, server_ch) = connect_through_with(
            drop_window_updates(lost, dropped.clone()),
            keep_all(),
            8900,
            config,
        )
        .await;
        let listener = server_ch.tcp_listen(SERVER).await.unwrap();
        let accept = tokio::spawn(async move { listener.accept().await });
        let client = step(
            "connecting",
            client_ch.tcp_connect(CLIENT.ip(), Some(CLIENT.port()), SERVER),
        )
        .await
        .unwrap();
        let server = step("accepting", accept).await.unwrap().unwrap();

        // Fill the client's receive buffer and the server's send buffer, then close.
        let sent = Arc::new(AtomicUsize::new(0));
        let counter = sent.clone();
        let sender = tokio::spawn(async move {
            let data = vec![0xa5u8; 16 << 10];
            while let Ok(Ok(n)) =
                tokio::time::timeout(Duration::from_millis(500), server.send(&data)).await
            {
                counter.fetch_add(n, Ordering::Relaxed);
            }
            drop(server);
        });
        step("filling the buffers", sender).await.unwrap();

        let mut got = 0;
        let mut buf = vec![0u8; 64 << 10];
        loop {
            let n = step("reading until EOF", client.recv(&mut buf))
                .await
                .unwrap();
            if n == 0 {
                break;
            }
            got += n;
        }
        assert_eq!(
            got,
            sent.load(Ordering::Relaxed),
            "{lost} lost window update(s)"
        );
        assert_eq!(
            dropped.load(Ordering::Relaxed),
            lost,
            "window updates dropped"
        );
    }
}

/// The length of an IPv4 TCP packet's payload, if it's TCP.
fn tcp_payload_len(pkt: &[u8]) -> Option<usize> {
    let ihl = usize::from(pkt.first()? & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([*pkt.get(2)?, *pkt.get(3)?]));
    let data_offset = usize::from(pkt.get(ihl + 12)? >> 4) * 4;
    (*pkt.get(9)? == 6).then(|| total.saturating_sub(ihl + data_offset))
}

/// Drop the first packet in this direction that carries TCP payload, counting it in `dropped`.
fn drop_first_data(dropped: Arc<AtomicUsize>) -> Filter {
    Box::new(move |pkt| {
        let hit =
            tcp_payload_len(pkt).is_some_and(|n| n > 0) && dropped.load(Ordering::Relaxed) == 0;
        if hit {
            dropped.fetch_add(1, Ordering::Relaxed);
        }
        hit
    })
}

/// The sequence number and payload length of an IPv4 TCP segment.
fn tcp_data(pkt: &[u8]) -> Option<(u32, usize)> {
    let ihl = usize::from(pkt.first()? & 0x0f) * 4;
    if *pkt.get(9)? != 6 {
        return None;
    }
    let seq = u32::from_be_bytes(pkt.get(ihl + 4..ihl + 8)?.try_into().ok()?);
    let data_off = usize::from(pkt.get(ihl + 12)? >> 4) * 4;
    let total = usize::from(u16::from_be_bytes([*pkt.get(2)?, *pkt.get(3)?]));
    Some((seq, total.saturating_sub(ihl + data_off)))
}

/// Data segments seen in one direction: how many were dropped, and how many were resent.
#[derive(Default)]
struct Resends {
    dropped: usize,
    resent: usize,
}

/// Drop the first transmission of each data segment whose index (counting distinct data
/// segments in this direction from 0) is in `lose`, and count retransmissions of any data
/// segment.
fn drop_data_segments(lose: &'static [usize], counts: Arc<std::sync::Mutex<Resends>>) -> Filter {
    let mut sent = std::collections::HashSet::new();
    Box::new(move |pkt| {
        let Some((seq, len)) = tcp_data(pkt).filter(|&(_, len)| len > 0) else {
            return false;
        };
        let mut counts = counts.lock().unwrap();
        if !sent.insert((seq, len)) {
            counts.resent += 1;
            return false;
        }
        let hit = lose.contains(&(sent.len() - 1));
        if hit {
            counts.dropped += 1;
        }
        hit
    })
}

/// The retransmission timeout of the client's socket to the server.
async fn client_rto(client_ch: &Channel) -> Duration {
    let sockets = client_ch.tcp_sockets().await.unwrap();
    let sock = sockets
        .iter()
        .find(|s| s.remote == Some(SERVER))
        .expect("the client socket");
    sock.rto
}

/// The client's only data segment is lost, so nothing but the retransmission timer resends it.
/// The netstack counts the timer firing and the resent segment, and keeps counting them after the
/// socket is gone. With `tcp_min_rto` set, the RTO drops below smoltcp's 1 second floor.
#[tokio::test(flavor = "multi_thread")]
async fn rto_is_counted_and_min_rto_applies() {
    for min_rto in [None, Some(Duration::from_millis(50))] {
        let dropped = Arc::new(AtomicUsize::new(0));
        let config = ts_netstack_smoltcp::netcore::Config {
            tcp_min_rto: min_rto,
            ..Default::default()
        };
        let (client_ch, server_ch) =
            connect_through_with(drop_first_data(dropped.clone()), keep_all(), 1500, config).await;
        let listener = server_ch.tcp_listen(SERVER).await.unwrap();
        let accept = tokio::spawn(async move { listener.accept().await });
        let client = step(
            "connecting",
            client_ch.tcp_connect(CLIENT.ip(), Some(CLIENT.port()), SERVER),
        )
        .await
        .unwrap();
        let server = step("accepting", accept).await.unwrap().unwrap();

        // The handshake gave an RTT sample, so the RTO is the floor: a local RTT is far below it.
        let rto = client_rto(&client_ch).await;
        match min_rto {
            None => assert_eq!(rto, Duration::from_secs(1)),
            Some(min_rto) => assert!(
                rto >= min_rto && rto < Duration::from_secs(1),
                "rto {rto:?} with min_rto {min_rto:?}"
            ),
        }

        step("sending", client.send(b"request")).await.unwrap();
        let mut buf = [0u8; 64];
        let n = step("reading the data", server.recv(&mut buf))
            .await
            .unwrap();
        assert_eq!(&buf[..n], b"request");
        assert_eq!(
            dropped.load(Ordering::Relaxed),
            1,
            "the data wasn't dropped"
        );

        let stats = client_ch.tcp_recovery_stats().await.unwrap();
        assert_eq!(stats.rto_expirations, 1, "{stats:?}");
        assert_eq!(stats.fast_retransmits, 0, "{stats:?}");
        assert_eq!(stats.retransmitted_segments, 1, "{stats:?}");
        assert_eq!(stats.retransmitted_octets, 7, "{stats:?}");

        // Close server first, so the client's socket skips TIME-WAIT and is removed promptly.
        drop(server);
        let n = step("reading until EOF", client.recv(&mut buf))
            .await
            .unwrap();
        assert_eq!(n, 0, "expected EOF");
        drop(client);
        step("removing the client socket", async {
            while !client_ch.tcp_sockets().await.unwrap().is_empty() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await;
        assert_eq!(client_ch.tcp_recovery_stats().await.unwrap(), stats);
    }
}

/// Several data segments in one window are lost: a burst of consecutive ones, or ones a few
/// segments apart. NewReno recovery retransmits each lost segment once, as partial ACKs reveal
/// it, and resends nothing else. Without it, each hole after the first needs three more
/// duplicate ACKs, and one that later segments can't produce them for waits for the
/// retransmission timeout, which then resends segments that had arrived.
///
/// Counting resends rather than timing the transfer keeps this independent of the wall clock.
/// (The middlebox forwards on OS threads, so Tokio's paused time can't drive it.)
#[tokio::test(flavor = "multi_thread")]
async fn several_losses_in_one_window_recovered_without_timeout() {
    const CASES: [(&str, &[usize]); 2] =
        [("burst", &[60, 61, 62, 63, 64]), ("spread", &[60, 62, 64])];
    for (name, lose) in CASES {
        let counts = Arc::new(std::sync::Mutex::new(Resends::default()));
        let config = ts_netstack_smoltcp::netcore::Config {
            tcp_buffer_size: 64 << 10,
            ..Default::default()
        };
        let (client_ch, server_ch) = connect_through_with(
            keep_all(),
            drop_data_segments(lose, counts.clone()),
            1500,
            config,
        )
        .await;
        let start = tokio::time::Instant::now();
        exchange(client_ch, server_ch)
            .await
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        let elapsed = start.elapsed();

        let counts = counts.lock().unwrap();
        assert_eq!(counts.dropped, lose.len(), "{name}: segments dropped");
        assert_eq!(
            counts.resent, counts.dropped,
            "{name}: expected each lost segment to be resent once and nothing else (took \
             {elapsed:?})"
        );
    }
}

/// Loss applied to both directions at once for `len`: each packet of at least `min_len` bytes is
/// dropped with probability `p`.
#[derive(Clone, Copy, Debug)]
struct Burst {
    len: Duration,
    p: f64,
    min_len: usize,
}

/// A [`Burst`] shared by the filters of both directions, inactive until started.
struct BurstLoss {
    burst: Burst,
    started: std::sync::OnceLock<std::time::Instant>,
    dropped: Arc<AtomicUsize>,
}

impl BurstLoss {
    fn new(burst: Burst) -> Arc<Self> {
        Arc::new(BurstLoss {
            burst,
            started: Default::default(),
            dropped: Default::default(),
        })
    }

    fn filter(self: &Arc<Self>, seed: u64) -> Filter {
        let this = self.clone();
        let mut lose = drop_random(self.burst.p, seed, self.dropped.clone());
        Box::new(move |pkt| {
            let active = this
                .started
                .get()
                .is_some_and(|t| t.elapsed() < this.burst.len);
            active && pkt.len() >= this.burst.min_len && lose(pkt)
        })
    }

    fn start(&self) {
        self.started.set(std::time::Instant::now()).unwrap();
    }
}

/// How streams fared through a [`Burst`].
struct Stall {
    /// The longest any reader went without data, from the start of the burst until the senders
    /// stop.
    worst: Duration,
    /// Packets the burst dropped.
    dropped: usize,
    /// The slowest streams and each stack's recovery counters.
    detail: Vec<String>,
}

/// Run `streams` streams in each direction through a middlebox delaying packets by `delay`, apply
/// `burst` once they're sending steadily, and measure how long the readers stall. Uses the
/// benchmark's settings: jumbo MTU, 256 KiB buffers and a 50 ms minimum RTO.
///
/// With `TCP_BURST_TRACE` set, prints both stacks' view of stream 0 every 250 ms.
async fn burst_stall(streams: u16, burst: Burst, delay: Duration) -> Stall {
    const WARMUP: Duration = Duration::from_millis(1000);
    let config = ts_netstack_smoltcp::netcore::Config {
        tcp_buffer_size: 256 << 10,
        tcp_min_rto: Some(Duration::from_millis(50)),
        command_channel_capacity: Some(1024),
        ..Default::default()
    };
    let loss = BurstLoss::new(burst);
    let (client_ch, server_ch, _) =
        connect_through_injecting(loss.filter(1), loss.filter(2), 8900, config, delay).await;
    let listener = Arc::new(server_ch.tcp_listen(SERVER).await.unwrap());

    // Even ids: the client sends; odd: the server sends.
    let mut pairs = vec![];
    for id in 0..streams * 2 {
        let accept = {
            let l = listener.clone();
            tokio::spawn(async move { l.accept().await })
        };
        let client = step(
            "connecting",
            client_ch.tcp_connect(CLIENT.ip(), Some(40000 + id), SERVER),
        )
        .await
        .unwrap();
        let server = step("accepting", accept).await.unwrap().unwrap();
        pairs.push((id, client, server));
    }

    let burst_at = tokio::time::Instant::now() + WARMUP;
    let stop = burst_at + burst.len + Duration::from_secs(3);
    let mut readers = tokio::task::JoinSet::new();
    for (id, client, server) in pairs {
        let (tx, rx) = if id % 2 == 0 {
            (client, server)
        } else {
            (server, client)
        };
        tokio::spawn(async move {
            let data = vec![0xa5u8; 64 << 10];
            while let Ok(Ok(_)) = tokio::time::timeout_at(stop, tx.send(&data)).await {}
            // Stay open while the readers finish, so closing doesn't count.
            tokio::time::sleep(Duration::from_secs(1)).await;
        });
        readers.spawn(async move {
            let mut buf = vec![0u8; 64 << 10];
            let (mut last, mut worst) = (burst_at, Duration::ZERO);
            while let Ok(Ok(n)) = tokio::time::timeout_at(stop, rx.recv(&mut buf)).await {
                if n == 0 {
                    break;
                }
                let now = tokio::time::Instant::now();
                if now > burst_at {
                    worst = worst.max(now - last);
                    last = now;
                }
            }
            (worst.max(tokio::time::Instant::now().min(stop) - last), id)
        });
    }

    tokio::time::sleep_until(burst_at).await;
    loss.start();
    if std::env::var("TCP_BURST_TRACE").is_ok() {
        let (c, s) = (client_ch.clone(), server_ch.clone());
        tokio::spawn(async move {
            let start = tokio::time::Instant::now();
            while tokio::time::Instant::now() < stop {
                for line in socket_state(&c, &s, 40000).await {
                    eprintln!("{:6}ms {line}", start.elapsed().as_millis());
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        });
    }

    let mut stalls = readers.join_all().await;
    stalls.sort();
    let mut detail: Vec<String> = stalls
        .iter()
        .rev()
        .take(4)
        .map(|(gap, id)| format!("stream {id}: {gap:?}"))
        .collect();
    for (side, ch) in [("client", &client_ch), ("server", &server_ch)] {
        detail.push(format!(
            "{side}: {:?}",
            ch.tcp_recovery_stats().await.unwrap()
        ));
    }
    Stall {
        worst: stalls.last().map_or(Duration::ZERO, |&(gap, _)| gap),
        dropped: loss.dropped.load(Ordering::Relaxed),
        detail,
    }
}

/// A value from the environment, or `default`.
fn env_or<T: core::str::FromStr>(key: &str, default: T) -> T {
    std::env::var(key)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

/// Many streams in both directions lose every packet for a short burst at once, as when a NIC
/// exceeds its packet-rate allowance. Each must resume within a few retransmission timeouts.
///
/// `TCP_BURST_STREAMS` (default 8) sets the streams in each direction and `TCP_BURST_DELAY_MS`
/// (default 0) the middlebox's one-way delay.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn burst_loss_recovers_promptly() {
    let streams = env_or("TCP_BURST_STREAMS", 8);
    let delay = Duration::from_millis(env_or("TCP_BURST_DELAY_MS", 0));
    for ms in [5, 20] {
        let burst = Burst {
            len: Duration::from_millis(ms),
            p: 1.0,
            min_len: 0,
        };
        let stall = burst_stall(streams, burst, delay).await;
        eprintln!(
            "{burst:?}: {} packets dropped, worst stall {:?}: {:?}",
            stall.dropped, stall.worst, stall.detail
        );
        assert!(
            stall.worst < Duration::from_millis(1500),
            "{burst:?} ({} packets dropped): a stream stalled for {:?}: {:?}",
            stall.dropped,
            stall.worst,
            stall.detail
        );
    }
}

/// The benchmark's stalls: for a while, two thirds of the large packets are lost and the small
/// ones (pure ACKs) all get through, as when the tunnel's jumbo datagrams take a 1500-byte path
/// and are fragmented. Nearly every resent segment is lost, so the senders back off their
/// retransmission timers with a congestion window of one segment, the receive window wide open,
/// and no fast retransmits. Once the loss stops, each stream must resume at its next timeout, so a
/// stall outlasts the loss by at most about as long again.
///
/// Slow, so ignored by default. `TCP_BURST_STREAMS` (default 16), `TCP_BURST_DELAY_MS` (default
/// 10), `TCP_BURST_MS` (default 2000), `TCP_BURST_P` (default 0.67) and `TCP_BURST_MIN_LEN`
/// (default 1000) shape the run.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn size_selective_loss_recovers_at_next_rto() {
    let burst = Burst {
        len: Duration::from_millis(env_or("TCP_BURST_MS", 2000)),
        p: env_or("TCP_BURST_P", 0.67),
        min_len: env_or("TCP_BURST_MIN_LEN", 1000),
    };
    let delay = Duration::from_millis(env_or("TCP_BURST_DELAY_MS", 10));
    let stall = burst_stall(env_or("TCP_BURST_STREAMS", 16), burst, delay).await;
    eprintln!(
        "{burst:?}: {} packets dropped, worst stall {:?}: {:?}",
        stall.dropped, stall.worst, stall.detail
    );
    // The timer doubles from 50 ms, so its first expiry after the loss stops comes within about
    // `len` of it. Allow for a timer already backed off by a slow (debug) build.
    let bound = burst.len * 2 + Duration::from_secs(1);
    assert!(
        stall.worst < bound,
        "{burst:?} ({} packets dropped): a stream stalled for {:?}, more than {bound:?}: {:?}",
        stall.dropped,
        stall.worst,
        stall.detail
    );
}

/// What one direction's middlebox saw of the packets passing through it.
#[derive(Debug, Default)]
struct Ledger {
    /// Packets dropped (any kind), data segments among them, and drop bursts.
    dropped_pkts: usize,
    dropped_data: usize,
    bursts: usize,
    /// Data segments whose sequence number had been seen before, split by whether an earlier
    /// copy had been delivered (a spurious resend: the receiver already had it) or not.
    resent_needed: usize,
    resent_spurious: usize,
    /// Data segments starting at a sequence number not seen before but below the flow's highest
    /// sent: resends that don't line up with an original segment.
    resent_unaligned: usize,
    /// Data segments in all, and packets without data (ACKs).
    data: usize,
    acks: usize,
    /// ACKs whose window's right edge (ACK number plus scaled window) was left of the furthest
    /// edge advertised before on the flow, and the largest such retreat in bytes. RFC 9293
    /// (3.8.6.2.2) says a receiver shouldn't shrink the window like this: data the sender sent up
    /// to the old edge falls outside the new one.
    edge_retreats: usize,
    /// Retreats of at least one window scale unit, which rounding the window down can't explain.
    edge_retreats_over_scale: usize,
    max_edge_retreat: u32,
}

/// Per flow: the highest sequence number sent, and for each data segment's sequence number
/// whether a copy was delivered.
type Seen = std::collections::HashMap<(u16, u16), (u32, std::collections::HashMap<u32, bool>)>;

/// Drop bursts of `burst` consecutive packets, each packet starting one with probability `p`,
/// after `warmup`, and record every data segment in `ledger`. With `per_flow` unset a burst takes
/// whatever arrives, as a kernel UDP socket overflow drops a run of datagrams; with it set, a
/// burst starts on a data segment and takes the next `burst` data segments of that flow only, as
/// when the dropped skb is one GRO batch of a flow's GSO run.
fn burst_ledger(
    p: f64,
    burst: usize,
    per_flow: bool,
    win_shift: u32,
    seed: u64,
    warmup: Duration,
    ledger: Arc<std::sync::Mutex<Ledger>>,
    trace: Option<Trace>,
) -> Filter {
    let mut start = drop_random(p, seed, Arc::new(AtomicUsize::new(0)));
    let mut left = 0usize;
    let mut burst_flow = None;
    let mut seen = Seen::new();
    let mut edges = std::collections::HashMap::new();
    let t0 = std::time::Instant::now();
    Box::new(move |pkt| {
        let active = t0.elapsed() >= warmup;
        let starts = start(pkt);
        let mut l = ledger.lock().unwrap();
        let data = tcp_data(pkt);
        let ports = data.map(|_| {
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            (
                u16::from_be_bytes([pkt[ihl], pkt[ihl + 1]]),
                u16::from_be_bytes([pkt[ihl + 2], pkt[ihl + 3]]),
            )
        });
        let is_data = data.is_some_and(|(_, len)| len > 0);
        let drop = if per_flow {
            if left > 0 && is_data && ports == burst_flow {
                left -= 1;
                true
            } else if left == 0 && active && starts && is_data {
                left = burst - 1;
                burst_flow = ports;
                l.bursts += 1;
                true
            } else {
                false
            }
        } else if left > 0 {
            left -= 1;
            true
        } else if active && starts {
            left = burst - 1;
            l.bursts += 1;
            true
        } else {
            false
        };
        if drop {
            l.dropped_pkts += 1;
        }
        let (Some((seq, len)), Some(ports)) = (data, ports) else {
            return drop;
        };
        if len == 0 {
            l.acks += 1;
            // The right edge of the window this ACK advertises. A SYN's window isn't scaled.
            if tcp_flags(pkt) != Some(TCP_ACK) {
                return drop;
            }
            let ihl = usize::from(pkt[0] & 0x0f) * 4;
            let ack = u32::from_be_bytes(pkt[ihl + 8..ihl + 12].try_into().unwrap());
            let win = u32::from(u16::from_be_bytes([pkt[ihl + 14], pkt[ihl + 15]]));
            let edge = ack.wrapping_add(win << win_shift);
            if let Some(prev) = edges.insert(ports, edge) {
                let back = prev.wrapping_sub(edge) as i32;
                if back > 0 {
                    l.edge_retreats += 1;
                    if back >= 1 << win_shift {
                        l.edge_retreats_over_scale += 1;
                    }
                    l.max_edge_retreat = l.max_edge_retreat.max(back as u32);
                    // Keep the furthest edge advertised: that's what the sender may fill.
                    edges.insert(ports, prev);
                }
            }
            return drop;
        }
        l.data += 1;
        if drop {
            l.dropped_data += 1;
        }
        let (high, segs) = seen.entry(ports).or_insert((seq, Default::default()));
        match segs.get_mut(&seq) {
            Some(delivered) => {
                if *delivered {
                    l.resent_spurious += 1;
                } else {
                    l.resent_needed += 1;
                }
                *delivered |= !drop;
            }
            None => {
                if (seq.wrapping_sub(*high) as i32) < 0 {
                    l.resent_unaligned += 1;
                    if let Some(trace) = trace.as_ref().filter(|_| l.resent_unaligned <= 2) {
                        let port = if ports.1 == SERVER.port() {
                            ports.0
                        } else {
                            ports.1
                        };
                        eprintln!(
                            "unaligned resend on flow {ports:?}: seq={seq} len={len}; last \
                             packets:\n  {}",
                            trace.flow(port).join("\n  ")
                        );
                    }
                }
                segs.insert(seq, !drop);
            }
        }
        let end = seq.wrapping_add(len as u32);
        if (end.wrapping_sub(*high) as i32) > 0 {
            *high = end;
        }
        drop
    })
}

/// How [`ledger_run`] drives the streams and the middlebox.
#[derive(Clone, Copy, Debug)]
struct LedgerRun {
    /// Streams in each direction.
    streams: u16,
    /// The middlebox's one-way delay.
    delay: Duration,
    /// Burst starts per packet, packets per burst, and whether a burst takes one flow's data
    /// segments only (see [`burst_ledger`]).
    p: f64,
    burst: usize,
    per_flow: bool,
    /// How long the senders send.
    send_for: Duration,
    /// Each TCP socket's buffer size.
    buf: usize,
}

impl LedgerRun {
    /// The benchmark's settings, overridden from the environment: `TCP_RETX_STREAMS` (default
    /// 8), `TCP_RETX_DELAY_MS` (2), `TCP_RETX_P` (`p`), `TCP_RETX_BURST` (5), `TCP_RETX_PER_FLOW`
    /// (set or not), `TCP_RETX_SECS` (5), `TCP_RETX_BUF_KIB` (1024).
    fn from_env(p: f64) -> Self {
        LedgerRun {
            streams: env_or("TCP_RETX_STREAMS", 8),
            delay: Duration::from_millis(env_or("TCP_RETX_DELAY_MS", 2)),
            p: env_or("TCP_RETX_P", p),
            burst: env_or("TCP_RETX_BURST", 5),
            per_flow: std::env::var("TCP_RETX_PER_FLOW").is_ok(),
            send_for: Duration::from_secs(env_or("TCP_RETX_SECS", 5)),
            buf: env_or::<usize>("TCP_RETX_BUF_KIB", 1024) << 10,
        }
    }
}

/// One direction's view after a [`ledger_run`]: what the middlebox saw, and the sending stack's
/// recovery counters.
struct LedgerSide {
    name: &'static str,
    ledger: Ledger,
    sender: smoltcp::socket::tcp::RecoveryStats,
}

/// Run `run.streams` bulk streams in each direction over a jumbo MTU with `run.buf` buffers and a
/// 200 ms minimum RTO, through a middlebox applying [`burst_ledger`] each way. Returns the
/// to-server and to-client sides.
///
/// With `TCP_RETX_DEBUG` set, prints a flow's last packets at its first unaligned resends.
async fn ledger_run(run: LedgerRun) -> [LedgerSide; 2] {
    const WARMUP: Duration = Duration::from_millis(500);
    // smoltcp's window scale: the buffer size's bit length less 16 (5 for 1 MiB).
    let win_shift = (run.buf.ilog2() + 1).saturating_sub(16);
    let trace = std::env::var("TCP_RETX_DEBUG").is_ok().then(Trace::new);
    let filter = |to_server: bool, seed, ledger: &Arc<std::sync::Mutex<Ledger>>| {
        let f = burst_ledger(
            run.p,
            run.burst,
            run.per_flow,
            win_shift,
            seed,
            WARMUP,
            ledger.clone(),
            trace.clone(),
        );
        match &trace {
            Some(t) => t.record(to_server, f),
            None => f,
        }
    };

    let config = ts_netstack_smoltcp::netcore::Config {
        tcp_buffer_size: run.buf,
        tcp_min_rto: Some(Duration::from_millis(200)),
        command_channel_capacity: Some(1024),
        ..Default::default()
    };
    let (up, down) = (
        Arc::new(std::sync::Mutex::new(Ledger::default())),
        Arc::new(std::sync::Mutex::new(Ledger::default())),
    );
    let (client_ch, server_ch, _) = connect_through_injecting(
        filter(true, 11, &up),
        filter(false, 12, &down),
        8800,
        config,
        run.delay,
    )
    .await;
    let listener = Arc::new(server_ch.tcp_listen(SERVER).await.unwrap());

    // Even ids: the client sends; odd: the server sends.
    let stop = tokio::time::Instant::now() + run.send_for;
    let mut readers = tokio::task::JoinSet::new();
    for id in 0..run.streams * 2 {
        let accept = {
            let l = listener.clone();
            tokio::spawn(async move { l.accept().await })
        };
        let client = step(
            "connecting",
            client_ch.tcp_connect(CLIENT.ip(), Some(40000 + id), SERVER),
        )
        .await
        .unwrap();
        let server = step("accepting", accept).await.unwrap().unwrap();
        let (tx, rx) = if id % 2 == 0 {
            (client, server)
        } else {
            (server, client)
        };
        tokio::spawn(async move {
            let data = vec![0xa5u8; 128 << 10];
            while let Ok(Ok(_)) = tokio::time::timeout_at(stop, tx.send(&data)).await {}
            tokio::time::sleep(Duration::from_secs(2)).await;
        });
        readers.spawn(async move {
            let mut buf = vec![0u8; 128 << 10];
            let mut got = 0usize;
            while let Ok(Ok(n)) = tokio::time::timeout_at(stop, rx.recv(&mut buf)).await {
                if n == 0 {
                    break;
                }
                got += n;
            }
            got
        });
    }
    let got: usize = readers.join_all().await.iter().sum();
    let (client_stats, server_stats) = (
        client_ch.tcp_recovery_stats().await.unwrap(),
        server_ch.tcp_recovery_stats().await.unwrap(),
    );
    let take = |l: &Arc<std::sync::Mutex<Ledger>>| std::mem::take(&mut *l.lock().unwrap());
    let sides = [
        LedgerSide {
            name: "to server",
            ledger: take(&up),
            sender: client_stats,
        },
        LedgerSide {
            name: "to client",
            ledger: take(&down),
            sender: server_stats,
        },
    ];
    eprintln!(
        "{run:?}: {:.2} Gbit/s total",
        got as f64 * 8.0 / run.send_for.as_secs_f64() / 1e9
    );
    for s in &sides {
        eprintln!("  {}: {:?}\n    sender: {:?}", s.name, s.ledger, s.sender);
    }
    sides
}

/// The benchmark's loss pattern, to see whether the retransmissions it causes are all needed:
/// drop bursts of consecutive packets, as an overflowing UDP socket on the receiving host drops a
/// whole GRO batch (about five tunnel packets) or a run of datagrams, and classify each resend
/// the middlebox sees (needed: no earlier copy delivered; spurious: the middlebox delivered one
/// before). Asserts that only retransmission timeouts resend whole segments the middlebox had
/// delivered.
///
/// Resends that don't start on an original segment boundary (`resent_unaligned`) aren't checked
/// here: they come from [`lossless_link_has_no_fast_retransmits`]'s window trimming.
///
/// Slow, so ignored by default. See [`LedgerRun::from_env`] for the knobs; `TCP_RETX_P`
/// defaults to 0.0005.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn burst_loss_resends_are_needed() {
    for s in ledger_run(LedgerRun::from_env(0.0005)).await {
        let (l, r) = (&s.ledger, &s.sender);
        // Data the receiver already had, resent: only a timeout's go-back-N should do that.
        let allowed = 2 + (r.rto_expirations as usize) * 64;
        assert!(
            l.resent_spurious <= allowed,
            "{}: {} spurious resends with {} RTOs: {l:?} {r:?}",
            s.name,
            l.resent_spurious,
            r.rto_expirations
        );
    }
}

/// Bulk streams over a link that loses nothing should never fast-retransmit. With 1 MiB buffers
/// smoltcp's do: its advertised window is `rx_buffer.window() >> shift`, rounded down, so the
/// right edge (ACK + window << shift) moves back by up to `2^shift - 1` bytes whenever the
/// buffered length isn't a multiple of `2^shift`. A sender filling the window it was offered
/// then has the tail of its last segment trimmed by the receiver (`overlap_end =
/// window_end.min(segment_end)` in `Socket::process`), leaving a hole of a few bytes; the
/// segments after it arrive out of order, their duplicate ACKs trigger a fast retransmit of a
/// whole MSS, and the congestion window is cut for a loss that never happened.
///
/// The shift is the buffer size's bit length less 16: 5 for 1 MiB, so the edge moves in 32-byte
/// steps, and 8760-byte segments (8760 mod 32 = 24) step it back by 8, 16 or 24 bytes. At
/// 256 KiB (shift 3; 8760 mod 8 = 0) the edge never moves back, matching the benchmark's zero
/// fast retransmits with 256 KiB buffers.
///
/// Fails today with 1 MiB buffers (the default here); passes with `TCP_RETX_BUF_KIB=256`.
/// Ignored: slow, and a known failure. See [`LedgerRun::from_env`] for the knobs; `TCP_RETX_P`
/// defaults to 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn lossless_link_has_no_fast_retransmits() {
    let sides = ledger_run(LedgerRun::from_env(0.0)).await;
    let failures: Vec<String> = sides
        .iter()
        .filter(|s| s.sender.fast_retransmits > 0 || s.ledger.edge_retreats > 0)
        .map(|s| {
            format!(
                "{}: {} fast retransmits, {} of {} ACKs moved the window's right edge back (by \
                 up to {} bytes)",
                s.name,
                s.sender.fast_retransmits,
                s.ledger.edge_retreats,
                s.ledger.acks,
                s.ledger.max_edge_retreat
            )
        })
        .collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
