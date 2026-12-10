//! Traffic generators and sinks.

use std::{
    collections::BTreeMap,
    io,
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
    time::Duration,
};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Notify, watch},
    time::Instant,
};

use crate::{
    net::{BoxConn, Net, Udp},
    proto::StreamStats,
};

/// Bytes at the start of every UDP and raw payload: magic (u32), stream (u32), sequence (u64).
pub const HEADER_LEN: usize = 16;

/// Fill byte for payloads. Constant, so senders never spend CPU generating data.
const FILL: u8 = 0xa5;

/// Senders more than this far ahead of their target rate sleep.
const PACING_SLACK: Duration = Duration::from_millis(1);

/// How often the in-flight limiter re-reads the runtime's metrics.
const INFLIGHT_POLL: Duration = Duration::from_millis(1);

/// After the deadline, how long datagram receivers keep counting stragglers. Packets that arrive
/// later are counted as late, not received: they were queued somewhere, not delivered in time.
pub const DRAIN: Duration = Duration::from_secs(1);

/// How long after the deadline to keep waiting for TCP streams to finish, and for the server to
/// wait for the client's `Done`. smoltcp backs off its retransmission timeout up to 60 s, so a
/// stream whose FIN is lost late in a lossy run can take nearly that long to see EOF.
pub const FINISH_TIMEOUT: Duration = Duration::from_secs(90);

/// Datagram senders yield to the scheduler at least this often.
const YIELD_EVERY: u64 = 64;

/// Write `magic`, `stream` and `seq` into a payload header.
fn write_header(buf: &mut [u8], magic: u32, stream: u32, seq: u64) {
    buf[0..4].copy_from_slice(&magic.to_be_bytes());
    buf[4..8].copy_from_slice(&stream.to_be_bytes());
    buf[8..16].copy_from_slice(&seq.to_be_bytes());
}

/// Read `(magic, stream)` from a payload header.
fn read_header(buf: &[u8]) -> Option<(u32, u32)> {
    let magic = u32::from_be_bytes(buf.get(0..4)?.try_into().ok()?);
    let stream = u32::from_be_bytes(buf.get(4..8)?.try_into().ok()?);
    Some((magic, stream))
}

/// Holds a sender to a target payload rate.
pub struct Pacer {
    start: Instant,
    bytes_per_sec: f64,
    sent: u64,
}

impl Pacer {
    /// `rate_bps` is bits per second; 0 means unlimited.
    pub fn new(start: Instant, rate_bps: u64) -> Self {
        Self {
            start,
            bytes_per_sec: rate_bps as f64 / 8.0,
            sent: 0,
        }
    }

    /// Account for `n` bytes sent, sleeping if that puts us ahead of the target rate.
    pub async fn sent(&mut self, n: usize) {
        if self.bytes_per_sec <= 0.0 {
            return;
        }

        self.sent += n as u64;
        let due = self.start + Duration::from_secs_f64(self.sent as f64 / self.bytes_per_sec);
        if due > Instant::now() + PACING_SLACK {
            tokio::time::sleep_until(due).await;
        }
    }
}

/// Metrics whose sum counts packets that have left the runtime (sent to the network, handed to
/// DERP, or dropped). Their growth is how the [`Inflight`] limiter knows packets were consumed.
const CONSUMED_METRICS: &[&str] = &[
    "tsrs_direct_tx_pkts",
    "tsrs_direct_tx_errors",
    "tsrs_network_underlay_tx_derp_pkts",
    "tsrs_network_drop_no_route",
    "tsrs_network_drop_queued_no_session",
];

fn consumed(metrics: &BTreeMap<String, u64>) -> u64 {
    CONSUMED_METRICS
        .iter()
        .filter_map(|name| metrics.get(*name))
        .sum()
}

/// Limits packets queued inside tailscale-rs but not yet sent.
///
/// The queues between the netstack, the dataplane and the UDP actor are unbounded, so without
/// this a sender faster than the dataplane would grow memory without limit instead of measuring
/// anything. Consumption is read from the runtime's metrics, so it includes other traffic (such as
/// the control connection): the limit is approximate.
pub struct Inflight {
    limit: u64,
    sent: AtomicU64,
    consumed: AtomicU64,
    stop: AtomicBool,
    notify: Notify,
}

impl Inflight {
    /// Start a limiter that reads metrics from `net`, or `None` if `net` has no queues to limit.
    pub async fn start(net: &Net, limit: u64) -> Option<Arc<Self>> {
        let base = consumed(&net.metrics().await?);

        let slf = Arc::new(Self {
            limit,
            sent: AtomicU64::new(0),
            consumed: AtomicU64::new(0),
            stop: AtomicBool::new(false),
            notify: Notify::new(),
        });

        let poller = slf.clone();
        let net = net.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(INFLIGHT_POLL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

            while !poller.stop.load(Relaxed) {
                tick.tick().await;
                if let Some(m) = net.metrics().await {
                    poller
                        .consumed
                        .store(consumed(&m).saturating_sub(base), Relaxed);
                    poller.notify.notify_waiters();
                }
            }
        });

        Some(slf)
    }

    pub fn stop(&self) {
        self.stop.store(true, Relaxed);
        self.notify.notify_waiters();
    }

    pub fn add(&self, n: u64) {
        self.sent.fetch_add(n, Relaxed);
    }

    fn over_limit(&self) -> bool {
        self.sent
            .load(Relaxed)
            .saturating_sub(self.consumed.load(Relaxed))
            > self.limit
    }

    /// Wait until the number of packets in flight is under the limit, or until `deadline`.
    pub async fn wait(&self, deadline: Instant) {
        while self.over_limit() && !self.stop.load(Relaxed) && Instant::now() < deadline {
            let notified = self.notify.notified();
            if !self.over_limit() {
                return;
            }
            let _ = tokio::time::timeout_at(deadline, notified).await;
        }
    }
}

impl Drop for Inflight {
    fn drop(&mut self) {
        self.stop.store(true, Relaxed);
    }
}

/// Receive-side counters for the datagram streams of one direction of a test.
pub struct RecvCounters {
    magic: u32,
    start: Instant,
    /// Packets arriving after this are late.
    cutoff: Instant,
    streams: Vec<StreamCounter>,
}

#[derive(Default)]
struct StreamCounter {
    packets: AtomicU64,
    bytes: AtomicU64,
    /// Nanoseconds from `start` to the latest packet that wasn't late.
    last_ns: AtomicU64,
    late_packets: AtomicU64,
}

impl RecvCounters {
    /// Counters for a test that starts at `start` and stops sending at `deadline`.
    pub fn new(magic: u32, streams: u32, start: Instant, deadline: Instant) -> Arc<Self> {
        Arc::new(Self {
            magic,
            start,
            cutoff: deadline + DRAIN,
            streams: (0..streams).map(|_| StreamCounter::default()).collect(),
        })
    }

    /// Count a received payload. Returns `false` if it doesn't belong to this test.
    pub fn record(&self, payload: &[u8], now: Instant) -> bool {
        let Some((magic, stream)) = read_header(payload) else {
            return false;
        };
        if magic != self.magic {
            return false;
        }
        let Some(c) = self.streams.get(stream as usize) else {
            return false;
        };

        if now > self.cutoff {
            c.late_packets.fetch_add(1, Relaxed);
            return true;
        }

        c.packets.fetch_add(1, Relaxed);
        c.bytes.fetch_add(payload.len() as u64, Relaxed);
        let ns = now.saturating_duration_since(self.start).as_nanos() as u64;
        c.last_ns.fetch_max(ns, Relaxed);
        true
    }

    pub fn stats(&self) -> Vec<StreamStats> {
        self.streams
            .iter()
            .enumerate()
            .map(|(id, c)| StreamStats {
                id: id as u32,
                bytes: c.bytes.load(Relaxed),
                packets: c.packets.load(Relaxed),
                errors: 0,
                seconds: c.last_ns.load(Relaxed) as f64 / 1e9,
                late_packets: c.late_packets.load(Relaxed),
            })
            .collect()
    }
}

/// Write `len`-byte blocks to `conn` until `deadline`, then close it.
pub async fn tcp_send(
    mut conn: BoxConn,
    id: u32,
    len: usize,
    rate_bps: u64,
    start: Instant,
    deadline: Instant,
) -> io::Result<StreamStats> {
    let buf = vec![FILL; len];
    let mut pacer = Pacer::new(start, rate_bps);
    let mut bytes = 0u64;

    let send = async {
        loop {
            let n = conn.write(&buf).await?;
            if n == 0 {
                return Err(io::Error::from(io::ErrorKind::WriteZero));
            }
            bytes += n as u64;
            pacer.sent(n).await;
        }
    };

    let res = tokio::select! {
        res = send => res,
        _ = tokio::time::sleep_until(deadline) => Ok(()),
    };
    let seconds = start.elapsed().as_secs_f64();

    // The netstack's shutdown is a no-op; dropping the stream is what closes it.
    conn.shutdown().await.ok();
    drop(conn);
    res?;

    Ok(StreamStats {
        id,
        bytes,
        seconds,
        ..Default::default()
    })
}

/// Read from `conn` until EOF or `deadline`.
pub async fn tcp_recv(
    mut conn: BoxConn,
    id: u32,
    len: usize,
    start: Instant,
    deadline: Instant,
) -> io::Result<StreamStats> {
    let mut buf = vec![0; len.max(64 << 10)];
    let mut bytes = 0u64;
    let mut last = start;

    let recv = async {
        loop {
            let n = conn.read(&mut buf).await?;
            if n == 0 {
                return Ok(());
            }
            bytes += n as u64;
            last = Instant::now();
        }
    };

    let res: io::Result<()> = tokio::select! {
        res = recv => res,
        _ = tokio::time::sleep_until(deadline) => {
            tracing::warn!(stream = id, "tcp receive still open at the deadline, giving up");
            Ok(())
        }
    };

    if let Err(e) = res {
        // A reset at the end of the test still leaves us with useful counts.
        tracing::warn!(stream = id, error = %e, "tcp receive");
    }

    Ok(StreamStats {
        id,
        bytes,
        seconds: last.saturating_duration_since(start).as_secs_f64(),
        ..Default::default()
    })
}

/// Parameters shared by datagram senders.
#[derive(Clone)]
pub struct DatagramSend {
    pub magic: u32,
    pub len: usize,
    pub rate_bps: u64,
    pub start: Instant,
    pub deadline: Instant,
    pub inflight: Option<Arc<Inflight>>,
}

/// Send `len`-byte datagrams to `to` until the deadline.
pub async fn udp_send(sock: Udp, to: SocketAddr, id: u32, p: DatagramSend) -> StreamStats {
    let mut buf = vec![FILL; p.len];
    let mut pacer = Pacer::new(p.start, p.rate_bps);
    let mut stats = StreamStats {
        id,
        ..Default::default()
    };

    let mut seq = 0u64;
    while Instant::now() < p.deadline {
        if let Some(inflight) = &p.inflight {
            inflight.wait(p.deadline).await;
        }

        write_header(&mut buf, p.magic, id, seq);
        match sock.send_to(&buf, to).await {
            Ok(()) => {
                seq += 1;
                stats.packets += 1;
                stats.bytes += p.len as u64;
                if let Some(inflight) = &p.inflight {
                    inflight.add(1);
                }
                pacer.sent(p.len).await;
                if seq.is_multiple_of(YIELD_EVERY) {
                    // Sends that complete immediately never yield on their own.
                    tokio::task::yield_now().await;
                }
            }
            Err(e) => {
                if stats.errors == 0 {
                    tracing::warn!(stream = id, error = %e, "udp send (further errors are only counted)");
                }
                stats.errors += 1;
                tokio::task::yield_now().await;
            }
        }
    }

    stats.seconds = p.start.elapsed().as_secs_f64();
    stats
}

/// Count datagrams arriving on `sock` until `stop` is set.
pub async fn udp_recv(sock: Udp, counters: Arc<RecvCounters>, mut stop: watch::Receiver<bool>) {
    let mut buf = vec![0; 65536];

    loop {
        tokio::select! {
            res = sock.recv_from(&mut buf) => match res {
                Ok((n, _)) => {
                    counters.record(&buf[..n], Instant::now());
                }
                Err(e) => {
                    tracing::warn!(error = %e, "udp receive");
                    tokio::task::yield_now().await;
                }
            },
            _ = stop.changed() => return,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn late_packets_are_not_received() {
        let start = Instant::now();
        let deadline = start + Duration::from_secs(10);
        let c = RecvCounters::new(7, 1, start, deadline);
        let mut pkt = [FILL; 100];
        write_header(&mut pkt, 7, 0, 0);

        assert!(c.record(&pkt, start + Duration::from_secs(5)));
        assert!(c.record(&pkt, deadline + DRAIN));
        assert!(c.record(&pkt, deadline + DRAIN + Duration::from_millis(1)));
        // Other tests' packets aren't counted at all.
        write_header(&mut pkt, 8, 0, 0);
        assert!(!c.record(&pkt, start));

        let [s] = c.stats()[..] else {
            panic!("expected one stream")
        };
        assert_eq!((s.packets, s.bytes, s.late_packets), (2, 200, 1));
        assert_eq!(s.seconds, (deadline + DRAIN - start).as_secs_f64());
    }
}
