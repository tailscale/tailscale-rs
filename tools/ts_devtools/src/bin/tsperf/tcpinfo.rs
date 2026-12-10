//! Periodic samples of the netstack's TCP state for each test stream (tailscale-rs only).
//!
//! Each end samples its own sockets: the client's are matched by their local address, the
//! server's by their remote address, which is the same client endpoint.

use std::{collections::HashMap, net::SocketAddr, time::Duration};

use serde::{Deserialize, Serialize};
use tokio::{sync::watch, task::JoinHandle, time::Instant};

use crate::net::Net;

/// How often each stream is sampled.
const INTERVAL: Duration = Duration::from_secs(1);

/// One test stream's TCP state at one moment, from this end of the stream.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TcpSample {
    /// Seconds since the test started.
    pub t: f64,
    pub stream: u32,
    /// `true` if the server sends on this stream.
    pub reverse: bool,
    /// Whether this end sends the stream's data.
    pub sender: bool,
    pub state: String,
    /// Smoothed RTT; `None` before the first measurement.
    pub srtt_ms: Option<f64>,
    /// Retransmission timeout, including any backoff.
    pub rto_ms: f64,
    pub cwnd: usize,
    /// Bytes sent but not yet acknowledged.
    pub in_flight: usize,
    /// The window the peer last advertised.
    pub remote_win: usize,
    /// Bytes queued to send, including those in flight.
    pub send_queue: usize,
    /// Loss recovery counters over the socket's lifetime so far.
    pub rto_expirations: u64,
    pub fast_retransmits: u64,
    pub retransmitted_segments: u64,
    pub retransmitted_bytes: u64,
    pub dropped_out_of_order: u64,
}

/// What a stream is, keyed by the client's endpoint of it.
#[derive(Debug, Clone, Copy)]
pub struct StreamId {
    pub stream: u32,
    pub reverse: bool,
}

/// Samples the test streams' sockets every [`INTERVAL`] until [`Sampler::finish`].
pub struct Sampler {
    stop: watch::Sender<bool>,
    task: JoinHandle<Vec<TcpSample>>,
}

impl Sampler {
    /// Start sampling `streams` on `net`, or `None` in kernel mode. `server` says which end this
    /// is, which decides how sockets are matched to streams and which end sends.
    pub fn start(
        net: &Net,
        streams: HashMap<SocketAddr, StreamId>,
        server: bool,
        start: Instant,
    ) -> Option<Self> {
        let Net::Ts(dev) = net else {
            return None;
        };
        if streams.is_empty() {
            return None;
        }
        let dev = dev.clone();
        let (stop, mut stopped) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut out = vec![];
            let mut tick = tokio::time::interval_at(start + INTERVAL, INTERVAL);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = tick.tick() => {}
                    _ = stopped.changed() => break,
                }
                let t = start.elapsed().as_secs_f64();
                let sockets = match dev.tcp_sockets().await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!(error = %e, "sampling tcp sockets");
                        continue;
                    }
                };
                for s in sockets {
                    let key = if server { s.remote } else { s.local };
                    let Some(id) = key.and_then(|k| streams.get(&k)) else {
                        continue;
                    };
                    out.push(TcpSample {
                        t,
                        stream: id.stream,
                        reverse: id.reverse,
                        sender: id.reverse == server,
                        state: s.state.to_string(),
                        srtt_ms: s.srtt.map(|d| d.as_secs_f64() * 1e3),
                        rto_ms: s.rto.as_secs_f64() * 1e3,
                        cwnd: s.cwnd,
                        in_flight: s.bytes_in_flight,
                        remote_win: s.remote_window,
                        send_queue: s.send_queue,
                        rto_expirations: s.recovery.rto_expirations,
                        fast_retransmits: s.recovery.fast_retransmits,
                        retransmitted_segments: s.recovery.retransmitted_segments,
                        retransmitted_bytes: s.recovery.retransmitted_octets,
                        dropped_out_of_order: s.recovery.dropped_out_of_order,
                    });
                }
            }
            out
        });
        Some(Self { stop, task })
    }

    /// Stop sampling and return the samples.
    pub async fn finish(self) -> Vec<TcpSample> {
        let _ = self.stop.send(true);
        self.task.await.unwrap_or_else(|e| {
            tracing::warn!(error = %e, "tcp sampler failed");
            vec![]
        })
    }
}

/// Stop `sampler`, if there is one, and return its samples.
pub async fn finish(sampler: Option<Sampler>) -> Option<Vec<TcpSample>> {
    Some(sampler?.finish().await)
}
