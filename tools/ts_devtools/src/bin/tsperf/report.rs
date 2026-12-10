//! Test results, as iperf3-style JSON or a text summary.

use std::{collections::BTreeMap, net::SocketAddr};

use serde_json::{Value, json};

use crate::{
    cpu::CpuUsage,
    pipeline::PipelineSample,
    proto::{Params, StreamStats},
    tcpinfo::TcpSample,
};

pub struct Report {
    pub server: SocketAddr,
    pub params: Params,
    pub kernel: bool,
    /// Unix time the test started.
    pub start_unix: f64,
    /// Whether the direct-path check passed; `None` if it didn't run.
    pub direct: Option<bool>,
    pub fwd_sent: Vec<StreamStats>,
    /// From the server's results; `None` if they never arrived.
    pub fwd_received: Option<Vec<StreamStats>>,
    /// From the server's results; `None` if they never arrived.
    pub rev_sent: Option<Vec<StreamStats>>,
    pub rev_received: Vec<StreamStats>,
    pub local_cpu: Option<CpuUsage>,
    pub remote_cpu: Option<CpuUsage>,
    pub local_metrics: Option<BTreeMap<String, u64>>,
    pub remote_metrics: Option<BTreeMap<String, u64>>,
    pub local_metrics_cutoff: Option<BTreeMap<String, u64>>,
    pub remote_metrics_cutoff: Option<BTreeMap<String, u64>>,
    pub local_settings: BTreeMap<String, String>,
    pub remote_settings: BTreeMap<String, String>,
    /// Periodic TCP socket samples of each test stream; see [`TcpSample`].
    pub local_tcp_samples: Option<Vec<TcpSample>>,
    pub remote_tcp_samples: Option<Vec<TcpSample>>,
    /// Periodic queue depth samples from each end; see [`PipelineSample`].
    pub local_pipeline_samples: Option<Vec<PipelineSample>>,
    pub remote_pipeline_samples: Option<Vec<PipelineSample>>,
    /// Why the test didn't finish cleanly, if it didn't. The report then has only what arrived.
    pub error: Option<String>,
}

/// Totals for one side of one direction.
#[derive(Default, Clone, Copy)]
struct Sum {
    bytes: u64,
    packets: u64,
    errors: u64,
    seconds: f64,
    late_packets: u64,
}

impl Sum {
    fn of(stats: &[StreamStats]) -> Self {
        stats.iter().fold(Self::default(), |acc, s| Self {
            bytes: acc.bytes + s.bytes,
            packets: acc.packets + s.packets,
            errors: acc.errors + s.errors,
            seconds: acc.seconds.max(s.seconds),
            late_packets: acc.late_packets + s.late_packets,
        })
    }

    fn bits_per_second(&self) -> f64 {
        if self.seconds > 0.0 {
            self.bytes as f64 * 8.0 / self.seconds
        } else {
            0.0
        }
    }
}

/// One direction of a test: what was sent and what arrived. Either side is `None` if it came from
/// the server and the server's results never arrived.
struct Direction<'a> {
    label: &'static str,
    sent: Option<&'a [StreamStats]>,
    received: Option<&'a [StreamStats]>,
}

impl Direction<'_> {
    /// Packets sent but not received in time, including late packets, if both sides are known.
    fn lost(&self) -> Option<(u64, f64)> {
        let (sent, recv) = (Sum::of(self.sent?).packets, Sum::of(self.received?).packets);
        let lost = sent.saturating_sub(recv);
        let pct = if sent > 0 {
            lost as f64 * 100.0 / sent as f64
        } else {
            0.0
        };
        Some((lost, pct))
    }
}

impl Report {
    fn datagram(&self) -> bool {
        self.params.mode.is_datagram()
    }

    /// The primary direction (forward unless `-R`), then the reverse direction of a bidir test.
    fn directions(&self) -> (Direction<'_>, Option<Direction<'_>>) {
        let fwd = Direction {
            label: "client -> server",
            sent: Some(&self.fwd_sent),
            received: self.fwd_received.as_deref(),
        };
        let rev = Direction {
            label: "server -> client",
            sent: self.rev_sent.as_deref(),
            received: Some(&self.rev_received),
        };

        match (self.params.forward, self.params.reverse) {
            (true, true) => (fwd, Some(rev)),
            (false, true) => (rev, None),
            _ => (fwd, None),
        }
    }

    /// The totals for one side of `d`, or `None` if that side is unknown.
    fn sum_json(&self, d: &Direction, sender: bool) -> Option<Value> {
        let s = Sum::of(if sender { d.sent } else { d.received }?);
        let mut v = json!({
            "start": 0,
            "end": s.seconds,
            "seconds": s.seconds,
            "bytes": s.bytes,
            "bits_per_second": s.bits_per_second(),
            "sender": sender,
        });
        if self.datagram() {
            v["packets"] = s.packets.into();
            if sender {
                v["errors"] = s.errors.into();
            } else {
                if let Some((lost, pct)) = d.lost() {
                    v["lost_packets"] = lost.into();
                    v["lost_percent"] = pct.into();
                }
                v["late_packets"] = s.late_packets.into();
            }
        }
        Some(v)
    }

    fn streams_json(&self, d: &Direction, reverse: bool) -> Vec<Value> {
        let one = |s: &StreamStats| {
            let mut v = json!({
                "id": s.id,
                "bytes": s.bytes,
                "seconds": s.seconds,
                "bits_per_second": Sum::of(std::slice::from_ref(s)).bits_per_second(),
            });
            if self.datagram() {
                v["packets"] = s.packets.into();
                v["late_packets"] = s.late_packets.into();
            }
            v
        };

        // Streams are listed by the sender's ids, or the receiver's if the sender's are unknown.
        fn find(side: Option<&[StreamStats]>, id: u32) -> Option<&StreamStats> {
            side?.iter().find(|s| s.id == id)
        }
        let ids = d.sent.or(d.received).unwrap_or_default();
        ids.iter()
            .map(|s| {
                json!({
                    "id": s.id,
                    "reverse": reverse,
                    "sender": find(d.sent, s.id).map(one),
                    "receiver": find(d.received, s.id).map(one),
                })
            })
            .collect()
    }

    pub fn to_json(&self) -> Value {
        let p = &self.params;
        let (primary, bidir_rev) = self.directions();

        // Sides that are unknown (the server's results never arrived) are left out.
        let mut end = json!({});
        let mut set = |key: &str, v: Option<Value>| {
            if let Some(v) = v {
                end[key] = v;
            }
        };
        set("sum_sent", self.sum_json(&primary, true));
        set("sum_received", self.sum_json(&primary, false));
        let mut streams = self.streams_json(&primary, !p.forward);
        if let Some(rev) = &bidir_rev {
            set("sum_sent_bidir_reverse", self.sum_json(rev, true));
            set("sum_received_bidir_reverse", self.sum_json(rev, false));
            streams.extend(self.streams_json(rev, true));
        }
        if self.datagram() {
            // iperf3 reports UDP totals (with loss) under `sum`.
            set("sum", self.sum_json(&primary, false));
        }
        end["streams"] = streams.into();

        let mut cpu = serde_json::Map::new();
        for (prefix, usage) in [("host", self.local_cpu), ("remote", self.remote_cpu)] {
            if let Some(u) = usage {
                let (total, user, system) = u.percent();
                cpu.insert(format!("{prefix}_total"), total.into());
                cpu.insert(format!("{prefix}_user"), user.into());
                cpu.insert(format!("{prefix}_system"), system.into());
                cpu.insert(format!("{prefix}_cores"), u.cores().into());
            }
        }
        end["cpu_utilization_percent"] = cpu.into();

        let mut out = json!({
            "start": {
                "timestamp": { "timesecs": self.start_unix as u64, "timesecs_f": self.start_unix },
                "connecting_to": { "host": self.server.ip().to_string(), "port": self.server.port() },
                "test_start": {
                    "protocol": p.mode.protocol_name(),
                    "num_streams": p.streams,
                    "blksize": p.len,
                    "duration": p.duration_secs,
                    "bidir": u8::from(p.forward && p.reverse),
                    "reverse": u8::from(!p.forward),
                    "target_bitrate": p.rate_bps,
                },
                "tsperf": {
                    "kernel": self.kernel,
                    "mode": p.mode,
                    "batch": p.batch,
                    "max_inflight": p.max_inflight,
                    "direct_path_checked": self.direct,
                    "settings": { "local": self.local_settings, "remote": self.remote_settings },
                },
            },
            "end": end,
            "metrics": {
                "local": self.local_metrics,
                "remote": self.remote_metrics,
            },
            // The same deltas, but only up to the deadline plus the drain time, so anything
            // still queued when the test ends shows up as a gap between stages.
            "metrics_cutoff": {
                "local": self.local_metrics_cutoff,
                "remote": self.remote_metrics_cutoff,
            },
            // About once a second, each end's view of each TCP test stream's socket.
            "tcp_samples": {
                "local": self.local_tcp_samples,
                "remote": self.remote_tcp_samples,
            },
            // About once a second, each end's queue depth gauges: the depth then, and the peak
            // since the previous sample.
            "pipeline_samples": {
                "local": self.local_pipeline_samples,
                "remote": self.remote_pipeline_samples,
            },
        });
        // iperf3 reports failures in a top-level `error` field.
        if let Some(e) = &self.error {
            out["error"] = e.as_str().into();
        }
        out
    }

    pub fn print_text(&self) {
        let p = &self.params;
        println!(
            "tsperf {} to {}{}: {} stream(s), {:.1} s, {} B{}",
            p.mode.protocol_name(),
            self.server,
            if self.kernel { " (kernel)" } else { "" },
            p.streams,
            p.duration_secs,
            p.len,
            match p.rate_bps {
                0 => String::new(),
                r => format!(", target {}", gbps(r as f64)),
            },
        );

        let (primary, bidir_rev) = self.directions();
        for d in std::iter::once(&primary).chain(bidir_rev.as_ref()) {
            let rate = |side: Option<&[StreamStats]>| {
                side.map_or("unknown".into(), |x| gbps(Sum::of(x).bits_per_second()))
            };
            print!(
                "  {}: sent {} received {}",
                d.label,
                rate(d.sent),
                rate(d.received)
            );
            if self.datagram() {
                let (s, r) = (
                    Sum::of(d.sent.unwrap_or_default()),
                    Sum::of(d.received.unwrap_or_default()),
                );
                match d.lost() {
                    Some((lost, pct)) => print!(
                        " | {} pkts sent, {} received, {lost} lost ({pct:.2}%)",
                        s.packets, r.packets
                    ),
                    None => print!(" | loss unknown"),
                }
                if r.late_packets > 0 {
                    print!(", {} of them late", r.late_packets);
                }
                if s.errors > 0 {
                    print!(", {} send errors", s.errors);
                }
            }
            println!();
        }

        for (label, cpu) in [("local", self.local_cpu), ("remote", self.remote_cpu)] {
            if let Some(c) = cpu {
                println!(
                    "  cpu {label}: {:.2} cores (user {:.2}s, system {:.2}s over {:.1}s)",
                    c.cores(),
                    c.user_secs,
                    c.system_secs,
                    c.wall_secs
                );
            }
        }

        if let Some(e) = &self.error {
            println!("  ERROR: {e}; results are partial");
        }

        if let Some(m) = &self.local_metrics {
            let derp = crate::client::derp_tx(m);
            if derp > 0 {
                println!("  WARNING: {derp} packets went over DERP during the test");
            }
        }
    }
}

fn gbps(bits_per_second: f64) -> String {
    format!("{:.3} Gbit/s", bits_per_second / 1e9)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::Mode;

    fn stats(id: u32, packets: u64) -> StreamStats {
        StreamStats {
            id,
            bytes: packets * 1000,
            packets,
            seconds: 1.0,
            ..Default::default()
        }
    }

    /// A bidir UDP test whose server results never arrived.
    fn partial_report() -> Report {
        Report {
            server: "127.0.0.1:5201".parse().unwrap(),
            params: Params {
                cookie: 1,
                mode: Mode::Udp,
                streams: 1,
                duration_secs: 1.0,
                len: 1000,
                rate_bps: 0,
                forward: true,
                reverse: true,
                batch: 1,
                max_inflight: 0,
                client_udp_ports: vec![],
                client_raw_addr: None,
            },
            kernel: true,
            start_unix: 0.0,
            direct: None,
            fwd_sent: vec![stats(0, 10)],
            fwd_received: None,
            rev_sent: None,
            rev_received: vec![stats(0, 8)],
            local_cpu: None,
            remote_cpu: None,
            local_metrics: None,
            remote_metrics: None,
            local_metrics_cutoff: None,
            remote_metrics_cutoff: None,
            local_settings: Default::default(),
            remote_settings: Default::default(),
            local_tcp_samples: None,
            remote_tcp_samples: None,
            local_pipeline_samples: None,
            remote_pipeline_samples: None,
            error: Some("no results from the server: timed out".into()),
        }
    }

    #[test]
    fn partial_results_leave_out_the_servers_side() {
        let j = partial_report().to_json();
        let end = &j["end"];

        assert_eq!(j["error"], "no results from the server: timed out");
        // What the server received and sent is unknown, so it isn't reported as zero.
        assert!(end.get("sum_received").is_none());
        assert!(end.get("sum").is_none());
        assert!(end.get("sum_sent_bidir_reverse").is_none());
        assert_eq!(end["sum_sent"]["packets"], 10);
        // Loss needs both sides.
        let rev = &end["sum_received_bidir_reverse"];
        assert_eq!(rev["packets"], 8);
        assert!(rev.get("lost_percent").is_none());

        let streams = end["streams"].as_array().unwrap();
        assert_eq!(streams.len(), 2);
        assert!(streams[0]["receiver"].is_null());
        assert_eq!(streams[1]["receiver"]["packets"], 8);
        assert!(streams[1]["sender"].is_null());
    }

    #[test]
    fn complete_results_have_no_error() {
        let mut r = partial_report();
        r.fwd_received = Some(vec![stats(0, 9)]);
        r.rev_sent = Some(vec![stats(0, 8)]);
        r.error = None;
        let j = r.to_json();

        assert!(j.get("error").is_none());
        assert_eq!(j["end"]["sum_received"]["lost_packets"], 1);
        assert_eq!(j["end"]["sum"]["lost_packets"], 1);
        assert_eq!(j["end"]["sum_received_bidir_reverse"]["lost_percent"], 0.0);
    }
}
