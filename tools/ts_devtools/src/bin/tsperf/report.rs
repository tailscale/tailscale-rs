//! Test results, as iperf3-style JSON or a text summary.

use std::{collections::BTreeMap, net::SocketAddr};

use serde_json::{Value, json};

use crate::{
    cpu::CpuUsage,
    proto::{Params, StreamStats},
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
    pub fwd_received: Vec<StreamStats>,
    pub rev_sent: Vec<StreamStats>,
    pub rev_received: Vec<StreamStats>,
    pub local_cpu: Option<CpuUsage>,
    pub remote_cpu: Option<CpuUsage>,
    pub local_metrics: Option<BTreeMap<String, u64>>,
    pub remote_metrics: Option<BTreeMap<String, u64>>,
    pub local_metrics_cutoff: Option<BTreeMap<String, u64>>,
    pub remote_metrics_cutoff: Option<BTreeMap<String, u64>>,
    pub local_settings: BTreeMap<String, String>,
    pub remote_settings: BTreeMap<String, String>,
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

/// One direction of a test: what was sent and what arrived.
struct Direction<'a> {
    label: &'static str,
    sent: &'a [StreamStats],
    received: &'a [StreamStats],
}

impl Direction<'_> {
    /// Packets sent but not received in time. This includes late packets.
    fn lost(&self) -> (u64, f64) {
        let (sent, recv) = (Sum::of(self.sent).packets, Sum::of(self.received).packets);
        let lost = sent.saturating_sub(recv);
        let pct = if sent > 0 {
            lost as f64 * 100.0 / sent as f64
        } else {
            0.0
        };
        (lost, pct)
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
            sent: &self.fwd_sent,
            received: &self.fwd_received,
        };
        let rev = Direction {
            label: "server -> client",
            sent: &self.rev_sent,
            received: &self.rev_received,
        };

        match (self.params.forward, self.params.reverse) {
            (true, true) => (fwd, Some(rev)),
            (false, true) => (rev, None),
            _ => (fwd, None),
        }
    }

    fn sum_json(&self, d: &Direction, sender: bool) -> Value {
        let s = Sum::of(if sender { d.sent } else { d.received });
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
                let (lost, pct) = d.lost();
                v["lost_packets"] = lost.into();
                v["lost_percent"] = pct.into();
                v["late_packets"] = s.late_packets.into();
            }
        }
        v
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

        d.sent
            .iter()
            .map(|s| {
                let received = d.received.iter().find(|r| r.id == s.id);
                json!({
                    "id": s.id,
                    "reverse": reverse,
                    "sender": one(s),
                    "receiver": received.map(one),
                })
            })
            .collect()
    }

    pub fn to_json(&self) -> Value {
        let p = &self.params;
        let (primary, bidir_rev) = self.directions();

        let mut end = json!({
            "sum_sent": self.sum_json(&primary, true),
            "sum_received": self.sum_json(&primary, false),
        });
        let mut streams = self.streams_json(&primary, !p.forward);
        if let Some(rev) = &bidir_rev {
            end["sum_sent_bidir_reverse"] = self.sum_json(rev, true);
            end["sum_received_bidir_reverse"] = self.sum_json(rev, false);
            streams.extend(self.streams_json(rev, true));
        }
        if self.datagram() {
            // iperf3 reports UDP totals (with loss) under `sum`.
            end["sum"] = end["sum_received"].clone();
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

        json!({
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
        })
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
            let (s, r) = (Sum::of(d.sent), Sum::of(d.received));
            print!(
                "  {}: sent {} received {}",
                d.label,
                gbps(s.bits_per_second()),
                gbps(r.bits_per_second()),
            );
            if self.datagram() {
                let (lost, pct) = d.lost();
                print!(
                    " | {} pkts sent, {} received, {lost} lost ({pct:.2}%)",
                    s.packets, r.packets
                );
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
