//! Shared flags, CPU and allocation accounting, and result reporting for the netstack
//! throughput benches.

use std::time::{Duration, Instant};

use ts_netstack_smoltcp::netcore;

pub mod alloc;

use alloc::AllocCounts;

/// One kibibyte.
pub const KIB: usize = 1024;

/// Upper bound on `--connections`: each connection uses its own port above
/// `common::PORT`.
const MAX_CONNECTIONS: usize = 1024;

/// How long past `--run-seconds` the bench waits for senders and receivers before giving up.
const STALL_GRACE: Duration = Duration::from_secs(10);

/// Pipe bound for [`crate::common::spawn_piped_netstacks`] from a `--pipe-capacity` flag,
/// where 0 means unbounded.
pub fn pipe_bound(capacity: usize) -> Option<usize> {
    (capacity != 0).then_some(capacity)
}

/// Flags shared by the throughput benches.
#[derive(clap::Args, Debug, Clone)]
pub struct CommonArgs {
    /// Seconds to send for.
    #[arg(short, long, default_value_t = 5.0)]
    pub run_seconds: f64,

    /// IP MTU of both netstacks, in bytes.
    #[arg(long, default_value_t = 1280)]
    pub mtu: usize,

    /// Number of concurrent TCP connections or UDP socket pairs.
    #[arg(short, long, default_value_t = 1)]
    pub connections: usize,

    /// Number of tokio worker threads.
    #[arg(short, long, default_value_t = 4)]
    pub workers: usize,

    /// Capacity of each netstack's command channel.
    #[arg(long, default_value_t = 128)]
    pub command_channel_capacity: usize,

    /// Passed by `cargo bench` to `harness = false` benches; ignored.
    #[arg(long, hide = true)]
    pub bench: bool,

    /// Bench name filters passed through by `cargo bench`; ignored.
    #[arg(hide = true)]
    pub filters: Vec<String>,
}

impl CommonArgs {
    /// Check the flags for values the bench can't run with.
    pub fn validate(&self) -> Result<(), String> {
        if !self.run_seconds.is_finite() || self.run_seconds <= 0.0 {
            return Err(format!(
                "--run-seconds must be > 0, got {}",
                self.run_seconds
            ));
        }
        if !(1..=MAX_CONNECTIONS).contains(&self.connections) {
            return Err(format!(
                "--connections must be in 1..={MAX_CONNECTIONS}, got {}",
                self.connections
            ));
        }
        if self.workers == 0 {
            return Err("--workers must be > 0".into());
        }
        if self.mtu < 576 {
            return Err(format!("--mtu must be >= 576, got {}", self.mtu));
        }
        if self.command_channel_capacity == 0 {
            return Err("--command-channel-capacity must be > 0".into());
        }
        Ok(())
    }

    /// Build the tokio runtime the bench runs on.
    pub fn runtime(&self) -> std::io::Result<tokio::runtime::Runtime> {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(self.workers)
            .enable_all()
            .build()
    }

    /// Netstack config with the shared flags applied.
    pub fn netstack_config(&self) -> netcore::Config {
        netcore::Config {
            command_channel_capacity: Some(self.command_channel_capacity),
            mtu: self.mtu,
            ..Default::default()
        }
    }

    /// Instant at which senders should stop, counting from now.
    pub fn deadline(&self) -> Instant {
        Instant::now() + Duration::from_secs_f64(self.run_seconds)
    }

    /// Await `fut`, failing if it hasn't finished well after the send deadline. Guards against
    /// the bench hanging forever if the netstacks stall.
    pub async fn stall_guard<T>(
        &self,
        what: &str,
        fut: impl Future<Output = T>,
    ) -> Result<T, String> {
        let limit = Duration::from_secs_f64(self.run_seconds) + STALL_GRACE;
        tokio::time::timeout(limit, fut)
            .await
            .map_err(|_| format!("{what} did not finish within {limit:?}; netstacks stalled?"))
    }

    /// Add the shared flags to a report's parameters.
    fn add_params(&self, report: &mut Report) {
        report
            .param("mtu", self.mtu)
            .param("connections", self.connections)
            .param("workers", self.workers)
            .param("run_seconds", self.run_seconds)
            .param("command_channel_capacity", self.command_channel_capacity);
    }
}

/// Process CPU time (all threads), split into user and system time.
#[derive(Debug, Clone, Copy, Default)]
pub struct CpuTime {
    /// Time spent in user mode.
    pub user: Duration,
    /// Time spent in the kernel on behalf of the process.
    pub sys: Duration,
}

impl CpuTime {
    /// CPU time used by this process so far, or `None` if it isn't available on this platform.
    #[cfg(unix)]
    pub fn now() -> Option<Self> {
        let mut usage = core::mem::MaybeUninit::<libc::rusage>::zeroed();

        // SAFETY: `usage` points to writable memory sized for a `rusage`.
        if unsafe { libc::getrusage(libc::RUSAGE_SELF, usage.as_mut_ptr()) } != 0 {
            return None;
        }

        // SAFETY: getrusage succeeded, so it filled in `usage` (which was zeroed anyway).
        let usage = unsafe { usage.assume_init() };
        let to_duration =
            |tv: libc::timeval| Duration::new(tv.tv_sec as u64, tv.tv_usec as u32 * 1000);

        Some(Self {
            user: to_duration(usage.ru_utime),
            sys: to_duration(usage.ru_stime),
        })
    }

    /// CPU time used by this process so far, or `None` if it isn't available on this platform.
    #[cfg(not(unix))]
    pub fn now() -> Option<Self> {
        None
    }

    /// User plus system time.
    pub fn total(&self) -> Duration {
        self.user + self.sys
    }

    fn since(&self, earlier: &Self) -> Self {
        Self {
            user: self.user.saturating_sub(earlier.user),
            sys: self.sys.saturating_sub(earlier.sys),
        }
    }
}

/// Start of a measured interval: wall-clock time, process CPU time and allocation counts.
pub struct Measurement {
    start: Instant,
    cpu: Option<CpuTime>,
    allocs: Option<AllocCounts>,
}

impl Measurement {
    /// Start measuring now.
    pub fn start() -> Self {
        Self {
            cpu: CpuTime::now(),
            start: Instant::now(),
            allocs: AllocCounts::now(),
        }
    }

    /// Stop measuring now. Wall time ends at `wall_end` if given (e.g. the last packet
    /// received), otherwise now.
    ///
    /// Allocations are counted up to now regardless of `wall_end`.
    pub fn finish(self, wall_end: Option<Instant>) -> Interval {
        let allocs_end = AllocCounts::now();
        let cpu_end = CpuTime::now();
        let now = Instant::now();

        Interval {
            wall: wall_end
                .unwrap_or(now)
                .saturating_duration_since(self.start),
            cpu: self.cpu.zip(cpu_end).map(|(start, end)| end.since(&start)),
            allocs: self
                .allocs
                .zip(allocs_end)
                .map(|(start, end)| end.since(&start)),
        }
    }
}

/// A measured interval.
pub struct Interval {
    /// Wall-clock time.
    pub wall: Duration,
    /// Process CPU time used, if available.
    pub cpu: Option<CpuTime>,
    /// Allocations made by the whole process, if counting is on.
    pub allocs: Option<AllocCounts>,
}

/// Results of one bench run, printed by [`Report::print`].
///
/// The headline numbers (Gbit/s, cores, Gbit/s per core) come from the payload bytes and the
/// interval; benches add their own parameters and extra results, and set the packet count
/// that allocations are divided by with [`Report::packets`].
pub struct Report {
    bench: &'static str,
    interval: Interval,
    payload_bytes: u64,
    packets: u64,
    params: Vec<(&'static str, String)>,
    results: Vec<(&'static str, String)>,
}

impl Report {
    /// Start a report for `payload_bytes` of application payload delivered over `interval`.
    pub fn new(
        bench: &'static str,
        args: &CommonArgs,
        interval: Interval,
        payload_bytes: u64,
    ) -> Self {
        let mut report = Self {
            bench,
            interval,
            payload_bytes,
            packets: 0,
            params: vec![],
            results: vec![],
        };
        args.add_params(&mut report);
        report
    }

    /// Record a bench parameter.
    pub fn param(&mut self, key: &'static str, value: impl ToString) -> &mut Self {
        self.params.push((key, value.to_string()));
        self
    }

    /// Set the number of packets the per-packet allocation counts are divided by.
    pub fn packets(&mut self, packets: u64) -> &mut Self {
        self.packets = packets;
        self
    }

    /// Record an extra result.
    pub fn result(&mut self, key: &'static str, value: impl ToString) -> &mut Self {
        self.results.push((key, value.to_string()));
        self
    }

    /// Wall-clock seconds of the measured interval.
    pub fn wall_secs(&self) -> f64 {
        self.interval.wall.as_secs_f64()
    }

    /// Process CPU seconds used during the measured interval, if available.
    pub fn cpu_secs(&self) -> Option<f64> {
        self.interval.cpu.map(|cpu| cpu.total().as_secs_f64())
    }

    /// Payload throughput in Gbit/s (10^9 bits per second).
    pub fn gbit_per_sec(&self) -> f64 {
        self.payload_bytes as f64 * 8.0 / self.wall_secs() / 1e9
    }

    /// Average number of cores busy during the interval (CPU seconds / wall seconds).
    pub fn cores(&self) -> Option<f64> {
        self.cpu_secs().map(|cpu| cpu / self.wall_secs())
    }

    /// Payload Gbit/s per busy core.
    pub fn gbit_per_sec_per_core(&self) -> Option<f64> {
        self.cores().map(|cores| self.gbit_per_sec() / cores)
    }

    /// Allocations (including reallocations) per packet, if counted.
    pub fn allocs_per_pkt(&self) -> Option<f64> {
        self.per_packet(|a| a.allocs + a.reallocs)
    }

    /// Bytes allocated per packet, if counted.
    pub fn alloc_bytes_per_pkt(&self) -> Option<f64> {
        self.per_packet(|a| a.bytes)
    }

    fn per_packet(&self, f: impl Fn(&AllocCounts) -> u64) -> Option<f64> {
        let allocs = self.interval.allocs.as_ref()?;
        (self.packets > 0).then(|| f(allocs) as f64 / self.packets as f64)
    }

    /// Print the report to stdout: a human-readable headline, then all parameters and results
    /// as `key=value` pairs on one line for scripts.
    pub fn print(&self) {
        let opt = |v: Option<f64>, prec: usize| match v {
            Some(v) => format!("{v:.prec$}"),
            None => "n/a".to_owned(),
        };

        println!(
            "{}: {:.3} Gbit/s payload, {} cores busy, {} Gbit/s per core, {} allocs and {} bytes \
             allocated per packet",
            self.bench,
            self.gbit_per_sec(),
            opt(self.cores(), 2),
            opt(self.gbit_per_sec_per_core(), 3),
            opt(self.allocs_per_pkt(), 2),
            opt(self.alloc_bytes_per_pkt(), 0),
        );

        let cpu = self.interval.cpu;
        let allocs = self.interval.allocs;
        let count =
            |f: fn(&AllocCounts) -> u64| allocs.map_or("n/a".to_owned(), |a| f(&a).to_string());
        let fields = self.params.iter().cloned().chain([
            ("wall_s", format!("{:.6}", self.wall_secs())),
            ("payload_bytes", self.payload_bytes.to_string()),
            ("gbit_per_s", format!("{:.4}", self.gbit_per_sec())),
            (
                "mbyte_per_s",
                format!("{:.2}", self.payload_bytes as f64 / self.wall_secs() / 1e6),
            ),
            ("cpu_user_s", opt(cpu.map(|c| c.user.as_secs_f64()), 6)),
            ("cpu_sys_s", opt(cpu.map(|c| c.sys.as_secs_f64()), 6)),
            ("cores", opt(self.cores(), 3)),
            ("gbit_per_s_per_core", opt(self.gbit_per_sec_per_core(), 4)),
            ("alloc_packets", self.packets.to_string()),
            ("allocs", count(|a| a.allocs + a.reallocs)),
            ("reallocs", count(|a| a.reallocs)),
            ("alloc_bytes", count(|a| a.bytes)),
            ("allocs_per_pkt", opt(self.allocs_per_pkt(), 3)),
            ("alloc_bytes_per_pkt", opt(self.alloc_bytes_per_pkt(), 1)),
        ]);
        let fields = fields
            .chain(self.results.iter().cloned())
            .map(|(key, value)| format!("{key}={value}"));
        let line = [format!("bench={}", self.bench)]
            .into_iter()
            .chain(fields)
            .collect::<Vec<_>>()
            .join(" ");
        println!("{line}");
    }
}
