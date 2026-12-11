//! `tsperf`: an iperf3-style load generator that runs inside the tailscale-rs process.
//!
//! tailscale-rs has no TUN device, so iperf3 can't run over it. `tsperf` runs the traffic itself:
//!
//! - `--mode tcp`: TCP streams through the netstack.
//! - `--mode udp`: UDP datagrams through the netstack.
//! - `--mode raw`: IPv6/UDP packets injected straight into the dataplane, skipping the netstack.
//!   This measures the dataplane plus UDP I/O on their own.
//! - `--kernel`: the same tool over plain OS sockets (the bare network, or a kernel WireGuard
//!   interface), to compare against iperf3 and other tunnels.
//!
//! The client connects to the server's control port over the tailnet (IPv4), waits until the path
//! to the server is direct, runs the test and prints a summary, or iperf3-style JSON with `-J`
//! (`.end.sum_received`, `.end.sum_received_bidir_reverse`, ...) plus the runtime's metrics delta
//! on both ends.
//!
//! ```text
//! tsperf server -c server_keys.json
//! tsperf client -c client_keys.json SERVER_NAME -m raw -P 4 -t 30 --bidir -J
//! tsperf --kernel server
//! tsperf --kernel client 10.0.0.2 -P 32 --bidir
//! ```
//!
//! See `docs/benchmarks.md` for details.

use std::collections::BTreeMap;

use clap::Parser;

mod client;
mod cpu;
mod load;
mod net;
mod pipeline;
mod proto;
mod raw;
mod report;
mod server;
mod tcpinfo;

use net::Net;
use proto::Mode;

pub(crate) type Result<T> =
    core::result::Result<T, Box<dyn core::error::Error + Send + Sync + 'static>>;

/// Whether tokio's multi-threaded scheduler uses its LIFO slot: `1` (tokio's default) or `0`.
///
/// A task woken from a worker thread goes into that worker's LIFO slot, which other workers
/// can't steal from, so it waits for the waking task's poll to end. The dataplane task is woken
/// this way by the netstack's long polls. Disabling the slot needs a build with
/// `--cfg tokio_unstable`, which the repo's `.cargo/config.toml` sets.
const LIFO_SLOT: &str = "TS_RS_BENCH_TOKIO_LIFO_SLOT";

/// The [`LIFO_SLOT`] setting: whether to use the LIFO slot.
fn lifo_slot() -> Result<bool> {
    match std::env::var(LIFO_SLOT).as_deref() {
        Err(_) | Ok("1") => Ok(true),
        Ok("0") => Ok(false),
        Ok(v) => Err(format!("{LIFO_SLOT}={v:?}: expected 0 or 1").into()),
    }
}

#[cfg(tokio_unstable)]
fn disable_lifo_slot(rt: &mut tokio::runtime::Builder) -> Result<()> {
    rt.disable_lifo_slot();
    Ok(())
}

/// Without `tokio_unstable` tokio can't disable the slot, so fail rather than run a test that
/// isn't what was asked for.
#[cfg(not(tokio_unstable))]
fn disable_lifo_slot(_rt: &mut tokio::runtime::Builder) -> Result<()> {
    Err(format!("{LIFO_SLOT}=0 needs a build with --cfg tokio_unstable").into())
}

#[derive(Debug, Clone, clap::Parser)]
#[command(about = "In-process load generator for tailscale-rs")]
struct Args {
    /// Use plain OS sockets instead of tailscale-rs.
    #[arg(long, global = true)]
    kernel: bool,

    /// Control port. Datagram ports are chosen per test.
    #[arg(short = 'p', long, default_value_t = 5201, global = true)]
    port: u16,

    /// Tokio worker threads. Defaults to one per CPU.
    #[arg(long, global = true)]
    workers: Option<usize>,

    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Debug, Clone, clap::Subcommand)]
enum Cmd {
    /// Run a server that accepts tests, one at a time.
    Server(ServerArgs),
    /// Run one test against a server.
    Client(ClientArgs),
}

#[derive(Debug, Clone, clap::Args)]
struct ServerArgs {
    /// Exit after one test.
    #[arg(short = '1', long)]
    one_off: bool,

    #[clap(flatten)]
    common: ts_cli_util::CommonArgs,
}

#[derive(Debug, Clone, clap::Args)]
pub(crate) struct ClientArgs {
    /// The server: a peer name or tailnet IP, or with --kernel, a host name or IP.
    server: String,

    /// What to send.
    #[arg(short = 'm', long, value_enum, default_value_t = Mode::Tcp)]
    mode: Mode,

    /// Streams in each direction.
    #[arg(short = 'P', long, default_value_t = 1, value_parser = clap::value_parser!(u32).range(1..))]
    streams: u32,

    /// Test duration in seconds.
    #[arg(short = 't', long, default_value_t = 10.0)]
    time: f64,

    /// TCP write size, or UDP payload size [default: 131072 for TCP, 1200 otherwise].
    #[arg(short = 'l', long)]
    len: Option<usize>,

    /// Target payload rate per direction, in bits/s, with an optional K, M or G suffix. 0 is
    /// unlimited.
    #[arg(short = 'b', long, default_value = "0")]
    bitrate: Bitrate,

    /// Send in both directions at once.
    #[arg(long)]
    bidir: bool,

    /// Server sends, client receives.
    #[arg(short = 'R', long, conflicts_with = "bidir")]
    reverse: bool,

    /// Raw mode: packets per batch handed to the dataplane.
    #[arg(long, default_value_t = 64)]
    batch: usize,

    /// UDP and raw modes: packets queued inside tailscale-rs but not yet sent, before senders
    /// wait. The runtime's queues are unbounded, so this keeps unlimited-rate tests from growing
    /// memory without limit.
    #[arg(long, default_value_t = 8192)]
    max_inflight: u64,

    /// Run even if the path to the server isn't direct.
    #[arg(long)]
    allow_derp: bool,

    /// How long to wait for a direct path, in seconds.
    #[arg(long, default_value_t = 30.0)]
    direct_timeout: f64,

    /// Print iperf3-style JSON instead of a summary.
    #[arg(short = 'J', long)]
    json: bool,

    #[clap(skip)]
    port: u16,

    #[clap(flatten)]
    common: ts_cli_util::CommonArgs,
}

/// A rate in bits per second.
#[derive(Debug, Clone, Copy)]
pub struct Bitrate(pub u64);

impl core::str::FromStr for Bitrate {
    type Err = String;

    fn from_str(s: &str) -> core::result::Result<Self, String> {
        let (num, mult) = match s.char_indices().last() {
            Some((i, 'k' | 'K')) => (&s[..i], 1e3),
            Some((i, 'm' | 'M')) => (&s[..i], 1e6),
            Some((i, 'g' | 'G')) => (&s[..i], 1e9),
            _ => (s, 1.0),
        };
        let n: f64 = num.parse().map_err(|e| format!("bad rate {s:?}: {e}"))?;
        if !n.is_finite() || n < 0.0 {
            return Err(format!("bad rate {s:?}"));
        }
        Ok(Self((n * mult) as u64))
    }
}

/// Settings that change what's measured: the runtime's hidden `TS_RS_BENCH_*` variables, tokio's
/// worker count and LIFO slot, smoltcp's build-time TCP reassembly limit, and whether this is a tailscale-rs or
/// kernel run.
pub fn settings() -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = std::env::vars()
        .filter(|(k, _)| k.starts_with("TS_RS_BENCH_") || k == "TOKIO_WORKER_THREADS")
        .collect();
    out.insert(
        "tokio_workers".into(),
        tokio::runtime::Handle::current()
            .metrics()
            .num_workers()
            .to_string(),
    );
    // main() refuses to start with a bad or unsupported value, so this is what the runtime uses.
    out.insert(
        "tokio_lifo_slot".into(),
        u8::from(lifo_slot().unwrap_or(true)).to_string(),
    );
    out.insert(
        "tcp_reassembly_max_holes".into(),
        tailscale::bench::TCP_REASSEMBLY_MAX_HOLES.to_string(),
    );
    out
}

/// `after - before` for every metric that changed.
pub fn metrics_delta(
    before: &BTreeMap<String, u64>,
    after: &BTreeMap<String, u64>,
) -> BTreeMap<String, u64> {
    after
        .iter()
        .filter_map(|(k, &v)| {
            let d = v.saturating_sub(before.get(k).copied().unwrap_or(0));
            (d > 0).then(|| (k.clone(), d))
        })
        .collect()
}

/// How long any one step of setting up a test (connecting, exchanging parameters, opening a data
/// stream) may take before the test fails. Without it, a lost connection setup hangs both ends
/// forever, with no hint of where.
pub const SETUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Run one setup step, failing with an error that names `step` if it takes longer than `timeout`.
pub async fn setup_step<T, E>(
    step: impl core::fmt::Display,
    timeout: std::time::Duration,
    fut: impl Future<Output = core::result::Result<T, E>>,
) -> Result<T>
where
    E: Into<Box<dyn core::error::Error + Send + Sync + 'static>>,
{
    match tokio::time::timeout(timeout, fut).await {
        Ok(res) => res.map_err(|e| format!("{step}: {}", e.into()).into()),
        Err(_) => Err(format!("timed out after {timeout:?}: {step}").into()),
    }
}

/// [`metrics_delta`] from `before` to the snapshot `after` resolves to, if both exist.
pub async fn metrics_delta_at(
    before: &Option<BTreeMap<String, u64>>,
    after: tokio::task::JoinHandle<Option<BTreeMap<String, u64>>>,
) -> Option<BTreeMap<String, u64>> {
    let after = after.await.ok().flatten()?;
    Some(metrics_delta(before.as_ref()?, &after))
}

/// Start tailscale-rs, or not with `--kernel`.
async fn connect(kernel: bool, common: &ts_cli_util::CommonArgs) -> Result<Net> {
    if kernel {
        return Ok(Net::Kernel);
    }

    let config = common.config().await?;
    let dev = tailscale::Device::new(&config, common.auth_key.clone()).await?;
    if let tailscale::AuthState::NotAuthorized(url) = dev.is_authorized().await? {
        return Err(format!("not authorized: visit {url}, or pass an auth key with -k").into());
    }

    Ok(Net::Ts(std::sync::Arc::new(dev)))
}

async fn shutdown(net: Net) {
    if let Net::Ts(dev) = net
        && let Ok(dev) = std::sync::Arc::try_unwrap(dev)
    {
        dev.shutdown(Some(std::time::Duration::from_secs(30))).await;
    }
}

fn main() -> Result<()> {
    ts_cli_util::init_tracing();
    let args = Args::parse();

    let mut rt = tokio::runtime::Builder::new_multi_thread();
    rt.enable_all();
    if let Some(n) = args.workers {
        rt.worker_threads(n);
    }
    if !lifo_slot()? {
        disable_lifo_slot(&mut rt)?;
    }

    rt.build()?.block_on(async move {
        match args.cmd {
            Cmd::Server(s) => {
                let net = connect(args.kernel, &s.common).await?;
                server::run(net.clone(), args.port, s.one_off).await?;
                shutdown(net).await;
                Ok(())
            }
            Cmd::Client(mut c) => {
                c.port = args.port;
                let net = connect(args.kernel, &c.common).await?;
                let report = client::run(net.clone(), &c).await;
                shutdown(net).await;

                let report = match report {
                    Ok(r) => r,
                    // Like iperf3, report a test that never ran as JSON with just the error.
                    Err(e) if c.json => {
                        println!("{}", serde_json::json!({ "error": e.to_string() }));
                        return Err(e);
                    }
                    Err(e) => return Err(e),
                };
                if c.json {
                    println!("{}", serde_json::to_string_pretty(&report.to_json())?);
                } else {
                    report.print_text();
                }
                // Like iperf3, a failed test still prints what it has, then exits nonzero.
                match report.error {
                    Some(e) => Err(e.into()),
                    None => Ok(()),
                }
            }
        }
    })
}
