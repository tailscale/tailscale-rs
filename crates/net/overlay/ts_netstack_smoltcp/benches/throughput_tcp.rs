//! Throughput test over TCP between two network stacks connected by an in-memory pipe.
//!
//! Each connection has its own sender and receiver task; the reported throughput is total
//! payload received across all connections. CPU time covers the whole process (both
//! netstacks, all senders and receivers).
//!
//! Allocations (C6) are counted process-wide over the measured interval and divided by an
//! estimate of the data segments sent: received payload bytes / MSS, rounded up, with
//! MSS = MTU - 40 (IPv4 and TCP headers without options; smoltcp sends no TCP timestamps by
//! default). Pure ACKs and segments smaller than the MSS aren't counted separately, so this is
//! a lower bound on packets and an upper bound on allocations per packet. See
//! `benches/support/alloc.rs` for how allocations are counted; `TS_BENCH_COUNT_ALLOCS=0` turns
//! counting off.
//!
//! ```sh
//! cargo bench -p ts_netstack_smoltcp --features tokio --bench throughput_tcp -- --help
//! cargo bench -p ts_netstack_smoltcp --features tokio --bench throughput_tcp -- --mtu 8900 -c 8
//!
//! # MTU 1280 / 8900 with 1 and 8 connections:
//! for mtu in 1280 8900; do for c in 1 8; do
//!   cargo bench -p ts_netstack_smoltcp --features tokio --bench throughput_tcp -- --mtu $mtu -c $c
//! done; done
//! ```

use std::net::SocketAddr;

use clap::Parser;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use ts_netstack_smoltcp::{netcore, netsock::CreateSocket};

#[path = "../examples/common/mod.rs"]
mod common;
mod support;

use support::{CommonArgs, KIB, Measurement, Report, alloc::CountingAlloc, pipe_bound};

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

/// Bytes of IPv4 + TCP header without options, subtracted from the MTU to get the MSS.
const IPV4_TCP_HEADER_LEN: u64 = 20 + 20;

/// TCP throughput between two netstacks over an in-memory pipe.
#[derive(clap::Parser, Debug)]
#[command(name = "throughput_tcp")]
struct Args {
    #[command(flatten)]
    common: CommonArgs,

    /// Capacity of each direction of the in-memory pipe between the netstacks, in packets; 0
    /// means unbounded.
    ///
    /// Unbounded by default: the pipe's transmit side blocks the netstack task when full, and
    /// with ACKs flowing back the two netstacks can each block sending to the other and
    /// deadlock (reliably with `--workers 1`, intermittently with several connections). The
    /// TCP windows bound how much data is in flight anyway.
    #[arg(long, default_value_t = 0)]
    pipe_capacity: usize,

    /// Size of each application write, in bytes.
    #[arg(long, default_value_t = 32 * KIB)]
    write_size: usize,

    /// Size of each application read buffer, in bytes.
    #[arg(long, default_value_t = 32 * KIB)]
    read_size: usize,

    /// Size of each TCP socket's send and receive buffers, in bytes.
    #[arg(long, default_value_t = 256 * KIB)]
    tcp_buffer_size: usize,
}

fn main() -> common::Result<()> {
    support::alloc::init();
    common::init();
    let args = Args::parse();
    args.common.validate()?;
    if args.write_size == 0 || args.read_size == 0 || args.tcp_buffer_size == 0 {
        return Err("--write-size, --read-size and --tcp-buffer-size must be > 0".into());
    }

    args.common.runtime()?.block_on(run(args))
}

async fn run(args: Args) -> common::Result<()> {
    let (ch1, ch2) = common::spawn_piped_netstacks(
        netcore::Config {
            tcp_buffer_size: args.tcp_buffer_size,
            ..args.common.netstack_config()
        },
        pipe_bound(args.pipe_capacity),
    )
    .await?;

    let n_conns = args.common.connections;

    let listener = ch1.tcp_listen(common::netstack_endpoint()).await?;
    let accept_task = tokio::spawn(async move {
        let mut socks = Vec::with_capacity(n_conns);
        for _ in 0..n_conns {
            socks.push(listener.accept().await?);
        }
        common::Result::Ok(socks)
    });

    let mut send_socks = Vec::with_capacity(n_conns);
    for i in 0..n_conns {
        let local = SocketAddr::from((common::NETSTACK_IP2, common::PORT + 1 + i as u16));
        send_socks.push(
            ch2.tcp_connect(local.ip(), Some(local.port()), common::netstack_endpoint())
                .await?,
        );
    }
    let recv_socks = accept_task.await??;
    tracing::trace!("ready");

    let mut payload = vec![0u8; args.write_size];
    rand::fill(payload.as_mut_slice());

    let measurement = Measurement::start();
    let deadline = args.common.deadline();

    let receivers = recv_socks
        .into_iter()
        .map(|mut sock| {
            let read_size = args.read_size;
            tokio::spawn(async move {
                let mut buf = vec![0u8; read_size];
                let mut n = 0u64;
                while let Ok(bytes_read) = sock.read(&mut buf).await
                    && bytes_read != 0
                {
                    n += bytes_read as u64;
                }
                n
            })
        })
        .collect::<Vec<_>>();

    let senders = send_socks
        .into_iter()
        .map(|mut sock| {
            let payload = payload.clone();
            tokio::spawn(async move {
                let mut n = 0u64;
                while std::time::Instant::now() < deadline {
                    sock.write_all(&payload).await?;
                    n += payload.len() as u64;
                }
                // Dropping the socket closes it, so the receiver sees EOF.
                common::Result::Ok(n)
            })
        })
        .collect::<Vec<_>>();

    let (sent_bytes, recv_bytes) = args
        .common
        .stall_guard("TCP senders and receivers", async {
            let mut sent_bytes = 0;
            for sender in senders {
                sent_bytes += sender.await??;
            }
            let mut recv_bytes = 0;
            for receiver in receivers {
                recv_bytes += receiver.await?;
            }
            common::Result::Ok((sent_bytes, recv_bytes))
        })
        .await??;

    let interval = measurement.finish(None);

    if sent_bytes != recv_bytes {
        eprintln!("warning: sent {sent_bytes} bytes but received {recv_bytes}");
    }

    let mss = args.common.mtu as u64 - IPV4_TCP_HEADER_LEN;
    let est_segments = recv_bytes.div_ceil(mss);

    Report::new("throughput_tcp", &args.common, interval, recv_bytes)
        .packets(est_segments)
        .param("pipe_capacity", args.pipe_capacity)
        .param("write_size", args.write_size)
        .param("read_size", args.read_size)
        .param("tcp_buffer_size", args.tcp_buffer_size)
        .result("sent_bytes", sent_bytes)
        .print();

    Ok(())
}
