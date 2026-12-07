//! Throughput test over UDP between two network stacks connected by an in-memory pipe.
//!
//! Each connection is a pair of UDP sockets with its own sender and receiver task. The
//! reported throughput is payload received across all pairs (UDP may drop packets when a
//! receive buffer is full; the loss is reported too). CPU time covers the whole process.
//!
//! Allocations (C6) are counted process-wide over the measured interval and divided by the
//! data packets sent, since dropped packets cost allocations too. See
//! `benches/support/alloc.rs` for how allocations are counted; `TS_BENCH_COUNT_ALLOCS=0` turns
//! counting off.
//!
//! ```sh
//! cargo bench -p ts_netstack_smoltcp --features tokio --bench throughput_udp -- --help
//! cargo bench -p ts_netstack_smoltcp --features tokio --bench throughput_udp -- --mtu 8900 -c 8
//!
//! # MTU 1280 / 8900 with 1 and 8 connections:
//! for mtu in 1280 8900; do for c in 1 8; do
//!   cargo bench -p ts_netstack_smoltcp --features tokio --bench throughput_udp -- --mtu $mtu -c $c
//! done; done
//! ```

use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use clap::Parser;
use ts_netstack_smoltcp::{CreateSocket, netcore};

#[path = "../examples/common/mod.rs"]
mod common;
mod support;

use support::{CommonArgs, KIB, Measurement, Report, alloc::CountingAlloc, pipe_bound};

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

/// Bytes of IPv4 + UDP header, used to size the default payload to fit the MTU.
const IPV4_UDP_HEADER_LEN: usize = 20 + 8;

/// Once sending is done, a receiver that hears nothing for this long assumes its end-of-test
/// marker was dropped and stops.
const RECV_IDLE_TIMEOUT: Duration = Duration::from_millis(500);

/// UDP throughput between two netstacks over an in-memory pipe.
#[derive(clap::Parser, Debug)]
#[command(name = "throughput_udp")]
struct Args {
    #[command(flatten)]
    common: CommonArgs,

    /// Capacity of each direction of the in-memory pipe between the netstacks, in packets; 0
    /// means unbounded.
    ///
    /// The pipe's transmit side blocks the netstack task when full; at 32 packets several socket
    /// pairs intermittently stall. 1024 avoids that while keeping the queue (and memory) bounded
    /// if the sending netstack outruns the receiving one.
    #[arg(long, default_value_t = 1024)]
    pipe_capacity: usize,

    /// UDP payload size, in bytes. Defaults to the largest payload that fits in one IPv4
    /// packet at `--mtu`; larger values are rejected since they'd need IP fragmentation.
    #[arg(long)]
    payload_size: Option<usize>,

    /// Size of each UDP socket's send and receive buffers, in bytes.
    #[arg(long, default_value_t = 256 * KIB)]
    udp_buffer_size: usize,

    /// Number of datagrams each UDP socket buffer can hold.
    #[arg(long, default_value_t = 1024)]
    udp_message_count: usize,
}

/// What one receiver saw.
struct Received {
    bytes: u64,
    packets: u64,
    last_rx: Option<Instant>,
}

fn main() -> common::Result<()> {
    support::alloc::init();
    common::init();
    let args = Args::parse();
    args.common.validate()?;

    let max_payload = args.common.mtu - IPV4_UDP_HEADER_LEN;
    let payload_size = args.payload_size.unwrap_or(max_payload);
    if !(1..=max_payload).contains(&payload_size) {
        return Err(format!(
            "--payload-size must be in 1..={max_payload} at MTU {}, got {payload_size}",
            args.common.mtu
        )
        .into());
    }
    if args.udp_buffer_size < payload_size || args.udp_message_count == 0 {
        return Err(
            "--udp-buffer-size must hold at least one payload and --udp-message-count > 0".into(),
        );
    }

    args.common.runtime()?.block_on(run(args, payload_size))
}

async fn run(args: Args, payload_size: usize) -> common::Result<()> {
    let (ch1, ch2) = common::spawn_piped_netstacks(
        netcore::Config {
            udp_buffer_size: args.udp_buffer_size,
            udp_message_count: args.udp_message_count,
            ..args.common.netstack_config()
        },
        pipe_bound(args.pipe_capacity),
    )
    .await?;

    let mut pairs = Vec::with_capacity(args.common.connections);
    for i in 0..args.common.connections {
        let port = common::PORT + i as u16;
        let recv_addr = SocketAddr::from((common::NETSTACK_IP, port));
        let send_addr = SocketAddr::from((common::NETSTACK_IP2, port));

        let recv_sock = ch1.udp_bind(recv_addr).await?;
        let send_sock = ch2.udp_bind(send_addr).await?;

        // Handshake with empty packets so both sockets are known to be up before timing starts.
        send_sock.send_to(recv_addr, &[]).await?;
        recv_sock.recv_from_bytes().await?;
        recv_sock.send_to(send_addr, &[]).await?;
        send_sock.recv_from_bytes().await?;

        pairs.push((recv_addr, recv_sock, send_sock));
    }
    tracing::info!("synced");

    let mut payload = vec![0u8; payload_size];
    rand::fill(payload.as_mut_slice());

    let sending_done = Arc::new(AtomicBool::new(false));
    let measurement = Measurement::start();
    let deadline = args.common.deadline();

    let mut receivers = Vec::with_capacity(pairs.len());
    let mut senders = Vec::with_capacity(pairs.len());

    for (recv_addr, recv_sock, send_sock) in pairs {
        let sending_done = sending_done.clone();
        receivers.push(tokio::spawn(async move {
            let mut rx = Received {
                bytes: 0,
                packets: 0,
                last_rx: None,
            };
            loop {
                match tokio::time::timeout(RECV_IDLE_TIMEOUT, recv_sock.recv_from_bytes()).await {
                    // An empty packet marks the end of the test.
                    Ok(Ok((_from, buf))) if buf.is_empty() => break,
                    Ok(Ok((_from, buf))) => {
                        rx.bytes += buf.len() as u64;
                        rx.packets += 1;
                        rx.last_rx = Some(Instant::now());
                    }
                    Ok(Err(e)) => return Err(e.into()),
                    Err(_elapsed) if sending_done.load(Ordering::Relaxed) => break,
                    Err(_elapsed) => {}
                }
            }
            common::Result::Ok(rx)
        }));

        let payload = payload.clone();
        senders.push(tokio::spawn(async move {
            let mut packets = 0u64;
            while Instant::now() < deadline {
                send_sock.send_to(recv_addr, &payload).await?;
                packets += 1;
            }
            send_sock.send_to(recv_addr, &[]).await?;
            common::Result::Ok(packets)
        }));
    }

    let (sent_packets, recv_bytes, recv_packets, last_rx) = args
        .common
        .stall_guard("UDP senders and receivers", async {
            let mut sent_packets = 0;
            for sender in senders {
                sent_packets += sender.await??;
            }
            sending_done.store(true, Ordering::Relaxed);

            let mut recv_bytes = 0;
            let mut recv_packets = 0;
            let mut last_rx = None;
            for receiver in receivers {
                let rx = receiver.await??;
                recv_bytes += rx.bytes;
                recv_packets += rx.packets;
                last_rx = last_rx.max(rx.last_rx);
            }
            common::Result::Ok((sent_packets, recv_bytes, recv_packets, last_rx))
        })
        .await??;

    // Wall time ends at the last data packet received, so an idle timeout isn't counted.
    let interval = measurement.finish(last_rx);

    let mut report = Report::new("throughput_udp", &args.common, interval, recv_bytes);
    let wall = report.wall_secs();
    let cpu_ns_per_packet = report
        .cpu_secs()
        .filter(|_| recv_packets > 0)
        .map_or("n/a".to_owned(), |cpu| {
            format!("{:.1}", cpu * 1e9 / recv_packets as f64)
        });
    let loss_pct = if sent_packets == 0 {
        0.0
    } else {
        100.0 * (sent_packets - recv_packets.min(sent_packets)) as f64 / sent_packets as f64
    };

    report
        .packets(sent_packets)
        .param("pipe_capacity", args.pipe_capacity)
        .param("payload_size", payload_size)
        .param("udp_buffer_size", args.udp_buffer_size)
        .param("udp_message_count", args.udp_message_count)
        .result("sent_packets", sent_packets)
        .result("recv_packets", recv_packets)
        .result("loss_pct", format!("{loss_pct:.3}"))
        .result("mpps", format!("{:.4}", recv_packets as f64 / wall / 1e6))
        .result("cpu_ns_per_packet", cpu_ns_per_packet)
        .print();

    Ok(())
}
