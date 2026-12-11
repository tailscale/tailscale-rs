//! Receive cost of a batch of jumbo WireGuard-sized datagrams over loopback, by [`RecvMode`].
//!
//! Before each iteration, untimed, [`BATCH`] datagrams of [`LEN`] bytes (an 8800-byte inner
//! packet plus WireGuard's 32 bytes) are sent to the receiver with GSO. Each iteration then reads
//! all of them and drops them. Without GRO the kernel splits the GSO super-datagrams into
//! datagrams as it queues them, during the untimed send; with GRO they stay coalesced, as they
//! would arriving from a NIC that does GRO.
//!
//! `GroFresh` is `Gro` with every slab freshly allocated instead of reused once its datagrams
//! are dropped. The `Handoff` cases hand each batch's datagrams to another thread to drop, as the
//! runtime does (crypto workers and the netstack drop them), so slabs are freed, or found free
//! for reuse, across threads. `RecvFrom` is what the direct UDP reader did before `ts_udp` received: one
//! `recvfrom` and one copy per datagram.
//!
//! ```sh
//! cargo bench -p ts_udp --bench recv -- --bytes-format decimal
//! ```
//!
//! With `--bytes-format decimal`, the bytes counter ×8 is Gbit/s.

use std::net::UdpSocket;

use divan::{Bencher, counter::BytesCount};
use socket2::SockRef;
use ts_udp::{Mode, Receiver, RecvMode, RecvStats, SendStats, Sender, Socket};

/// Datagram length.
const LEN: usize = 8832;
/// Datagrams per batch.
const BATCH: usize = 64;

fn main() {
    divan::main();
}

#[derive(Debug, Clone, Copy)]
enum Case {
    Gro,
    GroFresh,
    GroHandoff,
    GroFreshHandoff,
    Recvmmsg,
    RecvFrom,
}

impl Case {
    fn mode(self) -> RecvMode {
        match self {
            Self::Gro | Self::GroFresh | Self::GroHandoff | Self::GroFreshHandoff => RecvMode::Gro,
            Self::Recvmmsg => RecvMode::Recvmmsg,
            Self::RecvFrom => RecvMode::RecvFrom,
        }
    }
}

#[divan::bench(
    args = [
        Case::Gro,
        Case::GroFresh,
        Case::GroHandoff,
        Case::GroFreshHandoff,
        Case::Recvmmsg,
        Case::RecvFrom,
    ],
    sample_size = 1,
    sample_count = 2000,
)]
fn recv_batch(bencher: Bencher, case: Case) {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    rx.set_nonblocking(true).unwrap();
    SockRef::from(&rx).set_recv_buffer_size(4 << 20).unwrap();
    let mut receiver = Receiver::new(SockRef::from(&rx), case.mode(), 64);
    if matches!(case, Case::GroFresh | Case::GroFreshHandoff) {
        receiver = receiver.without_slab_reuse();
    }
    assert_eq!(receiver.mode(), case.mode(), "mode not supported here");

    let tx = Socket::new(UdpSocket::bind("127.0.0.1:0").unwrap(), Mode::Gso);
    let dst = rx.local_addr().unwrap();
    let packets = vec![vec![0u8; LEN]; BATCH];
    let mut sender = Sender::new();
    let mut send_stats = SendStats::default();
    let mut stats = RecvStats::default();
    let mut out = Vec::with_capacity(BATCH);
    let handoff = matches!(case, Case::GroHandoff | Case::GroFreshHandoff).then(|| {
        let (tx, rx) = std::sync::mpsc::channel::<Vec<_>>();
        std::thread::spawn(move || rx.into_iter().for_each(drop));
        tx
    });

    bencher
        .counter(BytesCount::new(LEN * BATCH))
        .with_inputs(|| {
            sender
                .send(&tx, dst, &packets, &|| false, &mut send_stats)
                .unwrap();
        })
        .bench_local_values(|()| {
            let mut got = 0;
            while got < BATCH {
                match receiver.recv(SockRef::from(&rx), 64, &mut out, &mut stats) {
                    Ok(_) => {}
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => panic!("{e}"),
                }
                got += out.len();
                match &handoff {
                    Some(tx) => tx.send(core::mem::take(&mut out)).unwrap(),
                    None => out.clear(),
                }
            }
            assert_eq!(got, BATCH, "datagrams were lost");
        });
    assert_eq!(send_stats.errors, 0);
    eprintln!(
        "{case:?}: {:.2} syscalls, {:.2} msgs per batch, {:.2} datagrams per msg, {:.3} slab allocs per msg",
        stats.syscalls as f64 / (stats.pkts as f64 / BATCH as f64),
        stats.msgs as f64 / (stats.pkts as f64 / BATCH as f64),
        stats.pkts as f64 / stats.msgs as f64,
        stats.slab_allocs as f64 / stats.msgs as f64,
    );
}
