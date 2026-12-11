//! Send cost of a batch of jumbo WireGuard-sized datagrams over loopback, by [`Mode`].
//!
//! Each iteration sends [`BATCH`] datagrams of [`LEN`] bytes (an 8800-byte inner packet plus
//! WireGuard's 32 bytes) to a loopback socket that nobody reads, so once its buffer is full the
//! kernel drops them on receive. On loopback the receive path (including splitting GSO
//! super-datagrams) runs in the sender's syscall, so this overstates the send cost on a real NIC,
//! for every mode.
//!
//! ```sh
//! cargo bench -p ts_udp --bench send -- --bytes-format decimal
//! ```
//!
//! With `--bytes-format decimal`, the bytes counter ×8 is Gbit/s.

use std::net::UdpSocket;

use divan::{Bencher, counter::BytesCount};
use ts_udp::{Mode, SendStats, Sender, Socket};

/// Datagram length.
const LEN: usize = 8832;
/// Datagrams per batch, about what a crypto worker seals at once.
const BATCH: usize = 64;

fn main() {
    divan::main();
}

#[divan::bench(args = [Mode::SendTo, Mode::Sendmmsg, Mode::Gso])]
fn send_batch(bencher: Bencher, mode: Mode) {
    let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock = Socket::new(UdpSocket::bind("127.0.0.1:0").unwrap(), mode);
    assert_eq!(sock.mode(), mode, "mode not supported here");
    let dst = rx.local_addr().unwrap();
    let packets = vec![vec![0u8; LEN]; BATCH];
    let mut sender = Sender::new();
    let mut stats = SendStats::default();
    bencher
        .counter(BytesCount::new(LEN * BATCH))
        .bench_local(|| sender.send(&sock, dst, &packets, &|| false, &mut stats));
    assert_eq!(stats.errors, 0);
}
