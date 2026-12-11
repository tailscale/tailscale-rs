use std::{
    io,
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

use bytes::BytesMut;
use socket2::SockRef;

use crate::*;

/// Datagram `i` of a test batch: its index, then filler, `len` bytes in all (at least 4).
fn datagram(i: usize, len: usize) -> Vec<u8> {
    let mut d = (i as u32).to_be_bytes().to_vec();
    d.resize(len.max(4), i as u8);
    d
}

fn batch(lens: &[usize]) -> Vec<Vec<u8>> {
    lens.iter()
        .enumerate()
        .map(|(i, &l)| if l == 0 { vec![] } else { datagram(i, l) })
        .collect()
}

/// A non-blocking receiver socket with room for a test's datagrams, or `None` if `addr` can't
/// be bound.
fn rx_socket(addr: &str) -> Option<UdpSocket> {
    let rx = UdpSocket::bind(addr).ok()?;
    rx.set_nonblocking(true).unwrap();
    drop(SockRef::from(&rx).set_recv_buffer_size(4 << 20));
    Some(rx)
}

/// Read `n` datagrams from `rx`, at most `max` messages per call, giving up after 5 s.
fn receive_n(
    receiver: &mut Receiver,
    rx: &UdpSocket,
    n: usize,
    max: usize,
    stats: &mut RecvStats,
) -> Vec<(SocketAddr, BytesMut)> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut out = vec![];
    while out.len() < n {
        assert!(
            Instant::now() < deadline,
            "only {} of {n} arrived",
            out.len()
        );
        match receiver.recv(SockRef::from(rx), max, &mut out, stats) {
            Ok(got) => assert!(got > 0 && got <= max),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) => panic!("receive failed: {e}"),
        }
    }
    out
}

/// Datagrams sent with GSO arrive intact, in order and with the right source, in every mode,
/// over IPv4 and IPv6: GRO messages are split back into the datagrams, including runs ended by
/// a shorter datagram and lone datagrams of other sizes mixed in.
#[test]
fn loopback_receives_every_datagram_in_order() {
    let mut lens = vec![1400; 10];
    lens.extend([700, 1400, 1400, 50]);
    lens.extend([8832; 20]);
    lens.extend([8000, 60, 0, 9000, 9000]);
    lens.extend([100; 150]);
    let packets = batch(&lens);

    for addr in ["127.0.0.1:0", "[::1]:0"] {
        for mode in [RecvMode::Gro, RecvMode::Recvmmsg, RecvMode::RecvFrom] {
            for max in [64, 3] {
                let Some(rx) = rx_socket(addr) else {
                    eprintln!("skipping {addr}: can't bind");
                    break;
                };
                let mut receiver = Receiver::new(SockRef::from(&rx), mode, 64);
                let mode = receiver.mode();
                let tx = Socket::new(UdpSocket::bind(addr).unwrap(), Mode::Gso);
                let src = tx.get_ref().local_addr().unwrap();
                let mut send_stats = SendStats::default();
                Sender::new()
                    .send(
                        &tx,
                        rx.local_addr().unwrap(),
                        &packets,
                        &|| false,
                        &mut send_stats,
                    )
                    .unwrap();

                let mut stats = RecvStats::default();
                let got = receive_n(&mut receiver, &rx, packets.len(), max, &mut stats);
                let what = format!("{addr} {mode:?} max {max}");
                assert!(got.iter().all(|(from, _)| *from == src), "{what}");
                let got: Vec<Vec<u8>> = got.into_iter().map(|(_, d)| d.to_vec()).collect();
                assert_eq!(got, packets, "{what}");

                assert_eq!(stats.pkts as usize, lens.len(), "{what}");
                assert_eq!(stats.dropped, 0, "{what}");
                assert_eq!(
                    stats.bytes as usize,
                    packets.iter().map(Vec::len).sum::<usize>()
                );
                if mode == RecvMode::Gro && send_stats.gso_msgs > 0 {
                    // Loopback hands the GSO super-datagrams to a GRO socket as they are.
                    assert!(stats.gro_msgs > 0, "{what}");
                    assert!(stats.msgs < stats.pkts, "{what}");
                    // The jumbo runs are long enough to be split rather than copied.
                    assert!(stats.copied_msgs < stats.msgs, "{what}");
                } else {
                    assert_eq!((stats.gro_msgs, stats.msgs), (0, stats.pkts), "{what}");
                }
                // Nothing left over.
                let mut out = vec![];
                let r = receiver.recv(SockRef::from(&rx), max, &mut out, &mut stats);
                assert_eq!(r.unwrap_err().kind(), io::ErrorKind::WouldBlock, "{what}");
            }
        }
    }
}

/// A `Receiver` in any mode splits coalesced messages, even if something else turned GRO on.
#[cfg(target_os = "linux")]
#[test]
fn loopback_splits_gro_messages_in_recvmmsg_mode() {
    let rx = rx_socket("127.0.0.1:0").unwrap();
    // Turn GRO on, then make a receiver that doesn't ask for it (and turns it off)...
    let gro = Receiver::new(SockRef::from(&rx), RecvMode::Gro, 64);
    if gro.mode() != RecvMode::Gro {
        return;
    }
    let mut receiver = Receiver::with_mode(RecvMode::Recvmmsg, 64);
    let tx = Socket::new(UdpSocket::bind("127.0.0.1:0").unwrap(), Mode::Gso);
    let packets = batch(&[5000; 12]);
    let mut send_stats = SendStats::default();
    Sender::new()
        .send(
            &tx,
            rx.local_addr().unwrap(),
            &packets,
            &|| false,
            &mut send_stats,
        )
        .unwrap();
    let mut stats = RecvStats::default();
    let got = receive_n(&mut receiver, &rx, 12, 64, &mut stats);
    let got: Vec<Vec<u8>> = got.into_iter().map(|(_, d)| d.to_vec()).collect();
    assert_eq!(got, packets);
    assert_eq!(stats.gro_msgs > 0, send_stats.gso_msgs > 0);
}

#[cfg(target_os = "linux")]
mod scripted {
    use std::{collections::VecDeque, mem::size_of, os::fd::RawFd};

    use super::*;
    use crate::recv_linux::{RecvSys, setup};

    /// A message the scripted kernel has waiting.
    #[derive(Clone)]
    struct Waiting {
        src: SocketAddr,
        bytes: Vec<u8>,
        /// GRO segment size, if it's a coalesced message.
        seg: Option<usize>,
    }

    /// What the scripted kernel does with one `recvmmsg`.
    #[derive(Clone, Copy, Debug)]
    enum Step {
        /// Return at most this many messages.
        Give(usize),
        Fail(i32),
    }

    /// A kernel that follows a script (then returns what it has), with messages waiting.
    #[derive(Default)]
    struct Scripted {
        script: VecDeque<Step>,
        waiting: VecDeque<Waiting>,
        gro_unsupported: bool,
        gro: Option<bool>,
        calls: usize,
        /// Most messages asked for in one call.
        asked: usize,
    }

    /// Write `addr` into a sockaddr_storage, returning its length.
    fn write_addr(addr: SocketAddr, out: *mut libc::c_void) -> libc::socklen_t {
        let sa = socket2::SockAddr::from(addr);
        // SAFETY: `out` is a sockaddr_storage; `sa` is at most that long.
        unsafe {
            core::ptr::copy_nonoverlapping(sa.as_ptr().cast::<u8>(), out.cast(), sa.len() as usize)
        };
        sa.len()
    }

    impl RecvSys for Scripted {
        fn set_gro(&mut self, _: RawFd, on: bool) -> io::Result<()> {
            if self.gro_unsupported {
                return Err(io::Error::from_raw_os_error(libc::ENOPROTOOPT));
            }
            self.gro = Some(on);
            Ok(())
        }

        fn recvmmsg(&mut self, _: RawFd, msgs: &mut [libc::mmsghdr]) -> io::Result<usize> {
            self.calls += 1;
            self.asked = self.asked.max(msgs.len());
            let give = match self.script.pop_front() {
                Some(Step::Fail(errno)) => return Err(io::Error::from_raw_os_error(errno)),
                Some(Step::Give(n)) => n,
                None => usize::MAX,
            };
            let n = give.min(msgs.len()).min(self.waiting.len());
            if n == 0 {
                return Err(io::Error::from_raw_os_error(libc::EAGAIN));
            }
            for m in &mut msgs[..n] {
                let w = self.waiting.pop_front().unwrap();
                let h = &mut m.msg_hdr;
                assert_eq!(h.msg_iovlen, 1);
                // SAFETY: the receiver's iovec, name and control buffers are valid for the call.
                unsafe {
                    let iov = &*h.msg_iov;
                    let len = w.bytes.len().min(iov.iov_len);
                    core::ptr::copy_nonoverlapping(w.bytes.as_ptr(), iov.iov_base.cast(), len);
                    m.msg_len = len as _;
                    h.msg_flags = if len < w.bytes.len() {
                        libc::MSG_TRUNC
                    } else {
                        0
                    };
                    h.msg_namelen = write_addr(w.src, h.msg_name);
                    match w.seg {
                        Some(seg) => {
                            let space = libc::CMSG_SPACE(size_of::<libc::c_int>() as u32) as usize;
                            // Not a usize on every libc.
                            #[allow(clippy::unnecessary_cast)]
                            let room = h.msg_controllen as usize;
                            assert!(room >= space);
                            h.msg_controllen = space as _;
                            let c = libc::CMSG_FIRSTHDR(h);
                            (*c).cmsg_level = libc::SOL_UDP;
                            (*c).cmsg_type = libc::UDP_GRO;
                            (*c).cmsg_len = libc::CMSG_LEN(size_of::<libc::c_int>() as u32) as _;
                            core::ptr::write_unaligned(
                                libc::CMSG_DATA(c).cast::<libc::c_int>(),
                                seg as libc::c_int,
                            );
                        }
                        None => h.msg_controllen = 0,
                    }
                }
            }
            Ok(n)
        }
    }

    const A: &str = "192.0.2.1:41641";
    const B: &str = "[2001:db8::1]:41641";

    fn msg(src: &str, bytes: Vec<u8>, seg: Option<usize>) -> Waiting {
        Waiting {
            src: src.parse().unwrap(),
            bytes,
            seg,
        }
    }

    /// A coalesced message of `n` datagrams of `seg` bytes, the last `last` bytes, starting
    /// with datagram number `first`.
    fn gro(src: &str, first: usize, n: usize, seg: usize, last: usize) -> (Waiting, Vec<Vec<u8>>) {
        let datagrams: Vec<Vec<u8>> = (0..n)
            .map(|i| datagram(first + i, if i == n - 1 { last } else { seg }))
            .collect();
        (msg(src, datagrams.concat(), Some(seg)), datagrams)
    }

    /// A socket that's never read: the scripted kernel stands in for it.
    fn dummy() -> socket2::Socket {
        UdpSocket::bind("127.0.0.1:0").unwrap().into()
    }

    fn recv(
        receiver: &mut Receiver,
        sys: &mut Scripted,
        max: usize,
        stats: &mut RecvStats,
    ) -> io::Result<Vec<(SocketAddr, Vec<u8>)>> {
        let mut out = vec![];
        receiver.recv_with(sys, &dummy(), max, &mut out, stats)?;
        Ok(out.into_iter().map(|(a, d)| (a, d.to_vec())).collect())
    }

    #[test]
    fn partial_results_interrupts_and_empty_socket() {
        let (m0, d0) = gro(A, 0, 7, 8832, 8832);
        let (m1, d1) = gro(B, 7, 3, 1000, 600);
        let m2 = msg(A, datagram(10, 90), None);
        let (m3, d3) = gro(A, 11, 5, 9000, 9000);
        let mut sys = Scripted {
            script: [Step::Fail(libc::EINTR), Step::Give(2)].into(),
            waiting: [m0, m1, m2.clone(), m3].into(),
            ..Default::default()
        };
        let mut receiver = Receiver::with_mode(RecvMode::Gro, 64);
        let mut stats = RecvStats::default();

        // EINTR is retried; then the kernel returns only two of the four messages.
        let got = recv(&mut receiver, &mut sys, 64, &mut stats).unwrap();
        let a = A.parse().unwrap();
        let b = B.parse().unwrap();
        let want: Vec<_> = d0
            .iter()
            .map(|d| (a, d.clone()))
            .chain(d1.iter().map(|d| (b, d.clone())))
            .collect();
        assert_eq!(got, want);
        assert_eq!(sys.calls, 2);
        assert_eq!(
            (
                stats.syscalls,
                stats.msgs,
                stats.pkts,
                stats.gro_msgs,
                stats.gro_pkts
            ),
            (2, 2, 10, 2, 10)
        );
        // The 3000-byte message was copied, the 61824-byte one split.
        assert_eq!(stats.copied_msgs, 1);

        // The rest; `max` caps what's asked for.
        let got = recv(&mut receiver, &mut sys, 1, &mut stats).unwrap();
        assert_eq!(got, [(a, m2.bytes)]);
        assert_eq!(sys.asked, 64);
        let got = recv(&mut receiver, &mut sys, 64, &mut stats).unwrap();
        assert_eq!(got, d3.into_iter().map(|d| (a, d)).collect::<Vec<_>>());

        // An empty socket is WouldBlock.
        let e = recv(&mut receiver, &mut sys, 64, &mut stats).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::WouldBlock);
        assert_eq!(stats.syscalls, 5);
        assert_eq!(stats.dropped, 0);
    }

    #[test]
    fn errors_are_returned() {
        let mut sys = Scripted {
            script: [Step::Fail(libc::ENOMEM)].into(),
            waiting: [msg(A, vec![1; 10], None)].into(),
            ..Default::default()
        };
        let mut receiver = Receiver::with_mode(RecvMode::Gro, 8);
        let mut stats = RecvStats::default();
        let e = recv(&mut receiver, &mut sys, 8, &mut stats).unwrap_err();
        assert_eq!(e.raw_os_error(), Some(libc::ENOMEM));
        // And reading continues afterwards.
        assert_eq!(
            recv(&mut receiver, &mut sys, 8, &mut stats).unwrap().len(),
            1
        );
    }

    #[test]
    fn truncated_messages_are_dropped() {
        let mut sys = Scripted {
            waiting: [
                msg(A, vec![1; SLAB_LEN + 1], None),
                msg(A, vec![2; 100], None),
            ]
            .into(),
            ..Default::default()
        };
        let mut receiver = Receiver::with_mode(RecvMode::Recvmmsg, 8);
        let mut stats = RecvStats::default();
        let mut out = vec![];
        let got = receiver.recv_with(&mut sys, &dummy(), 8, &mut out, &mut stats);
        assert_eq!(got.unwrap(), 2);
        assert_eq!(out.len(), 1);
        assert_eq!(&out[0].1[..], &[2; 100]);
        assert_eq!((stats.msgs, stats.dropped, stats.pkts), (2, 1, 1));
    }

    /// Datagrams split from one slab share it; the slab is reused once they've all been dropped,
    /// and a new one allocated while they're alive.
    #[test]
    fn slabs_are_reused_once_free() {
        let big = || gro(A, 0, 7, 8832, 8832);
        let mut sys = Scripted::default();
        // Room to keep two split slabs for reuse.
        let mut receiver = Receiver::with_mode(RecvMode::Gro, 2);
        let mut stats = RecvStats::default();
        let mut out = vec![];

        sys.waiting.push_back(big().0);
        receiver
            .recv_with(&mut sys, &dummy(), 1, &mut out, &mut stats)
            .unwrap();
        assert_eq!((out.len(), stats.slab_allocs), (7, 1));
        // Zero-copy: the datagrams are consecutive in one buffer.
        assert_eq!(out[0].1.as_ptr().wrapping_add(8832), out[1].1.as_ptr());
        let first = out[0].1.as_ptr();

        // Held by a consumer: the next message needs a new slab.
        let held = core::mem::take(&mut out);
        sys.waiting.push_back(big().0);
        receiver
            .recv_with(&mut sys, &dummy(), 1, &mut out, &mut stats)
            .unwrap();
        assert_eq!(stats.slab_allocs, 2);

        // Once the first message's datagrams are dropped, its slab is reused (the oldest
        // first).
        drop(held);
        out.clear();
        sys.waiting.push_back(big().0);
        receiver
            .recv_with(&mut sys, &dummy(), 1, &mut out, &mut stats)
            .unwrap();
        assert_eq!(stats.slab_allocs, 2);
        assert_eq!(out[0].1.as_ptr(), first);

        // Small messages are copied, and their slab used again at once.
        for i in 0..10 {
            sys.waiting.push_back(msg(A, datagram(i, 1200), None));
        }
        out.clear();
        for _ in 0..10 {
            receiver
                .recv_with(&mut sys, &dummy(), 1, &mut out, &mut stats)
                .unwrap();
        }
        assert_eq!(out.len(), 10);
        assert_eq!(stats.slab_allocs, 2);
        assert_eq!(stats.copied_msgs, 10);

        // Without reuse, every split message allocates.
        let mut receiver = Receiver::with_mode(RecvMode::Gro, 1).without_slab_reuse();
        let mut stats = RecvStats::default();
        for _ in 0..3 {
            out.clear();
            sys.waiting.push_back(big().0);
            receiver
                .recv_with(&mut sys, &dummy(), 1, &mut out, &mut stats)
                .unwrap();
        }
        assert_eq!(stats.slab_allocs, 3);
    }

    #[test]
    fn gro_unsupported_falls_back_to_recvmmsg() {
        let sock = dummy();
        let mut sys = Scripted::default();
        assert_eq!(setup(&mut sys, &sock, RecvMode::Gro), RecvMode::Gro);
        assert_eq!(sys.gro, Some(true));
        // Other modes turn it off.
        assert_eq!(
            setup(&mut sys, &sock, RecvMode::Recvmmsg),
            RecvMode::Recvmmsg
        );
        assert_eq!(sys.gro, Some(false));
        let mut sys = Scripted {
            gro_unsupported: true,
            ..Default::default()
        };
        assert_eq!(setup(&mut sys, &sock, RecvMode::Gro), RecvMode::Recvmmsg);
    }

    /// Without `recvmmsg`, the receiver falls back to `recv_from` for good.
    #[test]
    fn missing_recvmmsg_falls_back_to_recv_from() {
        let rx = rx_socket("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        for i in 0..5 {
            tx.send_to(&datagram(i, 300), rx.local_addr().unwrap())
                .unwrap();
        }
        let mut sys = Scripted {
            script: [Step::Fail(libc::ENOSYS)].into(),
            ..Default::default()
        };
        let mut receiver = Receiver::with_mode(RecvMode::Gro, 8);
        let mut stats = RecvStats::default();
        let mut out = vec![];
        let sock = SockRef::from(&rx);
        let deadline = Instant::now() + Duration::from_secs(5);
        while out.len() < 5 {
            assert!(Instant::now() < deadline);
            match receiver.recv_with(&mut sys, &sock, 8, &mut out, &mut stats) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Err(e) => panic!("{e}"),
            }
        }
        assert_eq!(receiver.mode(), RecvMode::RecvFrom);
        assert_eq!((stats.fallbacks, sys.calls), (1, 1));
        let src = tx.local_addr().unwrap();
        for (i, (from, d)) in out.iter().enumerate() {
            assert_eq!((*from, &d[..]), (src, &datagram(i, 300)[..]));
        }
    }
}
