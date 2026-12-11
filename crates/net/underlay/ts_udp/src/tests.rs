use super::*;

fn planned(lens: &[usize], gso: bool) -> Vec<(usize, usize, usize)> {
    let mut out = vec![];
    plan(lens.iter().copied(), gso, 0, &mut out);
    out.iter().map(|m| (m.first, m.n, m.seg)).collect()
}

#[test]
fn runs_split_on_length_changes() {
    // A shorter datagram ends its run; a longer one starts a new run.
    let lens = [1000, 1000, 1000, 500, 1000, 1000, 1200, 1200, 100, 7];
    assert_eq!(
        planned(&lens, true),
        [(0, 4, 1000), (4, 2, 1000), (6, 3, 1200), (9, 1, 0)]
    );
    // Without GSO, every datagram is a message of its own.
    assert_eq!(
        planned(&lens, false),
        (0..lens.len()).map(|i| (i, 1, 0)).collect::<Vec<_>>()
    );
    // A lone datagram never gets a segment size.
    assert_eq!(planned(&[100], true), [(0, 1, 0)]);
    assert_eq!(planned(&[], true), []);
    // Empty datagrams can't be segments.
    assert_eq!(
        planned(&[0, 0, 10, 0], true),
        [(0, 1, 0), (1, 1, 0), (2, 1, 0), (3, 1, 0)]
    );
}

#[test]
fn runs_are_capped_by_segments_and_bytes() {
    let small = vec![100; 150];
    assert_eq!(
        planned(&small, true),
        [(0, 64, 100), (64, 64, 100), (128, 22, 100)]
    );
    // WireGuard packets of 8800-byte inner packets: 7 fit in 65000 bytes.
    let jumbo = vec![8832; 20];
    assert_eq!(
        planned(&jumbo, true),
        [(0, 7, 8832), (7, 7, 8832), (14, 6, 8832)]
    );
    for m in planned(&jumbo, true) {
        assert!(m.1 * m.2 <= MAX_GSO_BYTES);
    }
}

/// Datagram `i` of a test batch: its index, then filler, `len` bytes in all.
fn datagram(i: usize, len: usize) -> Vec<u8> {
    let mut d = (i as u32).to_be_bytes().to_vec();
    d.resize(len.max(4), i as u8);
    d
}

#[cfg(target_os = "linux")]
mod linux {
    use std::{collections::VecDeque, os::fd::RawFd, sync::Arc, thread};

    use super::*;
    use crate::linux::Sys;

    /// What the scripted kernel does with one `sendmmsg`.
    #[derive(Clone, Copy, Debug)]
    enum Step {
        /// Accept at most this many messages.
        Accept(usize),
        Fail(i32),
    }

    /// A kernel that follows a script, then accepts everything, and records the datagrams a
    /// receiver would see.
    #[derive(Default)]
    struct Scripted {
        script: VecDeque<Step>,
        /// Fail any call whose first message is a GSO super-datagram with this errno.
        fail_gso: Option<i32>,
        received: Vec<Vec<u8>>,
        /// Segments per message accepted.
        segments: Vec<usize>,
        calls: usize,
        waits: usize,
        sleeps: usize,
    }

    impl Scripted {
        fn segment_size(h: &libc::msghdr) -> Option<usize> {
            if h.msg_control.is_null() {
                return None;
            }
            // SAFETY: the sender wrote a valid control message.
            unsafe {
                let c = libc::CMSG_FIRSTHDR(h);
                assert_eq!(
                    ((*c).cmsg_level, (*c).cmsg_type),
                    (libc::SOL_UDP, libc::UDP_SEGMENT)
                );
                Some(core::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<u16>()) as usize)
            }
        }
    }

    impl Sys for Scripted {
        fn sendmmsg(&mut self, _: RawFd, msgs: &mut [libc::mmsghdr]) -> io::Result<usize> {
            self.calls += 1;
            assert!(!msgs.is_empty() && msgs.len() <= MAX_MSGS);
            if let Some(errno) = self.fail_gso
                && Self::segment_size(&msgs[0].msg_hdr).is_some()
            {
                return Err(io::Error::from_raw_os_error(errno));
            }
            let accept = match self.script.pop_front() {
                Some(Step::Fail(errno)) => return Err(io::Error::from_raw_os_error(errno)),
                Some(Step::Accept(n)) => n.min(msgs.len()),
                None => msgs.len(),
            };
            for m in &msgs[..accept] {
                let h = &m.msg_hdr;
                let mut bytes = vec![];
                // SAFETY: the sender's iovecs point at live payloads.
                // Not a usize on every libc.
                #[allow(clippy::unnecessary_cast)]
                let iovlen = h.msg_iovlen as usize;
                for iov in unsafe { core::slice::from_raw_parts(h.msg_iov, iovlen) } {
                    bytes.extend_from_slice(unsafe {
                        core::slice::from_raw_parts(iov.iov_base.cast::<u8>(), iov.iov_len)
                    });
                }
                match Self::segment_size(h) {
                    Some(seg) => {
                        assert!(h.msg_iovlen > 1, "a lone datagram with a segment size");
                        let chunks: Vec<_> = bytes.chunks(seg).map(<[u8]>::to_vec).collect();
                        self.segments.push(chunks.len());
                        self.received.extend(chunks);
                    }
                    None => {
                        assert_eq!(h.msg_iovlen, 1);
                        self.segments.push(1);
                        self.received.push(bytes);
                    }
                }
            }
            Ok(accept)
        }

        fn wait_writable(&mut self, _: RawFd, _: Duration) {
            self.waits += 1;
        }

        fn sleep(&mut self, _: Duration) {
            self.sleeps += 1;
        }
    }

    fn socket(mode: Mode) -> Socket {
        Socket::new(UdpSocket::bind("127.0.0.1:0").unwrap(), mode)
    }

    fn batch(lens: &[usize]) -> Vec<Vec<u8>> {
        lens.iter()
            .enumerate()
            .map(|(i, &l)| datagram(i, l))
            .collect()
    }

    fn scripted_send(
        sys: &mut Scripted,
        sock: &Socket,
        packets: &[Vec<u8>],
        stop: &dyn Fn() -> bool,
    ) -> (Result<(), Stopped>, SendStats) {
        let mut stats = SendStats::default();
        let dst = "127.0.0.1:9".parse().unwrap();
        let r = Sender::new().send_mmsg(sys, sock, dst, packets, stop, &mut stats);
        (r, stats)
    }

    #[test]
    fn full_socket_waits_and_retries_the_rest() {
        let sock = socket(Mode::Gso);
        if sock.mode() != Mode::Gso {
            return;
        }
        let packets = batch(&[1000; 300]);
        let mut sys = Scripted {
            script: [
                Step::Accept(1),
                Step::Fail(libc::EAGAIN),
                Step::Fail(libc::EINTR),
                Step::Accept(2),
                Step::Fail(libc::ENOBUFS),
                Step::Fail(libc::EAGAIN),
            ]
            .into(),
            ..Default::default()
        };
        let (r, stats) = scripted_send(&mut sys, &sock, &packets, &|| false);
        assert_eq!(r, Ok(()));
        assert_eq!(sys.received, packets, "every datagram, in order");
        assert_eq!((sys.waits, sys.sleeps, stats.waits), (2, 1, 3));
        assert_eq!(stats.syscalls as usize, sys.calls);
        assert_eq!((stats.pkts, stats.errors), (300, 0));
        assert_eq!(stats.bytes, 300 * 1000);
        // 300 datagrams in super-datagrams of at most 64 (65 would pass 65000 bytes).
        assert_eq!(stats.gso_msgs, 5);
        assert_eq!(sys.segments, [64, 64, 64, 64, 44]);
    }

    #[test]
    fn stop_ends_a_wait_and_reports_progress() {
        let sock = socket(Mode::Sendmmsg);
        let packets = batch(&[100; 10]);
        let mut sys = Scripted {
            script: [Step::Accept(3)]
                .into_iter()
                .chain([Step::Fail(libc::EAGAIN); 100])
                .collect(),
            ..Default::default()
        };
        let asked = core::cell::Cell::new(0);
        let stop = || {
            asked.set(asked.get() + 1);
            asked.get() > 2
        };
        let (r, stats) = scripted_send(&mut sys, &sock, &packets, &stop);
        assert_eq!(r, Err(Stopped { sent: 3 }));
        assert_eq!(sys.received, packets[..3]);
        assert_eq!((stats.waits, stats.pkts), (2, 3));
    }

    #[test]
    fn other_errors_drop_only_their_message() {
        let sock = socket(Mode::Sendmmsg);
        let packets = batch(&[100; 5]);
        let mut sys = Scripted {
            script: [Step::Accept(1), Step::Fail(libc::ENETUNREACH)].into(),
            ..Default::default()
        };
        let (r, stats) = scripted_send(&mut sys, &sock, &packets, &|| false);
        assert_eq!(r, Ok(()));
        assert_eq!(sys.received, [&packets[..1], &packets[2..]].concat());
        assert_eq!((stats.pkts, stats.errors), (4, 1));
        assert_eq!(
            stats.last_error.map(|e| e.raw_os_error()),
            Some(Some(libc::ENETUNREACH))
        );
    }

    #[test]
    fn gso_failure_falls_back_for_good() {
        for errno in [libc::EIO, libc::EINVAL, libc::ENOPROTOOPT] {
            let sock = socket(Mode::Gso);
            if sock.mode() != Mode::Gso {
                return;
            }
            let packets = batch(&[500, 500, 500, 200, 300, 300]);
            let mut sys = Scripted {
                fail_gso: Some(errno),
                ..Default::default()
            };
            let (r, stats) = scripted_send(&mut sys, &sock, &packets, &|| false);
            assert_eq!(r, Ok(()));
            assert_eq!(sys.received, packets, "errno {errno}");
            assert_eq!(
                (stats.gso_fallbacks, stats.gso_msgs, stats.errors),
                (1, 0, 0)
            );
            assert_eq!(sock.mode(), Mode::Sendmmsg, "errno {errno}");
        }
    }

    #[test]
    fn gso_size_errors_after_success_fall_back_once() {
        let sock = socket(Mode::Gso);
        if sock.mode() != Mode::Gso {
            return;
        }
        let packets = batch(&[500, 500, 500, 400, 400, 400]);
        let mut sys = Scripted {
            script: [Step::Accept(1), Step::Fail(libc::EINVAL)].into(),
            ..Default::default()
        };
        // The first super-datagram works, so the second's EINVAL is about it, not the socket.
        let (r, stats) = scripted_send(&mut sys, &sock, &packets, &|| false);
        assert_eq!(r, Ok(()));
        assert_eq!(sys.received, packets);
        assert_eq!((stats.gso_fallbacks, stats.gso_msgs), (1, 1));
        assert_eq!(sys.segments, [4, 1, 1]);
        assert_eq!(sock.mode(), Mode::Gso);
    }

    /// A receiver socket (no GRO) with room for a test's datagrams.
    fn receiver(addr: &str) -> Option<UdpSocket> {
        let rx = UdpSocket::bind(addr).ok()?;
        rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        drop(socket2::SockRef::from(&rx).set_recv_buffer_size(4 << 20));
        Some(rx)
    }

    fn receive(rx: &UdpSocket, n: usize) -> Vec<Vec<u8>> {
        let mut buf = vec![0; 65536];
        (0..n)
            .map(|_| {
                let len = rx.recv(&mut buf).expect("datagram missing");
                buf[..len].to_vec()
            })
            .collect()
    }

    /// Send `packets` over loopback in `mode`, and check they arrive as the same datagrams in
    /// the same order. Returns the stats, or `None` if `addr` can't be bound.
    fn loopback(addr: &str, mode: Mode, packets: &[Vec<u8>]) -> Option<(SendStats, Mode)> {
        let rx = receiver(addr)?;
        let sock = Socket::new(UdpSocket::bind(addr).unwrap(), mode);
        let mode = sock.mode();
        let mut stats = SendStats::default();
        Sender::new()
            .send(
                &sock,
                rx.local_addr().unwrap(),
                packets,
                &|| false,
                &mut stats,
            )
            .unwrap();
        assert_eq!(receive(&rx, packets.len()), packets, "{mode:?}");
        assert_eq!((stats.pkts as usize, stats.errors), (packets.len(), 0));
        Some((stats, mode))
    }

    #[test]
    fn loopback_delivers_individual_datagrams_in_order() {
        let mut lens = vec![1400; 10];
        lens.extend([700, 1400, 1400, 9000, 9000, 9000, 50]);
        lens.extend([100; 150]);
        let packets = batch(&lens);
        for addr in ["127.0.0.1:0", "[::1]:0"] {
            for mode in [Mode::Gso, Mode::Sendmmsg, Mode::SendTo] {
                let Some((stats, mode)) = loopback(addr, mode, &packets) else {
                    eprintln!("skipping {addr}: can't bind");
                    break;
                };
                match mode {
                    // 10+1, 2, 3+1, then 150 in 64+64+22.
                    Mode::Gso => {
                        assert_eq!((stats.msgs, stats.gso_msgs), (6, 6), "{addr}");
                        assert_eq!(stats.syscalls, 1, "{addr}");
                    }
                    Mode::Sendmmsg => {
                        assert_eq!((stats.msgs, stats.gso_msgs), (lens.len() as u64, 0));
                        assert_eq!(stats.syscalls, lens.len().div_ceil(MAX_MSGS) as u64);
                    }
                    Mode::SendTo => assert_eq!(stats.syscalls, lens.len() as u64),
                }
            }
        }
    }

    /// A socket the kernel won't do GSO on (no UDP checksums: `EINVAL`) falls back, and still
    /// delivers everything.
    #[test]
    fn loopback_gso_fallback() {
        let rx = receiver("127.0.0.1:0").unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let one: libc::c_int = 1;
        // SAFETY: a valid fd and c_int.
        let rc = unsafe {
            libc::setsockopt(
                std::os::fd::AsRawFd::as_raw_fd(&tx),
                libc::SOL_SOCKET,
                libc::SO_NO_CHECK,
                (&raw const one).cast(),
                size_of::<libc::c_int>() as _,
            )
        };
        assert_eq!(rc, 0);
        let sock = Socket::new(tx, Mode::Gso);
        if sock.mode() != Mode::Gso {
            return;
        }
        let packets = batch(&[1000; 20]);
        let mut stats = SendStats::default();
        let mut sender = Sender::new();
        let dst = rx.local_addr().unwrap();
        sender
            .send(&sock, dst, &packets, &|| false, &mut stats)
            .unwrap();
        assert_eq!(receive(&rx, 20), packets);
        assert_eq!(
            (stats.gso_fallbacks, stats.gso_msgs, stats.errors),
            (1, 0, 0)
        );
        assert_eq!(sock.mode(), Mode::Sendmmsg);

        // From then on, without trying GSO.
        sender
            .send(&sock, dst, &packets, &|| false, &mut stats)
            .unwrap();
        assert_eq!(receive(&rx, 20), packets);
        assert_eq!(stats.gso_fallbacks, 1);
    }

    /// With a tiny send buffer and a receiver that only drains what fits in its own small
    /// buffer, senders on several threads hit a full socket and wait, and everything arrives.
    ///
    /// Loopback frees send buffer space as soon as a datagram is queued at the receiver, so this
    /// mostly exercises concurrent senders; the waiting itself is covered by the scripted tests.
    #[test]
    fn loopback_concurrent_senders_lose_nothing() {
        const THREADS: usize = 4;
        const PER_THREAD: usize = 2000;
        let rx = receiver("127.0.0.1:0").unwrap();
        rx.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket2::SockRef::from(&tx)
            .set_send_buffer_size(4096)
            .unwrap();
        let sock = Arc::new(Socket::new(tx, Mode::Gso));
        let dst = rx.local_addr().unwrap();

        let reader = thread::spawn(move || {
            let mut seen = [0usize; THREADS];
            let mut buf = vec![0; 65536];
            for _ in 0..THREADS * PER_THREAD {
                let n = rx.recv(&mut buf).expect("datagram missing");
                let (t, i) = (
                    buf[0] as usize,
                    u32::from_be_bytes(buf[1..5].try_into().unwrap()),
                );
                assert_eq!(n, 600);
                assert_eq!(i as usize, seen[t], "thread {t} out of order");
                seen[t] += 1;
            }
        });
        let senders: Vec<_> = (0..THREADS)
            .map(|t| {
                let sock = sock.clone();
                thread::spawn(move || {
                    let mut sender = Sender::new();
                    let mut stats = SendStats::default();
                    for chunk in (0..PER_THREAD).collect::<Vec<_>>().chunks(20) {
                        let packets: Vec<Vec<u8>> = chunk
                            .iter()
                            .map(|&i| {
                                let mut d = vec![t as u8];
                                d.extend_from_slice(&(i as u32).to_be_bytes());
                                d.resize(600, 0);
                                d
                            })
                            .collect();
                        sender
                            .send(&sock, dst, &packets, &|| false, &mut stats)
                            .unwrap();
                        // Pace a little so the receiver's buffer never overflows.
                        thread::sleep(Duration::from_millis(2));
                    }
                    assert_eq!((stats.pkts as usize, stats.errors), (PER_THREAD, 0));
                })
            })
            .collect();
        for s in senders {
            s.join().unwrap();
        }
        reader.join().unwrap();
    }
}
