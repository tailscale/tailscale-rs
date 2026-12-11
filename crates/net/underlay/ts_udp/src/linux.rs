//! `sendmmsg`, with and without `UDP_SEGMENT`.

use std::{
    io,
    mem::{size_of, zeroed},
    net::{SocketAddr, UdpSocket},
    os::fd::{AsRawFd, RawFd},
    ptr,
    sync::atomic::Ordering,
    time::{Duration, Instant},
};

use crate::{MAX_MSGS, Mode, RETRY_SLEEP, SendStats, Sender, Socket, Stopped, WAIT_SLICE, plan};

/// Whether the kernel knows `UDP_SEGMENT` (Linux 4.18+).
pub(crate) fn gso_supported(sock: &UdpSocket) -> bool {
    let mut val: libc::c_int = 0;
    let mut len = size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: the fd is valid for `sock`'s lifetime, and `val`/`len` are a valid c_int buffer.
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            (&raw mut val).cast(),
            &mut len,
        )
    };
    rc == 0
}

/// Room for one `UDP_SEGMENT` control message (a u16), aligned for `cmsghdr`.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub(crate) struct Cmsg([u8; 32]);

/// The syscalls a send makes, so tests can script the kernel's answers.
pub(crate) trait Sys {
    /// `sendmmsg(fd, msgs, MSG_DONTWAIT)`: how many messages were sent.
    fn sendmmsg(&mut self, fd: RawFd, msgs: &mut [libc::mmsghdr]) -> io::Result<usize>;
    /// Wait until `fd` is writable (or has an error to report), or `timeout` passes.
    fn wait_writable(&mut self, fd: RawFd, timeout: Duration);
    /// Sleep for `d`.
    fn sleep(&mut self, d: Duration);
}

pub(crate) struct RealSys;

impl Sys for RealSys {
    fn sendmmsg(&mut self, fd: RawFd, msgs: &mut [libc::mmsghdr]) -> io::Result<usize> {
        // SAFETY: the headers' pointers (address, iovecs, control messages, payloads) are valid
        // for the duration of the call; see `Sender::send_mmsg`.
        let n = unsafe {
            libc::sendmmsg(
                fd,
                msgs.as_mut_ptr(),
                msgs.len() as _,
                libc::MSG_DONTWAIT as _,
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }

    fn wait_writable(&mut self, fd: RawFd, timeout: Duration) {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        // SAFETY: one valid pollfd. Errors (EINTR) just end the wait early; the caller retries.
        unsafe { libc::poll(&mut pfd, 1, timeout.as_millis().max(1) as libc::c_int) };
    }

    fn sleep(&mut self, d: Duration) {
        std::thread::sleep(d);
    }
}

/// A sender's syscall buffers. Their pointers are only meaningful during a send, which rewrites
/// them before every syscall.
#[derive(Default)]
pub(crate) struct Bufs {
    iov: Vec<libc::iovec>,
    hdrs: Vec<libc::mmsghdr>,
    cmsgs: Vec<Cmsg>,
}

// SAFETY: the raw pointers in `Bufs` are dangling between sends and never dereferenced then; a
// send fills them in from data it borrows for the call.
unsafe impl Send for Bufs {}

/// Whether a failed GSO send means the whole socket can't do GSO, rather than this one
/// super-datagram. See the crate docs.
fn gso_failure(errno: i32, gso_worked: bool) -> Option<bool> {
    match errno {
        libc::EIO | libc::ENOPROTOOPT | libc::EOPNOTSUPP => Some(true),
        libc::EINVAL => Some(!gso_worked),
        libc::EMSGSIZE => Some(false),
        _ => None,
    }
}

impl Sender {
    pub(crate) fn send_mmsg<S: Sys, P: AsRef<[u8]>>(
        &mut self,
        sys: &mut S,
        sock: &Socket,
        dst: SocketAddr,
        packets: &[P],
        stop: &dyn Fn() -> bool,
        stats: &mut SendStats,
    ) -> Result<(), Stopped> {
        let fd = sock.sock.as_raw_fd();
        let addr = socket2::SockAddr::from(dst);
        let lens = |range: core::ops::Range<usize>| packets[range].iter().map(|p| p.as_ref().len());

        let msgs = &mut self.msgs;
        msgs.clear();
        plan(lens(0..packets.len()), sock.mode() == Mode::Gso, 0, msgs);

        let Bufs { iov, hdrs, cmsgs } = &mut self.bufs;
        iov.clear();
        iov.extend(packets.iter().map(|p| {
            let p = p.as_ref();
            libc::iovec {
                iov_base: p.as_ptr().cast_mut().cast(),
                iov_len: p.len(),
            }
        }));
        // CMSG_SPACE is a const fn computing a size.
        let cmsg_space = unsafe { libc::CMSG_SPACE(size_of::<u16>() as u32) } as usize;
        debug_assert!(cmsg_space <= size_of::<Cmsg>());

        let mut next = 0;
        while next < msgs.len() {
            let window = &msgs[next..msgs.len().min(next + MAX_MSGS)];
            hdrs.clear();
            cmsgs.clear();
            cmsgs.resize(window.len(), Cmsg([0; 32]));
            for (m, cmsg) in window.iter().zip(cmsgs.iter_mut()) {
                // SAFETY: mmsghdr is plain old data; all-zero is a valid value.
                let mut h: libc::mmsghdr = unsafe { zeroed() };
                h.msg_hdr.msg_name = addr.as_ptr().cast_mut().cast();
                h.msg_hdr.msg_namelen = addr.len();
                // SAFETY: `m.first + m.n <= iov.len()`, by construction of the plan.
                h.msg_hdr.msg_iov = unsafe { iov.as_mut_ptr().add(m.first) };
                h.msg_hdr.msg_iovlen = m.n as _;
                if m.seg > 0 {
                    let c = cmsg.0.as_mut_ptr().cast::<libc::cmsghdr>();
                    // SAFETY: `cmsg` is aligned for and large enough for a cmsghdr plus a u16
                    // (checked above), and zeroed.
                    unsafe {
                        (*c).cmsg_len = libc::CMSG_LEN(size_of::<u16>() as u32) as _;
                        (*c).cmsg_level = libc::SOL_UDP;
                        (*c).cmsg_type = libc::UDP_SEGMENT;
                        ptr::write_unaligned(libc::CMSG_DATA(c).cast::<u16>(), m.seg as u16);
                    }
                    h.msg_hdr.msg_control = c.cast();
                    h.msg_hdr.msg_controllen = cmsg_space as _;
                }
                hdrs.push(h);
            }

            stats.syscalls += 1;
            let err = match sys.sendmmsg(fd, hdrs) {
                Ok(sent) if sent > 0 => {
                    for m in &msgs[next..next + sent] {
                        stats.msgs += 1;
                        stats.pkts += m.n as u64;
                        stats.bytes += m.bytes as u64;
                        if m.seg > 0 {
                            stats.gso_msgs += 1;
                            stats.gso_pkts += m.n as u64;
                            sock.gso_worked.store(true, Ordering::Relaxed);
                        }
                    }
                    next += sent;
                    continue;
                }
                // Only for an empty vector, which this never sends; treat it as a full socket.
                Ok(_) => libc::EAGAIN,
                Err(e) => match e.raw_os_error() {
                    Some(errno) => errno,
                    None => {
                        stats.errors += msgs[next].n as u64;
                        stats.last_error = Some(e);
                        next += 1;
                        continue;
                    }
                },
            };

            let m = msgs[next];
            let gso_failed = if m.seg > 0 {
                gso_failure(err, sock.gso_worked.load(Ordering::Relaxed))
            } else {
                None
            };
            match (err, gso_failed) {
                (libc::EINTR, _) => {}
                (libc::EAGAIN | libc::ENOBUFS, _) => {
                    if stop() {
                        return Err(Stopped { sent: m.first });
                    }
                    let start = Instant::now();
                    if err == libc::EAGAIN {
                        sys.wait_writable(fd, WAIT_SLICE);
                    } else {
                        sys.sleep(RETRY_SLEEP);
                    }
                    stats.waits += 1;
                    stats.blocked += start.elapsed();
                }
                (_, Some(permanent)) => {
                    stats.gso_fallbacks += 1;
                    // Resend as plain datagrams: just this super-datagram, or, giving up GSO,
                    // everything left.
                    let end = if permanent {
                        sock.disable_gso();
                        packets.len()
                    } else {
                        m.first + m.n
                    };
                    let rest = msgs.split_off(next);
                    plan(lens(m.first..end), false, m.first, msgs);
                    msgs.extend(rest.into_iter().skip_while(|r| r.first < end));
                }
                _ => {
                    stats.errors += m.n as u64;
                    stats.last_error = Some(io::Error::from_raw_os_error(err));
                    next += 1;
                }
            }
        }
        Ok(())
    }
}
