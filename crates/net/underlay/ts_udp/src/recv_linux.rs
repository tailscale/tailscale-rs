//! `recvmmsg`, with and without `UDP_GRO`.

use std::{
    io,
    mem::{size_of, zeroed},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    os::fd::{AsRawFd, RawFd},
    ptr,
};

use bytes::BytesMut;

use crate::{Receiver, RecvMode, RecvStats, SLAB_LEN};

/// Room for a message's control data: a `UDP_GRO` control message (a c_int), with space to
/// spare, aligned for `cmsghdr`.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub(crate) struct Cmsg(pub(crate) [u8; 64]);

/// The syscalls a receive makes, so tests can script the kernel's answers.
pub(crate) trait RecvSys {
    /// `setsockopt(fd, SOL_UDP, UDP_GRO, on)`.
    fn set_gro(&mut self, fd: RawFd, on: bool) -> io::Result<()>;
    /// `recvmmsg(fd, msgs, MSG_DONTWAIT, NULL)`: how many messages were received.
    fn recvmmsg(&mut self, fd: RawFd, msgs: &mut [libc::mmsghdr]) -> io::Result<usize>;
}

pub(crate) struct RealSys;

impl RecvSys for RealSys {
    fn set_gro(&mut self, fd: RawFd, on: bool) -> io::Result<()> {
        let val = libc::c_int::from(on);
        // SAFETY: a valid fd and c_int.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_UDP,
                libc::UDP_GRO,
                (&raw const val).cast(),
                size_of::<libc::c_int>() as _,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    fn recvmmsg(&mut self, fd: RawFd, msgs: &mut [libc::mmsghdr]) -> io::Result<usize> {
        // SAFETY: the headers' pointers (addresses, iovecs, control buffers) are valid for the
        // duration of the call; see `Receiver::recv_mmsg`.
        let n = unsafe {
            libc::recvmmsg(
                fd,
                msgs.as_mut_ptr(),
                msgs.len() as _,
                libc::MSG_DONTWAIT as _,
                ptr::null_mut(),
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    }
}

/// Turn GRO on for [`RecvMode::Gro`], falling back to [`RecvMode::Recvmmsg`] if the kernel
/// doesn't know it, and off otherwise (best effort: a `Receiver` handles coalesced messages in
/// every mode, so this only saves work).
pub(crate) fn setup(sys: &mut impl RecvSys, sock: &socket2::Socket, mode: RecvMode) -> RecvMode {
    let fd = sock.as_raw_fd();
    match mode {
        RecvMode::Gro => match sys.set_gro(fd, true) {
            Ok(()) => RecvMode::Gro,
            Err(_) => RecvMode::Recvmmsg,
        },
        _ => {
            drop(sys.set_gro(fd, false));
            mode
        }
    }
}

/// Whether a `recvmmsg` failure means the syscall isn't available at all (an old kernel, or a
/// seccomp filter), so that the receiver should fall back to `recvfrom`.
pub(crate) fn mmsg_unsupported(e: &io::Error) -> bool {
    e.raw_os_error() == Some(libc::ENOSYS)
}

/// A receiver's syscall buffers. Their pointers are only meaningful during a receive, which
/// rewrites them before every syscall.
#[derive(Default)]
pub(crate) struct Bufs {
    iov: Vec<libc::iovec>,
    hdrs: Vec<libc::mmsghdr>,
    names: Vec<libc::sockaddr_storage>,
    cmsgs: Vec<Cmsg>,
}

// SAFETY: the raw pointers in `Bufs` are dangling between receives and never dereferenced then;
// a receive fills them in from buffers it borrows for the call.
unsafe impl Send for Bufs {}

/// The segment size of a GRO message, from its `UDP_GRO` control message, or 0 if it has none
/// (a single datagram).
pub(crate) fn gro_segment(hdr: &libc::msghdr) -> usize {
    if hdr.msg_control.is_null() {
        return 0;
    }
    // SAFETY: `hdr` was filled in by recvmmsg; its control buffer is valid, and
    // `msg_controllen` bounds the walk.
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(hdr);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_UDP && (*c).cmsg_type == libc::UDP_GRO {
                let seg = ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>());
                return seg.max(0) as usize;
            }
            c = libc::CMSG_NXTHDR(hdr, c);
        }
    }
    0
}

/// The address the kernel wrote into `name`, if it's IPv4 or IPv6.
pub(crate) fn socket_addr(
    name: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> Option<SocketAddr> {
    let len = len as usize;
    match libc::c_int::from(name.ss_family) {
        libc::AF_INET if len >= size_of::<libc::sockaddr_in>() => {
            // SAFETY: the family says it's a sockaddr_in, and storage is aligned for it.
            let a = unsafe { &*ptr::from_ref(name).cast::<libc::sockaddr_in>() };
            Some(SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(u32::from_be(a.sin_addr.s_addr)),
                u16::from_be(a.sin_port),
            )))
        }
        libc::AF_INET6 if len >= size_of::<libc::sockaddr_in6>() => {
            // SAFETY: the family says it's a sockaddr_in6, and storage is aligned for it.
            let a = unsafe { &*ptr::from_ref(name).cast::<libc::sockaddr_in6>() };
            Some(SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(a.sin6_addr.s6_addr),
                u16::from_be(a.sin6_port),
                a.sin6_flowinfo,
                a.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

impl Receiver {
    /// [`RecvMode::Gro`] and [`RecvMode::Recvmmsg`]: one `recvmmsg` of up to `max` messages.
    pub(crate) fn recv_mmsg<S: RecvSys>(
        &mut self,
        sys: &mut S,
        sock: &socket2::Socket,
        max: usize,
        out: &mut Vec<(SocketAddr, BytesMut)>,
        stats: &mut RecvStats,
    ) -> io::Result<usize> {
        let fd = sock.as_raw_fd();
        self.fill(max, stats);

        let Bufs {
            iov,
            hdrs,
            names,
            cmsgs,
        } = &mut self.bufs;
        iov.clear();
        iov.extend(self.slabs[..max].iter_mut().map(|slab| {
            let spare = slab.spare_capacity_mut();
            libc::iovec {
                iov_base: spare.as_mut_ptr().cast(),
                iov_len: spare.len().min(SLAB_LEN),
            }
        }));
        // SAFETY: sockaddr_storage is plain old data; all-zero is a valid value.
        names.resize(max, unsafe { zeroed() });
        cmsgs.resize(max, Cmsg([0; 64]));
        hdrs.clear();
        // Control data is always asked for: a socket may have GRO on even if this receiver
        // didn't turn it on (another reader of it did), and a coalesced message must be split
        // whatever the mode.
        for ((iov, name), cmsg) in iov.iter_mut().zip(names.iter_mut()).zip(cmsgs.iter_mut()) {
            // SAFETY: mmsghdr is plain old data; all-zero is a valid value.
            let mut h: libc::mmsghdr = unsafe { zeroed() };
            h.msg_hdr.msg_name = ptr::from_mut(name).cast();
            h.msg_hdr.msg_namelen = size_of::<libc::sockaddr_storage>() as _;
            h.msg_hdr.msg_iov = iov;
            h.msg_hdr.msg_iovlen = 1;
            h.msg_hdr.msg_control = cmsg.0.as_mut_ptr().cast();
            h.msg_hdr.msg_controllen = size_of::<Cmsg>() as _;
            hdrs.push(h);
        }

        let got = loop {
            stats.syscalls += 1;
            match sys.recvmmsg(fd, &mut hdrs[..]) {
                // Only for an empty vector, which this never asks for; treat it as nothing
                // waiting.
                Ok(0) => return Err(io::ErrorKind::WouldBlock.into()),
                Ok(got) => break got.min(max),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        };

        for i in 0..got {
            let h = &self.bufs.hdrs[i];
            let len = h.msg_len as usize;
            let flags = h.msg_hdr.msg_flags;
            let seg = gro_segment(&h.msg_hdr);
            let src = socket_addr(&self.bufs.names[i], h.msg_hdr.msg_namelen);
            match src {
                Some(src) if flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) == 0 => {
                    self.deliver(i, len, seg, src, out, stats);
                }
                _ => {
                    stats.msgs += 1;
                    stats.dropped += 1;
                }
            }
        }
        Ok(got)
    }
}
