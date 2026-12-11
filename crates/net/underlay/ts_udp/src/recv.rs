//! Batched receives: `recvmmsg` with UDP GRO, split into datagrams without copying.

use std::{collections::VecDeque, io, net::SocketAddr};

use bytes::BytesMut;
use socket2::SockRef;

#[cfg(target_os = "linux")]
use crate::recv_linux;

/// Size of the buffer each message is received into: room for the largest UDP datagram, and for
/// the largest message GRO builds (the kernel caps those at 64 KiB).
pub const SLAB_LEN: usize = 65536;

/// Messages shorter than this are copied out of their slab, which is then reused at once;
/// longer ones are split into datagrams that share the slab. So a slab is only ever kept alive
/// by datagrams that, when received, filled at least half of it. See the
/// [crate docs](crate#memory).
pub const COPY_BELOW: usize = SLAB_LEN / 2;

/// Most messages one [`Receiver::recv`] call can ask for (Linux's `UIO_MAXIOV`, the `recvmmsg`
/// limit).
pub const MAX_RECV_MSGS: usize = 1024;

/// How a [`Receiver`] reads a socket. See the [crate docs](crate#receiving).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecvMode {
    /// `recvmmsg` with UDP GRO enabled: each message may hold several datagrams.
    Gro,
    /// `recvmmsg`, one datagram per message.
    Recvmmsg,
    /// One `recvfrom` per datagram.
    RecvFrom,
}

/// What [`Receiver::recv`] did, added to on every call.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RecvStats {
    /// Receive syscalls made, including ones that found nothing to read and failed ones.
    pub syscalls: u64,
    /// Messages read: datagrams, or GRO messages holding several.
    pub msgs: u64,
    /// Datagrams delivered, counting each segment of a GRO message.
    pub pkts: u64,
    /// Bytes delivered, in UDP payloads.
    pub bytes: u64,
    /// GRO messages read that held more than one datagram.
    pub gro_msgs: u64,
    /// Datagrams in `gro_msgs`. Divided by [`Self::gro_msgs`], segments per coalesced message.
    pub gro_pkts: u64,
    /// Messages copied out of their slab because they were shorter than [`COPY_BELOW`]. The
    /// rest were split without copying.
    pub copied_msgs: u64,
    /// Slabs allocated because no earlier one was free to reuse.
    pub slab_allocs: u64,
    /// Messages dropped because they didn't fit a slab or their control data was cut short, or
    /// because their source address couldn't be read. Never expected.
    pub dropped: u64,
    /// Times the receiver switched to a simpler [`RecvMode`] because the kernel refused the one
    /// it was using.
    pub fallbacks: u64,
}

/// One thread's state for reading a UDP socket in batches. See the [crate docs](crate#receiving).
pub struct Receiver {
    mode: RecvMode,
    max_msgs: usize,
    /// The slabs the next call reads into, one per message. Each is empty, with at least
    /// [`SLAB_LEN`] bytes of room, or (after it was split) no room until refilled from `pool`.
    pub(crate) slabs: Vec<BytesMut>,
    pool: Pool,
    /// An error a call hit after it had already read something, reported by the next call.
    pending: Option<io::Error>,
    #[cfg(target_os = "linux")]
    pub(crate) bufs: recv_linux::Bufs,
}

impl core::fmt::Debug for Receiver {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Receiver")
            .field("mode", &self.mode)
            .field("max_msgs", &self.max_msgs)
            .finish_non_exhaustive()
    }
}

impl Receiver {
    /// A receiver for `sock`, reading in `mode` or the best mode below it that the platform and
    /// socket support, at most `max_msgs` messages per call (clamped to `1..=`
    /// [`MAX_RECV_MSGS`]).
    ///
    /// With [`RecvMode::Gro`] this enables `UDP_GRO` on the socket, which affects every reader
    /// of it (including duplicates of its file descriptor): all of them must then handle
    /// coalesced messages, as a `Receiver` does in every mode. If the kernel doesn't know
    /// `UDP_GRO` (before Linux 5.0) the mode is [`RecvMode::Recvmmsg`]; off Linux it is always
    /// [`RecvMode::RecvFrom`].
    ///
    /// `sock` should be non-blocking. On Linux, `recv` never blocks either way.
    pub fn new(sock: SockRef<'_>, mode: RecvMode, max_msgs: usize) -> Self {
        #[cfg(target_os = "linux")]
        let mode = recv_linux::setup(&mut recv_linux::RealSys, &sock, mode);
        #[cfg(not(target_os = "linux"))]
        let mode = {
            let _ = (sock, mode);
            RecvMode::RecvFrom
        };
        Self::with_mode(mode, max_msgs)
    }

    /// A receiver for a socket already set up for `mode`.
    pub(crate) fn with_mode(mode: RecvMode, max_msgs: usize) -> Self {
        let max_msgs = max_msgs.clamp(1, MAX_RECV_MSGS);
        Self {
            mode,
            max_msgs,
            slabs: Vec::new(),
            pool: Pool {
                husks: VecDeque::new(),
                cap: max_msgs,
                reuse: true,
            },
            pending: None,
            #[cfg(target_os = "linux")]
            bufs: Default::default(),
        }
    }

    /// Never reuse slabs: allocate a fresh one for every message that was split. For comparing
    /// the two in benchmarks.
    #[doc(hidden)]
    pub fn without_slab_reuse(mut self) -> Self {
        self.pool.reuse = false;
        self.pool.husks.clear();
        self
    }

    /// How the receiver reads now. It may have fallen back since it was created.
    pub fn mode(&self) -> RecvMode {
        self.mode
    }

    /// The most messages one call reads.
    pub fn max_msgs(&self) -> usize {
        self.max_msgs
    }

    /// Read up to `max` messages (at most [`Self::max_msgs`]) from `sock`, appending each
    /// datagram they hold, with its source address, to `out` in the order received. Returns how
    /// many messages were read (including any dropped; see [`RecvStats::dropped`]), which is
    /// fewer than asked only if the socket had no more waiting or hit an error.
    ///
    /// Fails with [`io::ErrorKind::WouldBlock`] if nothing was waiting, and with any other error
    /// the socket reports. An error that comes after some messages were read is returned by the
    /// next call instead.
    pub fn recv(
        &mut self,
        sock: SockRef<'_>,
        max: usize,
        out: &mut Vec<(SocketAddr, BytesMut)>,
        stats: &mut RecvStats,
    ) -> io::Result<usize> {
        #[cfg(target_os = "linux")]
        return self.recv_with(&mut recv_linux::RealSys, &sock, max, out, stats);
        #[cfg(not(target_os = "linux"))]
        {
            if let Some(e) = self.pending.take() {
                return Err(e);
            }
            let max = max.clamp(1, self.max_msgs);
            self.recv_each(&sock, max, out, stats)
        }
    }

    /// [`Self::recv`], making syscalls through `sys`.
    #[cfg(target_os = "linux")]
    pub(crate) fn recv_with(
        &mut self,
        sys: &mut impl recv_linux::RecvSys,
        sock: &socket2::Socket,
        max: usize,
        out: &mut Vec<(SocketAddr, BytesMut)>,
        stats: &mut RecvStats,
    ) -> io::Result<usize> {
        if let Some(e) = self.pending.take() {
            return Err(e);
        }
        let max = max.clamp(1, self.max_msgs);
        if self.mode == RecvMode::RecvFrom {
            return self.recv_each(sock, max, out, stats);
        }
        match self.recv_mmsg(sys, sock, max, out, stats) {
            Err(e) if recv_linux::mmsg_unsupported(&e) => {
                self.mode = RecvMode::RecvFrom;
                stats.fallbacks += 1;
                self.recv_each(sock, max, out, stats)
            }
            r => r,
        }
    }

    /// Make sure the first `n` slabs have room for a message.
    pub(crate) fn fill(&mut self, n: usize, stats: &mut RecvStats) {
        if self.slabs.len() < n {
            self.slabs.resize_with(n, BytesMut::new);
        }
        for slab in &mut self.slabs[..n] {
            debug_assert!(slab.is_empty());
            if slab.capacity() < SLAB_LEN {
                *slab = self.pool.take(stats);
            }
        }
    }

    /// Deliver the `len` bytes received into slab `i`, of `seg`-byte datagrams (0: one
    /// datagram), from `src`.
    pub(crate) fn deliver(
        &mut self,
        i: usize,
        len: usize,
        seg: usize,
        src: SocketAddr,
        out: &mut Vec<(SocketAddr, BytesMut)>,
        stats: &mut RecvStats,
    ) {
        let slab = &mut self.slabs[i];
        assert!(len <= slab.capacity());
        // SAFETY: the kernel wrote `len` bytes into the slab's spare capacity, which starts at
        // its (empty) beginning.
        unsafe { slab.set_len(len) };

        let seg = if seg == 0 || seg > len { len } else { seg };
        let segs = if len == 0 { 1 } else { len.div_ceil(seg) };
        stats.msgs += 1;
        stats.pkts += segs as u64;
        stats.bytes += len as u64;
        if segs > 1 {
            stats.gro_msgs += 1;
            stats.gro_pkts += segs as u64;
        }

        if len < COPY_BELOW {
            stats.copied_msgs += 1;
            if len == 0 {
                out.push((src, BytesMut::new()));
            } else {
                out.extend(slab.chunks(seg).map(|d| (src, BytesMut::from(d))));
            }
            slab.clear();
        } else {
            while slab.len() > seg {
                out.push((src, slab.split_to(seg)));
            }
            out.push((src, slab.split()));
            self.pool.retire(core::mem::take(slab));
        }
    }

    /// [`RecvMode::RecvFrom`]: one `recv_from` per datagram.
    fn recv_each(
        &mut self,
        sock: &socket2::Socket,
        max: usize,
        out: &mut Vec<(SocketAddr, BytesMut)>,
        stats: &mut RecvStats,
    ) -> io::Result<usize> {
        let mut got = 0;
        while got < max {
            self.fill(1, stats);
            stats.syscalls += 1;
            match sock.recv_from(self.slabs[0].spare_capacity_mut()) {
                Ok((len, addr)) => {
                    got += 1;
                    match addr.as_socket() {
                        Some(src) => self.deliver(0, len, 0, src, out, stats),
                        None => stats.dropped += 1,
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if got > 0 => {
                    if e.kind() != io::ErrorKind::WouldBlock {
                        self.pending = Some(e);
                    }
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(got)
    }
}

/// Slabs that were split, oldest first, kept so they can be reused once every datagram cut
/// from them has been dropped.
///
/// Consumers tend to finish with datagrams in the order they were received, so only the oldest
/// is checked. At most `cap` are kept; beyond that the oldest is let go, and is freed when its
/// last datagram is.
struct Pool {
    husks: VecDeque<BytesMut>,
    cap: usize,
    reuse: bool,
}

impl Pool {
    /// An empty slab with room for [`SLAB_LEN`] bytes: the oldest husk if it's free, or a new
    /// one.
    fn take(&mut self, stats: &mut RecvStats) -> BytesMut {
        if let Some(husk) = self.husks.front_mut()
            && husk.try_reclaim(SLAB_LEN)
        {
            return self.husks.pop_front().unwrap_or_default();
        }
        stats.slab_allocs += 1;
        BytesMut::with_capacity(SLAB_LEN)
    }

    /// Keep the remains of a slab that was split.
    fn retire(&mut self, husk: BytesMut) {
        if !self.reuse {
            return;
        }
        self.husks.push_back(husk);
        if self.husks.len() > self.cap {
            self.husks.pop_front();
        }
    }
}
