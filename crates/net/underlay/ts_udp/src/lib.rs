//! Batched UDP sends and receives for the direct underlay.
//!
//! # Sending
//!
//! A [`Socket`] wraps a UDP socket that any number of threads may send on at once. Each thread
//! sends with its own [`Sender`], which holds the buffers a send needs, so threads never wait for
//! each other. [`Sender::send`] sends a batch of datagrams to one destination in as few syscalls
//! as it can, depending on the socket's [`Mode`]:
//!
//! - [`Mode::Gso`] (Linux 4.18+): each run of consecutive datagrams of one length (the last of
//!   which may be shorter) becomes a single "super-datagram" of at most [`MAX_SEGMENTS`] segments
//!   and [`MAX_GSO_BYTES`] bytes, with a `UDP_SEGMENT` control message telling the kernel where to
//!   split it. Each segment is its own iovec, so nothing is copied. Up to [`MAX_MSGS`]
//!   super-datagrams go in each `sendmmsg`.
//! - [`Mode::Sendmmsg`] (Linux): up to [`MAX_MSGS`] datagrams per `sendmmsg`.
//! - [`Mode::SendTo`]: one `sendto` per datagram. The only mode on other platforms.
//!
//! The receiver sees the same datagrams, in the same order, in every mode.
//!
//! **Backpressure, not drops.** When the socket's send buffer is full (`EAGAIN`), the sender
//! waits for it to become writable and retries what's left; on `ENOBUFS` it sleeps briefly and
//! retries. Nothing is dropped because the socket is busy, and the time spent waiting is counted
//! in [`SendStats::blocked`]. So that a sender can't wait forever on a socket that is going away,
//! it waits in slices of at most [`WAIT_SLICE`] and asks the caller's `stop` function between
//! them whether to give up; if so, [`Sender::send`] returns [`Stopped`] with how far it got.
//!
//! **Errors** other than those are per datagram, as with `sendto`: the datagram (or
//! super-datagram) that failed is dropped and counted in [`SendStats::errors`], and the rest of
//! the batch is still sent.
//!
//! **GSO fallback.** GSO can be unavailable in ways only a send reveals: a device or route that
//! can't checksum-offload or segment (`EIO`), a socket option that rules it out (`EINVAL`), an old
//! kernel (`ENOPROTOOPT`). When a super-datagram fails like that, its datagrams are sent again
//! without GSO, and the socket switches to [`Mode::Sendmmsg`] for good, for every sender. The
//! exceptions are `EMSGSIZE`, and `EINVAL` on a socket where GSO has already worked: those can
//! come from one destination's path MTU, so only that super-datagram is resent without GSO. Each
//! resend is counted in [`SendStats::gso_fallbacks`].
//!
//! # Receiving
//!
//! A [`Receiver`] reads a socket in batches, from one thread (or task) at a time. Each
//! [`Receiver::recv`] reads up to a given number of *messages*, depending on its [`RecvMode`]:
//!
//! - [`RecvMode::Gro`] (Linux 5.0+): one `recvmmsg` with `UDP_GRO` enabled on the socket. The
//!   kernel coalesces consecutive datagrams of one flow with the same length (the last of which
//!   may be shorter) into one message of up to 64 KiB, and a `UDP_GRO` control message gives
//!   the segment size, so a message holds an unknown number of datagrams until it's read. A
//!   datagram of a different length ends a run, so small control datagrams (disco, STUN) mixed
//!   in with bulk traffic arrive as messages of their own.
//! - [`RecvMode::Recvmmsg`] (Linux): one `recvmmsg`, a datagram per message. Used when the
//!   kernel doesn't know `UDP_GRO`.
//! - [`RecvMode::RecvFrom`]: one `recv_from` per datagram, until the socket is empty or the
//!   batch is full. The only mode on other platforms, and the fallback if `recvmmsg` is
//!   unavailable (`ENOSYS`), counted in [`RecvStats::fallbacks`].
//!
//! Every mode delivers the same datagrams, in order, each with its source address.
//!
//! # Memory
//!
//! Each message is received into its own slab of [`SLAB_LEN`] (64 KiB) bytes. A message of at
//! least [`COPY_BELOW`] (32 KiB) bytes is split into its datagrams without copying: each is a
//! `BytesMut` that shares the slab, and the slab is freed (or reused) only once all of them have
//! been dropped. Shorter messages, which includes every datagram that GRO didn't coalesce, are
//! copied into buffers of their own and the slab is reused at once, so the zero-copy path can't
//! pin 64 KiB for a 100-byte datagram.
//!
//! So while every datagram of a message is alive, the memory held is at most 2× their bytes.
//! The worst case is a consumer that keeps one datagram of a message and drops the rest: that
//! datagram keeps the whole 64 KiB slab alive. Bounded either way by 64 KiB per live received
//! datagram; anything holding received datagrams for long should copy them.
//!
//! A receiver also holds up to [`Receiver::max_msgs`] slabs to read into, and as many again of
//! split slabs waiting to be reused: at most `2 × max_msgs × 64 KiB` (4 MiB with 32 messages per
//! call) of its own, besides what consumers hold. Reuse only checks the oldest split slab, since
//! consumers usually finish with datagrams in the order they arrived; when it's still in use, a
//! new slab is allocated ([`RecvStats::slab_allocs`]).

use std::{
    io,
    net::{SocketAddr, UdpSocket},
    sync::atomic::{AtomicBool, AtomicU8, Ordering},
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
mod linux;
mod recv;
#[cfg(target_os = "linux")]
mod recv_linux;

pub use recv::{COPY_BELOW, MAX_RECV_MSGS, Receiver, RecvMode, RecvStats, SLAB_LEN};

/// Most segments in one GSO super-datagram. Linux's `UDP_MAX_SEGMENTS` is 64 on every kernel with
/// GSO (newer ones allow 128).
pub const MAX_SEGMENTS: usize = 64;

/// Most bytes in one GSO super-datagram, a little under the 65507 bytes a UDP datagram over IPv4
/// can carry.
pub const MAX_GSO_BYTES: usize = 65000;

/// Most messages (datagrams or super-datagrams) per `sendmmsg`.
pub const MAX_MSGS: usize = 64;

/// The longest a sender waits for a full socket before asking its caller whether to stop.
pub const WAIT_SLICE: Duration = Duration::from_millis(50);

/// How long a sender sleeps after `ENOBUFS` (or, with [`Mode::SendTo`] on platforms without
/// `poll`, after a send would have blocked) before retrying.
pub const RETRY_SLEEP: Duration = Duration::from_micros(100);

/// How a [`Socket`] sends batches. See the [crate docs](crate).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// GSO super-datagrams, several per `sendmmsg`.
    Gso,
    /// One datagram per message, several per `sendmmsg`.
    Sendmmsg,
    /// One `sendto` per datagram.
    SendTo,
}

impl Mode {
    fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Gso,
            1 => Self::Sendmmsg,
            _ => Self::SendTo,
        }
    }
}

/// A UDP socket that many threads can send batches on. See the [crate docs](crate).
#[derive(Debug)]
pub struct Socket {
    sock: UdpSocket,
    mode: AtomicU8,
    /// Set once a GSO send has succeeded on this socket.
    #[cfg_attr(not(target_os = "linux"), expect(dead_code))]
    gso_worked: AtomicBool,
}

impl Socket {
    /// Wrap `sock`, sending in `mode` or the best mode this platform supports below it: on
    /// Linux, GSO falls back to `sendmmsg` if the kernel doesn't know `UDP_SEGMENT`; elsewhere
    /// everything is [`Mode::SendTo`].
    ///
    /// `sock` should be non-blocking, or the senders block in the kernel instead of waiting in a
    /// way their `stop` function can interrupt. On Linux sends never block either way. It may be a
    /// duplicate of a socket used elsewhere, such as one also read by a tokio task.
    pub fn new(sock: UdpSocket, mode: Mode) -> Self {
        let mode = Self::supported(&sock, mode);
        Self {
            sock,
            mode: AtomicU8::new(mode as u8),
            gso_worked: AtomicBool::new(false),
        }
    }

    #[cfg(target_os = "linux")]
    fn supported(sock: &UdpSocket, mode: Mode) -> Mode {
        if mode == Mode::Gso && !linux::gso_supported(sock) {
            Mode::Sendmmsg
        } else {
            mode
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn supported(_: &UdpSocket, _: Mode) -> Mode {
        Mode::SendTo
    }

    /// How the socket sends now. GSO may have been given up since it was created.
    pub fn mode(&self) -> Mode {
        Mode::from_u8(self.mode.load(Ordering::Relaxed))
    }

    /// The wrapped socket.
    pub fn get_ref(&self) -> &UdpSocket {
        &self.sock
    }

    /// Give up GSO for good, for every sender.
    #[cfg_attr(not(target_os = "linux"), expect(dead_code))]
    fn disable_gso(&self) {
        // Only from GSO: never upgrade a socket that was made `SendTo`.
        let _ = self.mode.compare_exchange(
            Mode::Gso as u8,
            Mode::Sendmmsg as u8,
            Ordering::Relaxed,
            Ordering::Relaxed,
        );
    }
}

/// What [`Sender::send`] did, added to on every call.
///
/// A sender's caller typically keeps one of these per thread and copies it into its own metrics
/// now and then.
#[derive(Debug, Default)]
pub struct SendStats {
    /// Send syscalls made, including failed ones and ones that would have blocked.
    pub syscalls: u64,
    /// Messages the kernel accepted: datagrams, or GSO super-datagrams.
    pub msgs: u64,
    /// Datagrams sent, counting each segment of a super-datagram.
    pub pkts: u64,
    /// Bytes sent, in UDP payloads.
    pub bytes: u64,
    /// GSO super-datagrams sent (messages of more than one segment).
    pub gso_msgs: u64,
    /// Datagrams sent in GSO super-datagrams. Divided by [`Self::gso_msgs`], segments per
    /// super-datagram.
    pub gso_pkts: u64,
    /// Super-datagrams that failed as GSO and were resent as plain datagrams. See the
    /// [crate docs](crate).
    pub gso_fallbacks: u64,
    /// Datagrams dropped because sending them failed (other than with a full buffer).
    pub errors: u64,
    /// The last such error.
    pub last_error: Option<io::Error>,
    /// Times a send waited for room in the socket (or, after `ENOBUFS`, slept).
    pub waits: u64,
    /// Time spent in those waits.
    pub blocked: Duration,
}

/// [`Sender::send`] gave up waiting for a full socket because its caller asked it to stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stopped {
    /// How many of the batch's datagrams were handled (sent, or dropped with an error) before it
    /// stopped. The rest weren't sent.
    pub sent: usize,
}

/// One thread's sending state for [`Socket`]s: reusable buffers. See the [crate docs](crate).
#[derive(Default)]
pub struct Sender {
    /// The batch's plan, reused between calls.
    #[cfg(target_os = "linux")]
    msgs: Vec<Msg>,
    #[cfg(target_os = "linux")]
    bufs: linux::Bufs,
}

impl core::fmt::Debug for Sender {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sender").finish_non_exhaustive()
    }
}

impl Sender {
    /// A sender with empty buffers; they grow to the largest batch sent.
    pub fn new() -> Self {
        Self::default()
    }

    /// Send `packets` to `dst` on `sock`, in order, waiting while the socket is full.
    ///
    /// Returns once every datagram has been handed to the kernel or dropped with an error
    /// (counted in `stats`), or with [`Stopped`] if `stop` returned true while waiting for room.
    /// `stop` is only called before waiting, so it may be relatively slow.
    pub fn send<P: AsRef<[u8]>>(
        &mut self,
        sock: &Socket,
        dst: SocketAddr,
        packets: &[P],
        stop: &dyn Fn() -> bool,
        stats: &mut SendStats,
    ) -> Result<(), Stopped> {
        match sock.mode() {
            #[cfg(target_os = "linux")]
            Mode::Gso | Mode::Sendmmsg => {
                self.send_mmsg(&mut linux::RealSys, sock, dst, packets, stop, stats)
            }
            _ => send_each(sock, dst, packets, stop, stats),
        }
    }
}

/// One message of a batch: datagrams `first..first + n`, sent as one GSO super-datagram of
/// `seg`-byte segments, or (when `seg` is 0, and then `n` is 1) as a plain datagram.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Msg {
    first: usize,
    n: usize,
    seg: usize,
    bytes: usize,
}

/// Split a batch with datagrams of lengths `lens` into messages, appending them to `out`.
///
/// With `gso`, a message is a run of consecutive datagrams of the first's length, ended by a
/// shorter datagram (which it includes), a longer one, [`MAX_SEGMENTS`] or [`MAX_GSO_BYTES`].
/// That is what `UDP_SEGMENT` can express: every segment but the last is exactly the segment
/// size. Without `gso`, each datagram is its own message.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn plan(
    lens: impl IntoIterator<Item = usize>,
    gso: bool,
    first: usize,
    out: &mut Vec<Msg>,
) {
    struct Run {
        msg: Msg,
        /// A shorter datagram ended the run.
        closed: bool,
    }
    let finish = |run: Run| {
        let mut msg = run.msg;
        if msg.n == 1 {
            msg.seg = 0;
        }
        msg
    };

    let mut run: Option<Run> = None;
    for (i, len) in lens.into_iter().enumerate() {
        if let Some(r) = run.as_mut()
            && gso
            && !r.closed
            && len > 0
            && len <= r.msg.seg
            && r.msg.n < MAX_SEGMENTS
            && r.msg.bytes + len <= MAX_GSO_BYTES
        {
            r.msg.n += 1;
            r.msg.bytes += len;
            r.closed = len < r.msg.seg;
            continue;
        }
        if let Some(r) = run.take() {
            out.push(finish(r));
        }
        run = Some(Run {
            msg: Msg {
                first: first + i,
                n: 1,
                seg: len,
                bytes: len,
            },
            closed: false,
        });
    }
    if let Some(r) = run {
        out.push(finish(r));
    }
}

/// [`Mode::SendTo`]: one `send_to` per datagram.
fn send_each<P: AsRef<[u8]>>(
    sock: &Socket,
    dst: SocketAddr,
    packets: &[P],
    stop: &dyn Fn() -> bool,
    stats: &mut SendStats,
) -> Result<(), Stopped> {
    for (i, p) in packets.iter().enumerate() {
        loop {
            stats.syscalls += 1;
            match sock.sock.send_to(p.as_ref(), dst) {
                Ok(n) => {
                    stats.msgs += 1;
                    stats.pkts += 1;
                    stats.bytes += n as u64;
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if stop() {
                        return Err(Stopped { sent: i });
                    }
                    let start = Instant::now();
                    std::thread::sleep(RETRY_SLEEP);
                    stats.waits += 1;
                    stats.blocked += start.elapsed();
                }
                Err(e) => {
                    stats.errors += 1;
                    stats.last_error = Some(e);
                    break;
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod recv_tests;
#[cfg(test)]
mod tests;
