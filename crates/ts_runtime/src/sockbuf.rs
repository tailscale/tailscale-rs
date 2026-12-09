//! Kernel socket buffer sizing for the direct UDP underlay sockets.
//!
//! The OS defaults (212992 bytes on Linux) hold only a dozen or so jumbo datagrams, so a burst
//! from a peer overflows the receive buffer and the kernel drops the rest. We ask for much larger
//! buffers, as the Go client does.
//!
//! On Linux, `SO_RCVBUFFORCE` / `SO_SNDBUFFORCE` bypass `net.core.rmem_max` / `wmem_max` when the
//! process has `CAP_NET_ADMIN`. Without it they fail with `EPERM` and we fall back to
//! `SO_RCVBUF` / `SO_SNDBUF`, which the kernel silently caps at those sysctls. Failures never stop
//! socket setup; they're only logged.

use std::io;

use socket2::SockRef;
use tokio::net::UdpSocket;

/// The buffer size requested when the benchmark setting doesn't override it: 7 MiB, matching the
/// Go client's `socketBufferSize`.
pub(crate) const DEFAULT_SOCKET_BUFFER_SIZE: usize = 7 << 20;

/// Smallest size the portable fallback will try before giving up.
const MIN_FALLBACK_SIZE: usize = 64 << 10;

/// Linux reports twice the requested size, since it counts bookkeeping overhead.
const REPORTED_FACTOR: usize = if cfg!(target_os = "linux") { 2 } else { 1 };

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Direction {
    Recv,
    Send,
}

/// The outcome of sizing one direction of a socket's buffers.
#[derive(Debug)]
struct Outcome {
    /// Whether the size was set with `SO_{RCV,SND}BUFFORCE`.
    forced: bool,
    /// The size the kernel reports after setting it (doubled on Linux).
    reported: io::Result<usize>,
}

impl Outcome {
    /// Whether the buffer ended up far (more than 4x) smaller than requested.
    fn far_below(&self, requested: usize) -> bool {
        match self.reported {
            Ok(reported) => reported / REPORTED_FACTOR < requested / 4,
            Err(_) => true,
        }
    }
}

/// Request `size`-byte kernel receive and send buffers for `sock`, logging the sizes it ends up
/// with. `label` identifies the socket in the log.
pub(crate) fn configure(sock: &UdpSocket, size: usize, label: &str) {
    let sock = SockRef::from(sock);
    let recv = set_buffer(&sock, Direction::Recv, size);
    let send = set_buffer(&sock, Direction::Send, size);

    let far_below = recv.far_below(size) || send.far_below(size);
    // Log what the kernel reports alongside the usable size (half of it on Linux).
    let usable = |o: &Outcome| o.reported.as_ref().ok().map(|r| r / REPORTED_FACTOR);
    macro_rules! log {
        ($level:ident, $msg:literal) => {
            tracing::$level!(
                socket = label,
                requested = size,
                recv_reported = ?recv.reported,
                recv_usable = ?usable(&recv),
                recv_forced = recv.forced,
                send_reported = ?send.reported,
                send_usable = ?usable(&send),
                send_forced = send.forced,
                $msg
            )
        };
    }
    if far_below {
        log!(
            warn,
            "direct udp socket buffers are far below the requested size; raise \
             net.core.rmem_max and net.core.wmem_max (or grant CAP_NET_ADMIN) to avoid drops"
        );
    } else {
        log!(info, "direct udp socket buffers set");
    }
}

fn set_buffer(sock: &SockRef<'_>, dir: Direction, size: usize) -> Outcome {
    let forced = set_forced(sock, dir, size);
    if !forced {
        set_portable(sock, dir, size);
    }

    let reported = match dir {
        Direction::Recv => sock.recv_buffer_size(),
        Direction::Send => sock.send_buffer_size(),
    };
    Outcome { forced, reported }
}

/// Try `SO_{RCV,SND}BUFFORCE`, which needs `CAP_NET_ADMIN`. Returns whether it worked.
#[cfg(target_os = "linux")]
fn set_forced(sock: &SockRef<'_>, dir: Direction, size: usize) -> bool {
    use std::os::fd::AsRawFd;

    let opt = match dir {
        Direction::Recv => libc::SO_RCVBUFFORCE,
        Direction::Send => libc::SO_SNDBUFFORCE,
    };
    let val = libc::c_int::try_from(size).unwrap_or(libc::c_int::MAX);
    // SAFETY: the fd is open for the lifetime of `sock`, and `val` is a `c_int` whose address and
    // size we pass as the option value.
    let ret = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            opt,
            (&raw const val).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if ret == 0 {
        return true;
    }

    let err = io::Error::last_os_error();
    // EPERM just means we lack CAP_NET_ADMIN, the usual case.
    if err.raw_os_error() != Some(libc::EPERM) {
        tracing::debug!(?dir, %err, "forcing socket buffer size failed");
    }
    false
}

#[cfg(not(target_os = "linux"))]
fn set_forced(_: &SockRef<'_>, _: Direction, _: usize) -> bool {
    false
}

/// Set the size with `SO_{RCV,SND}BUF`. Linux and Windows clamp oversized requests, but macOS and
/// the BSDs reject anything above `kern.ipc.maxsockbuf`, so halve the size until it's accepted.
fn set_portable(sock: &SockRef<'_>, dir: Direction, size: usize) {
    let mut try_size = size;
    loop {
        let res = match dir {
            Direction::Recv => sock.set_recv_buffer_size(try_size),
            Direction::Send => sock.set_send_buffer_size(try_size),
        };
        match res {
            Ok(()) => return,
            Err(err) if try_size / 2 < MIN_FALLBACK_SIZE => {
                tracing::debug!(?dir, size = try_size, %err, "setting socket buffer size failed");
                return;
            }
            Err(_) => try_size /= 2,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn bind() -> UdpSocket {
        UdpSocket::bind("127.0.0.1:0").await.unwrap()
    }

    /// Raising the buffers never fails and never shrinks them. On Linux the result is strictly
    /// larger than the default even unprivileged, since `rmem_max` / `wmem_max` are at least the
    /// defaults and the kernel reports twice what was set.
    #[tokio::test]
    async fn raises_buffers() {
        let sock = bind().await;
        let sref = SockRef::from(&sock);
        let (recv_before, send_before) = (
            sref.recv_buffer_size().unwrap(),
            sref.send_buffer_size().unwrap(),
        );

        for dir in [Direction::Recv, Direction::Send] {
            let before = match dir {
                Direction::Recv => recv_before,
                Direction::Send => send_before,
            };
            let after = set_buffer(&sref, dir, DEFAULT_SOCKET_BUFFER_SIZE)
                .reported
                .unwrap();
            if cfg!(target_os = "linux") {
                assert!(after > before, "{dir:?}: {after} <= {before}");
            } else {
                assert!(after >= before, "{dir:?}: {after} < {before}");
            }
        }
    }

    #[test]
    fn far_below() {
        let outcome = |reported| Outcome {
            forced: false,
            reported: Ok(reported * REPORTED_FACTOR),
        };
        assert!(!outcome(4 << 20).far_below(7 << 20));
        assert!(outcome(212992).far_below(7 << 20));
        assert!(
            Outcome {
                forced: false,
                reported: Err(io::ErrorKind::Other.into()),
            }
            .far_below(1)
        );
    }
}
