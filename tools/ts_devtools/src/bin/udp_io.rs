//! UDP I/O microbenchmark (Phase 0 bench C5).
//!
//! Compares ways of moving UDP datagrams through the kernel, to size the Phase 2 UDP path
//! before it's built:
//!
//! - `direct`: the current `ts_runtime` `direct.rs` pattern. Tokio `send_to` per packet; on
//!   receive, `readable()` followed by a `try_recv_from` loop until `WouldBlock`.
//! - `mmsg`: `sendmmsg` / `recvmmsg` (Linux only).
//! - `gso`: UDP GSO send (`UDP_SEGMENT`), received with `recvmmsg` (Linux only).
//! - `gro`: UDP GSO send, received with UDP GRO (`UDP_GRO`) and `recvmmsg` (Linux only).
//!
//! `--tx` and `--rx` override the send and receive halves of the chosen method independently.
//!
//! By default the sender and receiver run in one process over loopback. Use `--mode send` and
//! `--mode recv` to run them on two hosts. Each flow is one socket and one thread per side;
//! flow `i` uses port `addr.port() + i`.
//!
//! Throughput is counted in UDP payload bytes. CPU time is the user + sys time of the worker
//! threads (`getrusage(RUSAGE_THREAD)`), so `Gbit/s/core` is payload bits per CPU-second.

use std::{
    fmt::Write as _,
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use clap::{Parser, ValueEnum};

/// Default base port for flows.
const DEFAULT_PORT: u16 = 47000;

/// Receive buffer size per datagram, matching `direct.rs`.
const RX_BUF: usize = u16::MAX as usize;

/// How often a blocked receiver wakes up to check whether it should stop.
const RX_POLL: Duration = Duration::from_millis(100);

/// How long the loopback receiver keeps draining after the senders finish.
const DRAIN: Duration = Duration::from_millis(200);

/// Compare UDP I/O methods (send_to/try_recv, sendmmsg/recvmmsg, GSO, GRO).
#[derive(Debug, Clone, Parser)]
#[command(version)]
struct Args {
    /// Run both sides in this process over loopback, or only one side for a two-host run.
    #[arg(long, value_enum, default_value_t = Mode::Loopback)]
    mode: Mode,

    /// I/O method. Sets the default `--tx` and `--rx`. `all` runs each method in turn
    /// (loopback mode only).
    #[arg(long, short, value_enum, default_value_t = Method::Direct)]
    method: Method,

    /// Override the send half of `--method`.
    #[arg(long, value_enum)]
    tx: Option<TxMethod>,

    /// Override the receive half of `--method`.
    #[arg(long, value_enum)]
    rx: Option<RxMethod>,

    /// UDP payload size in bytes.
    #[arg(long, short = 's', default_value_t = 1200)]
    payload: usize,

    /// Messages per `sendmmsg`/`recvmmsg` call, and segments per GSO send.
    #[arg(long, short, default_value_t = 32)]
    batch: usize,

    /// How long the sender runs, in seconds.
    #[arg(long, short, default_value_t = 5.0)]
    duration: f64,

    /// Number of flows (socket pairs, one thread per socket).
    #[arg(long, short, default_value_t = 1)]
    flows: u16,

    /// Base address. Loopback: receiver address (default 127.0.0.1:47000). Recv: bind address
    /// (default 0.0.0.0:47000). Send: receiver address (required).
    #[arg(long, short)]
    addr: Option<SocketAddr>,

    /// Set SO_SNDBUF and SO_RCVBUF to this many bytes (the kernel may clamp or double it).
    #[arg(long)]
    sockbuf: Option<usize>,

    /// Recv mode: stop once no packets have arrived for this many seconds.
    #[arg(long, default_value_t = 2.0)]
    idle_timeout: f64,

    /// Print one JSON object per run instead of text.
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Mode {
    Loopback,
    Send,
    Recv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Method {
    /// `send_to` per packet / `readable()` + `try_recv_from` loop.
    Direct,
    /// `sendmmsg` / `recvmmsg`.
    Mmsg,
    /// GSO send / `recvmmsg`.
    Gso,
    /// GSO send / GRO receive.
    Gro,
    /// Run each of the above in turn.
    All,
}

impl Method {
    fn halves(self) -> (TxMethod, RxMethod) {
        match self {
            Method::Direct | Method::All => (TxMethod::SendTo, RxMethod::TryRecv),
            Method::Mmsg => (TxMethod::Sendmmsg, RxMethod::Recvmmsg),
            Method::Gso => (TxMethod::Gso, RxMethod::Recvmmsg),
            Method::Gro => (TxMethod::Gso, RxMethod::Gro),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum TxMethod {
    /// Tokio `send_to`, one packet per call.
    SendTo,
    /// `sendmmsg`, `--batch` packets per call.
    Sendmmsg,
    /// UDP GSO (`UDP_SEGMENT`), `--batch` segments per call.
    Gso,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum RxMethod {
    /// Tokio `readable()` then `try_recv_from` until `WouldBlock`.
    TryRecv,
    /// `recvmmsg`, up to `--batch` datagrams per call.
    Recvmmsg,
    /// `recvmmsg` with UDP GRO enabled; each datagram may hold several segments.
    Gro,
}

fn name<T: ValueEnum>(v: T) -> String {
    v.to_possible_value()
        .map(|p| p.get_name().to_owned())
        .unwrap_or_default()
}

/// Run parameters shared by every worker.
#[derive(Debug, Clone, Copy)]
struct Config {
    payload: usize,
    batch: usize,
}

/// Counters from one worker thread, or the sum over all of them.
#[derive(Debug, Default, Clone, Copy)]
struct Stats {
    packets: u64,
    bytes: u64,
    /// I/O syscalls made, including ones that returned `WouldBlock`.
    calls: u64,
    errors: u64,
    cpu: Option<Cpu>,
    first: Option<Instant>,
    last: Option<Instant>,
}

impl Stats {
    fn merge(&mut self, o: &Stats) {
        self.packets += o.packets;
        self.bytes += o.bytes;
        self.calls += o.calls;
        self.errors += o.errors;
        self.cpu = match (self.cpu, o.cpu) {
            (Some(a), Some(b)) => Some(Cpu {
                user: a.user + b.user,
                sys: a.sys + b.sys,
            }),
            (a, b) => a.or(b),
        };
        self.first = [self.first, o.first].into_iter().flatten().min();
        self.last = [self.last, o.last].into_iter().flatten().max();
    }

    fn record_rx(&mut self, packets: u64, bytes: u64) {
        if self.first.is_none() {
            self.first = Some(Instant::now());
        }
        self.packets += packets;
        self.bytes += bytes;
    }

    fn wall(&self) -> Duration {
        match (self.first, self.last) {
            (Some(f), Some(l)) => l.saturating_duration_since(f),
            _ => Duration::ZERO,
        }
    }
}

/// Thread CPU time.
#[derive(Debug, Default, Clone, Copy)]
struct Cpu {
    user: Duration,
    sys: Duration,
}

impl Cpu {
    fn total(&self) -> Duration {
        self.user + self.sys
    }
}

/// CPU time used so far by the calling thread.
#[cfg(target_os = "linux")]
fn thread_cpu() -> Option<Cpu> {
    // SAFETY: `ru` is a valid out-pointer for getrusage.
    let mut ru: libc::rusage = unsafe { core::mem::zeroed() };
    let rc = unsafe { libc::getrusage(libc::RUSAGE_THREAD, &mut ru) };
    if rc != 0 {
        return None;
    }
    let tv = |t: libc::timeval| {
        Duration::from_secs(t.tv_sec as u64) + Duration::from_micros(t.tv_usec as u64)
    };
    Some(Cpu {
        user: tv(ru.ru_utime),
        sys: tv(ru.ru_stime),
    })
}

/// CPU time used so far by the calling thread (not available on this platform).
#[cfg(not(target_os = "linux"))]
fn thread_cpu() -> Option<Cpu> {
    None
}

/// Whether a send/recv error is expected under load and should just be counted.
fn transient(e: &io::Error) -> bool {
    #[cfg(target_os = "linux")]
    if e.raw_os_error() == Some(libc::ENOBUFS) {
        return true;
    }
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionRefused | io::ErrorKind::Interrupted
    )
}

/// Shared receiver stop control.
struct RxStop {
    stop: AtomicBool,
    /// Recv mode: stop after this long with no packets (once some have arrived).
    idle: Option<Duration>,
}

impl RxStop {
    /// Returns true when the receiver should exit. Sets the shared flag on idle timeout so
    /// every flow stops together.
    fn check(&self, stats: &Stats) -> bool {
        if self.stop.load(Ordering::Relaxed) {
            return true;
        }
        if let (Some(idle), Some(last)) = (self.idle, stats.last)
            && last.elapsed() >= idle
        {
            self.stop.store(true, Ordering::Relaxed);
            return true;
        }
        false
    }
}

fn make_socket(bind: SocketAddr, sockbuf: Option<usize>) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};

    let s = Socket::new(Domain::for_address(bind), Type::DGRAM, Some(Protocol::UDP))?;
    if let Some(n) = sockbuf {
        s.set_send_buffer_size(n)?;
        s.set_recv_buffer_size(n)?;
    }
    s.bind(&bind.into())?;
    Ok(s.into())
}

fn unspecified_for(addr: SocketAddr) -> SocketAddr {
    let ip: IpAddr = match addr {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => std::net::Ipv6Addr::UNSPECIFIED.into(),
    };
    SocketAddr::new(ip, 0)
}

fn flow_addr(base: SocketAddr, i: u16) -> io::Result<SocketAddr> {
    let port = base
        .port()
        .checked_add(i)
        .ok_or_else(|| io::Error::other("flow port overflows u16"))?;
    Ok(SocketAddr::new(base.ip(), port))
}

/// Spawn a worker thread that measures its own CPU time around `f`.
fn spawn_worker(
    name: String,
    f: impl FnOnce(&mut Stats) -> io::Result<()> + Send + 'static,
) -> io::Result<thread::JoinHandle<io::Result<Stats>>> {
    thread::Builder::new().name(name).spawn(move || {
        let c0 = thread_cpu();
        let mut stats = Stats::default();
        f(&mut stats)?;
        stats.cpu = match (c0, thread_cpu()) {
            (Some(a), Some(b)) => Some(Cpu {
                user: b.user.saturating_sub(a.user),
                sys: b.sys.saturating_sub(a.sys),
            }),
            _ => None,
        };
        Ok(stats)
    })
}

fn join_all(handles: Vec<thread::JoinHandle<io::Result<Stats>>>) -> io::Result<Stats> {
    let mut total = Stats::default();
    for h in handles {
        let s = h
            .join()
            .map_err(|_| io::Error::other("worker thread panicked"))??;
        total.merge(&s);
    }
    Ok(total)
}

// ---------------------------------------------------------------------------------------------
// Portable: the current direct.rs pattern.

fn current_thread_rt() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

fn tx_send_to(
    sock: UdpSocket,
    dst: SocketAddr,
    cfg: Config,
    deadline: Instant,
    stats: &mut Stats,
) -> io::Result<()> {
    current_thread_rt()?.block_on(async {
        sock.set_nonblocking(true)?;
        let sock = tokio::net::UdpSocket::from_std(sock)?;
        let buf = vec![0u8; cfg.payload];
        stats.first = Some(Instant::now());
        loop {
            for _ in 0..64 {
                stats.calls += 1;
                match sock.send_to(&buf, dst).await {
                    Ok(n) => {
                        stats.packets += 1;
                        stats.bytes += n as u64;
                    }
                    Err(e) if transient(&e) => stats.errors += 1,
                    Err(e) => return Err(e),
                }
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        stats.last = Some(Instant::now());
        Ok(())
    })
}

fn rx_try_recv(sock: UdpSocket, stop: &RxStop, stats: &mut Stats) -> io::Result<()> {
    current_thread_rt()?.block_on(async {
        sock.set_nonblocking(true)?;
        let sock = tokio::net::UdpSocket::from_std(sock)?;
        let mut buf = vec![0u8; RX_BUF];
        while !stop.check(stats) {
            match tokio::time::timeout(RX_POLL, sock.readable()).await {
                Err(_) => continue,
                Ok(r) => r?,
            }
            let mut got = false;
            loop {
                stats.calls += 1;
                match sock.try_recv_from(&mut buf) {
                    Ok((n, _)) => {
                        stats.record_rx(1, n as u64);
                        got = true;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if transient(&e) => stats.errors += 1,
                    Err(e) => return Err(e),
                }
            }
            if got {
                stats.last = Some(Instant::now());
            }
        }
        Ok(())
    })
}

// ---------------------------------------------------------------------------------------------
// Linux: sendmmsg / recvmmsg / GSO / GRO.

#[cfg(target_os = "linux")]
mod linux {
    use std::{
        io,
        mem::{size_of, zeroed},
        net::{SocketAddr, UdpSocket},
        os::fd::AsRawFd,
        ptr,
        time::Instant,
    };

    use super::{Config, RX_BUF, RxStop, Stats, transient};

    /// Whether a blocking call returned because `SO_RCVTIMEO` expired.
    fn is_timeout(e: &io::Error) -> bool {
        matches!(
            e.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
        )
    }

    fn setsockopt_int(sock: &UdpSocket, level: i32, opt: i32, val: i32) -> io::Result<()> {
        // SAFETY: fd is valid for the lifetime of `sock`; `val` is a valid c_int.
        let rc = unsafe {
            libc::setsockopt(
                sock.as_raw_fd(),
                level,
                opt,
                (&val as *const i32).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    pub fn tx_sendmmsg(
        sock: UdpSocket,
        dst: SocketAddr,
        cfg: Config,
        deadline: Instant,
        stats: &mut Stats,
    ) -> io::Result<()> {
        let addr = socket2::SockAddr::from(dst);
        let buf = vec![0u8; cfg.payload];
        // Every message points at the same read-only payload buffer.
        let mut iovs: Vec<libc::iovec> = (0..cfg.batch)
            .map(|_| libc::iovec {
                iov_base: buf.as_ptr() as *mut _,
                iov_len: buf.len(),
            })
            .collect();
        let iov_ptr = iovs.as_mut_ptr();
        let mut msgs: Vec<libc::mmsghdr> = (0..cfg.batch)
            .map(|i| {
                // SAFETY: mmsghdr is plain old data; all-zero is a valid value.
                let mut m: libc::mmsghdr = unsafe { zeroed() };
                m.msg_hdr.msg_name = addr.as_ptr() as *mut _;
                m.msg_hdr.msg_namelen = addr.len();
                // SAFETY: `i < iovs.len()`, and `iovs` is never resized.
                m.msg_hdr.msg_iov = unsafe { iov_ptr.add(i) };
                m.msg_hdr.msg_iovlen = 1;
                m
            })
            .collect();

        let fd = sock.as_raw_fd();
        stats.first = Some(Instant::now());
        loop {
            stats.calls += 1;
            // SAFETY: `msgs` holds `batch` initialized headers whose pointers (`addr`, `iovs`,
            // `buf`) outlive the call.
            let n = unsafe { libc::sendmmsg(fd, msgs.as_mut_ptr(), msgs.len() as _, 0) };
            if n < 0 {
                let e = io::Error::last_os_error();
                if transient(&e) {
                    stats.errors += 1;
                } else {
                    return Err(e);
                }
            } else {
                stats.packets += n as u64;
                stats.bytes += n as u64 * cfg.payload as u64;
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        stats.last = Some(Instant::now());
        Ok(())
    }

    pub fn tx_gso(
        sock: UdpSocket,
        dst: SocketAddr,
        cfg: Config,
        deadline: Instant,
        stats: &mut Stats,
    ) -> io::Result<()> {
        setsockopt_int(&sock, libc::SOL_UDP, libc::UDP_SEGMENT, cfg.payload as i32)
            .map_err(|e| io::Error::new(e.kind(), format!("enabling UDP_SEGMENT: {e}")))?;
        let buf = vec![0u8; cfg.payload * cfg.batch];
        stats.first = Some(Instant::now());
        loop {
            stats.calls += 1;
            match sock.send_to(&buf, dst) {
                Ok(n) => {
                    stats.packets += n.div_ceil(cfg.payload) as u64;
                    stats.bytes += n as u64;
                }
                Err(e) if transient(&e) => stats.errors += 1,
                Err(e) => return Err(e),
            }
            if Instant::now() >= deadline {
                break;
            }
        }
        stats.last = Some(Instant::now());
        Ok(())
    }

    /// Room for one `UDP_GRO` control message (a c_int).
    const CMSG_LEN: usize = 64;

    pub fn rx_recvmmsg(
        sock: UdpSocket,
        cfg: Config,
        gro: bool,
        stop: &RxStop,
        stats: &mut Stats,
    ) -> io::Result<()> {
        if gro {
            setsockopt_int(&sock, libc::SOL_UDP, libc::UDP_GRO, 1)
                .map_err(|e| io::Error::new(e.kind(), format!("enabling UDP_GRO: {e}")))?;
        }
        sock.set_read_timeout(Some(super::RX_POLL))?;

        let n = cfg.batch;
        let mut bufs = vec![0u8; n * RX_BUF];
        let mut ctrl = vec![0u8; n * CMSG_LEN];
        let mut iovs: Vec<libc::iovec> = (0..n)
            .map(|i| libc::iovec {
                // SAFETY: `i * RX_BUF` is within `bufs`.
                iov_base: unsafe { bufs.as_mut_ptr().add(i * RX_BUF) }.cast(),
                iov_len: RX_BUF,
            })
            .collect();
        let iov_ptr = iovs.as_mut_ptr();
        let ctrl_ptr = ctrl.as_mut_ptr();
        let mut msgs: Vec<libc::mmsghdr> = (0..n)
            .map(|i| {
                // SAFETY: mmsghdr is plain old data; all-zero is a valid value.
                let mut m: libc::mmsghdr = unsafe { zeroed() };
                // SAFETY: indices are in bounds; neither vec is resized.
                m.msg_hdr.msg_iov = unsafe { iov_ptr.add(i) };
                m.msg_hdr.msg_iovlen = 1;
                if gro {
                    m.msg_hdr.msg_control = unsafe { ctrl_ptr.add(i * CMSG_LEN) }.cast();
                }
                m
            })
            .collect();

        let fd = sock.as_raw_fd();
        while !stop.check(stats) {
            for m in &mut msgs {
                m.msg_hdr.msg_controllen = if gro { CMSG_LEN as _ } else { 0 };
                m.msg_hdr.msg_flags = 0;
            }
            stats.calls += 1;
            // SAFETY: `msgs` holds `n` initialized headers whose buffers outlive the call.
            let got = unsafe {
                libc::recvmmsg(
                    fd,
                    msgs.as_mut_ptr(),
                    n as _,
                    libc::MSG_WAITFORONE as _,
                    ptr::null_mut(),
                )
            };
            if got < 0 {
                let e = io::Error::last_os_error();
                if is_timeout(&e) {
                    continue;
                } else if transient(&e) {
                    stats.errors += 1;
                    continue;
                }
                return Err(e);
            }
            for m in &msgs[..got as usize] {
                let len = m.msg_len as u64;
                let segs = if gro {
                    gro_segments(&m.msg_hdr, len)
                } else {
                    1
                };
                stats.record_rx(segs, len);
            }
            stats.last = Some(Instant::now());
        }
        Ok(())
    }

    /// Number of segments in a GRO-coalesced datagram of `len` bytes.
    fn gro_segments(hdr: &libc::msghdr, len: u64) -> u64 {
        // SAFETY: `hdr` was filled in by recvmmsg; its control buffer is valid and
        // `msg_controllen` bounds the walk.
        unsafe {
            let mut c = libc::CMSG_FIRSTHDR(hdr);
            while !c.is_null() {
                if (*c).cmsg_level == libc::SOL_UDP && (*c).cmsg_type == libc::UDP_GRO {
                    let seg = ptr::read_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>());
                    if seg > 0 {
                        return len.div_ceil(seg as u64).max(1);
                    }
                }
                c = libc::CMSG_NXTHDR(hdr, c);
            }
        }
        1
    }
}

// ---------------------------------------------------------------------------------------------
// Orchestration.

fn spawn_tx(
    tx: TxMethod,
    base: SocketAddr,
    flows: u16,
    cfg: Config,
    sockbuf: Option<usize>,
    deadline: Instant,
) -> io::Result<Vec<thread::JoinHandle<io::Result<Stats>>>> {
    (0..flows)
        .map(|i| {
            let dst = flow_addr(base, i)?;
            let sock = make_socket(unspecified_for(dst), sockbuf)?;
            spawn_worker(format!("tx{i}"), move |stats| match tx {
                TxMethod::SendTo => tx_send_to(sock, dst, cfg, deadline, stats),
                #[cfg(target_os = "linux")]
                TxMethod::Sendmmsg => linux::tx_sendmmsg(sock, dst, cfg, deadline, stats),
                #[cfg(target_os = "linux")]
                TxMethod::Gso => linux::tx_gso(sock, dst, cfg, deadline, stats),
                #[cfg(not(target_os = "linux"))]
                TxMethod::Sendmmsg | TxMethod::Gso => {
                    drop((sock, dst, cfg, deadline, stats));
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "this tx method requires Linux",
                    ))
                }
            })
        })
        .collect()
}

fn spawn_rx(
    rx: RxMethod,
    base: SocketAddr,
    flows: u16,
    cfg: Config,
    sockbuf: Option<usize>,
    stop: Arc<RxStop>,
) -> io::Result<Vec<thread::JoinHandle<io::Result<Stats>>>> {
    (0..flows)
        .map(|i| {
            let sock = make_socket(flow_addr(base, i)?, sockbuf)?;
            let stop = stop.clone();
            spawn_worker(format!("rx{i}"), move |stats| match rx {
                RxMethod::TryRecv => rx_try_recv(sock, &stop, stats),
                #[cfg(target_os = "linux")]
                RxMethod::Recvmmsg => linux::rx_recvmmsg(sock, cfg, false, &stop, stats),
                #[cfg(target_os = "linux")]
                RxMethod::Gro => linux::rx_recvmmsg(sock, cfg, true, &stop, stats),
                #[cfg(not(target_os = "linux"))]
                RxMethod::Recvmmsg | RxMethod::Gro => {
                    drop((sock, cfg, stop, stats));
                    Err(io::Error::new(
                        io::ErrorKind::Unsupported,
                        "this rx method requires Linux",
                    ))
                }
            })
        })
        .collect()
}

/// One benchmark run's parameters, for reporting.
struct Run {
    method: String,
    tx: TxMethod,
    rx: RxMethod,
    cfg: Config,
    flows: u16,
    duration: Duration,
}

fn run(
    args: &Args,
    method: String,
    tx: TxMethod,
    rx: RxMethod,
) -> io::Result<(Run, Option<Stats>, Option<Stats>)> {
    let cfg = Config {
        payload: args.payload,
        batch: args.batch,
    };
    let duration = Duration::from_secs_f64(args.duration);
    let run_info = Run {
        method,
        tx,
        rx,
        cfg,
        flows: args.flows,
        duration,
    };

    let (tx_stats, rx_stats) = match args.mode {
        Mode::Loopback => {
            let base = args
                .addr
                .unwrap_or((Ipv4Addr::LOCALHOST, DEFAULT_PORT).into());
            let stop = Arc::new(RxStop {
                stop: AtomicBool::new(false),
                idle: None,
            });
            let rxh = spawn_rx(rx, base, args.flows, cfg, args.sockbuf, stop.clone())?;
            let deadline = Instant::now() + duration;
            let txh = spawn_tx(tx, base, args.flows, cfg, args.sockbuf, deadline)?;
            let tx_res = join_all(txh);
            thread::sleep(DRAIN);
            stop.stop.store(true, Ordering::Relaxed);
            let rx_res = join_all(rxh);
            (Some(tx_res?), Some(rx_res?))
        }
        Mode::Send => {
            let base = args
                .addr
                .ok_or_else(|| io::Error::other("--mode send requires --addr"))?;
            let deadline = Instant::now() + duration;
            let txh = spawn_tx(tx, base, args.flows, cfg, args.sockbuf, deadline)?;
            (Some(join_all(txh)?), None)
        }
        Mode::Recv => {
            let base = args
                .addr
                .unwrap_or((Ipv4Addr::UNSPECIFIED, DEFAULT_PORT).into());
            let stop = Arc::new(RxStop {
                stop: AtomicBool::new(false),
                idle: Some(Duration::from_secs_f64(args.idle_timeout)),
            });
            let rxh = spawn_rx(rx, base, args.flows, cfg, args.sockbuf, stop)?;
            if !args.json {
                eprintln!(
                    "receiving on {base} ({} flow(s)); stops {}s after traffic ends",
                    args.flows, args.idle_timeout
                );
            }
            (None, Some(join_all(rxh)?))
        }
    };
    Ok((run_info, tx_stats, rx_stats))
}

/// Derived rates for one side.
struct Rates {
    wall_s: f64,
    pps: f64,
    gbps: f64,
    cpu_s: Option<f64>,
    cores: Option<f64>,
    gbps_per_core: Option<f64>,
    pkts_per_call: f64,
}

fn rates(s: &Stats) -> Rates {
    let wall_s = s.wall().as_secs_f64();
    let per_s = |v: f64| if wall_s > 0.0 { v / wall_s } else { 0.0 };
    let cpu_s = s.cpu.map(|c| c.total().as_secs_f64());
    let bits = s.bytes as f64 * 8.0;
    Rates {
        wall_s,
        pps: per_s(s.packets as f64),
        gbps: per_s(bits) / 1e9,
        cpu_s,
        cores: cpu_s.map(per_s),
        gbps_per_core: cpu_s.map(|c| if c > 0.0 { bits / c / 1e9 } else { 0.0 }),
        pkts_per_call: if s.calls > 0 {
            s.packets as f64 / s.calls as f64
        } else {
            0.0
        },
    }
}

fn fmt_opt(v: Option<f64>, prec: usize) -> String {
    v.map_or_else(|| "n/a".to_owned(), |v| format!("{v:.prec$}"))
}

fn print_text(run: &Run, tx: Option<&Stats>, rx: Option<&Stats>) {
    let mut header = format!("method={}", run.method);
    if tx.is_some() {
        let _ = write!(header, " tx={}", name(run.tx));
    }
    if rx.is_some() {
        let _ = write!(header, " rx={}", name(run.rx));
    }
    let _ = write!(
        header,
        " payload={} batch={} flows={}",
        run.cfg.payload, run.cfg.batch, run.flows
    );
    if tx.is_some() {
        let _ = write!(header, " duration={:.1}s", run.duration.as_secs_f64());
    }
    println!("{header}");
    for (side, s) in [("tx", tx), ("rx", rx)] {
        let Some(s) = s else { continue };
        let r = rates(s);
        let mut line = format!(
            "  {side}: {:>11} pkts {:>9.1} kpps {:>7.2} Gbit/s | cpu {}s ({} cores",
            s.packets,
            r.pps / 1e3,
            r.gbps,
            fmt_opt(r.cpu_s, 2),
            fmt_opt(r.cores, 2),
        );
        if let Some(c) = s.cpu {
            let _ = write!(
                line,
                ", usr {:.2}s sys {:.2}s",
                c.user.as_secs_f64(),
                c.sys.as_secs_f64()
            );
        }
        let _ = write!(
            line,
            ") {} Gbit/s/core | {} calls ({:.1} pkts/call) {} errors",
            fmt_opt(r.gbps_per_core, 2),
            s.calls,
            r.pkts_per_call,
            s.errors
        );
        println!("{line}");
    }
    if let (Some(tx), Some(rx)) = (tx, rx)
        && tx.packets > 0
    {
        let lost = tx.packets.saturating_sub(rx.packets);
        println!(
            "  loss: {lost} pkts ({:.2}%)",
            lost as f64 * 100.0 / tx.packets as f64
        );
    }
}

fn json_num(v: Option<f64>) -> String {
    match v {
        Some(v) if v.is_finite() => format!("{v}"),
        _ => "null".to_owned(),
    }
}

fn json_side(s: &Stats) -> String {
    let r = rates(s);
    let (user, sys) = s.cpu.map_or((None, None), |c| {
        (Some(c.user.as_secs_f64()), Some(c.sys.as_secs_f64()))
    });
    format!(
        concat!(
            r#"{{"packets":{},"bytes":{},"calls":{},"errors":{},"wall_s":{},"pps":{},"#,
            r#""gbps":{},"cpu_user_s":{},"cpu_sys_s":{},"cpu_s":{},"cores":{},"#,
            r#""gbps_per_core":{},"pkts_per_call":{}}}"#
        ),
        s.packets,
        s.bytes,
        s.calls,
        s.errors,
        json_num(Some(r.wall_s)),
        json_num(Some(r.pps)),
        json_num(Some(r.gbps)),
        json_num(user),
        json_num(sys),
        json_num(r.cpu_s),
        json_num(r.cores),
        json_num(r.gbps_per_core),
        json_num(Some(r.pkts_per_call)),
    )
}

fn print_json(run: &Run, tx: Option<&Stats>, rx: Option<&Stats>) {
    let side = |s: Option<&Stats>| s.map_or_else(|| "null".to_owned(), json_side);
    println!(
        concat!(
            r#"{{"method":"{}","tx_method":{},"rx_method":{},"payload":{},"batch":{},"#,
            r#""flows":{},"duration_s":{},"tx":{},"rx":{}}}"#
        ),
        run.method,
        tx.map_or_else(|| "null".to_owned(), |_| format!(r#""{}""#, name(run.tx))),
        rx.map_or_else(|| "null".to_owned(), |_| format!(r#""{}""#, name(run.rx))),
        run.cfg.payload,
        run.cfg.batch,
        run.flows,
        json_num(tx.map(|_| run.duration.as_secs_f64())),
        side(tx),
        side(rx),
    );
}

fn validate(args: &Args, tx: TxMethod) -> Result<(), String> {
    if args.payload == 0 || args.payload > 65507 {
        return Err("--payload must be in 1..=65507".into());
    }
    if args.batch == 0 {
        return Err("--batch must be at least 1".into());
    }
    if args.flows == 0 {
        return Err("--flows must be at least 1".into());
    }
    if args.duration.is_nan() || args.duration <= 0.0 {
        return Err("--duration must be positive".into());
    }
    if args.mode != Mode::Recv && tx == TxMethod::Gso {
        // A GSO send is a single UDP datagram of up to 64 KiB, split by the kernel. The
        // kernel also caps the segment count (UDP_MAX_SEGMENTS: 64 on older kernels).
        let max = 65507 / args.payload;
        if args.batch > max {
            return Err(format!(
                "GSO: --batch {} x --payload {} exceeds one 64 KiB datagram; use --batch <= {max}",
                args.batch, args.payload
            ));
        }
    }
    Ok(())
}

fn main() -> Result<(), Box<dyn core::error::Error + Send + Sync>> {
    let args = Args::parse();

    let presets = if args.method == Method::All {
        if args.mode != Mode::Loopback {
            return Err("--method all is only supported in loopback mode".into());
        }
        vec![Method::Direct, Method::Mmsg, Method::Gso, Method::Gro]
    } else {
        vec![args.method]
    };
    let methods = presets.into_iter().map(|m| {
        let (ptx, prx) = m.halves();
        let (tx, rx) = (args.tx.unwrap_or(ptx), args.rx.unwrap_or(prx));
        // Label a run "custom" if an override changed a half that this mode actually uses.
        let custom =
            (args.mode != Mode::Recv && tx != ptx) || (args.mode != Mode::Send && rx != prx);
        let label = if custom { "custom".to_owned() } else { name(m) };
        (label, tx, rx)
    });

    for (method, tx, rx) in methods {
        validate(&args, tx)?;
        let (run_info, tx_stats, rx_stats) = run(&args, method, tx, rx)?;
        if args.json {
            print_json(&run_info, tx_stats.as_ref(), rx_stats.as_ref());
        } else {
            print_text(&run_info, tx_stats.as_ref(), rx_stats.as_ref());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gso_batch_limit() {
        let mut args = Args::parse_from(["udp_io", "--method", "gso", "--payload", "1200"]);
        args.batch = 55;
        assert!(validate(&args, TxMethod::Gso).is_err());
        args.batch = 54;
        assert!(validate(&args, TxMethod::Gso).is_ok());
    }

    /// Runs a short loopback transfer on a free port and checks both sides saw traffic.
    fn smoke(tx: TxMethod, rx: RxMethod) {
        // Both sides need the same fixed port, so borrow a free one from the kernel.
        let port = UdpSocket::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut args = Args::parse_from(["udp_io", "--duration", "0.2", "--payload", "100"]);
        args.addr = Some((Ipv4Addr::LOCALHOST, port).into());
        args.batch = 8;
        validate(&args, tx).unwrap();

        let (_, tx_stats, rx_stats) = run(&args, "test".into(), tx, rx).unwrap();
        let (tx_stats, rx_stats) = (tx_stats.unwrap(), rx_stats.unwrap());
        assert!(tx_stats.packets > 0);
        assert!(rx_stats.packets > 0 && rx_stats.packets <= tx_stats.packets);
        assert_eq!(rx_stats.bytes, rx_stats.packets * 100);
    }

    #[test]
    fn loopback_direct() {
        smoke(TxMethod::SendTo, RxMethod::TryRecv);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn loopback_mmsg() {
        smoke(TxMethod::Sendmmsg, RxMethod::Recvmmsg);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn loopback_gso() {
        smoke(TxMethod::Gso, RxMethod::Recvmmsg);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn loopback_gro() {
        smoke(TxMethod::Gso, RxMethod::Gro);
    }
}
