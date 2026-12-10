//! The two networks `tsperf` can run over: tailscale-rs, or plain OS sockets (`--kernel`).

use std::{
    collections::BTreeMap,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
};

use tokio::io::{AsyncRead, AsyncWrite};

/// Kernel socket buffer size requested for UDP sockets.
const KERNEL_UDP_BUFFER: usize = 8 << 20;

/// A bidirectional byte stream.
pub trait Conn: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> Conn for T {}

pub type BoxConn = Box<dyn Conn>;

fn ts_err(e: impl core::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

#[derive(Clone)]
pub enum Net {
    Kernel,
    Ts(Arc<tailscale::Device>),
}

impl Net {
    pub fn is_kernel(&self) -> bool {
        matches!(self, Net::Kernel)
    }

    pub fn device(&self) -> Option<&tailscale::Device> {
        match self {
            Net::Kernel => None,
            Net::Ts(dev) => Some(dev),
        }
    }

    pub async fn listen(&self, port: u16) -> io::Result<Listener> {
        match self {
            Net::Kernel => Ok(Listener::Kernel(
                tokio::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).await?,
            )),
            Net::Ts(dev) => {
                let ip = dev.ipv4_addr().await.map_err(ts_err)?;
                Ok(Listener::Ts(
                    dev.tcp_listen((ip, port).into()).await.map_err(ts_err)?,
                ))
            }
        }
    }

    pub async fn connect(&self, addr: SocketAddr) -> io::Result<BoxConn> {
        Ok(self.connect_local(addr).await?.0)
    }

    /// [`Net::connect`], also returning the connection's local address.
    pub async fn connect_local(&self, addr: SocketAddr) -> io::Result<(BoxConn, SocketAddr)> {
        match self {
            Net::Kernel => {
                let sock = tokio::net::TcpStream::connect(addr).await?;
                sock.set_nodelay(true)?;
                let local = sock.local_addr()?;
                Ok((Box::new(sock), local))
            }
            Net::Ts(dev) => {
                let sock = dev.tcp_connect(addr).await.map_err(ts_err)?;
                let local = sock.local_addr();
                Ok((Box::new(sock), local))
            }
        }
    }

    /// Bind a UDP socket in the same address family as `peer`. Port 0 picks one.
    pub async fn bind_udp(&self, peer: IpAddr, port: u16) -> io::Result<Udp> {
        match self {
            Net::Kernel => {
                let ip: IpAddr = match peer {
                    IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
                    IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
                };
                let addr = SocketAddr::new(ip, port);
                let sock = socket2::Socket::new(
                    socket2::Domain::for_address(addr),
                    socket2::Type::DGRAM,
                    Some(socket2::Protocol::UDP),
                )?;
                // Best effort: the kernel caps these at net.core.{r,w}mem_max.
                sock.set_recv_buffer_size(KERNEL_UDP_BUFFER).ok();
                sock.set_send_buffer_size(KERNEL_UDP_BUFFER).ok();
                sock.set_nonblocking(true)?;
                sock.bind(&addr.into())?;
                Ok(Udp::Kernel(tokio::net::UdpSocket::from_std(sock.into())?))
            }
            Net::Ts(dev) => {
                let ip: IpAddr = match peer {
                    IpAddr::V4(_) => dev.ipv4_addr().await.map_err(ts_err)?.into(),
                    IpAddr::V6(_) => dev.ipv6_addr().await.map_err(ts_err)?.into(),
                };
                // The netstack doesn't pick ephemeral ports for UDP.
                let port = if port == 0 {
                    rand::random_range(49152..=u16::MAX)
                } else {
                    port
                };
                Ok(Udp::Ts(
                    dev.udp_bind((ip, port).into()).await.map_err(ts_err)?,
                ))
            }
        }
    }

    /// Snapshot of the runtime's metrics. `None` in kernel mode.
    /// Snapshot the metrics at `at`, in the background.
    pub fn metrics_at(
        &self,
        at: tokio::time::Instant,
    ) -> tokio::task::JoinHandle<Option<BTreeMap<String, u64>>> {
        let net = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep_until(at).await;
            net.metrics().await
        })
    }

    /// Log every TCP socket in the netstack (tailscale-rs only), including closing ones, to
    /// debug a connection that `why` says is stuck. Logging them all, on both ends, lets the two
    /// ends of a connection be matched up by address.
    pub async fn dump_tcp_sockets(&self, why: &str) {
        let Some(dev) = self.device() else {
            return;
        };
        match dev.tcp_sockets().await {
            Ok(sockets) => {
                tracing::warn!(why, n = sockets.len(), "netstack tcp sockets");
                for s in sockets {
                    tracing::warn!(why, "tcp socket: {s}");
                }
            }
            Err(e) => tracing::warn!(why, error = %e, "listing netstack tcp sockets"),
        }
    }

    pub async fn metrics(&self) -> Option<BTreeMap<String, u64>> {
        match self {
            Net::Kernel => None,
            Net::Ts(dev) => match dev.metrics_snapshot().await {
                Ok(m) => Some(m),
                Err(e) => {
                    tracing::warn!(error = %e, "reading metrics snapshot");
                    None
                }
            },
        }
    }
}

pub enum Listener {
    Kernel(tokio::net::TcpListener),
    Ts(tailscale::netstack::TcpListener),
}

impl Listener {
    pub async fn accept(&self) -> io::Result<(BoxConn, SocketAddr)> {
        match self {
            Listener::Kernel(l) => {
                let (sock, addr) = l.accept().await?;
                sock.set_nodelay(true)?;
                Ok((Box::new(sock), addr))
            }
            Listener::Ts(l) => {
                let sock = l.accept().await.map_err(ts_err)?;
                let addr = sock.remote_addr();
                Ok((Box::new(sock), addr))
            }
        }
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        match self {
            Listener::Kernel(l) => l.local_addr(),
            Listener::Ts(l) => Ok(l.local_addr()),
        }
    }
}

pub enum Udp {
    Kernel(tokio::net::UdpSocket),
    Ts(tailscale::netstack::UdpSocket),
}

impl Udp {
    pub fn local_port(&self) -> io::Result<u16> {
        match self {
            Udp::Kernel(s) => Ok(s.local_addr()?.port()),
            Udp::Ts(s) => Ok(s.local_addr().port()),
        }
    }

    pub async fn send_to(&self, buf: &[u8], to: SocketAddr) -> io::Result<()> {
        match self {
            Udp::Kernel(s) => s.send_to(buf, to).await.map(|_| ()),
            Udp::Ts(s) => s.send_to(to, buf).await.map_err(ts_err),
        }
    }

    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr)> {
        match self {
            Udp::Kernel(s) => s.recv_from(buf).await,
            Udp::Ts(s) => {
                let (addr, n) = s.recv_from(buf).await.map_err(ts_err)?;
                Ok((n, addr))
            }
        }
    }
}
