//! Commands that mutate network stack configuration.

use alloc::vec::Vec;
use core::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

use smoltcp::socket::tcp;

use crate::netcore::command;

/// Mutate the network stack's configuration.
#[derive(Debug)]
pub enum Command {
    /// Set the network interface's IPs.
    SetIps {
        /// IPs to assign to the netstack's interface.
        ///
        /// If the netstack was configured with
        /// [`Config::loopback`](crate::netcore::Config::loopback) enabled, the loopback
        /// addresses should not be included here.
        ///
        /// May fail if `smoltcp` was not configured with a sufficient
        /// `iface-max-addr-count-*` (feature flag).
        new_ips: Vec<IpAddr>,
    },

    /// Describe every TCP socket in the netstack, including ones the user has dropped that are
    /// still closing. Meant for debugging stuck connections.
    TcpSockets,

    /// Total the loss recovery counters of every TCP socket the netstack has had, including
    /// ones that have closed.
    TcpRecoveryStats,
}

impl From<Command> for command::Command {
    fn from(command: Command) -> Self {
        command::Command::StackControl(command)
    }
}

/// Responses to stack control [`Command`]s that return data.
#[derive(Debug)]
pub enum Response {
    /// The netstack's TCP sockets; see [`Command::TcpSockets`].
    TcpSockets(Vec<TcpSocketInfo>),
    /// Loss recovery totals; see [`Command::TcpRecoveryStats`].
    TcpRecoveryStats(tcp::RecoveryStats),
}

impl From<Response> for command::Response {
    fn from(value: Response) -> Self {
        command::Response::StackControl(value)
    }
}

/// A snapshot of one TCP socket, for debugging.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct TcpSocketInfo {
    /// The local endpoint, if the socket has one (listeners don't).
    pub local: Option<SocketAddr>,
    /// The remote endpoint, if connected.
    pub remote: Option<SocketAddr>,
    /// The TCP state.
    pub state: tcp::State,
    /// Bytes queued to send, including any sent but not yet acknowledged.
    pub send_queue: usize,
    /// Bytes received and not yet read.
    pub recv_queue: usize,
    /// Whether the socket's user has closed it and the netstack is finishing the close.
    pub closing: bool,
    /// Smoothed round-trip time, or `None` before the first measurement.
    pub srtt: Option<Duration>,
    /// Current retransmission timeout, including any backoff.
    pub rto: Duration,
    /// Congestion window, in bytes.
    pub cwnd: usize,
    /// Bytes sent and not yet acknowledged.
    pub bytes_in_flight: usize,
    /// The window the remote last advertised, in bytes.
    pub remote_window: usize,
    /// Loss recovery counters over the socket's lifetime.
    pub recovery: tcp::RecoveryStats,
    /// smoltcp's internal sequence, window and timer state. The format isn't stable.
    pub internals: alloc::string::String,
}

impl core::fmt::Display for TcpSocketInfo {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let ep = |e: Option<SocketAddr>| e.map_or("-".into(), |e| alloc::format!("{e}"));
        write!(
            f,
            "{} -> {} {}{} send_queue={} recv_queue={} {}",
            ep(self.local),
            ep(self.remote),
            self.state,
            if self.closing { " (closing)" } else { "" },
            self.send_queue,
            self.recv_queue,
            self.internals,
        )
    }
}
