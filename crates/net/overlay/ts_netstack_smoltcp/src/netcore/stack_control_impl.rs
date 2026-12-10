use alloc::vec::Vec;
use core::net::{IpAddr, SocketAddr};

use smoltcp::socket::{AnySocket, tcp};

use crate::{
    netcore,
    netcore::{Error, HasChannel, Netstack, Response, command::stack_control},
};

/// Extension methods for control channels ([`HasChannel`]) supporting ergonomic operations
/// around [`stack_control::Command`]s.
pub trait NetstackControl: HasChannel {
    /// Set the IPs for the netstack interface.
    ///
    /// The netstack must have space to store all the provided IPs -- this is controlled
    /// by `smoltcp`'s `iface-max-addr-count-*` features. You must configure this as the end
    /// user because it is global to all usages of this version of `smoltcp`.
    fn set_ips_blocking(&self, ips: impl IntoIterator<Item = IpAddr>) -> Result<(), Error> {
        self.request_blocking(
            None,
            stack_control::Command::SetIps {
                new_ips: ips.into_iter().collect(),
            },
        )?
        .to_ok()
    }

    /// Set the IPs for the netstack interface.
    ///
    /// The netstack must have space to store all the provided IPs -- this is controlled
    /// by `smoltcp`'s `iface-max-addr-count-*` features. You must configure this as the end
    /// user because it is global to all usages of this version of `smoltcp`.
    fn set_ips(
        &self,
        ips: impl IntoIterator<Item = IpAddr>,
    ) -> impl Future<Output = Result<(), Error>> + Send {
        let channel = self.command_channel();
        let new_ips = ips.into_iter().collect();

        async move {
            netcore::request(channel, None, stack_control::Command::SetIps { new_ips })
                .await?
                .to_ok()
        }
    }

    /// Describe every TCP socket in the netstack, including closing ones. For debugging.
    fn tcp_sockets(
        &self,
    ) -> impl Future<Output = Result<Vec<stack_control::TcpSocketInfo>, Error>> + Send {
        let channel = self.command_channel();

        async move {
            let resp = netcore::request(channel, None, stack_control::Command::TcpSockets).await?;
            let stack_control::Response::TcpSockets(sockets) = resp.try_into()? else {
                return Err(Error::wrong_type());
            };
            Ok(sockets)
        }
    }

    /// Total the loss recovery counters of every TCP socket the netstack has had, including
    /// ones that have closed.
    fn tcp_recovery_stats(&self) -> impl Future<Output = Result<tcp::RecoveryStats, Error>> + Send {
        let channel = self.command_channel();

        async move {
            let resp =
                netcore::request(channel, None, stack_control::Command::TcpRecoveryStats).await?;
            let stack_control::Response::TcpRecoveryStats(stats) = resp.try_into()? else {
                return Err(Error::wrong_type());
            };
            Ok(stats)
        }
    }
}

impl<T> NetstackControl for T where T: HasChannel {}

impl Netstack {
    /// Loss recovery counters totalled over every TCP socket, open or closed.
    pub fn total_tcp_recovery_stats(&self) -> tcp::RecoveryStats {
        let mut total = self.closed_tcp_recovery_stats;
        for (_, s) in self.socket_set.iter() {
            if let Some(sock) = tcp::Socket::downcast(s) {
                total += sock.recovery_stats();
            }
        }
        total
    }

    #[tracing::instrument(skip(self), level = "debug")]
    pub(crate) fn process_stack_control(&mut self, command: stack_control::Command) -> Response {
        match command {
            stack_control::Command::SetIps { new_ips } => {
                if !self.direct_set_ips(new_ips.iter().copied()) {
                    tracing::error!(
                        ?new_ips,
                        "not enough address storage space configured in smoltcp"
                    );

                    return Error::buffer_full().into();
                }

                Response::Ok
            }

            stack_control::Command::TcpSockets => {
                let to_addr =
                    |ep: smoltcp::wire::IpEndpoint| SocketAddr::new(ep.addr.into(), ep.port);
                let sockets = self
                    .socket_set
                    .iter()
                    .filter_map(|(handle, s)| Some((handle, tcp::Socket::downcast(s)?)))
                    .map(|(handle, sock)| stack_control::TcpSocketInfo {
                        local: sock.local_endpoint().map(to_addr),
                        remote: sock.remote_endpoint().map(to_addr),
                        state: sock.state(),
                        send_queue: sock.send_queue(),
                        recv_queue: sock.recv_queue(),
                        closing: self.pending_tcp_closes.contains(&handle),
                        srtt: sock.smoothed_rtt().map(Into::into),
                        rto: sock.retransmission_timeout().into(),
                        cwnd: sock.congestion_window(),
                        bytes_in_flight: sock.bytes_in_flight(),
                        remote_window: sock.remote_window(),
                        recovery: sock.recovery_stats(),
                        internals: alloc::format!("{}", sock.internals()),
                    })
                    .collect::<Vec<_>>();

                stack_control::Response::TcpSockets(sockets).into()
            }

            stack_control::Command::TcpRecoveryStats => {
                stack_control::Response::TcpRecoveryStats(self.total_tcp_recovery_stats()).into()
            }
        }
    }
}
