use alloc::collections::BTreeSet;
use core::net::{IpAddr, SocketAddr};

use bytes::Bytes;
use smoltcp::{
    iface::{SocketHandle, SocketSet},
    socket::{AnySocket, tcp},
    wire::IpAddress,
};

use crate::netcore::{
    Netstack,
    command::{
        Error, Response,
        tcp::stream::{Command as TcpStreamCommand, Response as TcpStreamResponse},
    },
};

/// Whether retrying the blocked stream command `cmd` on `handle` would block again, without
/// running it: a send to a buffer without enough room ([`send_must_wait`]), or a receive from an
/// empty one on a connection that can still receive. Mirrors the checks in
/// [`Netstack::process_tcp_stream`].
pub(crate) fn stream_still_blocked(
    sockets: &SocketSet<'_>,
    handle: SocketHandle,
    cmd: &TcpStreamCommand,
) -> bool {
    let sock = sockets.get::<tcp::Socket>(handle);
    match cmd {
        TcpStreamCommand::Send { buf } => send_must_wait(sock, buf.len()),
        TcpStreamCommand::Recv { .. } => sock.may_recv() && sock.recv_queue() == 0,
        TcpStreamCommand::Connect { .. } | TcpStreamCommand::Close => false,
    }
}

/// Whether a send of `len` bytes on `sock` should wait for more room in its buffer.
///
/// It waits until the buffer has room for all of `len`, or a quarter of the buffer if that's less
/// (much as Linux wakes a blocked writer only once a third of its buffer is free). Taking
/// whatever little room there is instead, a segment's worth each time an ACK frees one, means a
/// command, a response and a wakeup per segment, and the caller copying the rest of its data
/// again for the next try.
///
/// A socket that can't send at all doesn't wait: the send goes ahead and reports the error.
fn send_must_wait(sock: &tcp::Socket<'_>, len: usize) -> bool {
    let room = sock.send_capacity() - sock.send_queue();
    let want = len.min(sock.send_capacity() / 4).max(1);
    sock.may_send() && room < want
}

/// The ports the netstack picks from for a TCP connect that doesn't ask for one: the IANA
/// dynamic range, as most OSes use.
pub(crate) const EPHEMERAL_PORTS: core::ops::RangeInclusive<u16> = 49152..=u16::MAX;

impl Netstack {
    /// Process a TCP stream command.
    #[tracing::instrument(skip_all, fields(?cmd, ?handle), level = "debug")]
    pub(crate) fn process_tcp_stream(
        &mut self,
        cmd: TcpStreamCommand,
        handle: Option<SocketHandle>,
    ) -> Response {
        match cmd {
            TcpStreamCommand::Connect {
                remote_endpoint,
                local_ip,
                local_port,
            } => {
                if remote_endpoint.is_ipv4() != local_ip.is_ipv4() {
                    return Response::Error(Error::wrong_ip_version());
                }

                // Only occurs if we're polling a `WouldBlock`. The port was chosen (and checked)
                // when the connect started, and this socket is now the one using it.
                if let Some(handle) = handle {
                    return self.check_conn(
                        handle,
                        TcpStreamCommand::Connect {
                            local_ip,
                            local_port,
                            remote_endpoint,
                        },
                    );
                }

                let used = self.tcp_ports_in_use(local_ip);
                let port = match local_port {
                    Some(port) if used.contains(&port) => {
                        return Response::Error(Error::addr_in_use());
                    }
                    Some(port) => port,
                    None => match self.free_ephemeral_port(&used) {
                        Some(port) => port,
                        None => return Response::Error(Error::no_free_port()),
                    },
                };
                let local_endpoint = SocketAddr::new(local_ip, port);

                let mut sock = self.new_tcp_socket();

                if let Err(e) = sock.connect(self.iface.context(), remote_endpoint, local_endpoint)
                {
                    tracing::error!(error = %e, "tcp connect");
                    return Response::Error(e.into());
                }

                let handle = self.socket_set.add(sock);

                Response::WouldBlock {
                    handle: Some(handle),
                    command: TcpStreamCommand::Connect {
                        local_ip,
                        local_port: Some(port),
                        remote_endpoint,
                    }
                    .into(),
                }
            }

            TcpStreamCommand::Send { buf } => {
                let handle = handle.unwrap();
                let sock = self.socket_set.get_mut::<tcp::Socket>(handle);

                if send_must_wait(sock, buf.len()) {
                    return Response::WouldBlock {
                        handle: Some(handle),
                        command: TcpStreamCommand::Send { buf }.into(),
                    };
                }

                match sock.send_slice(&buf) {
                    Ok(0) => Response::WouldBlock {
                        handle: Some(handle),
                        command: TcpStreamCommand::Send { buf }.into(),
                    },
                    Ok(n) => TcpStreamResponse::Sent { n }.into(),
                    Err(tcp::SendError::InvalidState) => {
                        tracing::error!(state = %sock.state(), "invalid socket state for send");
                        Response::Error(Error::invalid_socket_state())
                    }
                }
            }

            TcpStreamCommand::Recv { max_len } => {
                let handle = handle.unwrap();
                let sock = self.socket_set.get_mut::<tcp::Socket>(handle);

                match sock.recv(|buf| {
                    let mut len = buf.len();

                    if let Some(max_len) = max_len {
                        len = len.min(max_len);
                    }

                    (len, Bytes::copy_from_slice(&buf[..len]))
                }) {
                    Ok(buf) if buf.is_empty() => Response::WouldBlock {
                        handle: Some(handle),
                        command: TcpStreamCommand::Recv { max_len }.into(),
                    },
                    Ok(buf) => TcpStreamResponse::Recv { buf }.into(),
                    Err(tcp::RecvError::Finished) => TcpStreamResponse::Finished.into(),
                    Err(tcp::RecvError::InvalidState) => {
                        tracing::error!(state = %sock.state(), "invalid socket state for recv");
                        Response::Error(Error::invalid_socket_state())
                    }
                }
            }

            TcpStreamCommand::Close => {
                let handle = handle.unwrap();

                let sock = self.socket_set.get_mut::<tcp::Socket>(handle);
                sock.close();

                self.pending_tcp_closes.push(handle);

                Response::Ok
            }
        }
    }

    /// Drop all TCP sockets that have finished closing.
    #[tracing::instrument(level = "trace", skip_all)]
    pub(crate) fn drain_tcp_closes(&mut self) {
        self.pending_tcp_closes.retain(|&handle| {
            let state = {
                let sock = self.socket_set.get::<tcp::Socket>(handle);
                sock.state()
            };

            let should_remove = state == tcp::State::Closed;
            // Keep the counts of sockets that are gone in the netstack's totals.
            if should_remove
                && let smoltcp::socket::Socket::Tcp(sock) = self.socket_set.remove(handle)
            {
                self.closed_tcp_recovery_stats += sock.recovery_stats();
            }

            !should_remove
        });
    }

    /// Local ports used by TCP sockets on `ip`: connected or connecting sockets, sockets still
    /// closing, and listeners on `ip` or on any address.
    fn tcp_ports_in_use(&self, ip: IpAddr) -> BTreeSet<u16> {
        let ip = IpAddress::from(ip);
        self.socket_set
            .iter()
            .filter_map(|(_, s)| tcp::Socket::downcast(s))
            .filter_map(|sock| {
                if sock.state() == tcp::State::Listen {
                    let ep = sock.listen_endpoint();
                    return ep.addr.is_none_or(|a| a == ip).then_some(ep.port);
                }
                sock.local_endpoint()
                    .filter(|ep| ep.addr == ip)
                    .map(|ep| ep.port)
            })
            .collect()
    }

    /// The next ephemeral port not in `used`, searching from where the last search stopped.
    fn free_ephemeral_port(&mut self, used: &BTreeSet<u16>) -> Option<u16> {
        let range = EPHEMERAL_PORTS;
        let len = usize::from(range.end() - range.start()) + 1;
        for _ in 0..len {
            let port = self.next_ephemeral_port;
            self.next_ephemeral_port = if port == *range.end() {
                *range.start()
            } else {
                port + 1
            };
            if !used.contains(&port) {
                return Some(port);
            }
        }
        None
    }

    fn check_conn(&mut self, handle: SocketHandle, orig_cmd: TcpStreamCommand) -> Response {
        let sock = self.socket_set.get_mut::<tcp::Socket>(handle);

        match sock.state() {
            tcp::State::Established => {
                tracing::trace!("connection succeeded");
                let TcpStreamCommand::Connect {
                    local_ip,
                    local_port: Some(port),
                    ..
                } = orig_cmd
                else {
                    unreachable!("a pending connect always carries its chosen port")
                };
                TcpStreamResponse::Connected {
                    handle,
                    local_endpoint: SocketAddr::new(local_ip, port),
                }
                .into()
            }

            tcp::State::SynReceived | tcp::State::SynSent => Response::WouldBlock {
                handle: Some(handle),
                command: orig_cmd.into(),
            },

            _ => {
                tracing::warn!("connecting socket was reset or closed");
                self.pending_tcp_closes.push(handle);
                Response::Error(Error::ConnectionReset)
            }
        }
    }
}
