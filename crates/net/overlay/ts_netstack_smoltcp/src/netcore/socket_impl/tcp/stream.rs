use core::sync::atomic::Ordering;

use bytes::Bytes;
use smoltcp::{iface::SocketHandle, socket::tcp};

use crate::netcore::{
    Netstack, WARN_PENDING_CLOSES,
    command::{
        Error, Response,
        tcp::stream::{Command as TcpStreamCommand, Response as TcpStreamResponse},
    },
};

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
                local_endpoint,
            } => {
                if remote_endpoint.is_ipv4() != local_endpoint.is_ipv4() {
                    return Response::Error(Error::wrong_ip_version());
                }

                // Only occurs if we're polling a `WouldBlock`.
                if let Some(handle) = handle {
                    return self.check_conn(
                        handle,
                        TcpStreamCommand::Connect {
                            local_endpoint,
                            remote_endpoint,
                        },
                    );
                }

                let mut sock = tcp::Socket::new(self.tcp_buffer(), self.tcp_buffer());

                if let Err(e) = sock.connect(self.iface.context(), remote_endpoint, local_endpoint)
                {
                    tracing::error!(error = %e, "tcp connect");
                    return Response::Error(e.into());
                }

                let handle = self.socket_set.add(sock);

                Response::WouldBlock {
                    handle: Some(handle),
                    command: TcpStreamCommand::Connect {
                        local_endpoint,
                        remote_endpoint,
                    }
                    .into(),
                }
            }

            TcpStreamCommand::Send { buf } => {
                let handle = handle.unwrap();
                let sock = self.socket_set.get_mut::<tcp::Socket>(handle);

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

            TcpStreamCommand::Drop { abort, dropped } => {
                if dropped.swap(true, Ordering::AcqRel) {
                    return Response::Ok;
                }

                let handle = handle.unwrap();

                let sock = self.socket_set.get_mut::<tcp::Socket>(handle);
                if abort {
                    sock.abort();
                } else {
                    sock.close();
                }
                self.pending_tcp_closes.push(handle);
                Response::Ok
            }

            TcpStreamCommand::Shutdown => {
                let handle = handle.unwrap();
                self.socket_set.get_mut::<tcp::Socket>(handle).close();
                Response::Ok
            }
        }
    }

    /// Drop all TCP sockets that have finished closing.
    #[tracing::instrument(skip_all)]
    pub(crate) fn drain_tcp_closes(&mut self) {
        self.pending_tcp_closes.retain(|&handle| {
            let sock = self.socket_set.get::<tcp::Socket>(handle);
            // We have to check sock.remote_endpoint() to ensure RST packets are properly sent on
            // abort(). As of smoltcp 0.14.0, calling sock.abort() sets the socket state to Closed,
            // but doesn't clear the 4-tuple (including the remote endpoint) because it needs the
            // peer's address to send a RST on a later poll. If we only verified the socket state
            // was Closed, we'd potentially remove the socket from the socket set before the RST
            // was sent, meaning the peer wouldn't be notified of the abort. This doesn't matter as
            // much for chatty streams, where the Closed state would cause a RST to be sent in
            // response to any packets from the peer. It matters more if the peer is silent unless
            // it receives data from us; if the RST isn't sent, the peer might wait forever without
            // realizing this side of the stream had gone away.
            let should_remove =
                sock.state() == tcp::State::Closed && sock.remote_endpoint().is_none();
            if should_remove {
                self.socket_set.remove(handle);
            }

            !should_remove
        });

        // Only log a single warning when we exceed the threshold, and don't reset the warning flag
        // until we've dropped below half the warning threshold. This prevents spamming the logs
        // with warnings any time we cross the threshold, or when the number of pending closes
        // repeatedly crosses the threshold and dips below it.
        let num_pending_closes = self.pending_tcp_closes.len();
        if num_pending_closes > WARN_PENDING_CLOSES && !self.excessive_pending_warned {
            tracing::warn!(num_pending_closes, "excessive number of pending tcp closes");
            self.excessive_pending_warned = true;
        } else if self.excessive_pending_warned && num_pending_closes < (WARN_PENDING_CLOSES / 2) {
            self.excessive_pending_warned = false;
        }
    }

    fn check_conn(&mut self, handle: SocketHandle, orig_cmd: TcpStreamCommand) -> Response {
        let sock = self.socket_set.get_mut::<tcp::Socket>(handle);

        match sock.state() {
            // CLOSE-WAIT means the peer sent a FIN after the handshake completed, but there may be
            // data to read from the connection, so return Connected.
            tcp::State::Established | tcp::State::CloseWait => {
                tracing::trace!("connection succeeded");
                TcpStreamResponse::Connected { handle }.into()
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
