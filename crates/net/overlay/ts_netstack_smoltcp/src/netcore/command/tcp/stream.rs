//! Messages for TCP streams.

use core::{
    fmt::{Debug, Formatter},
    net::{IpAddr, SocketAddr},
};

use bytes::Bytes;
use smoltcp::iface::SocketHandle;

use crate::netcore::command;

/// The connection was reset or closed.
#[derive(thiserror::Error, Debug, Copy, Clone, PartialEq, Eq)]
#[error("connection reset or closed")]
pub struct ConnectionResetOrClosed;

#[cfg(feature = "std")]
impl From<ConnectionResetOrClosed> for std::io::Error {
    fn from(_: ConnectionResetOrClosed) -> Self {
        std::io::ErrorKind::ConnectionReset.into()
    }
}

/// Commands for controlling TCP streams.
pub enum Command {
    /// Connect from `local_ip` to the given remote endpoint.
    ///
    /// The remote endpoint may not use an unspecified (zero) port.
    Connect {
        /// The local address to connect from.
        local_ip: IpAddr,
        /// The local port to connect from. If `None`, the netstack picks an ephemeral port no
        /// other TCP socket on `local_ip` is using. If `Some` and that port is in use, the
        /// connect fails with [`BadRequestReason::AddrInUse`].
        ///
        /// [`BadRequestReason::AddrInUse`]: crate::netcore::BadRequestReason::AddrInUse
        local_port: Option<u16>,
        /// The remote endpoint to connect to.
        remote_endpoint: SocketAddr,
    },

    /// Receive data incoming on the socket.
    ///
    /// Blocks until at least one byte can be received (or the remote closes its end of the
    /// stream).
    Recv {
        /// If `Some`, limit the length of the received data to at most the contained value.
        /// Otherwise, no limit.
        ///
        /// The payload may contain less data than specified here.
        ///
        /// Intended to be used to emulate socket APIs where the caller provides a byte
        /// buffer -- e.g. `sock.recv(&mut [u8])` -- where providing more data than the
        /// available buffer length would cause data loss.
        max_len: Option<usize>,
    },

    /// Send bytes over the connection.
    ///
    /// Blocks until the socket's send buffer has room for all of `buf`, or for a quarter of the
    /// buffer if that's less, then queues as much of `buf` as fits (at least one byte).
    Send {
        /// Bytes to send over the connection.
        buf: Bytes,
    },

    /// Close this connection.
    ///
    /// This message causes the connection to enter the closing state, but responds
    /// immediately -- the netstack does not wait to respond until the state machine
    /// finishes closing gracefully (this occurs in the background).
    Close,
}

impl Debug for Command {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Connect {
                local_ip,
                local_port,
                remote_endpoint,
            } => f
                .debug_struct("Connect")
                .field("local_ip", local_ip)
                .field("local_port", local_port)
                .field("remote_endpoint", remote_endpoint)
                .finish(),
            Self::Recv { max_len } => f.debug_struct("Recv").field("max_len", max_len).finish(),
            Self::Send { buf } => f.debug_struct("Send").field("buf_len", &buf.len()).finish(),
            Self::Close => f.write_str("Close"),
        }
    }
}

impl From<Command> for command::Command {
    fn from(value: Command) -> Self {
        command::Command::TcpStream(value)
    }
}

/// Responses to TCP stream [`Command`]s.
pub enum Response {
    /// Connection opened successfully.
    Connected {
        /// Handle for the newly created socket.
        handle: SocketHandle,
        /// The local endpoint the connection was made from, including the port the netstack
        /// picked if none was requested.
        local_endpoint: SocketAddr,
    },

    /// Sent `n` bytes over the connection
    Sent {
        /// The number of bytes of the original buffer that were accepted to be sent.
        ///
        /// Always at least 1.
        n: usize,
    },

    /// Received the contained bytes from the remote.
    Recv {
        /// Bytes received from the remote.
        buf: Bytes,
    },

    /// The remote has closed the sending side of its connection and will not send any more
    /// data; EOF.
    Finished,
}

impl From<Response> for command::Response {
    fn from(value: Response) -> Self {
        Self::TcpStream(value)
    }
}

impl Debug for Response {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Connected {
                handle,
                local_endpoint,
            } => f
                .debug_struct("Connected")
                .field("handle", handle)
                .field("local_endpoint", local_endpoint)
                .finish(),
            Self::Sent { n } => f.debug_struct("Sent").field("n", n).finish(),
            Self::Recv { buf } => f.debug_struct("Recv").field("buf_len", &buf.len()).finish(),
            Self::Finished => f.write_str("Finished"),
        }
    }
}
