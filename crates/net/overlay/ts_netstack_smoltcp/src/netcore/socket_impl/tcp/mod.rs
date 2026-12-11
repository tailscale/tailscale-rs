use alloc::vec;

use smoltcp::socket::tcp;

use crate::netcore;

mod listener;
mod stream;

pub use listener::{ListenerHandle, TcpListenerState};
pub(crate) use stream::{EPHEMERAL_PORTS, stream_still_blocked};

impl netcore::Netstack {
    fn new_tcp_socket(&self) -> tcp::Socket<'static> {
        new_tcp_socket(&self.config)
    }
}

/// A new TCP socket with the buffers and options in `config`.
fn new_tcp_socket(config: &netcore::Config) -> tcp::Socket<'static> {
    let buffer = || tcp::SocketBuffer::new(vec![0; config.tcp_buffer_size]);
    let mut sock = tcp::Socket::new(buffer(), buffer());
    if let Some(min_rto) = config.tcp_min_rto {
        sock.set_min_rto(min_rto.into());
    }
    sock
}
