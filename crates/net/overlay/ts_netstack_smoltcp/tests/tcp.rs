//! Basic smoke tests for TCP sockets.

use core::{net::SocketAddr, time::Duration};

use ts_netstack_smoltcp::{
    Netstack, WakingPipe, WakingPipeDev,
    netcore::{Channel, Error, HasChannel, NetstackControl},
    netsock::CreateSocket,
};

/// Creates blocking client and server netstacks connected by a [`WakingPipe`], running each
/// netstack in a separate detached thread. Returns the command channels for the netstacks as
/// `(client, server)`.
fn create_blocking_client_server(
    client_ep: SocketAddr,
    server_ep: SocketAddr,
) -> (Channel, Channel) {
    let (p1, p2) = WakingPipe::new(None);
    let dev = |pipe| WakingPipeDev {
        pipe,
        mtu: 1500,
        medium: smoltcp::phy::Medium::Ip,
    };
    let mut client_stack = Netstack::new(dev(p1), Default::default());
    let mut server_stack = Netstack::new(dev(p2), Default::default());
    let (client_ch, server_ch) = (
        client_stack.command_channel(),
        server_stack.command_channel(),
    );
    std::thread::spawn(move || client_stack.run_blocking(Duration::from_millis(1)));
    std::thread::spawn(move || server_stack.run_blocking(Duration::from_millis(1)));
    client_ch.set_ips_blocking([client_ep.ip()]).unwrap();
    server_ch.set_ips_blocking([server_ep.ip()]).unwrap();
    (client_ch, server_ch)
}

/// Ensures [`TcpListener`] correctly accepts half-closed sockets.
///
/// It's possible for a peer to establish a connection, send little/no data, and close their
/// write-half of the connection by sending a `FIN` - all before the [`TcpListener`] has a chance to
/// accept the connection. When the listener goes to accept the socket, it will find it in the
/// `CLOSE_WAIT` state rather than `ESTABLISHED`. This is a "half-closed" socket; the peer's socket
/// will be in the `FIN_WAIT_2` state and unable to send more data to the listener, but can still
/// receive data. The listener's socket will be in `CLOSE_WAIT` and able to send data to the peer,
/// but doesn't expect to receive data from the peer. For more information, see
/// [RFC 9293 Section 3.6.1][9293].
///
/// [`TcpListener`]: [::tcp_netstack_smoltcp::netsock::TcpListener]
/// [9293]: https://www.rfc-editor.org/info/rfc9293/#section-3.6.1
#[test]
fn listener_accepts_half_closed_connection() {
    let client_ep: SocketAddr = "100.64.0.2:32768".parse().unwrap();
    let server_ep: SocketAddr = "100.64.0.1:80".parse().unwrap();
    let (client_ch, server_ch) = create_blocking_client_server(client_ep, server_ep);

    let listener = server_ch.tcp_listen_blocking(server_ep).unwrap();

    // Establish the connection, send a request, and half-close the client to send a `FIN` from the
    // client to the listener, all before calling accept_blocking() on the listener...
    let client = client_ch
        .tcp_connect_blocking(client_ep, server_ep)
        .unwrap();
    client.send_blocking(b"request").unwrap();
    client.shutdown_blocking().unwrap();
    std::thread::sleep(Duration::from_millis(10));

    // ...so when we call accept_blocking(), the listener accepts the socket in CLOSE_WAIT from the
    // start, and the stream can immediately be read.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || tx.send(listener.accept_blocking()));
    let conn = rx
        .recv_timeout(Duration::from_secs(1))
        .expect("accept() never returned the half-closed connection")
        .unwrap();
    let mut buf = [0; 16];
    let n = conn.recv_blocking(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"request");

    // Ensure the server can still send to the client, and the client can still receive from the
    // server...
    let mut buf = [0; 16];
    conn.send_blocking(b"response").unwrap();
    let n = client.recv_blocking(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"response");

    // ...but the client can't send to the server, since it's been shutdown (half-closed)...
    assert_eq!(
        client.send_blocking(b"half-closed!"),
        Err(Error::invalid_socket_state())
    );

    // ...and the server sees EOF from the client.
    assert_eq!(conn.recv_blocking(&mut buf).unwrap(), 0);
}
