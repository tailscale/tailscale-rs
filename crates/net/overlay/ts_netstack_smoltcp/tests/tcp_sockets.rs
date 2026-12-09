//! Listing the netstack's TCP sockets, for debugging.

use core::net::{IpAddr, Ipv4Addr, SocketAddr};

use smoltcp::socket::tcp::State;
use ts_netstack_smoltcp::{
    HasChannel,
    netcore::{Channel, NetstackControl},
    netsock::CreateSocket,
    piped_pair,
};

const CLIENT_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
const SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 80);

async fn pair() -> (Channel, Channel) {
    let (client, server) = piped_pair(Default::default());
    let (client_ch, server_ch) = (client.command_channel(), server.command_channel());
    client.spawn_tokio();
    server.spawn_tokio();
    client_ch.set_ips([CLIENT_IP]).await.unwrap();
    server_ch.set_ips([SERVER.ip()]).await.unwrap();
    (client_ch, server_ch)
}

/// Open and closing connections are both listed, with their state.
#[tokio::test(flavor = "multi_thread")]
async fn lists_open_and_closing_connections() {
    let (client_ch, server_ch) = pair().await;
    let listener = server_ch.tcp_listen(SERVER).await.unwrap();
    let accept = tokio::spawn(async move {
        let a = listener.accept().await.unwrap();
        let b = listener.accept().await.unwrap();
        (a, b, listener)
    });

    let open = client_ch
        .tcp_connect(CLIENT_IP, None, SERVER)
        .await
        .unwrap();
    let closed = client_ch
        .tcp_connect(CLIENT_IP, None, SERVER)
        .await
        .unwrap();
    // Hold the server's ends open, so the client's dropped socket stays closing.
    let _server = accept.await.unwrap();
    let (open_addr, closed_addr) = (open.local_addr(), closed.local_addr());
    drop(closed);

    // The close is processed asynchronously; wait for it to show.
    let find =
        |sockets: &[ts_netstack_smoltcp::netcore::stack_control::TcpSocketInfo],
         addr: SocketAddr| { sockets.iter().find(|s| s.local == Some(addr)).cloned() };
    let mut closing = None;
    for _ in 0..100 {
        let sockets = client_ch.tcp_sockets().await.unwrap();
        let c = find(&sockets, closed_addr).expect("closing socket missing");
        if c.closing {
            let o = find(&sockets, open_addr).expect("open socket missing");
            assert_eq!(o.state, State::Established);
            assert!(!o.closing);
            assert_eq!(o.remote, Some(SERVER));
            closing = Some(c);
            break;
        }
        tokio::time::sleep(core::time::Duration::from_millis(10)).await;
    }
    let c = closing.expect("dropped socket never showed as closing");
    assert!(
        matches!(c.state, State::FinWait1 | State::FinWait2),
        "closing socket in {}",
        c.state
    );
    eprintln!("{c}");
}
