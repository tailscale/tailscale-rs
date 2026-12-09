//! Local port selection for outgoing TCP connections.

use core::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};
use std::collections::HashSet;

use ts_netstack_smoltcp::{
    HasChannel,
    netcore::{BadRequestReason, Channel, Error, NetstackControl},
    netsock::CreateSocket,
    piped_pair,
};

const CLIENT_IP: IpAddr = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 2));
const SERVER: SocketAddr = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)), 80);
const TIMEOUT: Duration = Duration::from_secs(10);

async fn pair() -> (Channel, Channel) {
    let (client, server) = piped_pair(Default::default());
    let (client_ch, server_ch) = (client.command_channel(), server.command_channel());
    client.spawn_tokio();
    server.spawn_tokio();
    client_ch.set_ips([CLIENT_IP]).await.unwrap();
    server_ch.set_ips([SERVER.ip()]).await.unwrap();
    (client_ch, server_ch)
}

/// Without a requested port, every connection gets one no other connection is using.
#[tokio::test(flavor = "multi_thread")]
async fn unrequested_ports_are_unique() {
    let (client_ch, server_ch) = pair().await;
    let listener = server_ch.tcp_listen(SERVER).await.unwrap();
    let server = tokio::spawn(async move {
        let mut conns = vec![];
        for _ in 0..200 {
            conns.push(listener.accept().await.unwrap());
        }
        conns
    });

    let mut ports = HashSet::new();
    let mut conns = vec![];
    for i in 0..200 {
        let conn = tokio::time::timeout(TIMEOUT, client_ch.tcp_connect(CLIENT_IP, None, SERVER))
            .await
            .unwrap_or_else(|_| panic!("connect {i} timed out"))
            .unwrap();
        let local = conn.local_addr();
        assert_eq!(local.ip(), CLIENT_IP);
        assert!(
            local.port() >= 49152,
            "port {} isn't ephemeral",
            local.port()
        );
        assert!(
            ports.insert(local.port()),
            "port {} handed out twice",
            local.port()
        );
        conns.push(conn);
    }
    tokio::time::timeout(TIMEOUT, server)
        .await
        .unwrap()
        .unwrap();
}

/// A requested port that's in use fails the connect instead of hanging it. This used to hang:
/// the new SYN reached the existing connection, and its reply went to the existing socket.
#[tokio::test(flavor = "multi_thread")]
async fn requested_port_in_use_fails() {
    let (client_ch, server_ch) = pair().await;
    let listener = server_ch.tcp_listen(SERVER).await.unwrap();
    let accept = tokio::spawn(async move { listener.accept().await });

    let first = client_ch
        .tcp_connect(CLIENT_IP, Some(50000), SERVER)
        .await
        .unwrap();
    let _server = tokio::time::timeout(TIMEOUT, accept)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(first.local_addr(), SocketAddr::new(CLIENT_IP, 50000));

    let second = tokio::time::timeout(
        TIMEOUT,
        client_ch.tcp_connect(CLIENT_IP, Some(50000), SERVER),
    )
    .await
    .expect("a connect on a port in use hung");
    assert_eq!(
        second.unwrap_err(),
        Error::BadRequest(BadRequestReason::AddrInUse)
    );

    // A port being used by a listener counts too.
    let _listener = client_ch
        .tcp_listen(SocketAddr::new(CLIENT_IP, 50001))
        .await
        .unwrap();
    let third = client_ch.tcp_connect(CLIENT_IP, Some(50001), SERVER).await;
    assert_eq!(
        third.unwrap_err(),
        Error::BadRequest(BadRequestReason::AddrInUse)
    );
}

/// A port stays in use while its connection is closing, so a new connection can't take it and
/// collide with the old one's last packets.
#[tokio::test(flavor = "multi_thread")]
async fn closing_connection_keeps_its_port() {
    let (client_ch, server_ch) = pair().await;
    let listener = server_ch.tcp_listen(SERVER).await.unwrap();
    let accept = tokio::spawn(async move { listener.accept().await });

    let conn = client_ch
        .tcp_connect(CLIENT_IP, Some(50002), SERVER)
        .await
        .unwrap();
    // Keep the server's end open, so the client's socket can't finish closing.
    let _server = tokio::time::timeout(TIMEOUT, accept)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    drop(conn);

    let again = client_ch.tcp_connect(CLIENT_IP, Some(50002), SERVER).await;
    assert_eq!(
        again.unwrap_err(),
        Error::BadRequest(BadRequestReason::AddrInUse)
    );
}
