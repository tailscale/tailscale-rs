//! Checksums: always filled in on transmit, and verified on receive only if configured.

use core::{net::SocketAddr, time::Duration};

use ts_netstack_smoltcp::{
    CreateSocket, HasChannel, WakingPipe,
    netcore::{self, NetstackControl},
    smoltcp::{
        phy::ChecksumCapabilities,
        wire::{IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, UdpPacket, UdpRepr},
    },
};

const LOCAL: SocketAddr = SocketAddr::new(core::net::IpAddr::V4(LOCAL_IP), 1000);
const LOCAL_IP: core::net::Ipv4Addr = core::net::Ipv4Addr::new(10, 0, 0, 1);
const REMOTE: SocketAddr = SocketAddr::new(
    core::net::IpAddr::V4(core::net::Ipv4Addr::new(10, 0, 0, 2)),
    2000,
);

/// An IPv4/UDP packet from [`REMOTE`] to [`LOCAL`], with its UDP checksum off by one if
/// `corrupt`.
fn udp_packet(payload: &[u8], corrupt: bool) -> Vec<u8> {
    let (IpAddress::Ipv4(src), IpAddress::Ipv4(dst)) = (REMOTE.ip().into(), LOCAL.ip().into())
    else {
        unreachable!()
    };
    let udp = UdpRepr {
        src_port: REMOTE.port(),
        dst_port: LOCAL.port(),
    };
    let ip = Ipv4Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: IpProtocol::Udp,
        payload_len: udp.header_len() + payload.len(),
        hop_limit: 64,
    };
    let caps = ChecksumCapabilities::default();
    let mut buf = vec![0; ip.buffer_len() + ip.payload_len];
    let mut pkt = Ipv4Packet::new_unchecked(&mut buf);
    ip.emit(&mut pkt, &caps);
    let mut dgram = UdpPacket::new_unchecked(pkt.payload_mut());
    udp.emit(
        &mut dgram,
        &src.into(),
        &dst.into(),
        payload.len(),
        |b| b.copy_from_slice(payload),
        &caps,
    );
    if corrupt {
        let c = dgram.checksum();
        dgram.set_checksum(c.wrapping_add(1));
    }
    buf
}

/// Send `packet` into a netstack configured with `verify_rx_checksums`, and report whether a UDP
/// socket bound to [`LOCAL`] received it.
async fn delivered(verify_rx_checksums: bool, packet: Vec<u8>) -> bool {
    // The device stops receiving once nothing can take what it transmits, so keep `_rx`.
    let (mut netstack, WakingPipe { tx, rx: _rx }) = ts_netstack_smoltcp::piped(netcore::Config {
        verify_rx_checksums,
        ..Default::default()
    });
    let channel = netstack.command_channel();
    let run = tokio::spawn(async move { netstack.run_tokio().await });

    channel.set_ips([LOCAL.ip()]).await.unwrap();
    let sock = channel.udp_bind(LOCAL).await.unwrap();
    tx.send(&packet);

    let got = tokio::time::timeout(Duration::from_millis(200), sock.recv_from_bytes()).await;
    run.abort();
    got.is_ok()
}

#[tokio::test]
async fn corrupt_packet_dropped_when_verifying() {
    assert!(delivered(true, udp_packet(b"hi", false)).await);
    assert!(!delivered(true, udp_packet(b"hi", true)).await);
}

#[tokio::test]
async fn corrupt_packet_delivered_without_verifying() {
    assert!(delivered(false, udp_packet(b"hi", false)).await);
    assert!(delivered(false, udp_packet(b"hi", true)).await);
}

/// Transmitted packets carry valid checksums either way.
#[tokio::test]
async fn transmit_checksums_filled_in() {
    for verify_rx_checksums in [true, false] {
        let (mut netstack, WakingPipe { mut rx, .. }) =
            ts_netstack_smoltcp::piped(netcore::Config {
                verify_rx_checksums,
                ..Default::default()
            });
        let channel = netstack.command_channel();
        let run = tokio::spawn(async move { netstack.run_tokio().await });

        channel.set_ips([LOCAL.ip()]).await.unwrap();
        let sock = channel.udp_bind(LOCAL).await.unwrap();
        sock.send_to(REMOTE, b"hello").await.unwrap();

        let buf = tokio::time::timeout(Duration::from_secs(1), rx.recv_async())
            .await
            .unwrap()
            .unwrap();
        run.abort();

        let ip = Ipv4Packet::new_checked(&buf[..]).unwrap();
        assert!(ip.verify_checksum());
        let udp = UdpPacket::new_checked(ip.payload()).unwrap();
        assert!(udp.verify_checksum(&ip.src_addr().into(), &ip.dst_addr().into()));
        assert_eq!(udp.payload(), b"hello");
    }
}
