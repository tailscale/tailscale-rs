/// Netstack configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Config {
    /// Capacity of the command channel.
    ///
    /// If `None`, the channel is unbounded.
    pub command_channel_capacity: Option<usize>,

    /// Maximum transmission unit of the underlying net device.
    pub mtu: usize,

    /// Assign the IPv4 and IPv6 loopback addresses to the interface.
    pub loopback: bool,

    /// The default size of buffer allocated for each UDP socket created.
    pub udp_buffer_size: usize,
    /// The default number of pending messages supported for each UDP socket created.
    pub udp_message_count: usize,

    /// The default size of buffer allocated for each TCP socket created.
    pub tcp_buffer_size: usize,

    /// The lower bound on each TCP socket's retransmission timeout. `None` keeps smoltcp's
    /// default of 1 second.
    pub tcp_min_rto: Option<core::time::Duration>,

    /// The default size of buffer allocated for each raw socket.
    pub raw_buffer_size: usize,
    /// The default number of pending messages supported for each raw socket.
    pub raw_message_count: usize,

    /// Verify the checksums (IPv4 header, TCP, UDP, ICMP) of received packets, dropping those
    /// that don't match. Checksums of transmitted packets are always filled in.
    ///
    /// Turn this off when the device already guarantees integrity, for example when every packet
    /// arrives through an authenticated tunnel such as WireGuard: verifying is then a second pass
    /// over every byte received that can't find anything.
    pub verify_rx_checksums: bool,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            command_channel_capacity: Some(32),

            mtu: 1280,

            loopback: false,

            udp_buffer_size: 1024 * 4,
            udp_message_count: 32,

            tcp_buffer_size: 1024 * 16,
            tcp_min_rto: None,

            raw_buffer_size: 1024 * 4,
            raw_message_count: 32,

            verify_rx_checksums: true,
        }
    }
}
