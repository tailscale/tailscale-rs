//! Hidden benchmark settings, read from environment variables.
//!
//! These override values the runtime otherwise hard-codes, so benchmarks can explore them (Phase 0
//! task E2 in `docs/perf/100g-phase-0.md`). They are not a supported API and may change or go
//! away; Phase 5 turns the MTU into a supported option.
//!
//! | Variable | Setting | Default |
//! |---|---|---|
//! | `TS_RS_BENCH_MTU` | Netstack MTU (1280–65535) | 1280 |
//! | `TS_RS_BENCH_TCP_BUFFER_SIZE` | Per-socket TCP buffer, bytes | 65536 |
//! | `TS_RS_BENCH_TCP_MIN_RTO_MS` | Lower bound on each TCP socket's retransmission timeout, ms (1–60000) | 1000 |
//! | `TS_RS_BENCH_COMMAND_CHANNEL_CAPACITY` | Netstack command channel capacity (0 = unbounded) | 128 |
//! | `TS_RS_BENCH_UDP_BUFFER_SIZE` | Per-socket UDP buffer, bytes | 4096, or the MTU if larger |
//! | `TS_RS_BENCH_VERIFY_RX_CHECKSUMS` | Whether the netstack verifies the checksums of the packets it receives (1), or trusts WireGuard's authentication (0) | 0 |
//! | `TS_RS_BENCH_NETSTACK_RELAYS` | Whether packets move between the netstack and the dataplane through a pipe and a relay task each way (1), or the netstack reads and writes the dataplane's channels itself (0) | 0 |
//! | `TS_RS_BENCH_UDP_MESSAGE_COUNT` | Per-socket UDP queue length, datagrams | 32 |
//! | `TS_RS_BENCH_UNDERLAY_EGRESS_PACKETS` | Most packets waiting to be sent by each underlay transport; more are dropped (`tsrs_network_drop_egress_full`) | 8192 |
//! | `TS_RS_BENCH_UNDERLAY_INGRESS_PACKETS` | Most packets waiting for the dataplane from all underlays. Direct UDP stops reading its sockets until there is room (`tsrs_direct_rx_backpressure_*`); DERP drops the excess (`tsrs_network_drop_ingress_full`) | 8192 |
//! | `TS_RS_BENCH_CRYPTO_WORKERS` | Dataplane crypto worker threads (0–64; 0 = encrypt and decrypt on the dataplane task) | half the CPUs; 0 below 4 CPUs |
//! | `TS_RS_BENCH_CRYPTO_RING_PACKETS` | Received packets in flight through the crypto workers before the dataplane stops reading underlays | 256 |
//! | `TS_RS_BENCH_CRYPTO_TX_PACKETS` | Outbound packets queued for the crypto workers before the dataplane stops reading overlays | 256 |
//! | `TS_RS_BENCH_CRYPTO_SPIN_US` | How long an idle crypto worker spins before sleeping, µs | 50 |
//! | `TS_RS_BENCH_UNDERLAY_SOCKET_BUFFER` | Kernel send/receive buffer requested for the direct UDP underlay sockets, bytes (0 = OS default) | 7 MiB |
//! | `TS_RS_BENCH_DIRECT_TX_WORKERS` | Whether crypto workers send the direct UDP packets they encrypt themselves (1), or queue them all for the direct UDP actor, one `sendto` per packet (0) | 1 |
//! | `TS_RS_BENCH_UDP_GSO` | Whether those worker sends use UDP GSO where available (1), or plain `sendmmsg` (0). No effect with `TS_RS_BENCH_DIRECT_TX_WORKERS=0` | 1 |
//! | `TS_RS_BENCH_UDP_GRO` | Whether direct UDP reads its sockets with `recvmmsg` and UDP GRO where available (1), or one `recvfrom` per datagram (0) | 1 |
//! | `TS_RS_BENCH_UDP_RX_MSGS` | With `TS_RS_BENCH_UDP_GRO=1`, most messages (each up to 64 KiB) per `recvmmsg` (1–1024) | 16 |
//!
//! A jumbo MTU only works between two tailscale-rs nodes that both set it, over an underlay whose
//! MTU fits the packet plus WireGuard and UDP overhead (60 bytes over IPv4, 80 over IPv6).
//!
//! The tokio worker count isn't the runtime's to set, since it runs on the caller's runtime;
//! tokio's own `TOKIO_WORKER_THREADS` variable covers it. tsperf reads `TS_RS_BENCH_TOKIO_LIFO_SLOT`
//! for its runtime's LIFO slot.

use ts_dataplane::async_tokio::CryptoConfig;
use ts_netstack_smoltcp::netcore::Config;

const MTU: &str = "TS_RS_BENCH_MTU";
const TCP_BUFFER_SIZE: &str = "TS_RS_BENCH_TCP_BUFFER_SIZE";
const TCP_MIN_RTO_MS: &str = "TS_RS_BENCH_TCP_MIN_RTO_MS";
const COMMAND_CHANNEL_CAPACITY: &str = "TS_RS_BENCH_COMMAND_CHANNEL_CAPACITY";
const UDP_BUFFER_SIZE: &str = "TS_RS_BENCH_UDP_BUFFER_SIZE";
const UDP_MESSAGE_COUNT: &str = "TS_RS_BENCH_UDP_MESSAGE_COUNT";
const VERIFY_RX_CHECKSUMS: &str = "TS_RS_BENCH_VERIFY_RX_CHECKSUMS";
const NETSTACK_RELAYS: &str = "TS_RS_BENCH_NETSTACK_RELAYS";
const UNDERLAY_SOCKET_BUFFER: &str = "TS_RS_BENCH_UNDERLAY_SOCKET_BUFFER";
const UNDERLAY_INGRESS_PACKETS: &str = "TS_RS_BENCH_UNDERLAY_INGRESS_PACKETS";
const UNDERLAY_EGRESS_PACKETS: &str = "TS_RS_BENCH_UNDERLAY_EGRESS_PACKETS";
const CRYPTO_WORKERS: &str = "TS_RS_BENCH_CRYPTO_WORKERS";
const CRYPTO_RING_PACKETS: &str = "TS_RS_BENCH_CRYPTO_RING_PACKETS";
const CRYPTO_TX_PACKETS: &str = "TS_RS_BENCH_CRYPTO_TX_PACKETS";
const CRYPTO_SPIN_US: &str = "TS_RS_BENCH_CRYPTO_SPIN_US";
const DIRECT_TX_WORKERS: &str = "TS_RS_BENCH_DIRECT_TX_WORKERS";
const UDP_GSO: &str = "TS_RS_BENCH_UDP_GSO";
const UDP_GRO: &str = "TS_RS_BENCH_UDP_GRO";
const UDP_RX_MSGS: &str = "TS_RS_BENCH_UDP_RX_MSGS";

/// The netstack configuration the runtime uses when nothing is overridden.
fn default_config() -> Config {
    Config {
        tcp_buffer_size: 64 * 1024,
        command_channel_capacity: Some(128),
        // Everything the netstack receives was authenticated by WireGuard on the way in.
        verify_rx_checksums: false,
        ..Default::default()
    }
}

/// The netstack configuration, with any overrides from the environment applied.
pub(crate) fn netstack_config() -> Config {
    netstack_config_from(|name| std::env::var(name).ok())
}

/// Parse the variable `name`, logging (and ignoring) values outside `range`.
fn parse_var(
    get: &impl Fn(&str) -> Option<String>,
    name: &str,
    range: core::ops::RangeInclusive<usize>,
) -> Option<usize> {
    let raw = get(name)?;
    match raw.trim().parse::<usize>() {
        Ok(v) if range.contains(&v) => {
            tracing::warn!(name, value = v, "using benchmark setting");
            Some(v)
        }
        _ => {
            tracing::error!(name, value = %raw, ?range, "ignoring invalid benchmark setting");
            None
        }
    }
}

fn netstack_config_from(get: impl Fn(&str) -> Option<String>) -> Config {
    let mut config = default_config();
    let parse = |name: &str, range| parse_var(&get, name, range);

    if let Some(mtu) = parse(MTU, 1280..=65535) {
        config.mtu = mtu;
    }
    if let Some(size) = parse(TCP_BUFFER_SIZE, 1024..=1 << 30) {
        config.tcp_buffer_size = size;
    }
    if let Some(ms) = parse(TCP_MIN_RTO_MS, 1..=60_000) {
        config.tcp_min_rto = Some(core::time::Duration::from_millis(ms as u64));
    }
    if let Some(cap) = parse(COMMAND_CHANNEL_CAPACITY, 0..=1 << 20) {
        config.command_channel_capacity = (cap > 0).then_some(cap);
    }
    // A UDP socket buffer smaller than the MTU can't hold a full-size datagram.
    config.udp_buffer_size = parse(UDP_BUFFER_SIZE, 1024..=1 << 30)
        .unwrap_or_else(|| config.udp_buffer_size.max(config.mtu));
    if let Some(count) = parse(UDP_MESSAGE_COUNT, 1..=1 << 20) {
        config.udp_message_count = count;
    }
    if let Some(v) = parse(VERIFY_RX_CHECKSUMS, 0..=1) {
        config.verify_rx_checksums = v == 1;
    }

    config
}

/// Whether the netstack's packets go through relay tasks rather than straight to the dataplane.
pub(crate) fn netstack_relays() -> bool {
    netstack_relays_from(|name| std::env::var(name).ok())
}

fn netstack_relays_from(get: impl Fn(&str) -> Option<String>) -> bool {
    parse_var(&get, NETSTACK_RELAYS, 0..=1) == Some(1)
}

/// The kernel buffer size to request for the direct UDP underlay sockets, in bytes, or `None` to
/// leave the OS default.
pub(crate) fn underlay_socket_buffer_size() -> Option<usize> {
    underlay_socket_buffer_size_from(|name| std::env::var(name).ok())
}

fn underlay_socket_buffer_size_from(get: impl Fn(&str) -> Option<String>) -> Option<usize> {
    let size = parse_var(&get, UNDERLAY_SOCKET_BUFFER, 0..=1 << 30)
        .unwrap_or(crate::sockbuf::DEFAULT_SOCKET_BUFFER_SIZE);
    (size > 0).then_some(size)
}

/// The dataplane's underlay ingress limit in packets, if overridden. `None` keeps the
/// dataplane's default.
pub(crate) fn underlay_ingress_limit() -> Option<usize> {
    underlay_ingress_limit_from(|name| std::env::var(name).ok())
}

fn underlay_ingress_limit_from(get: impl Fn(&str) -> Option<String>) -> Option<usize> {
    parse_var(&get, UNDERLAY_INGRESS_PACKETS, 1..=1 << 24)
}

/// The dataplane's per-transport underlay egress limit in packets, if overridden. `None` keeps
/// the dataplane's default.
pub(crate) fn underlay_egress_limit() -> Option<usize> {
    underlay_egress_limit_from(|name| std::env::var(name).ok())
}

fn underlay_egress_limit_from(get: impl Fn(&str) -> Option<String>) -> Option<usize> {
    parse_var(&get, UNDERLAY_EGRESS_PACKETS, 1..=1 << 24)
}

/// The dataplane's crypto worker settings, with any overrides from the environment applied.
pub(crate) fn crypto_config() -> CryptoConfig {
    crypto_config_from(|name| std::env::var(name).ok())
}

fn crypto_config_from(get: impl Fn(&str) -> Option<String>) -> CryptoConfig {
    let mut config = CryptoConfig::default();
    let parse = |name: &str, range| parse_var(&get, name, range);
    if let Some(n) = parse(CRYPTO_WORKERS, 0..=64) {
        config.workers = n;
    }
    if let Some(n) = parse(CRYPTO_RING_PACKETS, 1..=1 << 20) {
        config.ring_packets = n;
    }
    if let Some(n) = parse(CRYPTO_TX_PACKETS, 1..=1 << 20) {
        config.tx_packets = n;
    }
    if let Some(us) = parse(CRYPTO_SPIN_US, 0..=1_000_000) {
        config.spin = core::time::Duration::from_micros(us as u64);
    }
    config
}

/// How the direct UDP underlay sends what the crypto workers encrypt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DirectTx {
    /// Workers send through the direct UDP actor's sink, instead of queueing for the actor.
    pub(crate) workers: bool,
    /// Those sends use UDP GSO where the platform has it.
    pub(crate) gso: bool,
}

/// The direct UDP send settings, with any overrides from the environment applied.
pub(crate) fn direct_tx() -> DirectTx {
    direct_tx_from(|name| std::env::var(name).ok())
}

fn direct_tx_from(get: impl Fn(&str) -> Option<String>) -> DirectTx {
    let flag = |name: &str| parse_var(&get, name, 0..=1).is_none_or(|v| v == 1);
    DirectTx {
        workers: flag(DIRECT_TX_WORKERS),
        gso: flag(UDP_GSO),
    }
}

/// How the direct UDP underlay reads its sockets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DirectRx {
    /// Read with `recvmmsg` and UDP GRO where the platform has them, instead of one `recvfrom`
    /// per datagram.
    pub(crate) gro: bool,
    /// Most messages per `recvmmsg`, with `gro`.
    ///
    /// The default of 16 keeps a batch of jumbo datagrams (7 per GRO message at an 8800-byte
    /// MTU) near the 128 datagrams the `recvfrom` reader batches, since a batch from one peer
    /// becomes one decrypt chunk, on one crypto worker. That's still one syscall per MiB.
    pub(crate) msgs: usize,
}

impl Default for DirectRx {
    fn default() -> Self {
        Self {
            gro: true,
            msgs: 16,
        }
    }
}

/// The direct UDP receive settings, with any overrides from the environment applied.
pub(crate) fn direct_rx() -> DirectRx {
    direct_rx_from(|name| std::env::var(name).ok())
}

fn direct_rx_from(get: impl Fn(&str) -> Option<String>) -> DirectRx {
    let mut rx = DirectRx::default();
    if let Some(v) = parse_var(&get, UDP_GRO, 0..=1) {
        rx.gro = v == 1;
    }
    if let Some(n) = parse_var(&get, UDP_RX_MSGS, 1..=ts_udp::MAX_RECV_MSGS) {
        rx.msgs = n;
    }
    rx
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use super::*;

    fn config(vars: &[(&str, &str)]) -> Config {
        let vars: HashMap<_, _> = vars.iter().copied().collect();
        netstack_config_from(|name| vars.get(name).map(|v| v.to_string()))
    }

    #[test]
    fn defaults_unchanged_without_variables() {
        assert_eq!(config(&[]), default_config());
    }

    #[test]
    fn overrides_apply() {
        let c = config(&[
            (MTU, "8900"),
            (TCP_BUFFER_SIZE, "1048576"),
            (TCP_MIN_RTO_MS, "20"),
            (COMMAND_CHANNEL_CAPACITY, "0"),
            (UDP_MESSAGE_COUNT, "256"),
            (VERIFY_RX_CHECKSUMS, "1"),
        ]);

        assert_eq!(c.mtu, 8900);
        assert_eq!(c.tcp_buffer_size, 1 << 20);
        assert_eq!(c.tcp_min_rto, Some(core::time::Duration::from_millis(20)));
        assert_eq!(c.command_channel_capacity, None);
        assert_eq!(c.udp_message_count, 256);
        assert!(c.verify_rx_checksums);
        // Raised to fit a full-size datagram.
        assert_eq!(c.udp_buffer_size, 8900);
    }

    #[test]
    fn explicit_udp_buffer_wins() {
        assert_eq!(
            config(&[(MTU, "8900"), (UDP_BUFFER_SIZE, "1048576")]).udp_buffer_size,
            1 << 20
        );
    }

    #[test]
    fn invalid_values_ignored() {
        let c = config(&[
            (MTU, "576"),
            (TCP_BUFFER_SIZE, "lots"),
            (TCP_MIN_RTO_MS, "0"),
            (UDP_MESSAGE_COUNT, "0"),
        ]);
        assert_eq!(c, default_config());
    }

    #[test]
    fn netstack_relays_setting() {
        let relays = |v: Option<&str>| {
            netstack_relays_from(|name| {
                (name == NETSTACK_RELAYS)
                    .then_some(v)
                    .flatten()
                    .map(str::to_string)
            })
        };
        assert!(!relays(None));
        assert!(relays(Some("1")));
        assert!(!relays(Some("0")));
        assert!(!relays(Some("yes")));
    }

    fn underlay_buffer(value: Option<&str>) -> Option<usize> {
        underlay_socket_buffer_size_from(|name| {
            (name == UNDERLAY_SOCKET_BUFFER)
                .then_some(value)
                .flatten()
                .map(str::to_string)
        })
    }

    #[test]
    fn underlay_socket_buffer() {
        let default = Some(crate::sockbuf::DEFAULT_SOCKET_BUFFER_SIZE);
        assert_eq!(underlay_buffer(None), default);
        assert_eq!(underlay_buffer(Some("1048576")), Some(1 << 20));
        assert_eq!(underlay_buffer(Some("0")), None);
        assert_eq!(underlay_buffer(Some("huge")), default);
    }

    /// Checks a packet-limit setting `name`, parsed by `from`.
    fn check_packet_limit(
        name: &str,
        from: impl Fn(&dyn Fn(&str) -> Option<String>) -> Option<usize>,
    ) {
        let limit = |value: &str| from(&|n: &str| (n == name).then(|| value.to_string()));
        assert_eq!(from(&|_: &str| None), None, "{name}");
        assert_eq!(limit("1024"), Some(1024), "{name}");
        assert_eq!(limit("0"), None, "{name}");
        assert_eq!(limit("lots"), None, "{name}");
    }

    #[test]
    fn underlay_queue_packets() {
        check_packet_limit(UNDERLAY_INGRESS_PACKETS, |get| {
            underlay_ingress_limit_from(get)
        });
        check_packet_limit(UNDERLAY_EGRESS_PACKETS, |get| {
            underlay_egress_limit_from(get)
        });
    }

    #[test]
    fn crypto_settings() {
        let config = |vars: &[(&str, &str)]| {
            let vars: HashMap<_, _> = vars.iter().copied().collect();
            crypto_config_from(|name| vars.get(name).map(|v| v.to_string()))
        };
        assert_eq!(config(&[]), CryptoConfig::default());

        let c = config(&[
            (CRYPTO_WORKERS, "0"),
            (CRYPTO_RING_PACKETS, "512"),
            (CRYPTO_TX_PACKETS, "128"),
            (CRYPTO_SPIN_US, "0"),
        ]);
        assert_eq!(
            c,
            CryptoConfig {
                workers: 0,
                ring_packets: 512,
                tx_packets: 128,
                spin: core::time::Duration::ZERO,
            }
        );

        let c = config(&[(CRYPTO_WORKERS, "100"), (CRYPTO_RING_PACKETS, "0")]);
        assert_eq!(c, CryptoConfig::default());
    }

    #[test]
    fn direct_tx_settings() {
        let config = |vars: &[(&str, &str)]| {
            let vars: HashMap<_, _> = vars.iter().copied().collect();
            direct_tx_from(|name| vars.get(name).map(|v| v.to_string()))
        };
        let on = DirectTx {
            workers: true,
            gso: true,
        };
        assert_eq!(config(&[]), on);
        assert_eq!(
            config(&[(DIRECT_TX_WORKERS, "0"), (UDP_GSO, "0")]),
            DirectTx {
                workers: false,
                gso: false,
            }
        );
        assert_eq!(config(&[(DIRECT_TX_WORKERS, "1"), (UDP_GSO, "1")]), on);
        // Invalid values keep the defaults.
        assert_eq!(config(&[(DIRECT_TX_WORKERS, "2"), (UDP_GSO, "off")]), on);
    }

    #[test]
    fn direct_rx_settings() {
        let config = |vars: &[(&str, &str)]| {
            let vars: HashMap<_, _> = vars.iter().copied().collect();
            direct_rx_from(|name| vars.get(name).map(|v| v.to_string()))
        };
        assert_eq!(
            config(&[]),
            DirectRx {
                gro: true,
                msgs: 16
            }
        );
        assert_eq!(
            config(&[(UDP_GRO, "0"), (UDP_RX_MSGS, "64")]),
            DirectRx {
                gro: false,
                msgs: 64,
            }
        );
        // Invalid values keep the defaults.
        assert_eq!(
            config(&[(UDP_GRO, "2"), (UDP_RX_MSGS, "0")]),
            DirectRx::default()
        );
        assert_eq!(config(&[(UDP_RX_MSGS, "2000")]), DirectRx::default());
    }
}
