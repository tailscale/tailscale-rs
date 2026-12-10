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
//! | `TS_RS_BENCH_UDP_MESSAGE_COUNT` | Per-socket UDP queue length, datagrams | 32 |
//! | `TS_RS_BENCH_UNDERLAY_EGRESS_PACKETS` | Most packets waiting to be sent by each underlay transport; more are dropped (`tsrs_network_drop_egress_full`) | 8192 |
//! | `TS_RS_BENCH_UNDERLAY_INGRESS_PACKETS` | Most packets waiting for the dataplane from all underlays; more are dropped (`tsrs_network_drop_ingress_full`) | 8192 |
//! | `TS_RS_BENCH_UNDERLAY_SOCKET_BUFFER` | Kernel send/receive buffer requested for the direct UDP underlay sockets, bytes (0 = OS default) | 7 MiB |
//!
//! A jumbo MTU only works between two tailscale-rs nodes that both set it, over an underlay whose
//! MTU fits the packet plus WireGuard and UDP overhead (60 bytes over IPv4, 80 over IPv6).
//!
//! The tokio worker count isn't the runtime's to set, since it runs on the caller's runtime;
//! tokio's own `TOKIO_WORKER_THREADS` variable covers it.

use ts_netstack_smoltcp::netcore::Config;

const MTU: &str = "TS_RS_BENCH_MTU";
const TCP_BUFFER_SIZE: &str = "TS_RS_BENCH_TCP_BUFFER_SIZE";
const TCP_MIN_RTO_MS: &str = "TS_RS_BENCH_TCP_MIN_RTO_MS";
const COMMAND_CHANNEL_CAPACITY: &str = "TS_RS_BENCH_COMMAND_CHANNEL_CAPACITY";
const UDP_BUFFER_SIZE: &str = "TS_RS_BENCH_UDP_BUFFER_SIZE";
const UDP_MESSAGE_COUNT: &str = "TS_RS_BENCH_UDP_MESSAGE_COUNT";
const UNDERLAY_SOCKET_BUFFER: &str = "TS_RS_BENCH_UNDERLAY_SOCKET_BUFFER";
const UNDERLAY_INGRESS_PACKETS: &str = "TS_RS_BENCH_UNDERLAY_INGRESS_PACKETS";
const UNDERLAY_EGRESS_PACKETS: &str = "TS_RS_BENCH_UNDERLAY_EGRESS_PACKETS";

/// The netstack configuration the runtime uses when nothing is overridden.
fn default_config() -> Config {
    Config {
        tcp_buffer_size: 64 * 1024,
        command_channel_capacity: Some(128),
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

    config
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
        ]);

        assert_eq!(c.mtu, 8900);
        assert_eq!(c.tcp_buffer_size, 1 << 20);
        assert_eq!(c.tcp_min_rto, Some(core::time::Duration::from_millis(20)));
        assert_eq!(c.command_channel_capacity, None);
        assert_eq!(c.udp_message_count, 256);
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
}
