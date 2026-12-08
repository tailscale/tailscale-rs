//! Raw overlay injection: IPv6/UDP packets handed straight to the dataplane, skipping the netstack.
//!
//! Raw packets are addressed to the peer's tailnet IPv6 address, and each side routes inbound
//! traffic for its own IPv6 address to a sink here instead of the netstack. The control connection
//! uses IPv4, so it still goes through the netstack.

use std::{
    net::Ipv6Addr,
    sync::{Arc, Mutex},
};

use tailscale::bench::{PacketMut, RawOverlaySender};
use tokio::time::Instant;

use crate::{
    load::{DatagramSend, HEADER_LEN, RecvCounters},
    net::Net,
    proto::StreamStats,
};

const IPV6_HEADER_LEN: usize = 40;
const UDP_HEADER_LEN: usize = 8;
const PAYLOAD_OFFSET: usize = IPV6_HEADER_LEN + UDP_HEADER_LEN;
const CHECKSUM_OFFSET: usize = IPV6_HEADER_LEN + 6;
const SEQ_OFFSET: usize = PAYLOAD_OFFSET + 8;

/// Source and destination ports of raw packets. The sink ignores them.
const SRC_PORT_BASE: u16 = 40000;
const DST_PORT_BASE: u16 = 41000;

/// This node's raw overlay transport: a sender, plus a sink task that counts what arrives.
pub struct RawPort {
    pub addr: Ipv6Addr,
    sender: RawOverlaySender,
    /// Counters for the test currently receiving, if any. Packets for no test are dropped.
    current: Arc<Mutex<Option<Arc<RecvCounters>>>>,
}

impl RawPort {
    /// Attach a raw overlay transport for this device's tailnet IPv6 address.
    pub async fn attach(dev: &tailscale::Device) -> Result<Self, tailscale::Error> {
        let addr = dev.ipv6_addr().await?;
        let (sender, mut receiver) = dev.raw_overlay(&[addr.into()]).await?.split();

        let current: Arc<Mutex<Option<Arc<RecvCounters>>>> = Default::default();
        let sink = current.clone();

        // The dataplane panics if this receiver goes away, so drain it for as long as we run.
        tokio::spawn(async move {
            while let Some(batch) = receiver.recv().await {
                let counters = sink.lock().unwrap().clone();
                let Some(counters) = counters else {
                    continue;
                };

                let now = Instant::now();
                for pkt in &batch {
                    if let Some(payload) = udp6_payload(pkt) {
                        counters.record(payload, now);
                    }
                }
            }
            tracing::error!("raw overlay receiver closed");
        });

        Ok(Self {
            addr,
            sender,
            current,
        })
    }

    /// Count incoming packets into `counters` until [`Self::clear_receiver`].
    pub fn set_receiver(&self, counters: Arc<RecvCounters>) {
        *self.current.lock().unwrap() = Some(counters);
    }

    pub fn clear_receiver(&self) {
        *self.current.lock().unwrap() = None;
    }

    /// Send raw packets for stream `id` to `dst` until the deadline.
    pub async fn send(&self, dst: Ipv6Addr, id: u32, batch: usize, p: DatagramSend) -> StreamStats {
        let template = Template::new(
            self.addr,
            dst,
            SRC_PORT_BASE.wrapping_add(id as u16),
            DST_PORT_BASE.wrapping_add(id as u16),
            p.magic,
            id,
            p.len,
        );
        let batch = batch.max(1);
        let mut pacer = crate::load::Pacer::new(p.start, p.rate_bps);
        let mut stats = StreamStats {
            id,
            ..Default::default()
        };

        let mut seq = 0u64;
        while Instant::now() < p.deadline {
            if let Some(inflight) = &p.inflight {
                inflight.wait(p.deadline).await;
            }

            let pkts = (0..batch)
                .map(|i| template.packet(seq + i as u64))
                .collect::<Vec<_>>();
            if !self.sender.send(pkts) {
                tracing::error!("dataplane stopped");
                break;
            }

            seq += batch as u64;
            stats.packets += batch as u64;
            stats.bytes += (batch * p.len) as u64;
            if let Some(inflight) = &p.inflight {
                inflight.add(batch as u64);
            }

            pacer.sent(batch * p.len).await;
            // Handing packets to the dataplane never blocks, so yield explicitly.
            tokio::task::yield_now().await;
        }

        stats.seconds = p.start.elapsed().as_secs_f64();
        stats
    }
}

/// Attach the raw port for `net`, or fail if it's kernel mode.
pub async fn attach(net: &Net) -> Result<Arc<RawPort>, Box<dyn core::error::Error + Send + Sync>> {
    let dev = net
        .device()
        .ok_or("raw mode needs tailscale-rs; it can't run with --kernel")?;
    Ok(Arc::new(RawPort::attach(dev).await?))
}

/// The UDP payload of an IPv6/UDP packet without extension headers.
fn udp6_payload(pkt: &[u8]) -> Option<&[u8]> {
    if pkt.len() < PAYLOAD_OFFSET + HEADER_LEN || pkt[0] >> 4 != 6 || pkt[6] != 17 {
        return None;
    }
    Some(&pkt[PAYLOAD_OFFSET..])
}

/// A prebuilt packet; only the sequence number and checksum change per packet.
struct Template {
    bytes: Vec<u8>,
    /// One's-complement sum of the pseudo-header and the packet with sequence 0, folded to 16
    /// bits and not inverted.
    base_sum: u16,
}

impl Template {
    fn new(
        src: Ipv6Addr,
        dst: Ipv6Addr,
        sport: u16,
        dport: u16,
        magic: u32,
        stream: u32,
        len: usize,
    ) -> Self {
        let udp_len = u16::try_from(UDP_HEADER_LEN + len).expect("payload too large");

        let mut b = vec![0xa5; PAYLOAD_OFFSET + len];
        // IPv6 header.
        b[0..4].copy_from_slice(&0x6000_0000u32.to_be_bytes());
        b[4..6].copy_from_slice(&udp_len.to_be_bytes());
        b[6] = 17; // UDP
        b[7] = 64; // hop limit
        b[8..24].copy_from_slice(&src.octets());
        b[24..40].copy_from_slice(&dst.octets());
        // UDP header, checksum zeroed for now.
        let udp = &mut b[IPV6_HEADER_LEN..];
        udp[0..2].copy_from_slice(&sport.to_be_bytes());
        udp[2..4].copy_from_slice(&dport.to_be_bytes());
        udp[4..6].copy_from_slice(&udp_len.to_be_bytes());
        udp[6..8].fill(0);
        // Payload header, sequence 0.
        let payload = &mut b[PAYLOAD_OFFSET..];
        payload[0..4].copy_from_slice(&magic.to_be_bytes());
        payload[4..8].copy_from_slice(&stream.to_be_bytes());
        payload[8..16].fill(0);

        // Pseudo-header: addresses, UDP length (as u32) and next header (as u32).
        let mut sum = sum16(0, &b[8..40]);
        sum += u32::from(udp_len);
        sum += 17;
        sum = sum16(sum, &b[IPV6_HEADER_LEN..]);

        Self {
            bytes: b,
            base_sum: fold(sum),
        }
    }

    fn packet(&self, seq: u64) -> PacketMut {
        let mut pkt = PacketMut::from(self.bytes.as_slice());
        let seq_bytes = seq.to_be_bytes();
        pkt[SEQ_OFFSET..SEQ_OFFSET + 8].copy_from_slice(&seq_bytes);

        // The template summed a zero sequence, so just add the new one.
        let mut checksum = !fold(sum16(u32::from(self.base_sum), &seq_bytes));
        if checksum == 0 {
            checksum = 0xffff;
        }
        pkt[CHECKSUM_OFFSET..CHECKSUM_OFFSET + 2].copy_from_slice(&checksum.to_be_bytes());
        pkt
    }
}

/// Add `data` to a one's-complement sum as big-endian 16-bit words.
fn sum16(mut sum: u32, data: &[u8]) -> u32 {
    let (words, rest) = data.as_chunks::<2>();
    for w in words {
        sum += u32::from(u16::from_be_bytes(*w));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    if let [last] = rest {
        sum += u32::from(*last) << 8;
    }
    sum
}

fn fold(mut sum: u32) -> u16 {
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Checksum computed from scratch, for comparison with the incremental one.
    fn full_checksum(pkt: &[u8]) -> u16 {
        let udp_len = (pkt.len() - IPV6_HEADER_LEN) as u32;
        let mut udp = pkt[IPV6_HEADER_LEN..].to_vec();
        udp[6..8].fill(0);
        let mut sum = sum16(0, &pkt[8..40]) + udp_len + 17;
        sum = sum16(sum, &udp);
        match !fold(sum) {
            0 => 0xffff,
            c => c,
        }
    }

    #[test]
    fn incremental_checksum_matches_full() {
        let src = "fd7a:115c:a1e0::1".parse().unwrap();
        let dst = "fd7a:115c:a1e0::2".parse().unwrap();

        for len in [16, 17, 1200, 8900] {
            let t = Template::new(src, dst, 1234, 5678, 0xdead_beef, 3, len);
            for seq in [0, 1, 0xffff, 0x1_0000, u64::MAX, 0x0123_4567_89ab_cdef] {
                let pkt = t.packet(seq);
                let got = u16::from_be_bytes([pkt[CHECKSUM_OFFSET], pkt[CHECKSUM_OFFSET + 1]]);
                assert_eq!(got, full_checksum(&pkt), "len {len} seq {seq:#x}");
                assert_eq!(pkt.get_dst_addr(), Some(dst.into()));
                assert_eq!(udp6_payload(&pkt).unwrap().len(), len);
            }
        }
    }
}
