//! Transport data encryption and decryption benchmarks.
//!
//! These drive two [`Endpoint`]s through a real handshake, then measure the data path via the
//! public [`Endpoint::send`] / [`Endpoint::recv`] API. The numbers therefore include header
//! handling and per-call endpoint bookkeeping in addition to the AEAD itself.
//!
//! Cleartext packets are allocated with enough capacity for the WireGuard header and tag, so
//! reallocation isn't measured.
//!
//! The [`raw_cipher`] benches call the same AEAD directly on plain buffers at the same sizes, so
//! the per-call overhead of the endpoint is the `Endpoint` result minus the raw cipher result.

use std::{collections::HashMap, time::Instant};

use divan::{Bencher, counter::BytesCount};
use ts_packet::PacketMut;
use ts_tunnel::{Endpoint, NodeKeyPair, PeerConfig, PeerId};

fn main() {
    divan::main();
}

/// Payload sizes in bytes. 1420 is a typical WireGuard MTU payload; 8900 is a jumbo-frame
/// payload.
const SIZES: &[usize] = &[64, 512, 1280, 1420, 8900];

/// The single peer ID each endpoint uses to refer to the other.
const PEER: PeerId = PeerId(1);

/// WireGuard transport header (16 bytes) plus Poly1305 tag (16 bytes).
const OVERHEAD: usize = 32;

fn cleartext(size: usize) -> PacketMut {
    let mut pkt = PacketMut::with_capacity(size + OVERHEAD);
    pkt.grow_back(size);
    pkt
}

fn batch(size: usize, n: usize) -> Vec<PacketMut> {
    (0..n).map(|_| cleartext(size)).collect()
}

fn take_one_peer(mut packets: HashMap<PeerId, Vec<PacketMut>>) -> Vec<PacketMut> {
    assert_eq!(packets.len(), 1, "expected packets for exactly one peer");
    packets.remove(&PEER).unwrap()
}

/// Two endpoints, `a` (initiator) and `b` (responder), with an established session in both
/// directions.
struct Pair {
    a: Endpoint,
    b: Endpoint,
    now: Instant,
}

impl Pair {
    fn new() -> Self {
        let key_a = NodeKeyPair::random();
        let key_b = NodeKeyPair::random();
        let psk = rand::random();

        let mut a = Endpoint::new(key_a.clone());
        let mut b = Endpoint::new(key_b.clone());
        assert!(
            a.upsert_peer(PeerConfig::new(PEER, key_b.public, psk))
                .is_none()
        );
        assert!(
            b.upsert_peer(PeerConfig::new(PEER, key_a.public, psk))
                .is_none()
        );

        // A fixed timestamp keeps sessions from expiring or rotating mid-benchmark.
        let now = Instant::now();

        // Sending queues the packet and emits a handshake initiation.
        let init = take_one_peer(a.send(now, [(PEER, batch(64, 1))]).to_peers);
        let response = take_one_peer(b.recv(now, init).to_peers);
        // Completing the handshake flushes the queued data packet.
        let data = take_one_peer(a.recv(now, response).to_peers);
        // The responder's session is confirmed once it receives data from the initiator.
        let delivered = take_one_peer(b.recv(now, data).to_local);
        assert_eq!(delivered.len(), 1);

        Self { a, b, now }
    }
}

#[divan::bench(args = SIZES, consts = [1, 64])]
fn encrypt<const BATCH: usize>(bencher: Bencher, size: usize) {
    let Pair { mut a, now, .. } = Pair::new();

    bencher
        .counter(BytesCount::new(size * BATCH))
        .with_inputs(|| [(PEER, batch(size, BATCH))])
        .bench_local_values(|packets| {
            let out = a.send(now, packets);
            debug_assert_eq!(out.to_peers[&PEER].len(), BATCH);
            out
        });
}

#[divan::bench(args = SIZES, consts = [1, 64])]
fn decrypt<const BATCH: usize>(bencher: Bencher, size: usize) {
    let Pair { mut a, mut b, now } = Pair::new();

    // Inputs are generated and consumed in order, so nonces always increase and the replay
    // window never rejects a packet.
    bencher
        .counter(BytesCount::new(size * BATCH))
        .with_inputs(|| take_one_peer(a.send(now, [(PEER, batch(size, BATCH))]).to_peers))
        .bench_local_values(|packets| {
            let out = b.recv(now, packets);
            debug_assert_eq!(out.to_local[&PEER].len(), BATCH);
            out
        });
}

/// The AEAD that [`Endpoint`] uses for transport data, called directly with no header handling
/// or endpoint bookkeeping.
mod raw_cipher {
    use aead::{AeadInPlace, KeyInit};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag};
    use divan::{Bencher, counter::BytesCount};

    use super::SIZES;

    fn cipher() -> ChaCha20Poly1305 {
        ChaCha20Poly1305::new(&rand::random::<[u8; 32]>().into())
    }

    fn batch(size: usize, n: usize) -> Vec<Vec<u8>> {
        (0..n).map(|_| vec![0u8; size]).collect()
    }

    #[divan::bench(args = SIZES, consts = [1, 64])]
    fn encrypt<const BATCH: usize>(bencher: Bencher, size: usize) {
        let cipher = cipher();
        let nonce = Nonce::default();

        bencher
            .counter(BytesCount::new(size * BATCH))
            .with_inputs(|| batch(size, BATCH))
            .bench_local_refs(|bufs| {
                for buf in bufs.iter_mut() {
                    let tag = cipher.encrypt_in_place_detached(&nonce, &[], buf).unwrap();
                    divan::black_box(tag);
                }
            });
    }

    #[divan::bench(args = SIZES, consts = [1, 64])]
    fn decrypt<const BATCH: usize>(bencher: Bencher, size: usize) {
        let cipher = cipher();
        let nonce = Nonce::default();

        // Every buffer holds the same valid ciphertext, so each decryption authenticates.
        let mut ciphertext = vec![0u8; size];
        let tag: Tag = cipher
            .encrypt_in_place_detached(&nonce, &[], &mut ciphertext)
            .unwrap();

        bencher
            .counter(BytesCount::new(size * BATCH))
            .with_inputs(|| vec![ciphertext.clone(); BATCH])
            .bench_local_refs(|bufs| {
                for buf in bufs.iter_mut() {
                    cipher
                        .decrypt_in_place_detached(&nonce, &[], buf, &tag)
                        .unwrap();
                }
            });
    }
}
