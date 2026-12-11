use std::{
    collections::HashMap,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use ts_packet::PacketMut;

use super::*;
use crate::{
    Endpoint, NodeKeyPair, PeerConfig,
    endpoint::KEEPALIVE_TIMEOUT,
    messages::{Message, MessageType},
    replay::ReplayWindow,
    session::{SESSION_CLEANUP_GRACE, SESSION_FRESH_LIFETIME, SESSION_LIFETIME},
    stats::DecryptError,
};

/// The ID each endpoint uses for the other.
const PEER: PeerId = PeerId(1);

/// A cleartext packet whose bytes are all `tag`, so tests can tell packets apart after
/// decryption.
fn payload(tag: u8) -> PacketMut {
    PacketMut::from(vec![tag; 32])
}

/// The packets for `PEER`, which must be the only peer with any.
fn for_peer(mut packets: HashMap<PeerId, Vec<PacketMut>>) -> Vec<PacketMut> {
    assert!(packets.len() <= 1, "packets for more than one peer");
    packets.remove(&PEER).unwrap_or_default()
}

fn message_type(packet: &PacketMut) -> MessageType {
    match Message::try_from(packet.as_ref()).expect("valid message") {
        Message::HandshakeInitiation(_) => MessageType::HandshakeInitiation,
        Message::HandshakeResponse(_) => MessageType::HandshakeResponse,
        Message::CookieReply(_) => MessageType::CookieReply,
        Message::TransportDataHeader(_) => MessageType::TransportData,
    }
}

/// Two endpoints: `a` initiates the session, `b` responds.
struct Pair {
    a: Endpoint,
    b: Endpoint,
    t0: Instant,
}

impl Pair {
    /// A pair where `a` has completed the handshake, and its first data packet, which would
    /// confirm the session at `b`, is returned rather than delivered.
    fn unconfirmed() -> (Self, Vec<PacketMut>) {
        let (key_a, key_b) = (NodeKeyPair::random(), NodeKeyPair::random());
        let psk = rand::random();
        let mut a = Endpoint::new(key_a.clone());
        let mut b = Endpoint::new(key_b.clone());
        a.upsert_peer(PeerConfig::new(PEER, key_b.public, psk));
        b.upsert_peer(PeerConfig::new(PEER, key_a.public, psk));

        let t0 = Instant::now();
        let init = for_peer(a.send(t0, [(PEER, vec![payload(0)])]).to_peers);
        let response = for_peer(b.recv(t0, init).to_peers);
        let data = for_peer(a.recv(t0, response).to_peers);
        assert_eq!(data.len(), 1);
        // Tests count only their own packets.
        a.take_stats();
        b.take_stats();
        (Self { a, b, t0 }, data)
    }

    /// A pair with a confirmed session.
    fn new() -> Self {
        let (mut p, data) = Self::unconfirmed();
        let out = p.b.recv(p.t0, data);
        assert_eq!(for_peer(out.to_local), [payload(0)]);
        assert_eq!(p.b.take_stats(), EndpointStats::default());
        p
    }

    fn at(&self, secs: u64) -> Instant {
        self.t0 + Duration::from_secs(secs)
    }

    /// Rotate onto a new session, driven by `a` sending at `now`.
    fn rotate(&mut self, now: Instant) {
        let out = for_peer(self.a.send(now, [(PEER, vec![payload(99)])]).to_peers);
        assert_eq!(
            out.iter().map(message_type).collect::<Vec<_>>(),
            [MessageType::TransportData, MessageType::HandshakeInitiation]
        );
        let response = for_peer(self.b.recv(now, out).to_peers);
        let confirm = for_peer(self.a.recv(now, response).to_peers);
        assert!(for_peer(self.b.recv(now, confirm).to_peers).is_empty());
    }
}

/// Seal cleartext packets tagged with `tags` on the fast path.
fn seal(hot: &HotPath, now: Instant, tags: impl IntoIterator<Item = u8>) -> Vec<PacketMut> {
    let peer = hot.peer(PEER).expect("peer is published");
    let mut packets: Vec<_> = tags.into_iter().map(payload).collect();
    hot.seal_chunk(&peer, now, &mut packets).expect("seal");
    packets
}

/// Open a chunk on the fast path with `key`. Returns each packet's tag, or why it was rejected.
fn open_with(
    hot: &HotPath,
    key: &RecvKey,
    now: Instant,
    mut packets: Vec<PacketMut>,
) -> Vec<Result<u8, DecryptError>> {
    let results = hot.open_chunk(key, now, &mut packets);
    assert_eq!(results.len(), packets.len());
    results
        .into_iter()
        .zip(packets)
        .map(|(result, packet)| {
            result.map(|_| {
                assert_eq!(packet.len(), 32, "plaintext length");
                packet.as_ref()[0]
            })
        })
        .collect()
}

/// Open a chunk on the fast path, looking up its key from the first packet.
fn open(hot: &HotPath, now: Instant, packets: Vec<PacketMut>) -> Vec<Result<u8, DecryptError>> {
    let key = hot
        .lookup_packet(packets[0].as_ref())
        .expect("session is published");
    open_with(hot, &key, now, packets)
}

#[test]
fn handles_are_send_and_sync() {
    fn check<T: Send + Sync>() {}
    check::<HotPath>();
    check::<PeerHot>();
    check::<RecvKey>();
    check::<SendKey>();
}

#[test]
fn chunks_complete_out_of_order() {
    let mut p = Pair::new();
    let (a, b) = (p.a.hot(), p.b.hot());
    let now = p.at(1);

    let chunks: Vec<_> = (0..3u8)
        .map(|c| seal(&a, now, (0..4).map(|i| c * 10 + i)))
        .collect();

    for c in [2, 0, 1] {
        let want: Vec<_> = (0..4).map(|i| Ok(c as u8 * 10 + i)).collect();
        assert_eq!(open(&b, now, chunks[c].clone()), want);
    }

    assert_eq!(
        p.a.take_stats(),
        EndpointStats {
            encrypted_pkts: 12,
            encrypted_bytes: 12 * (32 + 32),
            ..Default::default()
        }
    );
    assert_eq!(p.b.take_stats(), EndpointStats::default());
}

#[test]
fn duplicate_and_too_old_across_chunks() {
    let mut p = Pair::new();
    let (a, b) = (p.a.hot(), p.b.hot());
    let now = p.at(1);

    let first = seal(&a, now, [1, 2, 3]);
    // Held back, to arrive after the window has moved past it.
    let straggler = seal(&a, now, [4]);
    assert_eq!(open(&b, now, first.clone()), [Ok(1), Ok(2), Ok(3)]);

    // Duplicates of an earlier chunk, and within one chunk.
    let second = seal(&a, now, [5]);
    let mixed = vec![
        first[1].clone(),
        second[0].clone(),
        second[0].clone(),
        first[0].clone(),
    ];
    assert_eq!(
        open(&b, now, mixed),
        [
            Err(DecryptError::ReplayDuplicate),
            Ok(5),
            Err(DecryptError::ReplayDuplicate),
            Err(DecryptError::ReplayDuplicate),
        ]
    );

    // Jump the counter past the window, then deliver the straggler.
    a.peer(PEER)
        .unwrap()
        .send_key()
        .unwrap()
        .set_next_nonce(ReplayWindow::WINDOW_SIZE + 100);
    assert_eq!(open(&b, now, seal(&a, now, [6])), [Ok(6)]);
    assert_eq!(open(&b, now, straggler), [Err(DecryptError::ReplayTooOld)]);

    assert_eq!(
        p.b.take_stats(),
        EndpointStats {
            replay_duplicate: 3,
            replay_too_old: 1,
            ..Default::default()
        }
    );
}

#[test]
fn rotation_while_old_keys_are_held() {
    let mut p = Pair::new();
    let (a, b) = (p.a.hot(), p.b.hot());

    let early = seal(&a, p.at(1), [1, 2]);
    let old_recv = b.lookup_packet(early[0].as_ref()).unwrap();
    let old_send = a.peer(PEER).unwrap().send_key().unwrap();

    p.rotate(p.at(SESSION_FRESH_LIFETIME.as_secs() + 5));
    let now = p.at(SESSION_FRESH_LIFETIME.as_secs() + 6);

    // The fast path now seals with the new session.
    let new_send = a.peer(PEER).unwrap().send_key().unwrap();
    assert!(!Arc::ptr_eq(&old_send, &new_send));
    let fresh = seal(&a, now, [3]);
    let new_recv = b.lookup_packet(fresh[0].as_ref()).unwrap();
    assert_ne!(new_recv.id(), old_recv.id());
    assert_eq!(open(&b, now, fresh), [Ok(3)]);

    // The old session is still published as the previous one, so in-flight packets on it are
    // accepted, including ones a lagging sender seals with the old key it still holds.
    assert!(b.lookup_recv(old_recv.id()).is_some());
    let mut lagging = vec![payload(4)];
    old_send.seal_chunk(now, &mut lagging).unwrap();
    assert_eq!(open(&b, now, lagging), [Ok(4)]);

    // A batch from one underlay flow can mix sessions around a rotation. Packets for another
    // session are rejected without disturbing the rest.
    let mut lagging = vec![payload(8)];
    old_send.seal_chunk(now, &mut lagging).unwrap();
    let mixed = [seal(&a, now, [7]), lagging].concat();
    assert_eq!(
        open_with(&b, &new_recv, now, mixed),
        [Ok(7), Err(DecryptError::WrongSession)]
    );

    // Once control drops the session, it's unpublished, but a worker that already looked up the
    // key can finish its chunk, and the replay window still applies.
    p.b.remove_peer(PEER);
    assert!(b.lookup_recv(old_recv.id()).is_none());
    assert!(b.lookup_recv(new_recv.id()).is_none());
    assert!(b.peer(PEER).is_none());
    assert_eq!(
        open_with(&b, &old_recv, now, [early.clone(), early].concat()),
        [
            Ok(1),
            Ok(2),
            Err(DecryptError::ReplayDuplicate),
            Err(DecryptError::ReplayDuplicate)
        ]
    );
}

#[test]
fn hard_expiry() {
    let mut p = Pair::new();
    let (a, b) = (p.a.hot(), p.b.hot());

    let packets = seal(&a, p.at(1), [1, 2]);
    let key = b.lookup_packet(packets[0].as_ref()).unwrap();
    let peer = a.peer(PEER).unwrap();

    // Past the hard expiry, but before control has cleaned up: keys are still published, and
    // the fast path refuses to use them.
    let late = p.t0 + SESSION_LIFETIME + Duration::from_secs(1);
    assert!(b.lookup_recv(key.id()).is_some());
    assert_eq!(
        open(&b, late, packets),
        [Err(DecryptError::Expired), Err(DecryptError::Expired)]
    );
    let mut cleartext = vec![payload(3)];
    assert_eq!(
        a.seal_chunk(&peer, late, &mut cleartext),
        Err(SealError::Expired)
    );
    assert_eq!(cleartext, [payload(3)], "unchanged on error");
    assert_eq!(
        p.b.take_stats(),
        EndpointStats {
            unknown_session: 2,
            ..Default::default()
        }
    );

    // Control's cleanup timers unpublish the keys.
    let cleanup = late + SESSION_CLEANUP_GRACE;
    p.a.dispatch_events(cleanup);
    p.b.dispatch_events(cleanup);
    assert!(b.lookup_recv(key.id()).is_none());
    assert!(peer.send_key().is_none());
    assert_eq!(
        a.seal_chunk(&peer, cleanup, &mut cleartext),
        Err(SealError::NoSession)
    );
}

#[test]
fn tentative_session_takes_slow_path() {
    let (mut p, data) = Pair::unconfirmed();
    let b = p.b.hot();

    // The initiator's session is established as soon as it has the response.
    assert!(p.a.hot().peer(PEER).unwrap().send_key().is_some());

    // The responder's tentative session isn't published: its data goes to the slow path.
    assert!(b.lookup_packet(data[0].as_ref()).is_none());
    assert!(b.peer(PEER).unwrap().send_key().is_none());

    // Confirmation activates the session, which publishes both halves.
    let out = p.b.recv(p.t0, data);
    assert_eq!(for_peer(out.to_local), [payload(0)]);
    assert!(b.peer(PEER).unwrap().send_key().is_some());
    let next = seal(&p.a.hot(), p.t0, [1]);
    assert_eq!(open(&b, p.t0, next), [Ok(1)]);

    // And b can now send on the fast path too.
    let reply = seal(&b, p.t0, [2]);
    assert_eq!(open(&p.a.hot(), p.t0, reply), [Ok(2)]);
}

#[test]
fn slow_and_fast_paths_share_a_session() {
    let mut p = Pair::new();
    let (a, b) = (p.a.hot(), p.b.hot());
    let now = p.at(1);

    // Both paths draw nonces from the same counter.
    let slow = for_peer(
        p.a.send(now, [(PEER, vec![payload(1), payload(2)])])
            .to_peers,
    );
    let fast = seal(&a, now, [3, 4]);

    // Each path decrypts the other's packets...
    assert_eq!(open(&b, now, slow.clone()), [Ok(1), Ok(2)]);
    assert_eq!(
        for_peer(p.b.recv(now, fast.clone()).to_local),
        [payload(3), payload(4)]
    );

    // ...and rejects replays of packets the other one accepted.
    assert!(for_peer(p.b.recv(now, slow).to_local).is_empty());
    assert_eq!(
        open(&b, now, fast),
        [
            Err(DecryptError::ReplayDuplicate),
            Err(DecryptError::ReplayDuplicate)
        ]
    );

    assert_eq!(p.a.take_stats().encrypted_pkts, 4);
    assert_eq!(p.b.take_stats().replay_duplicate, 4);
}

#[test]
fn rx_doorbell_schedules_keepalive() {
    let mut p = Pair::new();
    let (a, b) = (p.a.hot(), p.b.hot());

    // The slow path confirmed the session and scheduled a keepalive; let it go out, leaving no
    // keepalive pending.
    let out = p.b.dispatch_events(p.at(KEEPALIVE_TIMEOUT.as_secs() + 2));
    assert_eq!(for_peer(out.to_peers).len(), 1);

    // Data on the fast path rings once; control then schedules a keepalive.
    let now = p.at(20);
    open(&b, now, seal(&a, now, [1]));
    let keepalive_due = now + KEEPALIVE_TIMEOUT + Duration::from_secs(1);
    assert!(p.b.next_event().unwrap().end() > keepalive_due);
    let (out, rings) = p.b.process_doorbells_counted(now);
    assert_eq!(rings, 1);
    assert!(out.to_peers.is_empty());
    assert!(p.b.next_event().unwrap().end() <= keepalive_due);

    // More data rings once more ("send another keepalive"), and then the bell stays rung until
    // the keepalive goes out.
    open(&b, now, seal(&a, now, [2]));
    assert_eq!(p.b.process_doorbells_counted(now).1, 1);
    for tag in 3..6 {
        open(&b, now, seal(&a, now, [tag]));
    }
    assert_eq!(p.b.process_doorbells_counted(now).1, 0);

    // The keepalive fires, and another is scheduled because more data arrived. That resets the
    // bell, so the next data rings again.
    let out = for_peer(p.b.dispatch_events(keepalive_due).to_peers);
    assert_eq!(
        out.iter().map(message_type).collect::<Vec<_>>(),
        [MessageType::TransportData]
    );
    assert!(
        p.b.next_event().unwrap().end()
            <= keepalive_due + KEEPALIVE_TIMEOUT + Duration::from_secs(1)
    );
    open(&b, keepalive_due, seal(&a, keepalive_due, [6]));
    assert_eq!(p.b.process_doorbells_counted(keepalive_due).1, 1);

    // The keepalive is an empty packet, which the peer accepts but doesn't deliver.
    assert!(for_peer(p.a.recv(keepalive_due, out).to_local).is_empty());
    assert_eq!(p.a.take_stats().unknown_session, 0);
}

#[test]
fn tx_doorbell_starts_rotation() {
    let mut p = Pair::new();
    let a = p.a.hot();

    // Before the rotation time, sealing doesn't ring.
    seal(&a, p.at(1), [1]);
    assert_eq!(p.a.process_doorbells_counted(p.at(1)).1, 0);

    // After it, the first chunk rings, and control starts a handshake.
    let now = p.at(SESSION_FRESH_LIFETIME.as_secs() + 1);
    let old_key = a.peer(PEER).unwrap().send_key().unwrap();
    seal(&a, now, [2]);
    let (out, rings) = p.a.process_doorbells_counted(now);
    assert_eq!(rings, 1);
    let init = for_peer(out.to_peers);
    assert_eq!(
        init.iter().map(message_type).collect::<Vec<_>>(),
        [MessageType::HandshakeInitiation]
    );

    // While the handshake is in flight, the bell stays rung.
    seal(&a, now, [3]);
    seal(&a, now, [4]);
    assert_eq!(p.a.process_doorbells_counted(now).1, 0);

    // Completing the handshake installs a fresh key, which doesn't need rotation.
    let response = for_peer(p.b.recv(now, init).to_peers);
    let confirm = for_peer(p.a.recv(now, response).to_peers);
    p.b.recv(now, confirm);
    let new_key = a.peer(PEER).unwrap().send_key().unwrap();
    assert!(!Arc::ptr_eq(&old_key, &new_key));
    seal(&a, now, [5]);
    assert_eq!(p.a.process_doorbells_counted(now).1, 0);

    // A chunk sealed late with the old key it still holds rings again, but control sees the
    // current session is fresh and does nothing, then resets the bell.
    let mut late = vec![payload(6)];
    old_key.seal_chunk(now, &mut late).unwrap();
    a.peer(PEER).unwrap().ring_tx();
    let (out, rings) = p.a.process_doorbells_counted(now);
    assert_eq!(rings, 1);
    assert!(out.to_peers.is_empty());
}

/// Seal and open from several threads at once, with chunks arriving in arbitrary order.
#[test]
fn concurrent_seal_and_open() {
    const THREADS: usize = 4;
    const CHUNKS: usize = 100;
    const PER_CHUNK: usize = 16;
    // Everything fits in the replay window, so nothing is rejected however it's reordered.
    const _: () = assert!(((THREADS * CHUNKS * PER_CHUNK) as u64) < ReplayWindow::WINDOW_SIZE);

    let mut p = Pair::new();
    let now = p.at(1);
    let (tx, rx) = mpsc::channel::<Vec<PacketMut>>();
    let rx = Mutex::new(rx);
    let replays = Mutex::new(Vec::new());
    let opened = Mutex::new(vec![0usize; THREADS]);

    thread::scope(|s| {
        for t in 0..THREADS {
            let (hot, tx) = (p.a.hot(), tx.clone());
            s.spawn(move || {
                for _ in 0..CHUNKS {
                    tx.send(seal(&hot, now, [t as u8; PER_CHUNK])).unwrap();
                }
            });
        }
        drop(tx);

        for _ in 0..THREADS {
            let hot = p.b.hot();
            let (rx, replays, opened) = (&rx, &replays, &opened);
            s.spawn(move || {
                loop {
                    let Ok(chunk) = rx.lock().unwrap().recv() else {
                        break;
                    };
                    replays.lock().unwrap().push(chunk.clone());
                    for result in open(&hot, now, chunk) {
                        opened.lock().unwrap()[result.unwrap() as usize] += 1;
                    }
                }
            });
        }
    });

    assert_eq!(*opened.lock().unwrap(), [CHUNKS * PER_CHUNK; THREADS]);

    // Every packet was accepted exactly once.
    let b = p.b.hot();
    for chunk in replays.into_inner().unwrap() {
        assert!(
            open(&b, now, chunk)
                .iter()
                .all(|r| *r == Err(DecryptError::ReplayDuplicate))
        );
    }

    let total = (THREADS * CHUNKS * PER_CHUNK) as u64;
    assert_eq!(p.a.take_stats().encrypted_pkts, total);
    assert_eq!(
        p.b.take_stats(),
        EndpointStats {
            replay_duplicate: total,
            ..Default::default()
        }
    );
}

/// Stats from fast-path handles are merged by `take_stats`, including handles that have been
/// dropped since.
#[test]
fn stats_survive_dropped_handles() {
    let mut p = Pair::new();
    let a = p.a.hot();
    let packets = seal(&a, p.at(1), [1]);
    {
        let b = p.b.hot();
        open(&b, p.at(1), packets.clone());
        open(&b, p.at(1), packets.clone());
    }
    let b = p.b.hot();
    open(&b, p.at(1), packets);
    assert_eq!(p.b.take_stats().replay_duplicate, 2);
    assert_eq!(p.b.take_stats(), EndpointStats::default());
    drop(a);
    assert_eq!(p.a.take_stats().encrypted_pkts, 1);
}

#[test]
fn doorbell_waker_runs_once_per_notification() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let mut p = Pair::new();
    let (a, b) = (p.a.hot(), p.b.hot());
    let wakes = Arc::new(AtomicUsize::new(0));
    // Set after the peer was created, so it must reach existing peers too.
    p.b.set_doorbell_waker({
        let wakes = wakes.clone();
        move || {
            wakes.fetch_add(1, Ordering::Relaxed);
        }
    });

    // Let the keepalive the slow path scheduled go out, so the next data rings.
    p.b.dispatch_events(p.at(KEEPALIVE_TIMEOUT.as_secs() + 2));
    let now = p.at(20);

    open(&b, now, seal(&a, now, [1]));
    assert_eq!(wakes.load(Ordering::Relaxed), 1);
    // Already rung: no notification, so no wakeup, until control resets the bell.
    open(&b, now, seal(&a, now, [2]));
    assert_eq!(wakes.load(Ordering::Relaxed), 1);
    assert_eq!(p.b.process_doorbells_counted(now).1, 1);
    open(&b, now, seal(&a, now, [3]));
    assert_eq!(wakes.load(Ordering::Relaxed), 2);
    assert_eq!(p.b.process_doorbells_counted(now).1, 1);
}
