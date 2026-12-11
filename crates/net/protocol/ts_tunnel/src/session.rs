use core::fmt::{Debug, Formatter};
use std::{
    sync::Mutex,
    time::{Duration, Instant},
};

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, UnboundKey};
use ts_packet::PacketMut;
use ts_time::{Handle, TimeRange};
use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, TryFromBytes, Unaligned,
    little_endian::{U32, U64},
};

use crate::{
    Event, PeerConfig, PeerId,
    endpoint::EndpointState,
    ids::SessionHandle,
    messages::{SessionId, TransportDataHeader},
    replay::ReplayWindow,
    stats::{DecryptError, EndpointStats},
};

type SessionKey = chacha20poly1305::Key;

/// Length of the Poly1305 authentication tag appended to each transport data message.
const TAG_LEN: usize = 16;

/// Build the ChaCha20-Poly1305 cipher for one direction of a session.
///
/// # Key zeroization
///
/// The returned key holds its key schedule in an AWS-LC `EVP_AEAD_CTX` allocated with
/// `OPENSSL_malloc`. Dropping it calls `EVP_AEAD_CTX_free`, and AWS-LC's `OPENSSL_free`
/// cleanses the whole allocation before releasing it, so key material is wiped when a session is
/// discarded. That's the same outcome as RustCrypto's `ZeroizeOnDrop` cipher this replaced, but
/// the guarantee now comes from AWS-LC rather than the Rust type system. It holds as long as
/// nothing installs a custom AWS-LC allocator (we don't).
///
/// The caller still owns `key` itself, which (as before) isn't zeroized on drop.
fn transport_cipher(key: &SessionKey) -> LessSafeKey {
    // `UnboundKey::new` only fails if the key length is wrong for the algorithm, and
    // `SessionKey` is statically 32 bytes.
    let key = UnboundKey::new(&CHACHA20_POLY1305, key.as_slice())
        .expect("session key is the right length for ChaCha20-Poly1305");
    LessSafeKey::new(key)
}

/// A generator of monotonically increasing 64-bit nonces.
#[derive(Default)]
struct NonceGenerator {
    nonce: Mutex<u64>,
}

/// The maximum number of messages that can be processed on one session key. This maps
/// to the number of nonces that NonceGenerator is willing to produce before panicking.
const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (2 << 13);

impl NonceGenerator {
    #[cfg(test)]
    fn new_with(value: u64) -> Self {
        Self {
            nonce: Mutex::new(value),
        }
    }

    /// Reserve a batch of consecutive nonces.
    ///
    /// The reserved range is fully consumed even if the returned NonceIter isn't.
    fn batch(&self, num: usize) -> NonceIter {
        let mut nonce = self.nonce.lock().unwrap();
        let end = nonce.saturating_add(num as u64);
        if end > REJECT_AFTER_MESSAGES + 1 {
            // NonceGenerator is used to produce nonces for a wireguard session.
            // A single wireguard session lives for 120s before being replaced.
            // To exhaust `REJECT_AFTER_MESSAGES` nonces in that time, assuming
            // 1500b packets, you would have to be sending 27.6 zettabytes every
            // two minutes, or 230 exabytes/sec.
            //
            // If you're still running this code on a computer capable of that
            // kind of data rate: hello from the past! Enjoy your panic.
            panic!("nonce exhausted");
        }
        let ret = NonceIter { cur: *nonce, end };
        *nonce = end;
        ret
    }
}
struct NonceIter {
    cur: u64,
    end: u64,
}

impl Iterator for NonceIter {
    type Item = Nonce;

    fn next(&mut self) -> Option<Self::Item> {
        if self.cur == self.end {
            None
        } else {
            let ret = self.cur;
            self.cur += 1;
            Some(Nonce::from(ret))
        }
    }
}

/// A cryptographic nonce for use with ChaCha20Poly1305.
///
/// This is WireGuard's nonce layout: 32 zero bits followed by the 64-bit little-endian message
/// counter.
#[repr(C)]
#[derive(
    Clone, Copy, Eq, PartialEq, Debug, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned,
)]
struct Nonce {
    _zero: U32,
    counter: U64,
}

impl From<U64> for Nonce {
    fn from(v: U64) -> Self {
        Nonce {
            counter: v,
            _zero: Default::default(),
        }
    }
}

impl From<u64> for Nonce {
    fn from(v: u64) -> Self {
        Self::from(U64::from(v))
    }
}

impl From<Nonce> for aws_lc_rs::aead::Nonce {
    fn from(n: Nonce) -> Self {
        // `transmute!` checks at compile time that `Nonce` is exactly `NONCE_LEN` bytes.
        let bytes: [u8; NONCE_LEN] = zerocopy::transmute!(n);
        aws_lc_rs::aead::Nonce::assume_unique_for_key(bytes)
    }
}

/// How long a session lasts before becoming eligible for key rotation.
///
/// Endpoints start a new handshake to rotate onto fresh session keys once a session
/// has been alive for this long, if it's still exchanging traffic. The session can
/// continue to be used while the rotation handshake proceeds, up to [`SESSION_LIFETIME`].
pub const SESSION_FRESH_LIFETIME: Duration = Duration::from_secs(120);

/// How long a session can be used before being discarded.
///
/// Endpoints must not continue using a session older than this. If there is still traffic
/// being exchanged, a key rotation handshake should have started after `SESSION_FRESH_LIFETIME`
/// to switch to a new session. If that handshake fails to establish a new session in time, or
/// traffic is no longer being exchanged, the previously established session is forcibly discarded
/// after this much time to preserve forward secrecy.
pub const SESSION_LIFETIME: Duration = Duration::from_secs(180);

/// Grace time for cleaning up a session that has exceeded [`SESSION_LIFETIME`].
///
/// Once a session has expired, we need to delete its key material to ensure forward secrecy
/// of the data exchanged in that session. To allow for wakeup coalescing, we allow an expired
/// session's state to persist for short additional time before requiring that it be deleted.
pub const SESSION_CLEANUP_GRACE: Duration = Duration::from_secs(5);

/// Established session that can only receive.
pub struct ReceiveSession {
    /// Key material is cleansed by AWS-LC on drop; see [`transport_cipher`].
    cipher: LessSafeKey,
    session_handle: SessionHandle,
    expiry: Instant,
    window: ReplayWindow,
    _cleanup: Handle<Event>,
}

impl Debug for ReceiveSession {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReceiveSession")
            .field("id", self.session_handle.as_ref())
            .finish_non_exhaustive()
    }
}

impl ReceiveSession {
    pub fn new(
        endpoint: &mut EndpointState,
        peer: &PeerConfig,
        key: SessionKey,
        session_handle: SessionHandle,
        now: Instant,
    ) -> Self {
        let expiry = now + SESSION_LIFETIME;

        ReceiveSession {
            cipher: transport_cipher(&key),
            session_handle,
            expiry,
            window: ReplayWindow::default(),
            _cleanup: endpoint.scheduler.add(
                TimeRange::new(expiry, expiry + SESSION_CLEANUP_GRACE),
                Event::ExpireSession(peer.id),
            ),
        }
    }

    /// Decrypt wireguard transport data messages in place.
    ///
    /// Returns the packets which successfully decrypted.
    ///
    /// Packets that fail to decrypt are dropped and counted in `stats`.
    pub fn decrypt(
        &mut self,
        mut packets: Vec<PacketMut>,
        stats: &mut EndpointStats,
    ) -> Vec<PacketMut> {
        packets.retain_mut(|packet| match self.decrypt_one(packet) {
            Ok(()) => true,
            Err(e) => {
                stats.record_decrypt_error(e);
                false
            }
        });
        packets
    }

    /// Decrypt a wireguard transport data message in place.
    #[tracing::instrument(level = "trace", skip_all, fields(session_id = ?self.session_handle))]
    fn decrypt_one(&mut self, pkt: &mut PacketMut) -> Result<(), DecryptError> {
        let Ok((header, _)) = TransportDataHeader::try_ref_from_prefix(pkt.as_ref()) else {
            tracing::warn!("decode as transport packet failed");
            return Err(DecryptError::Malformed);
        };

        let _guard = tracing::trace_span!("header_parsed", ?header).entered();

        if header.receiver_id != self.id() {
            // Technically an unnecessary check, because a bespoke session is created for each
            // session ID, with different AEAD keys. So, if the caller mistakenly hands the wrong
            // packet to a session, it'll always fail to decrypt below. But, comparing one u32
            // is cheaper than getting partway through AEAD decryption before finding that the
            // authenticator is wrong, so might as well take the shortcut.
            //
            // Passing the wrong packet to a session is also a programmer error, so scream a bit
            // more loudly in debug builds.
            tracing::error!(message_session_id = ?header.receiver_id, "wrong receiver id");

            debug_assert!(
                false,
                "decrypt_in_place given packet with wrong receiver ID"
            );

            return Err(DecryptError::WrongSession);
        }

        let counter = header.nonce.into();
        if let Err(e) = self.window.check(counter) {
            tracing::trace!(?e, "reject old/replayed packet");
            return Err(e.into());
        }

        let nonce = Nonce::from(header.nonce);
        pkt.truncate_front(size_of_val(header));

        // Split off the detached tag and decrypt the ciphertext in place. `open_in_place` would
        // also work, but it memmoves the plaintext onto itself after decrypting.
        let Some(ciphertext_len) = pkt.len().checked_sub(TAG_LEN) else {
            tracing::error!("decryption failed: packet shorter than the tag");
            return Err(DecryptError::Aead);
        };
        let (ciphertext, tag) = pkt.as_mut().split_at_mut(ciphertext_len);

        match self
            .cipher
            .open_in_place_separate_tag(nonce.into(), Aad::empty(), tag, ciphertext)
        {
            Ok(_) => {
                // Drop the tag, leaving just the plaintext.
                pkt.truncate(ciphertext_len);
                self.window.set(counter);
                Ok(())
            }
            Err(e) => {
                tracing::error!(err = %e, "decryption failed");
                Err(DecryptError::Aead)
            }
        }
    }

    /// Return the session ID that will appear on received packets meant for this session.
    pub fn id(&self) -> SessionId {
        self.session_handle.id()
    }

    /// Report whether the session is expired.
    pub fn expired(&self, now: Instant) -> bool {
        now > self.expiry
    }
}

/// Established session that can send and receive.
pub struct BidiSession {
    recv: ReceiveSession,

    send_id: SessionId,
    /// Key material is cleansed by AWS-LC on drop; see [`transport_cipher`].
    send_cipher: LessSafeKey,
    send_nonce: NonceGenerator,

    is_initiator: bool,
}

impl BidiSession {
    /// Create a new session in the initiator role.
    pub fn new_initiator(
        endpoint: &mut EndpointState,
        peer: &PeerConfig,
        keys: ts_noise::core::Session,
        responder_to_initiator_handle: SessionHandle,
        initiator_to_responder_id: SessionId,
        now: Instant,
    ) -> Self {
        Self {
            recv: ReceiveSession::new(
                endpoint,
                peer,
                keys.responder_to_initiator,
                responder_to_initiator_handle,
                now,
            ),
            send_id: initiator_to_responder_id,
            send_cipher: transport_cipher(&keys.initiator_to_responder),
            send_nonce: Default::default(),
            is_initiator: true,
        }
    }

    /// Create a new session in the responder role.
    pub fn new_responder(
        endpoint: &mut EndpointState,
        peer: &PeerConfig,
        keys: ts_noise::core::Session,
        initiator_to_responder_handle: SessionHandle,
        responder_to_initiator_id: SessionId,
        now: Instant,
    ) -> Self {
        Self {
            recv: ReceiveSession::new(
                endpoint,
                peer,
                keys.initiator_to_responder,
                initiator_to_responder_handle,
                now,
            ),
            send_id: responder_to_initiator_id,
            send_cipher: transport_cipher(&keys.responder_to_initiator),
            send_nonce: Default::default(),
            is_initiator: false,
        }
    }

    /// Encrypt wireguard transport data messages in place.
    pub fn encrypt<'a, Into, Iter>(&self, packets: Into)
    where
        Iter: ExactSizeIterator<Item = &'a mut PacketMut>,
        Into: IntoIterator<Item = &'a mut PacketMut, IntoIter = Iter>,
    {
        let packets = packets.into_iter();
        let nonce = self.send_nonce.batch(packets.len());
        for (packet, nonce) in packets.zip(nonce) {
            let header = TransportDataHeader {
                receiver_id: self.send_id,
                nonce: nonce.counter,
                ..Default::default()
            };
            // Sealing only fails for inputs over ChaCha20-Poly1305's per-nonce limit (~256 GiB),
            // far beyond any packet.
            let tag = self
                .send_cipher
                .seal_in_place_separate_tag(nonce.into(), Aad::empty(), packet.as_mut())
                .expect("packet fits within the AEAD's per-nonce length limit");
            packet.extend_from_slice(tag.as_ref());
            packet.grow_front(size_of_val(&header));
            // Write only fails if the packet is too small, and we just extended it to have
            // enough space.
            header.write_to_prefix(packet.as_mut()).unwrap();
        }
    }

    /// Decrypt wireguard transport data messages in place.
    ///
    /// Returns the packets which successfully decrypted.
    pub fn decrypt(
        &mut self,
        packets: Vec<PacketMut>,
        stats: &mut EndpointStats,
    ) -> Vec<PacketMut> {
        self.recv.decrypt(packets, stats)
    }

    /// Return the session ID that will appear on received packets meant for this session.
    pub fn recv_id(&self) -> SessionId {
        self.recv.session_handle.id()
    }

    pub fn rotation_time(&self) -> Instant {
        self.recv.expiry - SESSION_LIFETIME + SESSION_FRESH_LIFETIME
    }

    /// Report whether the session is expired.
    pub fn expired(&self, now: Instant) -> bool {
        now > self.recv.expiry
    }

    pub fn needs_rotation(&self, now: Instant) -> bool {
        self.is_initiator && now > self.rotation_time()
    }
}

impl From<BidiSession> for ReceiveSession {
    fn from(session: BidiSession) -> Self {
        session.recv
    }
}

/// A bidirectional established session.
pub struct ActiveSession {
    cur: Box<BidiSession>,
    prev: Option<Box<ReceiveSession>>,
}

impl From<BidiSession> for ActiveSession {
    fn from(session: BidiSession) -> Self {
        Self {
            cur: Box::new(session),
            prev: None,
        }
    }
}

impl ActiveSession {
    /// Start using a new keypair for communication.
    ///
    /// The prior receive session is rotated into the previous slot, and will continue to accept
    /// packets until the next rotation (or the hard session expiry deadline).
    fn rotate(&mut self, next: BidiSession, now: Instant) {
        let prev = std::mem::replace(self.cur.as_mut(), next);
        if !prev.expired(now) {
            self.prev = Some(Box::new(prev.into()));
        }
    }

    fn expired(&self, now: Instant) -> bool {
        self.cur.expired(now)
    }
}

/// A communication session to a peer.
#[derive(Default)]
pub struct Session(Option<ActiveSession>);

impl Session {
    pub fn is_active(&self, now: Instant) -> bool {
        match &self.0 {
            Some(session) => !session.expired(now),
            None => false,
        }
    }

    /// Activate the session with the given keys.
    pub fn activate(
        &mut self,
        endpoint: &mut EndpointState,
        peer_id: PeerId,
        next: BidiSession,
        now: Instant,
    ) {
        tracing::trace!(recv_id = ?next.recv.id(), "activating new session");

        match &mut self.0 {
            Some(session) => {
                session.rotate(next, now);
            }
            None => self.0 = Some(next.into()),
        }

        let cleanup = TimeRange::new(
            now + SESSION_LIFETIME,
            now + SESSION_LIFETIME + SESSION_CLEANUP_GRACE,
        );
        endpoint
            .scheduler
            .add_uncancelable(cleanup, Event::ExpireSession(peer_id));
    }

    /// Discard all state for this session.
    pub fn deactivate(&mut self) {
        *self = Self::default();
    }

    /// Encrypt a keepalive packet for the peer.
    ///
    /// Returns None if the session is inactive (and thus no keepalive is necessary).
    pub fn send_keepalive(&mut self, now: Instant) -> Option<PacketMut> {
        self.cleanup_expired(now);
        let session = self.0.as_mut()?;
        let mut packet = vec![PacketMut::new(0)];
        session.cur.encrypt(&mut packet);
        packet.pop()
    }

    /// Send packets to the peer.
    ///
    /// Returns Err to indicate that no session is available for transmission.
    pub fn send(&mut self, packets: &mut Vec<PacketMut>, now: Instant) -> Result<(), ()> {
        self.cleanup_expired(now);
        let session = self.0.as_mut().ok_or(())?;
        session.cur.encrypt(packets);
        Ok(())
    }

    /// Get the ReceiveSession for the given receiving ID, if any.
    pub fn get_recv(&mut self, id: SessionId, now: Instant) -> Option<&mut ReceiveSession> {
        self.cleanup_expired(now);
        let session = self.0.as_mut()?;
        if session.cur.recv_id() == id {
            Some(&mut session.cur.recv)
        } else if let Some(prev) = session.prev.as_mut()
            && prev.id() == id
        {
            Some(prev)
        } else {
            None
        }
    }

    /// Reports whether the session is old enough to require rotation.
    pub fn needs_rotation(&self, now: Instant) -> bool {
        match &self.0 {
            None => true,
            Some(session) => session.cur.needs_rotation(now),
        }
    }

    /// Clean up expired session state, if any.
    pub fn cleanup_expired(&mut self, now: Instant) {
        let Some(session) = self.0.as_mut() else {
            return;
        };

        if session.expired(now) {
            *self = Self::default();
            return;
        }
        if let Some(prev) = session.prev.as_ref()
            && prev.expired(now)
        {
            session.prev = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use ts_keys::{NodeKeyPair, NodePublicKey};
    use ts_noise::core::Role;

    use super::*;
    use crate::{PeerId, Psk, ids::IdMap, messages::Message};

    #[test]
    fn test_session_parts() {
        let k: [u8; 32] = rand::random();
        let mut ids = IdMap::default();

        let initiator_cfg = PeerConfig::new(PeerId(1), NodePublicKey::default(), Psk::default());
        let initiator_session = ids.allocate_session(initiator_cfg.id);
        let responder_cfg = PeerConfig::new(PeerId(2), NodePublicKey::default(), Psk::default());
        let responder_session = ids.allocate_session(responder_cfg.id);
        let responder_session_id = responder_session.id();
        let now = Instant::now();
        let mut endpoint = EndpointState::from(NodeKeyPair::random());
        // NOTE: this would be catastrophically insecure in non-test code, because it reuses the
        // same key in both directions, which leads to catastrophic nonce reuse. It's okay here
        // because (a) it's a test and (b) we only ever transmit in one direction.
        let send = BidiSession::new_initiator(
            &mut endpoint,
            &responder_cfg,
            ts_noise::core::Session {
                initiator_to_responder: k.into(),
                responder_to_initiator: k.into(),
                role: Role::Initiator,
            },
            initiator_session,
            responder_session_id,
            now,
        );
        let mut recv = ReceiveSession::new(
            &mut endpoint,
            &initiator_cfg,
            k.into(),
            responder_session,
            now,
        );

        const CLEARTEXT: &[u8] = b"foobar";
        let mut pkt = [PacketMut::from(CLEARTEXT)];

        send.encrypt(&mut pkt);
        assert_eq!(pkt[0].len(), 38);
        let Ok(Message::TransportDataHeader(msg)) = Message::try_from(pkt[0].as_ref()) else {
            panic!("packet is not a valid TransportData message");
        };
        assert_eq!(msg.receiver_id, responder_session_id);
        assert_eq!(u64::from(msg.nonce), 0);

        assert_eq!(recv.decrypt_one(&mut pkt[0]), Ok(()));
        assert_eq!(pkt[0].as_ref(), CLEARTEXT);

        send.encrypt(&mut pkt);
        assert_eq!(pkt[0].len(), 38);
        let Ok(Message::TransportDataHeader(msg)) = Message::try_from(pkt[0].as_ref()) else {
            panic!("packet is not a valid TransportData message");
        };
        assert_eq!(msg.receiver_id, responder_session_id);
        assert_eq!(u64::from(msg.nonce), 1);

        assert_eq!(recv.decrypt_one(&mut pkt[0]), Ok(()));
        assert_eq!(pkt[0].as_ref(), CLEARTEXT);

        // Drop reasons are counted per packet: a replayed copy, a corrupted ciphertext and a
        // truncated packet each land in their own bucket.
        let mut pkts = vec![PacketMut::from(CLEARTEXT)];
        send.encrypt(&mut pkts);
        let replayed = pkts[0].clone();
        let mut corrupted = PacketMut::from(CLEARTEXT);
        send.encrypt([&mut corrupted]);
        let last = corrupted.len() - 1;
        corrupted.as_mut()[last] ^= 0xff;
        pkts.extend([replayed, corrupted, PacketMut::from(&b"abc"[..])]);

        let mut stats = EndpointStats::default();
        let out = recv.decrypt(pkts, &mut stats);
        assert_eq!(out, [PacketMut::from(CLEARTEXT)]);
        assert_eq!(
            stats,
            EndpointStats {
                replay_duplicate: 1,
                decrypt_failed: 1,
                malformed: 1,
                ..Default::default()
            }
        );
    }

    #[test]
    fn test_session_timers() {
        let k: [u8; 32] = rand::random();
        let mut ids = IdMap::default();
        let mut endpoint = EndpointState::from(NodeKeyPair::random());
        let recv_cfg = PeerConfig::new(PeerId(1), NodePublicKey::default(), Psk::default());
        let recv_session = ids.allocate_session(recv_cfg.id);
        let recv_session_id = recv_session.id();
        let bidi_session = ids.allocate_session(PeerId(2));
        let now = Instant::now();
        let epsilon = Duration::from_secs(1);

        let recv = ReceiveSession::new(&mut endpoint, &recv_cfg, k.into(), recv_session, now);
        assert!(!recv.expired(now));
        assert!(!recv.expired(now + SESSION_FRESH_LIFETIME - epsilon));
        assert!(!recv.expired(now + SESSION_FRESH_LIFETIME + epsilon));
        assert!(recv.expired(now + SESSION_LIFETIME + epsilon));

        let k2: [u8; 32] = rand::random();

        let bidi = BidiSession::new_initiator(
            &mut endpoint,
            &recv_cfg,
            ts_noise::core::Session {
                initiator_to_responder: k.into(),
                responder_to_initiator: k2.into(),
                role: Role::Initiator,
            },
            bidi_session,
            recv_session_id,
            now,
        );
        assert!(!bidi.expired(now));
        assert!(!bidi.needs_rotation(now));

        assert!(!bidi.expired(now + SESSION_FRESH_LIFETIME - epsilon));
        assert!(!bidi.needs_rotation(now + SESSION_FRESH_LIFETIME - epsilon));

        assert!(!bidi.expired(now + SESSION_FRESH_LIFETIME + epsilon));
        assert!(bidi.needs_rotation(now + SESSION_FRESH_LIFETIME + epsilon));

        assert!(bidi.expired(now + SESSION_LIFETIME + epsilon));
        assert!(bidi.needs_rotation(now + SESSION_LIFETIME + epsilon));
    }

    #[test]
    fn test_nonce_limit() {
        let nonces = NonceGenerator::new_with(REJECT_AFTER_MESSAGES);
        assert_eq!(
            nonces.batch(1).collect::<Vec<Nonce>>(),
            vec![Nonce::from(REJECT_AFTER_MESSAGES)]
        );
    }
    #[test]
    #[should_panic(expected = "nonce exhausted")]
    fn test_nonce_limit_exceeded() {
        let nonces = NonceGenerator::new_with(REJECT_AFTER_MESSAGES + 1);
        nonces.batch(1);
    }

    #[test]
    #[should_panic(expected = "nonce exhausted")]
    fn test_nonce_limit_exceeded_batch() {
        let nonces = NonceGenerator::new_with(REJECT_AFTER_MESSAGES - 10);
        nonces.batch(20);
    }

    #[test]
    fn test_nonce_layout() {
        // WireGuard: 32 zero bits, then the counter as a little-endian u64.
        let nonce = Nonce::from(0x0102_0304_0506_0708);
        assert_eq!(nonce.as_bytes(), [0, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1]);
        let nonce = aws_lc_rs::aead::Nonce::from(nonce);
        assert_eq!(nonce.as_ref(), &[0, 0, 0, 0, 8, 7, 6, 5, 4, 3, 2, 1]);
    }

    /// Payload sizes for the interop tests: empty (keepalive), around the tag length, and
    /// typical and jumbo MTU payloads.
    const INTEROP_SIZES: &[usize] = &[0, 1, 15, 16, 17, 64, 1280, 1420, 8900];

    /// Counters for the interop tests, in increasing order so they pass the replay window. The
    /// middle value has a distinct byte in every position, to catch byte-order mistakes.
    const INTEROP_COUNTERS: &[u64] = &[0, 1, 0x0102_0304_0506_0708, REJECT_AFTER_MESSAGES];

    fn interop_key() -> SessionKey {
        core::array::from_fn::<u8, 32, _>(|i| i as u8).into()
    }

    fn plaintext(size: usize) -> Vec<u8> {
        (0..size).map(|i| (i * 7 + 3) as u8).collect()
    }

    /// The RustCrypto ChaCha20-Poly1305 that ts_tunnel used before aws-lc-rs, with the WireGuard
    /// nonce built by hand rather than through [`Nonce`].
    fn reference_cipher() -> (chacha20poly1305::ChaCha20Poly1305, impl Fn(u64) -> [u8; 12]) {
        use chacha20poly1305::KeyInit;

        let nonce = |counter: u64| {
            let mut nonce = [0u8; 12];
            nonce[4..].copy_from_slice(&counter.to_le_bytes());
            nonce
        };
        (
            chacha20poly1305::ChaCha20Poly1305::new(&interop_key()),
            nonce,
        )
    }

    /// A sending and a receiving session that both use [`interop_key`], so packets sent on one
    /// can be received on the other.
    fn interop_sessions() -> (EndpointState, BidiSession, ReceiveSession) {
        let mut ids = IdMap::default();
        let cfg = PeerConfig::new(PeerId(1), NodePublicKey::default(), Psk::default());
        let send_handle = ids.allocate_session(cfg.id);
        let recv_handle = ids.allocate_session(cfg.id);
        let now = Instant::now();
        let mut endpoint = EndpointState::from(NodeKeyPair::random());
        // NOTE: reusing one key in both directions is catastrophically insecure outside tests.
        let send = BidiSession::new_initiator(
            &mut endpoint,
            &cfg,
            ts_noise::core::Session {
                initiator_to_responder: interop_key(),
                responder_to_initiator: interop_key(),
                role: Role::Initiator,
            },
            send_handle,
            recv_handle.id(),
            now,
        );
        let recv = ReceiveSession::new(&mut endpoint, &cfg, interop_key(), recv_handle, now);
        (endpoint, send, recv)
    }

    /// Build a transport data message for `recv` with RustCrypto, independently of
    /// [`BidiSession::encrypt`].
    fn reference_packet(recv: &ReceiveSession, counter: u64, plaintext: &[u8]) -> PacketMut {
        use aead::AeadInPlace;

        let (cipher, nonce) = reference_cipher();
        let mut body = plaintext.to_vec();
        let tag = cipher
            .encrypt_in_place_detached(&nonce(counter).into(), &[], &mut body)
            .unwrap();

        let header = TransportDataHeader {
            receiver_id: recv.id(),
            nonce: counter.into(),
            ..Default::default()
        };
        let mut pkt = PacketMut::from(header.as_bytes());
        pkt.extend_from_slice(&body);
        pkt.extend_from_slice(&tag);
        pkt
    }

    /// Packets we encrypt are byte-identical to RustCrypto's output, and RustCrypto decrypts them.
    #[test]
    fn test_encrypt_interop() {
        use aead::AeadInPlace;

        let (_endpoint, mut send, recv) = interop_sessions();
        let (cipher, nonce) = reference_cipher();

        for &size in INTEROP_SIZES {
            for &counter in INTEROP_COUNTERS {
                let plaintext = plaintext(size);
                let expected = reference_packet(&recv, counter, &plaintext);

                send.send_nonce = NonceGenerator::new_with(counter);
                let mut pkt = PacketMut::from(&plaintext[..]);
                send.encrypt([&mut pkt]);
                assert_eq!(pkt, expected, "size {size}, counter {counter:#x}");

                let (header, body) = pkt.as_ref().split_at(size_of::<TransportDataHeader>());
                assert_eq!(header, &expected.as_ref()[..header.len()]);
                let (ciphertext, tag) = body.split_at(size);
                let mut decrypted = ciphertext.to_vec();
                cipher
                    .decrypt_in_place_detached(
                        &nonce(counter).into(),
                        &[],
                        &mut decrypted,
                        tag.into(),
                    )
                    .unwrap();
                assert_eq!(decrypted, plaintext, "size {size}, counter {counter:#x}");
            }
        }
    }

    /// Packets RustCrypto encrypts decrypt to exactly the original plaintext, with the header
    /// and tag removed.
    #[test]
    fn test_decrypt_interop() {
        for &size in INTEROP_SIZES {
            let (_endpoint, _send, mut recv) = interop_sessions();
            for &counter in INTEROP_COUNTERS {
                let plaintext = plaintext(size);
                let mut pkt = reference_packet(&recv, counter, &plaintext);
                assert_eq!(
                    recv.decrypt_one(&mut pkt),
                    Ok(()),
                    "size {size}, counter {counter:#x}"
                );
                assert_eq!(pkt.as_ref(), plaintext, "size {size}, counter {counter:#x}");
            }
        }
    }

    /// Tampered and truncated packets are rejected without advancing the replay window.
    #[test]
    fn test_decrypt_rejects_bad_packets() {
        let (_endpoint, _send, mut recv) = interop_sessions();
        let plaintext = plaintext(64);
        let valid = reference_packet(&recv, 5, &plaintext);
        let header_len = size_of::<TransportDataHeader>();

        // Flip one bit in the first ciphertext byte, then in the last tag byte.
        for idx in [header_len, valid.len() - 1] {
            let mut pkt = valid.clone();
            pkt.as_mut()[idx] ^= 1;
            assert_eq!(recv.decrypt_one(&mut pkt), Err(DecryptError::Aead));
        }
        // A header followed by fewer bytes than a tag.
        for len in 0..TAG_LEN {
            let mut pkt = valid.clone();
            pkt.truncate(header_len + len);
            assert_eq!(recv.decrypt_one(&mut pkt), Err(DecryptError::Aead));
        }
        // A header and a tag with the ciphertext cut out.
        let mut pkt = PacketMut::from(&valid.as_ref()[..header_len]);
        pkt.extend_from_slice(&valid.as_ref()[valid.len() - TAG_LEN..]);
        assert_eq!(recv.decrypt_one(&mut pkt), Err(DecryptError::Aead));

        // None of those marked counter 5 as seen.
        let mut pkt = valid.clone();
        assert_eq!(recv.decrypt_one(&mut pkt), Ok(()));
        assert_eq!(pkt.as_ref(), plaintext);
        let mut pkt = valid;
        assert_eq!(
            recv.decrypt_one(&mut pkt),
            Err(DecryptError::ReplayDuplicate)
        );
    }
}
