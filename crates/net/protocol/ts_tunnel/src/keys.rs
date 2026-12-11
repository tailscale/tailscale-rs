//! Transport data keys that can be shared between threads.
//!
//! A [`RecvKey`] or [`SendKey`] holds everything needed to decrypt or encrypt transport data for
//! one direction of one session, and is used through `&self`, so it can be shared in an `Arc` by
//! any number of threads. The control-owned wrappers in [`crate::session`] decide when keys are
//! created, published and retired.

use std::{
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

use aws_lc_rs::aead::{Aad, CHACHA20_POLY1305, LessSafeKey, NONCE_LEN, UnboundKey};
use ts_packet::PacketMut;
use zerocopy::{
    FromBytes, Immutable, IntoBytes, KnownLayout, TryFromBytes, Unaligned,
    little_endian::{U32, U64},
};

use crate::{
    PeerId,
    hot::PeerHot,
    messages::{SessionId, TransportDataHeader},
    replay::ReplayWindow,
    stats::{DecryptError, EndpointStats},
};

pub(crate) type SessionKey = chacha20poly1305::Key;

/// Length of the Poly1305 authentication tag appended to each transport data message.
pub(crate) const TAG_LEN: usize = 16;

/// The maximum number of messages that can be processed on one session key. This maps
/// to the number of nonces that [`SendKey`] is willing to produce.
pub(crate) const REJECT_AFTER_MESSAGES: u64 = u64::MAX - (2 << 13);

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
/// With keys shared in an `Arc`, "discarded" means when the last reference drops, which may be a
/// worker that was still processing a chunk when control retired the session.
///
/// The caller still owns `key` itself, which (as before) isn't zeroized on drop.
fn transport_cipher(key: &SessionKey) -> LessSafeKey {
    // `UnboundKey::new` only fails if the key length is wrong for the algorithm, and
    // `SessionKey` is statically 32 bytes.
    let key = UnboundKey::new(&CHACHA20_POLY1305, key.as_slice())
        .expect("session key is the right length for ChaCha20-Poly1305");
    LessSafeKey::new(key)
}

/// A cryptographic nonce for use with ChaCha20Poly1305.
///
/// This is WireGuard's nonce layout: 32 zero bits followed by the 64-bit little-endian message
/// counter.
#[repr(C)]
#[derive(
    Clone, Copy, Eq, PartialEq, Debug, FromBytes, IntoBytes, Immutable, KnownLayout, Unaligned,
)]
pub(crate) struct Nonce {
    _zero: U32,
    pub(crate) counter: U64,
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

/// A reserved range of nonces.
pub(crate) struct NonceIter {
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

/// The per-packet outcome of [`RecvKey::open_chunk`]: the packet's counter if it was accepted.
#[doc(hidden)]
pub type OpenResult = Result<u64, DecryptError>;

/// The receiving half of an established session.
///
/// Read-only after creation apart from the replay window, which is locked once per chunk. The
/// fast path holds `Arc`s to these across a chunk; control owns the session that publishes it.
#[doc(hidden)]
pub struct RecvKey {
    id: SessionId,
    /// Key material is cleansed by AWS-LC when the last `Arc` drops; see [`transport_cipher`].
    cipher: LessSafeKey,
    expiry: Instant,
    window: Mutex<ReplayWindow>,
    peer_hot: Arc<PeerHot>,
}

impl core::fmt::Debug for RecvKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RecvKey")
            .field("id", &self.id)
            .field("peer", &self.peer())
            .field("expiry", &self.expiry)
            .finish_non_exhaustive()
    }
}

impl RecvKey {
    pub(crate) fn new(
        id: SessionId,
        key: &SessionKey,
        expiry: Instant,
        peer_hot: Arc<PeerHot>,
    ) -> Self {
        Self {
            id,
            cipher: transport_cipher(key),
            expiry,
            window: Mutex::default(),
            peer_hot,
        }
    }

    /// The session ID that appears on received packets meant for this key.
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// The peer that sends on this session.
    pub fn peer(&self) -> PeerId {
        self.peer_hot.peer()
    }

    /// The hot state of the peer that sends on this session.
    pub fn peer_hot(&self) -> &Arc<PeerHot> {
        &self.peer_hot
    }

    /// Report whether the key is past its hard expiry, after which it must not be used.
    pub fn expired(&self, now: Instant) -> bool {
        now > self.expiry
    }

    /// Decrypt a chunk of transport data messages in place.
    ///
    /// Returns one result per packet, in order. Each packet is authenticated without holding any
    /// lock; then the replay window is locked once and every authenticated counter is checked
    /// and marked as seen. Chunks can therefore complete in any order, on any thread, and
    /// replays are still rejected exactly once.
    ///
    /// On success the packet holds just the plaintext. On failure its contents are unspecified
    /// and it should be dropped. Failures are counted in `stats`. If the key has expired, every
    /// packet fails with [`DecryptError::Expired`].
    ///
    /// Every packet should be for this key's session ID; others fail with
    /// [`DecryptError::WrongSession`] and are counted as unknown sessions. A batch from one
    /// underlay flow can mix the old and new IDs around a rotation, so callers should split
    /// batches by ID first.
    pub fn open_chunk(
        &self,
        now: Instant,
        packets: &mut [PacketMut],
        stats: &mut EndpointStats,
    ) -> Vec<OpenResult> {
        if self.expired(now) {
            tracing::trace!(session_id = ?self.id, "reject packets for expired session");
            for _ in 0..packets.len() {
                stats.record_decrypt_error(DecryptError::Expired);
            }
            return vec![Err(DecryptError::Expired); packets.len()];
        }

        let mut results: Vec<OpenResult> = packets.iter_mut().map(|p| self.open_one(p)).collect();

        if results.iter().any(Result::is_ok) {
            // A panic while holding the lock can only come from a `ReplayWindow` invariant
            // violation, which `check_and_set` can't cause, so a poisoned window is still sound.
            let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
            for result in &mut results {
                if let Ok(counter) = *result
                    && let Err(e) = window.check_and_set(counter)
                {
                    *result = Err(e.into());
                }
            }
        }

        for result in &results {
            if let Err(e) = result {
                stats.record_decrypt_error(*e);
            }
        }
        results
    }

    /// Authenticate and decrypt one packet in place, returning its counter. Doesn't touch the
    /// replay window.
    fn open_one(&self, pkt: &mut PacketMut) -> OpenResult {
        let Ok((header, _)) = TransportDataHeader::try_ref_from_prefix(pkt.as_ref()) else {
            tracing::warn!("decode as transport packet failed");
            return Err(DecryptError::Malformed);
        };

        if header.receiver_id != self.id {
            // Technically an unnecessary check, because a bespoke session is created for each
            // session ID, with different AEAD keys. So, if the caller hands the wrong packet to
            // a session, it'll always fail to decrypt below. But, comparing one u32 is cheaper
            // than getting partway through AEAD decryption before finding that the authenticator
            // is wrong, so might as well take the shortcut.
            //
            // This used to be a debug assertion, since the slow path groups packets by receiver
            // ID first. It isn't one any more: a fast-path chunk (e.g. one GRO batch) can
            // straddle a key rotation, so a mismatch isn't necessarily a programmer error.
            tracing::debug!(message_session_id = ?header.receiver_id, "wrong receiver id");
            return Err(DecryptError::WrongSession);
        }

        let counter = header.nonce.into();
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
                Ok(counter)
            }
            Err(e) => {
                tracing::error!(err = %e, "decryption failed");
                Err(DecryptError::Aead)
            }
        }
    }
}

/// Why [`SendKey::seal_chunk`] didn't encrypt a chunk. The packets are unchanged.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SealError {
    /// The peer has no current send key. Use the slow path, which queues and handshakes.
    NoSession,
    /// The key is past its hard expiry.
    Expired,
    /// The key has used all [`REJECT_AFTER_MESSAGES`] nonces.
    NoncesExhausted,
}

/// The sending half of an established session.
///
/// Nonces are reserved with an atomic add per chunk, so any number of threads can seal with the
/// same key. Packets sealed concurrently reach the wire in an order that differs from counter
/// order; the peer's replay window absorbs that.
///
/// Unlike [`RecvKey`], this has no link to its [`PeerHot`]: the peer's hot state holds the
/// current `SendKey`, so a back reference would be a cycle that keeps both alive forever.
#[doc(hidden)]
pub struct SendKey {
    /// The peer's receiver ID for this session, written on every packet.
    id: SessionId,
    /// Key material is cleansed by AWS-LC when the last `Arc` drops; see [`transport_cipher`].
    cipher: LessSafeKey,
    /// The next unreserved nonce.
    nonce: AtomicU64,
    expiry: Instant,
    /// When the initiator should start rotating onto a new session. `None` for the responder,
    /// which never initiates rotation.
    rotation_time: Option<Instant>,
}

impl core::fmt::Debug for SendKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SendKey")
            .field("id", &self.id)
            .field("expiry", &self.expiry)
            .field("rotation_time", &self.rotation_time)
            .finish_non_exhaustive()
    }
}

impl SendKey {
    pub(crate) fn new(
        id: SessionId,
        key: &SessionKey,
        expiry: Instant,
        rotation_time: Option<Instant>,
    ) -> Self {
        Self {
            id,
            cipher: transport_cipher(key),
            nonce: AtomicU64::new(0),
            expiry,
            rotation_time,
        }
    }

    /// The receiver ID the peer expects on packets sent with this key.
    pub fn id(&self) -> SessionId {
        self.id
    }

    /// Report whether the key is past its hard expiry, after which it must not be used.
    pub fn expired(&self, now: Instant) -> bool {
        now > self.expiry
    }

    /// Report whether this endpoint should start a handshake to replace this key.
    pub fn needs_rotation(&self, now: Instant) -> bool {
        self.rotation_time.is_some_and(|t| now > t)
    }

    /// Encrypt a chunk of cleartext packets in place into transport data messages.
    ///
    /// On error, no packet was modified.
    pub fn seal_chunk(&self, now: Instant, packets: &mut [PacketMut]) -> Result<(), SealError> {
        if self.expired(now) {
            return Err(SealError::Expired);
        }
        self.seal(packets.iter_mut())
    }

    /// Encrypt packets in place, without checking expiry.
    ///
    /// On error, no packet was modified.
    pub(crate) fn seal<'a>(
        &self,
        packets: impl ExactSizeIterator<Item = &'a mut PacketMut>,
    ) -> Result<(), SealError> {
        let nonces = self.reserve(packets.len())?;
        for (packet, nonce) in packets.zip(nonces) {
            let header = TransportDataHeader {
                receiver_id: self.id,
                nonce: nonce.counter,
                ..Default::default()
            };
            // Sealing only fails for inputs over ChaCha20-Poly1305's per-nonce limit (~256 GiB),
            // far beyond any packet.
            let tag = self
                .cipher
                .seal_in_place_separate_tag(nonce.into(), Aad::empty(), packet.as_mut())
                .expect("packet fits within the AEAD's per-nonce length limit");
            packet.extend_from_slice(tag.as_ref());
            packet.grow_front(size_of_val(&header));
            // Write only fails if the packet is too small, and we just extended it to have
            // enough space.
            header.write_to_prefix(packet.as_mut()).unwrap();
        }
        Ok(())
    }

    /// Reserve a batch of consecutive nonces.
    ///
    /// The reserved range is consumed even if the returned iterator isn't, or if the reservation
    /// fails.
    pub(crate) fn reserve(&self, num: usize) -> Result<NonceIter, SealError> {
        let num = num as u64;
        // Failed reservations still advance the counter, but it can't wrap: each one adds at
        // most one chunk, and it would take ~2^64 / chunk size of them. That's the same argument
        // as for exhausting the nonces in the first place: a session lives for 120s, and using
        // up `REJECT_AFTER_MESSAGES` nonces in that time takes ~230 exabytes/sec of 1500b
        // packets.
        let start = self.nonce.fetch_add(num, Ordering::Relaxed);
        match start.checked_add(num) {
            Some(end) if end <= REJECT_AFTER_MESSAGES + 1 => Ok(NonceIter { cur: start, end }),
            _ => Err(SealError::NoncesExhausted),
        }
    }

    #[cfg(test)]
    pub(crate) fn set_next_nonce(&self, v: u64) {
        self.nonce.store(v, Ordering::Relaxed);
    }
}
