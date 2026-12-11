//! Packet accounting for an [`Endpoint`](crate::Endpoint).

use core::sync::atomic::{AtomicU64, Ordering};

use ts_packet::PacketMut;

use crate::replay::ReplayError;

/// Counts of data packets the [`Endpoint`](crate::Endpoint) encrypted, or didn't pass through
/// (by reason).
///
/// The endpoint accumulates these as it processes packets. Read and reset them with
/// [`Endpoint::take_stats`](crate::Endpoint::take_stats).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EndpointStats {
    /// Transport data packets encrypted, excluding keepalives.
    pub encrypted_pkts: u64,
    /// Ciphertext bytes, including WireGuard headers, of [`Self::encrypted_pkts`].
    pub encrypted_bytes: u64,
    /// Outbound packets queued because the peer has no active session.
    ///
    /// Queued packets are sent once a handshake completes, so these aren't necessarily lost.
    pub queued_no_session: u64,
    /// Outbound packets dropped because no peer is configured for the given id.
    pub unknown_peer: u64,
    /// Inbound packets dropped because their receiver id doesn't match any session.
    pub unknown_session: u64,
    /// Inbound packets rejected because their counter is older than the replay window.
    ///
    /// Persistent increases usually mean packets are being reordered by more than the window
    /// size, rather than an attack.
    pub replay_too_old: u64,
    /// Inbound packets rejected because their counter was already received.
    pub replay_duplicate: u64,
    /// Inbound packets that failed AEAD decryption.
    pub decrypt_failed: u64,
    /// Inbound packets that couldn't be parsed as WireGuard messages.
    pub malformed: u64,
}

/// Why a single transport data packet failed to decrypt.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecryptError {
    /// The packet couldn't be parsed as a transport data message.
    Malformed,
    /// The packet's receiver id doesn't match the session.
    WrongSession,
    /// The session is past its hard expiry and must not be used.
    Expired,
    /// The packet's counter is older than the replay window.
    ReplayTooOld,
    /// The packet's counter was already received.
    ReplayDuplicate,
    /// AEAD decryption failed.
    Aead,
}

impl From<ReplayError> for DecryptError {
    fn from(e: ReplayError) -> Self {
        match e {
            ReplayError::TooOld => DecryptError::ReplayTooOld,
            ReplayError::Duplicate => DecryptError::ReplayDuplicate,
        }
    }
}

/// The number of counters in [`EndpointStats`].
const N_STATS: usize = 9;

impl EndpointStats {
    fn to_array(self) -> [u64; N_STATS] {
        let Self {
            encrypted_pkts,
            encrypted_bytes,
            queued_no_session,
            unknown_peer,
            unknown_session,
            replay_too_old,
            replay_duplicate,
            decrypt_failed,
            malformed,
        } = self;
        [
            encrypted_pkts,
            encrypted_bytes,
            queued_no_session,
            unknown_peer,
            unknown_session,
            replay_too_old,
            replay_duplicate,
            decrypt_failed,
            malformed,
        ]
    }

    fn from_array(a: [u64; N_STATS]) -> Self {
        let [
            encrypted_pkts,
            encrypted_bytes,
            queued_no_session,
            unknown_peer,
            unknown_session,
            replay_too_old,
            replay_duplicate,
            decrypt_failed,
            malformed,
        ] = a;
        Self {
            encrypted_pkts,
            encrypted_bytes,
            queued_no_session,
            unknown_peer,
            unknown_session,
            replay_too_old,
            replay_duplicate,
            decrypt_failed,
            malformed,
        }
    }

    /// Add `other`'s counts to these.
    pub(crate) fn merge(&mut self, other: EndpointStats) {
        let mut a = self.to_array();
        for (x, y) in a.iter_mut().zip(other.to_array()) {
            *x += y;
        }
        *self = Self::from_array(a);
    }

    pub(crate) fn record_encrypted(&mut self, packets: &[PacketMut]) {
        self.encrypted_pkts += packets.len() as u64;
        self.encrypted_bytes += packets.iter().map(|p| p.len() as u64).sum::<u64>();
    }

    pub(crate) fn record_decrypt_error(&mut self, err: DecryptError) {
        match err {
            DecryptError::Malformed => self.malformed += 1,
            // An expired session is one we should already have forgotten.
            DecryptError::WrongSession | DecryptError::Expired => self.unknown_session += 1,
            DecryptError::ReplayTooOld => self.replay_too_old += 1,
            DecryptError::ReplayDuplicate => self.replay_duplicate += 1,
            DecryptError::Aead => self.decrypt_failed += 1,
        }
    }
}

/// [`EndpointStats`] that one fast-path handle accumulates without locking.
///
/// Each [`HotPath`](crate::HotPath) clone owns one slot, so a worker only writes its own cache
/// lines. [`Endpoint::take_stats`](crate::Endpoint::take_stats) drains every slot.
#[derive(Default)]
#[repr(align(128))]
pub(crate) struct StatsSlot([AtomicU64; N_STATS]);

impl StatsSlot {
    /// Add `stats` to the slot.
    pub(crate) fn add(&self, stats: EndpointStats) {
        for (slot, v) in self.0.iter().zip(stats.to_array()) {
            if v != 0 {
                slot.fetch_add(v, Ordering::Relaxed);
            }
        }
    }

    /// Return the slot's counts and reset them to zero.
    pub(crate) fn take(&self) -> EndpointStats {
        EndpointStats::from_array(core::array::from_fn(|i| {
            self.0[i].swap(0, Ordering::Relaxed)
        }))
    }
}
