//! Packet accounting for an [`Endpoint`](crate::Endpoint).

use ts_packet::PacketMut;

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
    /// Inbound packets rejected by the replay window (old or duplicate counter).
    pub replay: u64,
    /// Inbound packets that failed AEAD decryption.
    pub decrypt_failed: u64,
    /// Inbound packets that couldn't be parsed as WireGuard messages.
    pub malformed: u64,
}

/// Why a single transport data packet failed to decrypt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecryptError {
    /// The packet couldn't be parsed as a transport data message.
    Malformed,
    /// The packet's receiver id doesn't match the session.
    WrongSession,
    /// The packet was rejected by the replay window.
    Replay,
    /// AEAD decryption failed.
    Aead,
}

impl EndpointStats {
    pub(crate) fn record_encrypted(&mut self, packets: &[PacketMut]) {
        self.encrypted_pkts += packets.len() as u64;
        self.encrypted_bytes += packets.iter().map(|p| p.len() as u64).sum::<u64>();
    }

    pub(crate) fn record_decrypt_error(&mut self, err: DecryptError) {
        match err {
            DecryptError::Malformed => self.malformed += 1,
            DecryptError::WrongSession => self.unknown_session += 1,
            DecryptError::Replay => self.replay += 1,
            DecryptError::Aead => self.decrypt_failed += 1,
        }
    }
}
