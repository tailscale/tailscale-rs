use std::sync::LazyLock;

use sha2::{Digest, Sha256};
use ts_keys::NodeState;
use zerocopy::IntoBytes;

/// A logtail "private id" is an opaque value that should be unique for each node in a tailnet and
/// should be stable over the lifetime of a node. It identifies a single log stream in logtail.
#[derive(serde::Serialize, serde::Deserialize, Debug, Copy, Clone)]
pub struct LogtailPrivateId(pub(crate) [u8; 32]);

impl LogtailPrivateId {
    /// Create the "public id" corresponding to a private id. This value is reported to the
    /// Tailscale control server for read access to logs.
    pub fn public_id(&self) -> String {
        hex::encode(Sha256::digest(&self.0))
    }
}

impl From<&NodeState> for LogtailPrivateId {
    fn from(node_state: &NodeState) -> Self {
        LogtailPrivateId(Sha256::digest(node_state.node_keys.public.as_bytes()).0)
    }
}

pub(crate) struct LogtailProcId(pub u32);

impl LogtailProcId {
    fn new() -> Self {
        // 0 is treated as null/nonexistent
        LogtailProcId(rand::random_range(1..=u32::MAX))
    }
}

/// The proc_id field is used in the backend to disambiguate multiple client instances sharing a
/// privateid, e.g. to detect restarts. It should be fixed for all clients in a single process.
pub(crate) static PROC_ID: LazyLock<LogtailProcId> = LazyLock::new(|| LogtailProcId::new());
