#![doc = include_str!("../README.md")]

mod config;
mod endpoint;
mod handshake;
mod hot;
mod ids;
mod keys;
mod macs;
mod messages;
mod queue;
mod replay;
mod session;
mod stats;
mod time;

pub use ts_keys::{NodeKeyPair, NodePrivateKey, NodePublicKey};

pub use crate::{
    config::{PeerConfig, PeerId, Psk},
    endpoint::{Endpoint, Event, EventResult, RecvResult, SendResult},
    stats::EndpointStats,
};
/// The multi-threaded fast path. Unstable: hidden until the design settles.
#[doc(hidden)]
pub use crate::{
    hot::{HotPath, PeerHot},
    keys::{OpenResult, RecvKey, SealError, SendKey},
    messages::SessionId,
    stats::DecryptError,
};
