#![doc = include_str!("../README.md")]

/// The logtail client itself.
pub mod client;
mod counter_diff;
mod enc;
/// Errors that may be returned by this crate.
pub mod error;
/// Various id types required by logtail.
pub mod id;
/// Types mapping from high-level concerns to logtail's wire format
pub mod model;
