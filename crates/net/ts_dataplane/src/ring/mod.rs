//! The release ring: delivers chunks of packets in the order they were reserved, whatever order
//! they finish processing in.
//!
//! The implementation lives in `imp.rs`, written against the primitives in `sync`, so the loom
//! tests can compile the same code against loom's instrumented primitives.

mod sync {
    pub(super) use std::sync::{
        Mutex, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
}

mod imp;

pub(crate) use imp::{Drain, ReleaseRing, Ticket};

#[cfg(test)]
mod tests;

#[cfg(test)]
mod loom_tests;
