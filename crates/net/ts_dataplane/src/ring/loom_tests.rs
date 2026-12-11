//! Exhaustive interleavings of the drain hand-off, with loom.
//!
//! The ring's implementation is compiled a second time here against loom's primitives. Loom
//! explores every interleaving (up to its preemption bound) of the threads in each model and
//! checks the assertions in all of them, which is what the hand-off's correctness argument (a
//! store-load pattern across the slot's `done` flag and the drain flag) needs.

mod sync {
    pub(super) use std::sync::PoisonError;

    pub(super) use loom::sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    };
}

// The point: the same implementation, against different primitives.
#[allow(clippy::duplicate_mod, dead_code)]
#[path = "imp.rs"]
mod imp;

use imp::ReleaseRing;
use loom::sync::Arc;

/// Releases go to a log shared by all threads.
fn push(log: &loom::sync::Mutex<Vec<u32>>) -> impl FnMut(u32) + '_ {
    move |v| log.lock().unwrap().push(v)
}

/// Two workers complete two chunks concurrently, in either order. Whatever the interleaving,
/// both are released, in slot order, exactly once: neither worker returns leaving a done chunk
/// that nobody drains.
#[test]
fn two_workers_hand_off() {
    loom::model(|| {
        let ring = Arc::new(ReleaseRing::new(2, 10));
        let log = Arc::new(loom::sync::Mutex::new(vec![]));
        let a = ring.try_reserve(1).unwrap();
        let b = ring.try_reserve(1).unwrap();

        let t = loom::thread::spawn({
            let (ring, log) = (ring.clone(), log.clone());
            move || {
                ring.complete(b, 1, &mut push(&log));
            }
        });
        ring.complete(a, 0, &mut push(&log));
        t.join().unwrap();

        assert_eq!(*log.lock().unwrap(), [0, 1]);
        assert_eq!(ring.chunks(), 0);
    });
}

/// Three chunks over two workers and a reuse of a freed slot: the producer reserves again as
/// soon as there's room, while the workers drain.
#[test]
fn slot_reuse_while_draining() {
    let mut builder = loom::model::Builder::new();
    builder.preemption_bound = Some(3);
    builder.check(|| {
        let ring = Arc::new(ReleaseRing::new(2, 10));
        let log = Arc::new(loom::sync::Mutex::new(vec![]));
        let a = ring.try_reserve(1).unwrap();
        let b = ring.try_reserve(1).unwrap();

        let t = loom::thread::spawn({
            let (ring, log) = (ring.clone(), log.clone());
            move || {
                ring.complete(a, 0, &mut push(&log));
            }
        });
        ring.complete(b, 1, &mut push(&log));
        // Wait for slot 0 to free up, then reuse it.
        let c = loop {
            if let Some(c) = ring.try_reserve(1) {
                break c;
            }
            loom::thread::yield_now();
        };
        ring.complete(c, 2, &mut push(&log));
        t.join().unwrap();

        assert_eq!(*log.lock().unwrap(), [0, 1, 2]);
        assert_eq!(ring.chunks(), 0);
    });
}
