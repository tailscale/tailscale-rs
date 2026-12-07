//! Allocation counting for the netstack throughput benches (Phase 0, C6).
//!
//! [`CountingAlloc`] wraps [`System`] and counts every allocation in the process, from every
//! thread, in relaxed atomics. Each bench binary installs it with its own `#[global_allocator]`
//! static; this module only defines the type, since a binary can only have one global
//! allocator.
//!
//! [`crate::support::Measurement`] snapshots the counters at the start and end of the measured
//! interval and [`crate::support::Report`] divides them by the packets sent:
//!
//! - `allocs`: calls to `alloc`, `alloc_zeroed` and `realloc`;
//! - `reallocs`: the `realloc` calls alone (already included in `allocs`);
//! - `alloc_bytes`: bytes requested by those calls. A `realloc` counts its full new size, not
//!   just the growth, since it may move the block.
//!
//! Frees aren't counted. The interval also covers spawning the sender and receiver tasks and
//! their buffers, a small fixed cost next to the per-packet allocations of a multi-second run.
//!
//! Counting adds a few relaxed atomic operations per allocation, contended across worker
//! threads, and the throughput numbers include that. Set `TS_BENCH_COUNT_ALLOCS=0` to turn
//! counting off (one relaxed load per allocation remains) and compare.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
};

/// Environment variable that turns allocation counting off when set to `0`.
pub const ENV_VAR: &str = "TS_BENCH_COUNT_ALLOCS";

static ENABLED: AtomicBool = AtomicBool::new(true);
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static REALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

/// A [`System`] allocator that counts allocations; see the module docs.
pub struct CountingAlloc;

impl CountingAlloc {
    #[inline]
    fn count(size: usize, counter: &AtomicU64) {
        if ENABLED.load(Relaxed) {
            counter.fetch_add(1, Relaxed);
            BYTES.fetch_add(size as u64, Relaxed);
        }
    }
}

// SAFETY: every method forwards to `System` with the same arguments; counting doesn't allocate.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        Self::count(layout.size(), &ALLOCS);
        // SAFETY: forwarded from our caller.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        Self::count(layout.size(), &ALLOCS);
        // SAFETY: forwarded from our caller.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        Self::count(new_size, &REALLOCS);
        // SAFETY: forwarded from our caller.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: forwarded from our caller.
        unsafe { System.dealloc(ptr, layout) }
    }
}

/// Read [`ENV_VAR`] and turn counting off if it's `0`. Call at the start of `main`.
pub fn init() {
    let enabled = std::env::var(ENV_VAR).map_or(true, |v| v != "0");
    ENABLED.store(enabled, Relaxed);
}

/// Allocation counters, either a snapshot or the difference between two.
#[derive(Debug, Clone, Copy, Default)]
pub struct AllocCounts {
    /// `alloc` and `alloc_zeroed` calls.
    pub allocs: u64,
    /// `realloc` calls.
    pub reallocs: u64,
    /// Bytes requested by all of the above (the new size, for `realloc`).
    pub bytes: u64,
}

impl AllocCounts {
    /// The process-wide counters now, or `None` if counting is off.
    pub fn now() -> Option<Self> {
        ENABLED.load(Relaxed).then(|| Self {
            allocs: ALLOCS.load(Relaxed),
            reallocs: REALLOCS.load(Relaxed),
            bytes: BYTES.load(Relaxed),
        })
    }

    /// The counts between `earlier` and `self`.
    pub fn since(&self, earlier: &Self) -> Self {
        Self {
            allocs: self.allocs.wrapping_sub(earlier.allocs),
            reallocs: self.reallocs.wrapping_sub(earlier.reallocs),
            bytes: self.bytes.wrapping_sub(earlier.bytes),
        }
    }
}
