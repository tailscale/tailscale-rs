//! Allocation counting for the dataplane benches (Phase 0, C6).
//!
//! [`CountingAlloc`] wraps [`System`] and counts every allocation in the process in relaxed
//! atomics, from every thread (so the `multi_thread` C3 cases include the worker threads). Each
//! bench binary installs it with its own `#[global_allocator]` static; this module only defines
//! the type, since a binary can only have one global allocator.
//!
//! [`Tally::measure`] snapshots the counters around the timed region of one iteration (`step`
//! plus dropping its output), so packet construction in `with_inputs` and divan's own
//! bookkeeping aren't counted. [`Tally::record`] stores the totals for the case, and
//! [`print_summary`] prints one row per case after divan's output, divided by the packets sent:
//!
//! - `allocs/pkt`: calls to `alloc`, `alloc_zeroed` and `realloc`, per packet;
//! - `reallocs/pkt`: the `realloc` calls alone (already included in `allocs/pkt`);
//! - `bytes/pkt`: bytes requested by those calls, per packet. A `realloc` counts its full new
//!   size, not just the growth, since it may move the block.
//!
//! Frees aren't counted. Counts cover the whole process during the timed region, so in C3 a
//! background task that happens to allocate during `step` is counted too; in practice the
//! dataplane tasks are idle between batches.
//!
//! Counting adds a few relaxed atomic operations per allocation, and divan's timings include
//! that. Set `TS_BENCH_COUNT_ALLOCS=0` to turn counting off (one relaxed load per allocation
//! remains) and compare timings.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering::Relaxed},
    },
};

/// Environment variable that turns allocation counting off when set to `0`.
pub const ENV_VAR: &str = "TS_BENCH_COUNT_ALLOCS";

static ENABLED: AtomicBool = AtomicBool::new(true);
static ALLOCS: AtomicU64 = AtomicU64::new(0);
static REALLOCS: AtomicU64 = AtomicU64::new(0);
static BYTES: AtomicU64 = AtomicU64::new(0);

/// Per-case results for [`print_summary`].
static RESULTS: Mutex<Vec<(String, u64, AllocCounts)>> = Mutex::new(Vec::new());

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

/// Whether allocations are being counted.
pub fn enabled() -> bool {
    ENABLED.load(Relaxed)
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
    /// The process-wide counters now.
    pub fn now() -> Self {
        Self {
            allocs: ALLOCS.load(Relaxed),
            reallocs: REALLOCS.load(Relaxed),
            bytes: BYTES.load(Relaxed),
        }
    }

    /// The counts between `earlier` and `self`.
    pub fn since(&self, earlier: &Self) -> Self {
        Self {
            allocs: self.allocs.wrapping_sub(earlier.allocs),
            reallocs: self.reallocs.wrapping_sub(earlier.reallocs),
            bytes: self.bytes.wrapping_sub(earlier.bytes),
        }
    }

    fn add(&mut self, other: &Self) {
        self.allocs += other.allocs;
        self.reallocs += other.reallocs;
        self.bytes += other.bytes;
    }
}

/// Allocations accumulated over every timed iteration of one bench case.
#[derive(Debug, Default)]
pub struct Tally {
    packets: u64,
    counts: AllocCounts,
}

impl Tally {
    /// Run `f` (the timed region of one iteration, handling `packets` packets) and add the
    /// allocations it made.
    #[inline]
    pub fn measure<T>(&mut self, packets: usize, f: impl FnOnce() -> T) -> T {
        let start = AllocCounts::now();
        let out = f();
        self.counts.add(&AllocCounts::now().since(&start));
        self.packets += packets as u64;
        out
    }

    /// Store the totals under `name` for [`print_summary`].
    pub fn record(self, name: String) {
        RESULTS
            .lock()
            .unwrap()
            .push((name, self.packets, self.counts));
    }
}

/// Print one row per recorded case: allocations, reallocations and bytes per packet. Call at
/// the end of `main`, after `divan::main()`.
pub fn print_summary() {
    println!();
    if !enabled() {
        println!("allocation counting off ({ENV_VAR}=0)");
        return;
    }

    let results = RESULTS.lock().unwrap();
    let width = results
        .iter()
        .map(|(name, ..)| name.len())
        .max()
        .unwrap_or(0);
    println!(
        "allocations per packet in the timed region (allocs include reallocs; see \
         benches/common/alloc.rs):"
    );
    println!(
        "{:<width$}  {:>10}  {:>12}  {:>10}  {:>12}",
        "case", "allocs/pkt", "reallocs/pkt", "bytes/pkt", "packets"
    );
    for (name, packets, counts) in results.iter() {
        let per_pkt = |n: u64| n as f64 / (*packets).max(1) as f64;
        println!(
            "{name:<width$}  {:>10.3}  {:>12.3}  {:>10.1}  {:>12}",
            per_pkt(counts.allocs + counts.reallocs),
            per_pkt(counts.reallocs),
            per_pkt(counts.bytes),
            packets,
        );
    }
}
