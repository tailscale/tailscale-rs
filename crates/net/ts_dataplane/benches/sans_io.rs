//! Sans-io dataplane benchmark (Phase 0, C2).
//!
//! Each iteration hands one batch of cleartext packets to `process_outbound` on dataplane A
//! and the resulting ciphertext to `process_inbound` on dataplane B, so it covers routing,
//! WireGuard encryption and decryption, the source filter and the packet filter.
//!
//! Divan reports, per case:
//! - time per iteration, i.e. per batch; divide by `batch` for ns/packet (for `batch=1` it is
//!   ns/packet directly);
//! - `ItemsCount`: packets per second;
//! - `BytesCount`: cleartext IP bytes per second; multiply by 8 for bits. Pass
//!   `--bytes-format decimal` to get GB/s instead of GiB/s, so that x8 gives Gbit/s.
//!
//! After divan's output, a table gives allocations, reallocations and bytes allocated per packet
//! for each case, counted over the timed region only (C6; see `benches/common/alloc.rs`). The
//! counting allocator adds a little overhead to every allocation, included in the timings; run
//! with `TS_BENCH_COUNT_ALLOCS=0` to turn it off.
//!
//! Run with `cargo bench -p ts_dataplane --bench sans_io`.

use divan::{
    Bencher,
    counter::{BytesCount, ItemsCount},
};

mod common;

use common::{
    Case, Pair,
    alloc::{self, CountingAlloc, Tally},
    cases, delivered,
};

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn main() {
    alloc::init();
    divan::main();
    alloc::print_summary();
}

/// `process_outbound` on A plus `process_inbound` on B, per batch.
#[divan::bench(args = cases())]
fn a_to_b(bencher: Bencher, case: &Case) {
    let mut pair = Pair::new(case.peers, case.filter);
    let template = pair.packets(case.payload, case.batch);

    // Sanity check before timing: every packet makes it through.
    let res = pair.step(template.clone());
    assert_eq!(delivered(&res.to_local), case.batch);

    let mut tally = Tally::default();
    bencher
        .counter(ItemsCount::new(case.batch))
        .counter(BytesCount::new(case.bytes_per_batch()))
        .with_inputs(|| template.clone())
        .bench_local_values(|packets| {
            tally.measure(case.batch, || {
                let res = pair.step(packets);
                // Drop inside the timed region: freeing the delivered packets is part of the
                // cost.
                drop(divan::black_box(res));
            })
        });
    tally.record(format!("a_to_b/{case}"));
}
