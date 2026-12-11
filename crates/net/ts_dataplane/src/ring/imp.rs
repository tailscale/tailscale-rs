use crossbeam_utils::CachePadded;

use super::sync::{AtomicBool, AtomicUsize, Mutex, Ordering, PoisonError};

/// Receives chunks released by [`ReleaseRing::drain`], in reservation order.
pub(crate) trait Drain<T> {
    /// Take the next chunk in order.
    fn release(&mut self, value: T);

    /// Deliver anything [`Self::release`] buffered. Called before the drain hands off, so that
    /// buffered chunks reach their destination before any later chunk can.
    fn flush(&mut self) {}
}

impl<T, F: FnMut(T)> Drain<T> for F {
    fn release(&mut self, value: T) {
        self(value)
    }
}

/// A bounded ring of slots that releases chunks in slot order.
///
/// Producers [reserve](Self::try_reserve) the next slot for a chunk before handing it to a
/// worker, so slot order is arrival order. Workers finish chunks in any order and
/// [complete](Self::complete) their slot. Whichever thread completes the slot at the head then
/// releases every completed chunk from the head onward, in order, to its [`Drain`]. If another
/// thread is already draining, completing returns at once and that thread picks the chunk up, as
/// with kernel WireGuard's try-locked drain in `wg_packet_rx_poll`. Here the "lock" is a count of
/// completions the drainer hasn't seen yet, so that handing off needs no store-load ordering
/// between two locations.
///
/// Bounded twice over: by slots (each chunk takes one), and by packets in flight. The packet
/// bound is soft: a chunk is admitted if fewer than the limit are in flight, whatever its size, so
/// a producer never has to split a chunk to make it fit.
pub(crate) struct ReleaseRing<T> {
    slots: Box<[Slot<T>]>,
    /// `slots.len() - 1`; the length is a power of two.
    mask: usize,
    /// Sequence number of the next slot to release. Only the drainer writes it.
    head: CachePadded<AtomicUsize>,
    /// Sequence number of the next slot to reserve.
    tail: CachePadded<AtomicUsize>,
    /// Packets in reserved, unreleased slots.
    pkts: CachePadded<AtomicUsize>,
    pkt_limit: usize,
    /// Completions not yet accounted for by a drainer. Nonzero while some thread is draining:
    /// the thread that raises it from zero drains until it can bring it back to zero.
    pending: CachePadded<AtomicUsize>,
}

struct Slot<T> {
    /// Set once `value` is filled; cleared by the drainer before it advances `head` past it.
    done: AtomicBool,
    value: Mutex<Option<(T, usize)>>,
}

/// A reserved slot, to be [completed](ReleaseRing::complete) exactly once.
///
/// Every later slot waits behind this one, so a ticket that's dropped instead of completed stalls
/// the ring for good.
#[must_use = "an uncompleted ticket stalls the ring"]
#[derive(Debug)]
pub(crate) struct Ticket {
    seq: usize,
    pkts: usize,
}

impl Ticket {
    /// The packets reserved with this ticket.
    pub(crate) fn pkts(&self) -> usize {
        self.pkts
    }
}

impl<T> core::fmt::Debug for ReleaseRing<T> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ReleaseRing")
            .field("slots", &self.slots.len())
            .field("chunks", &self.chunks())
            .field("pkts", &self.pkts())
            .field("pkt_limit", &self.pkt_limit)
            .finish_non_exhaustive()
    }
}

impl<T> ReleaseRing<T> {
    /// A ring with at least `slots` slots (rounded up to a power of two), admitting chunks while
    /// fewer than `pkt_limit` packets are in flight.
    pub(crate) fn new(slots: usize, pkt_limit: usize) -> Self {
        let n = slots.max(1).next_power_of_two();
        Self {
            slots: (0..n)
                .map(|_| Slot {
                    done: AtomicBool::new(false),
                    value: Mutex::new(None),
                })
                .collect(),
            mask: n - 1,
            head: CachePadded::new(AtomicUsize::new(0)),
            tail: CachePadded::new(AtomicUsize::new(0)),
            pkts: CachePadded::new(AtomicUsize::new(0)),
            pkt_limit: pkt_limit.max(1),
            pending: CachePadded::new(AtomicUsize::new(0)),
        }
    }

    /// Chunks reserved and not yet released.
    pub(crate) fn chunks(&self) -> usize {
        self.tail
            .load(Ordering::Relaxed)
            .wrapping_sub(self.head.load(Ordering::Relaxed))
    }

    /// Packets reserved and not yet released.
    pub(crate) fn pkts(&self) -> usize {
        self.pkts.load(Ordering::Relaxed)
    }

    /// Whether [`Self::try_reserve_slot`] would succeed now.
    pub(crate) fn has_slot(&self) -> bool {
        self.chunks() < self.slots.len()
    }

    /// Whether [`Self::try_reserve`] would succeed now.
    pub(crate) fn has_room(&self) -> bool {
        self.pkts() < self.pkt_limit && self.chunks() < self.slots.len()
    }

    /// Reserve the next slot for a chunk of `pkts` packets, or `None` if the ring is full.
    ///
    /// The dataplane checks [`Self::has_room`] before taking a batch, then reserves each chunk
    /// with [`Self::try_reserve_slot`]; this is the two together, for tests.
    #[cfg(test)]
    pub(crate) fn try_reserve(&self, pkts: usize) -> Option<Ticket> {
        if self.pkts() >= self.pkt_limit {
            return None;
        }
        self.try_reserve_slot(pkts)
    }

    /// Reserve the next slot for a chunk of `pkts` packets whatever the packet limit, or `None`
    /// if every slot is taken.
    ///
    /// For the rest of a batch whose first chunk [`Self::try_reserve`] admitted: once a producer
    /// has taken a batch off its input, it has to put all of it somewhere.
    pub(crate) fn try_reserve_slot(&self, pkts: usize) -> Option<Ticket> {
        let mut tail = self.tail.load(Ordering::Relaxed);
        loop {
            // Acquire pairs with the drainer's release of `head`: the slot it freed has been
            // emptied.
            let head = self.head.load(Ordering::Acquire);
            if tail.wrapping_sub(head) >= self.slots.len() {
                return None;
            }
            match self.tail.compare_exchange_weak(
                tail,
                tail.wrapping_add(1),
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(cur) => tail = cur,
            }
        }
        self.pkts.fetch_add(pkts, Ordering::Relaxed);
        Some(Ticket { seq: tail, pkts })
    }

    /// Fill `ticket`'s slot with `value`, then release every completed chunk from the head
    /// onward, in order, into `drain`, unless another thread is already draining. Returns how many
    /// chunks this call released, which may be none (an earlier slot isn't done, or another thread
    /// is draining and will release this one).
    pub(crate) fn complete(&self, ticket: Ticket, value: T, drain: &mut impl Drain<T>) -> usize {
        let slot = &self.slots[ticket.seq & self.mask];
        *slot.value.lock().unwrap_or_else(PoisonError::into_inner) = Some((value, ticket.pkts));
        slot.done.store(true, Ordering::Release);
        // Whoever takes `pending` from zero drains; everyone else leaves their chunk to it. The
        // add is a read-modify-write, so it's ordered with the drainer's subtraction below, and
        // the drainer either sees our `done` or sees `pending` move and goes round again.
        if self.pending.fetch_add(1, Ordering::AcqRel) != 0 {
            return 0;
        }

        let mut released = 0;
        // Completions accounted for: ours, then whatever arrived while we drained.
        let mut seen = 1;
        loop {
            loop {
                let head = self.head.load(Ordering::Relaxed);
                let slot = &self.slots[head & self.mask];
                if !slot.done.load(Ordering::Acquire) {
                    break;
                }
                let (value, pkts) = slot
                    .value
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
                    .expect("a done slot has a value");
                slot.done.store(false, Ordering::Relaxed);
                // Release: the slot is empty before a producer can reserve it again.
                self.head.store(head.wrapping_add(1), Ordering::Release);
                self.pkts.fetch_sub(pkts, Ordering::Relaxed);
                drain.release(value);
                released += 1;
            }
            // Deliver before anyone else can start draining, so nothing later overtakes it.
            drain.flush();

            let before = self.pending.fetch_sub(seen, Ordering::AcqRel);
            if before == seen {
                return released;
            }
            // More completions arrived while we drained. Their chunks may already have been
            // released above, or not be at the head yet; either way, look again.
            seen = before - seen;
        }
    }
}
