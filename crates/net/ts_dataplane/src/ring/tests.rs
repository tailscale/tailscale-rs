use std::{
    sync::{Arc, Barrier, Mutex},
    thread,
};

use super::*;

/// Completes `ticket` with `value`, collecting released values in `out`.
fn complete(ring: &ReleaseRing<u32>, ticket: Ticket, value: u32, out: &mut Vec<u32>) -> usize {
    ring.complete(ticket, value, &mut |v| out.push(v))
}

#[test]
fn out_of_order_completion_released_in_order() {
    let ring = ReleaseRing::new(8, 100);
    let tickets: Vec<_> = (0..4).map(|_| ring.try_reserve(2).unwrap()).collect();
    assert_eq!((ring.chunks(), ring.pkts()), (4, 8));
    let mut tickets = tickets.into_iter().map(Some).collect::<Vec<_>>();
    let mut out = vec![];

    // Later slots wait for the head.
    assert_eq!(complete(&ring, tickets[2].take().unwrap(), 2, &mut out), 0);
    assert_eq!(complete(&ring, tickets[1].take().unwrap(), 1, &mut out), 0);
    assert!(out.is_empty());
    assert_eq!(ring.pkts(), 8);

    // Completing the head releases it and everything done behind it.
    assert_eq!(complete(&ring, tickets[0].take().unwrap(), 0, &mut out), 3);
    assert_eq!(out, [0, 1, 2]);
    assert_eq!((ring.chunks(), ring.pkts()), (1, 2));

    assert_eq!(complete(&ring, tickets[3].take().unwrap(), 3, &mut out), 1);
    assert_eq!(out, [0, 1, 2, 3]);
    assert_eq!((ring.chunks(), ring.pkts()), (0, 0));
}

#[test]
fn chunk_of_one_released_promptly() {
    let ring = ReleaseRing::new(8, 100);
    let mut out = vec![];
    for i in 0..20 {
        let t = ring.try_reserve(1).unwrap();
        assert_eq!(complete(&ring, t, i, &mut out), 1);
        assert_eq!(out.last(), Some(&i));
    }
}

#[test]
fn full_ring_refuses_until_released() {
    // Packet limit: soft, so the chunk that crosses it is still admitted.
    let ring = ReleaseRing::<u32>::new(16, 4);
    let a = ring.try_reserve(3).unwrap();
    let b = ring.try_reserve(3).unwrap();
    assert_eq!(ring.pkts(), 6);
    assert!(!ring.has_room());
    assert!(ring.try_reserve(1).is_none());
    // The rest of a batch already taken still gets a slot.
    assert!(ring.has_slot());
    let rest = ring.try_reserve_slot(2).unwrap();
    assert_eq!(ring.pkts(), 8);

    let mut out = vec![];
    complete(&ring, rest, 9, &mut out);
    complete(&ring, a, 0, &mut out);
    assert!(!ring.has_room());
    complete(&ring, b, 1, &mut out);
    assert_eq!(out, [0, 1, 9]);
    assert!(ring.has_room());
    let c = ring.try_reserve(1).unwrap();
    complete(&ring, c, 2, &mut out);
    assert_eq!(out, [0, 1, 9, 2]);

    // Slot limit: 2 slots, however few packets.
    let ring = ReleaseRing::<u32>::new(2, 100);
    let a = ring.try_reserve(1).unwrap();
    let b = ring.try_reserve(1).unwrap();
    assert!(!ring.has_room());
    assert!(ring.try_reserve(1).is_none());
    // Completing a later slot doesn't free anything: the head is still pending.
    let mut out = vec![];
    complete(&ring, b, 1, &mut out);
    assert!(ring.try_reserve(1).is_none());
    complete(&ring, a, 0, &mut out);
    assert_eq!(out, [0, 1]);
    // The slots wrap around.
    for i in 2..10 {
        let t = ring.try_reserve(1).unwrap();
        complete(&ring, t, i, &mut out);
    }
    assert_eq!(out, (0..10).collect::<Vec<_>>());
}

/// A drain that records what it released, and flushes into a shared log.
struct Recorder<'a> {
    pending: Vec<u32>,
    log: &'a Mutex<Vec<u32>>,
}

impl Drain<u32> for Recorder<'_> {
    fn release(&mut self, v: u32) {
        self.pending.push(v);
    }

    fn flush(&mut self) {
        self.log.lock().unwrap().append(&mut self.pending);
    }
}

#[test]
fn drain_hands_off_to_the_holder() {
    // Thread X holds the drain while thread Y completes the next slot: Y returns at once, and
    // X releases Y's chunk before giving up the drain.
    let ring = Arc::new(ReleaseRing::new(8, 100));
    let log = Mutex::new(vec![]);
    let a = ring.try_reserve(1).unwrap();
    let b = ring.try_reserve(1).unwrap();

    let in_release = Barrier::new(2);
    let b_done = Barrier::new(2);
    thread::scope(|s| {
        s.spawn(|| {
            struct Slow<'a> {
                inner: Recorder<'a>,
                in_release: &'a Barrier,
                b_done: &'a Barrier,
                first: bool,
            }
            impl Drain<u32> for Slow<'_> {
                fn release(&mut self, v: u32) {
                    self.inner.release(v);
                    if std::mem::take(&mut self.first) {
                        self.in_release.wait();
                        self.b_done.wait();
                    }
                }
                fn flush(&mut self) {
                    self.inner.flush();
                }
            }
            let mut drain = Slow {
                inner: Recorder {
                    pending: vec![],
                    log: &log,
                },
                in_release: &in_release,
                b_done: &b_done,
                first: true,
            };
            assert_eq!(ring.complete(a, 0, &mut drain), 2);
        });
        s.spawn(|| {
            in_release.wait();
            let mut drain = Recorder {
                pending: vec![],
                log: &log,
            };
            // X holds the drain: nothing released here.
            assert_eq!(ring.complete(b, 1, &mut drain), 0);
            assert!(drain.pending.is_empty());
            b_done.wait();
        });
    });
    assert_eq!(*log.lock().unwrap(), [0, 1]);
    assert_eq!(ring.chunks(), 0);
}

/// Many producers and workers: every chunk is released exactly once, in reservation order.
#[test]
fn stress_many_threads() {
    const PRODUCERS: usize = 2;
    const WORKERS: usize = 6;
    const PER_PRODUCER: usize = 20_000;

    let ring = ReleaseRing::<(usize, u32)>::new(64, 128);
    let log = Mutex::new(Vec::with_capacity(PRODUCERS * PER_PRODUCER));
    // Producers reserve and push to a shared work queue, holding a lock so that reservation
    // order and order in the log of reservations agree.
    let reserved = Mutex::new(Vec::with_capacity(PRODUCERS * PER_PRODUCER));
    let (tx, rx) = std::sync::mpsc::channel::<(Ticket, (usize, u32))>();
    let rx = Mutex::new(rx);

    thread::scope(|s| {
        let mut producers = vec![];
        for p in 0..PRODUCERS {
            let tx = tx.clone();
            let ring = &ring;
            let reserved = &reserved;
            producers.push(s.spawn(move || {
                for i in 0..PER_PRODUCER as u32 {
                    let ticket = loop {
                        let mut r = reserved.lock().unwrap();
                        if let Some(t) = ring.try_reserve(1 + (i as usize % 3)) {
                            r.push((p, i));
                            break t;
                        }
                        drop(r);
                        thread::yield_now();
                    };
                    tx.send((ticket, (p, i))).unwrap();
                }
            }));
        }
        drop(tx);
        for w in 0..WORKERS {
            let ring = &ring;
            let log = &log;
            let rx = &rx;
            s.spawn(move || {
                let mut drain = |v| log.lock().unwrap().push(v);
                let mut n = 0u32;
                loop {
                    let job = rx.lock().unwrap().recv();
                    let Ok((ticket, v)) = job else { break };
                    // Vary completion timing between workers.
                    n = n.wrapping_add(1);
                    if (n + w as u32).is_multiple_of(7) {
                        thread::yield_now();
                    }
                    ring.complete(ticket, v, &mut drain);
                }
            });
        }
    });

    assert_eq!(ring.chunks(), 0);
    assert_eq!(ring.pkts(), 0);
    assert_eq!(*log.lock().unwrap(), *reserved.lock().unwrap());
}
