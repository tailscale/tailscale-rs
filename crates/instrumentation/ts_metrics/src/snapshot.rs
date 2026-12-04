use std::collections::BTreeMap;

#[derive(Copy, Clone, Debug)]
pub enum Kind {
    Counter,
}

#[derive(Copy, Clone, Debug)]
pub struct Point {
    pub kind: Kind,
    pub id: u32,
    pub value: u64,
}

pub trait Snapshot: Send {
    fn add_point(&mut self, p: Point);

    fn add_snapshot(&mut self, other: &impl Snapshot) {
        other.points().iter().for_each(|point| {
            self.add_point(*point);
        })
    }

    fn points(&self) -> Vec<Point>;
}

pub(crate) struct PartialSnapshot(BTreeMap<u32, u64>);

impl PartialSnapshot {
    pub(crate) fn new() -> PartialSnapshot {
        PartialSnapshot(BTreeMap::new())
    }
}

impl Snapshot for PartialSnapshot {
    fn add_point(&mut self, p: Point) {
        match p.kind {
            Kind::Counter => self
                .0
                .entry(p.id)
                .and_modify(|v| *v += p.value)
                .or_insert(p.value),
        };
    }

    fn points(&self) -> Vec<Point> {
        self.0
            .iter()
            .map(|(id, v)| Point {
                kind: Kind::Counter,
                id: *id,
                value: *v,
            })
            .collect()
    }
}

pub struct FullSnapshot(Vec<u64>);

impl FullSnapshot {
    pub(crate) fn new(len: usize) -> Self {
        Self(vec![0; len])
    }
}

impl Snapshot for FullSnapshot {
    fn add_point(&mut self, p: Point) {
        match p.kind {
            Kind::Counter => self.0.get_mut(p.id as usize).map(|v| *v += p.value),
        };
    }

    fn points(&self) -> Vec<Point> {
        self.0[1..]
            .iter()
            .enumerate()
            .map(|(id, v)| Point {
                kind: Kind::Counter,
                id: (id + 1) as u32,
                value: *v,
            })
            .collect()
    }
}
