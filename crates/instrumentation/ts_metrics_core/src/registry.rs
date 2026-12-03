use crate::snapshot::{FullSnapshot, PartialSnapshot, Snapshot};
use crate::metric_set::MetricSet;
use crossbeam_utils::CachePadded;
use std::any::TypeId;
use std::collections::HashMap;
use std::ops::Deref;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// Type-erased view of a registered shard, used by the registry.
trait ErasedShard: Send + Sync {
    fn accumulate_full(&self, out: &mut FullSnapshot);

    fn accumulate_partial(&self, out: &mut PartialSnapshot);

    fn addr(&self) -> *const ();
}

impl<T: MetricSet> ErasedShard for CachePadded<T> {
    fn accumulate_full(&self, out: &mut FullSnapshot) {
        T::accumulate(self, out);
    }

    fn accumulate_partial(&self, out: &mut PartialSnapshot) {
        T::accumulate(self, out);
    }

    fn addr(&self) -> *const () {
        self as *const Self as *const ()
    }
}

/// Registry state for a single [`MetricSet`] type.
struct SetEntry {
    type_id: TypeId,
    /// Values folded in from dropped shards.
    retired: PartialSnapshot,
    /// Live shards.
    shards: Vec<Arc<dyn ErasedShard>>,
}

pub struct MetricIdRegistry {
    next_id: u32,
    id_map: HashMap<&'static str, u32>,
    name_map: HashMap<u32, &'static str>,
}

impl MetricIdRegistry {
    pub fn id_for(&mut self, metric_name: &'static str) -> u32 {
        *self.id_map.entry(metric_name).or_insert_with(|| {
            let id = self.next_id;
            self.next_id += 1;
            self.name_map.insert(id, metric_name);
            id
        })
    }

    pub fn name_for(&self, metric_id: u32) -> Option<&'static str> {
        self.name_map.get(&metric_id).copied()
    }
}

impl Default for MetricIdRegistry {
    fn default() -> Self {
        MetricIdRegistry {
            next_id: 1,
            id_map: HashMap::new(),
            name_map: HashMap::new(),
        }
    }
}

#[derive(Default)]
struct Inner {
    /// Metric sets in first-registration order. Entries are never removed, so a snapshot is
    /// always a prefix of every later snapshot.
    sets: Vec<SetEntry>,
    metric_ids: MetricIdRegistry
}

/// Per-Device registry of metric shards.
///
/// Actors call [`register`](Self::register) to get a [`Registered`] shard. The exporter calls
/// [`snapshot`](Self::snapshot) to read the aggregate for each metric: retired values plus the
/// sum over live shards. The lock is only taken when a shard is registered or dropped and when
/// a snapshot is taken, never when a metric is updated.
#[derive(Clone, Default)]
pub struct MetricsRegistry {
    inner: Arc<Mutex<Inner>>,
}

impl MetricsRegistry {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Registers a new zeroed shard of `T`.
    ///
    /// Call this once per writer (typically in the actor's `on_start`). Counters are aggregated
    /// across all shards of `T`, including ones that have been dropped, so actor restarts and
    /// multiple instances of an actor don't need any special handling.
    pub fn register<T: MetricSet>(&self) -> Registered<T> {
        let mut inner = self.lock();
        let shard = Arc::new(CachePadded::new(T::__zeroed(&mut inner.metric_ids)));

        let type_id = TypeId::of::<T>();
        let entry = match inner.sets.iter().position(|s| s.type_id == type_id) {
            Some(idx) => &mut inner.sets[idx],
            None => {
                inner.sets.push_mut(SetEntry {
                    type_id,
                    retired: PartialSnapshot::new(),
                    shards: Vec::new(),
                })
            }
        };
        entry.shards.push(shard.clone());
        drop(inner);

        Registered {
            shard,
            registry: self.clone(),
        }
    }

    /// Takes a snapshot of the aggregate value of every metric.
    ///
    /// Metrics are read individually, so the snapshot doesn't reflect a single instant.
    pub fn snapshot(&self) -> FullSnapshot {
        let inner = self.lock();

        let mut values = FullSnapshot::new(inner.metric_ids.next_id as usize);
        for set in &inner.sets {
            values.add_snapshot(&set.retired);

            for shard in &set.shards {
                shard.accumulate_full(&mut values);
            }
        }
        values
    }

    /// Removes a shard, folding its persistent values into the retired totals.
    fn retire<T: MetricSet>(&self, shard: &CachePadded<T>) {
        let mut inner = self.lock();

        let type_id = TypeId::of::<T>();
        let Some(entry) = inner.sets.iter_mut().find(|s| s.type_id == type_id) else {
            return;
        };

        let addr = shard as *const CachePadded<T> as *const ();
        entry.shards.retain(|s| s.addr() != addr);
        shard.accumulate_partial(&mut entry.retired);
    }
    
    pub fn get_metric_name(&self, metric_id: u32) -> Option<&'static str> {
        let inner = self.lock();
        inner.metric_ids.name_for(metric_id)
    }
}

/// A shard of `T` registered with a [`MetricsRegistry`]. Derefs to `T`.
///
/// Deliberately not `Clone`: each writer should own its own shard. When this is dropped, its
/// counter values are folded into the registry's totals for `T`.
pub struct Registered<T: MetricSet> {
    shard: Arc<CachePadded<T>>,
    registry: MetricsRegistry,
}

impl<T: MetricSet> Deref for Registered<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        &self.shard
    }
}

impl<T: MetricSet> Drop for Registered<T> {
    fn drop(&mut self) {
        self.registry.retire::<T>(&self.shard);
    }
}
