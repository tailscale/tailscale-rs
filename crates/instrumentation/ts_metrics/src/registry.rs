use std::{
    any::TypeId,
    collections::HashMap,
    ops::Deref,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use crossbeam_utils::CachePadded;

use crate::{
    MetricSet,
    snapshot::{FullSnapshot, PartialSnapshot},
};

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

/// A bidirectional map from metric ids to names. Assigns ids for newly-seen metrics.
pub struct MetricIdRegistry {
    next_id: u32,
    id_map: HashMap<&'static str, u32>,
    name_map: HashMap<u32, &'static str>,
}

impl MetricIdRegistry {
    /// Given a metric name, retrieve its id or allocate a new id.
    pub fn id_for(&mut self, metric_name: &'static str) -> u32 {
        *self.id_map.entry(metric_name).or_insert_with(|| {
            let id = self.next_id;
            self.next_id += 1;
            self.name_map.insert(id, metric_name);
            id
        })
    }

    /// Given a metric id, retrieves its name (if known).
    pub fn name_for(&self, metric_id: u32) -> Option<&'static str> {
        self.name_map.get(&metric_id).copied()
    }
}

impl Default for MetricIdRegistry {
    fn default() -> Self {
        MetricIdRegistry {
            // logtail expects metric ids >= 1 and not needing to maintain a mapping is really
            // convenient. So, metric ids start from 1.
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
    metric_ids: MetricIdRegistry,
}

/// Per-Device registry of metric shards.
///
/// Creates and tracks [`MetricSet`] instances. Actors call [`register`](Self::register) to get a
/// [`Registered`] shard and record metrics. The exporter calls [`snapshot`](Self::snapshot) to read
/// the cumulative aggregate for each metric, which includes all currently registered shards and the
/// aggregated value from all dropped shards.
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
                inner.sets.push(SetEntry {
                    type_id,
                    retired: PartialSnapshot::new(),
                    shards: Vec::new(),
                });
                // unwrap: we _just_ pushed
                inner.sets.last_mut().unwrap()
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
            values.add_partial(&set.retired);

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

    /// Retrieve the name of a metric given its id, if known. Will never return `None` for metric
    /// ids obtained from snapshots created by this registry.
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

    fn deref(&self) -> &T {
        &self.shard
    }
}

impl<T: MetricSet> Drop for Registered<T> {
    fn drop(&mut self) {
        self.registry.retire::<T>(&self.shard);
    }
}
