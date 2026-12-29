//! Generic keyed admission quota: a per-key counter with a cap, where
//! the permit guard decrements the counter on drop.
//!
//! Used by the SSE bulkheads (`SseQuota`) so releasing a slot cannot be
//! forgotten and a failed admission needs no manual rollback: dropping
//! the guards already taken undoes them. Entries are removed at zero so
//! the map stays bounded by live holders, not by every key ever seen.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex};

/// Per-key counter capped at `max` live permits per key.
pub struct KeyedQuota<K> {
    counts: Mutex<HashMap<K, usize>>,
    max: usize,
}

impl<K: Eq + Hash + Clone> KeyedQuota<K> {
    #[must_use]
    pub fn new(max: usize) -> Arc<Self> {
        Arc::new(Self {
            counts: Mutex::new(HashMap::new()),
            max,
        })
    }

    /// Non-blocking admission for `key`: `None` when `key` already
    /// holds `max` permits. The returned guard releases the slot on drop.
    pub fn try_acquire(self: &Arc<Self>, key: K) -> Option<KeyedPermit<K>> {
        let mut counts = self
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if counts.get(&key).copied().unwrap_or(0) >= self.max {
            return None;
        }
        *counts.entry(key.clone()).or_insert(0) += 1;
        Some(KeyedPermit {
            quota: Arc::clone(self),
            key,
        })
    }
}

/// One admitted slot in a [`KeyedQuota`]; dropping it decrements the
/// key's counter (and removes the entry at zero).
pub struct KeyedPermit<K: Eq + Hash> {
    quota: Arc<KeyedQuota<K>>,
    key: K,
}

impl<K: Eq + Hash> KeyedPermit<K> {
    pub fn key(&self) -> &K {
        &self.key
    }
}

impl<K: Eq + Hash> Drop for KeyedPermit<K> {
    fn drop(&mut self) {
        let mut counts = self
            .quota
            .counts
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(count) = counts.get_mut(&self.key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                counts.remove(&self.key);
            }
        }
    }
}
