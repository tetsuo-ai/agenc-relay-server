//! Entries that can be found by a second key as well.

use std::collections::BTreeMap;

#[cfg(test)]
#[path = "tests/indexed.rs"]
mod tests;

/// An entry with a second key. Several entries may share it, and it never changes.
pub(super) trait Entry {
    /// The second key.
    type Second: Copy + Ord;

    /// The second key of this entry.
    fn second(&self) -> Self::Second;
}

/// Entries by their key.
pub(super) struct Indexed<K, V: Entry> {
    entries: BTreeMap<K, V>,
    by_second: BTreeMap<V::Second, Vec<K>>,
}

impl<K, V: Entry> Default for Indexed<K, V> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            by_second: BTreeMap::new(),
        }
    }
}

impl<K: Copy + Ord, V: Entry> Indexed<K, V> {
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key)
    }

    pub(super) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        self.entries.get_mut(key)
    }

    pub(super) fn contains_key(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.entries.iter()
    }

    pub(super) fn keys(&self) -> impl Iterator<Item = &K> {
        self.entries.keys()
    }

    pub(super) fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.entries.values_mut()
    }

    /// The keys of the entries that have this second key.
    pub(super) fn keys_with(&self, second: V::Second) -> impl Iterator<Item = K> {
        self.by_second.get(&second).into_iter().flatten().copied()
    }

    /// The entries that have this second key.
    pub(super) fn with(&self, second: V::Second) -> impl Iterator<Item = (K, &V)> {
        self.keys_with(second)
            .filter_map(|key| Some((key, self.entries.get(&key)?)))
    }

    pub(super) fn insert(&mut self, key: K, entry: V) {
        self.remove(&key);
        self.by_second.entry(entry.second()).or_default().push(key);
        self.entries.insert(key, entry);
    }

    pub(super) fn remove(&mut self, key: &K) -> Option<V> {
        let entry = self.entries.remove(key)?;
        let second = entry.second();
        if let Some(keys) = self.by_second.get_mut(&second) {
            keys.retain(|other| other != key);
            if keys.is_empty() {
                self.by_second.remove(&second);
            }
        }
        Some(entry)
    }
}
