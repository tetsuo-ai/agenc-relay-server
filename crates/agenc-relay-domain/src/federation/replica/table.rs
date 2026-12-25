//! The entries of one kind that a replica holds.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeBounds;

use agenc_relay_types::{AccountId, UserId};

use crate::ChannelNameValue;
use crate::federation::record::{
    AccountRecord, ChannelDetailRecord, InviteRecord, MembershipRecord, SessionRecord,
};

/// A record that can be found by a second key.
pub(super) trait Entry {
    /// The second key.
    type Second: Clone + Ord;

    /// The second key of this record, if it has one.
    fn second(&self) -> Option<Self::Second>;
}

impl Entry for SessionRecord {
    type Second = AccountId;

    fn second(&self) -> Option<AccountId> {
        self.account.map(|(account, _)| account)
    }
}

impl Entry for ChannelDetailRecord {
    type Second = ChannelNameValue;

    fn second(&self) -> Option<ChannelNameValue> {
        Some(self.name.clone())
    }
}

impl Entry for MembershipRecord {
    type Second = UserId;

    fn second(&self) -> Option<UserId> {
        Some(self.user_id)
    }
}

impl Entry for InviteRecord {
    type Second = ();

    fn second(&self) -> Option<()> {
        None
    }
}

impl Entry for AccountRecord {
    type Second = ();

    fn second(&self) -> Option<()> {
        None
    }
}

/// Entries by their key. The changes since the last [`Self::keep`] can be
/// taken back.
#[derive(Clone)]
pub(super) struct Table<K, V: Entry> {
    entries: BTreeMap<K, V>,
    by_second: BTreeMap<V::Second, BTreeSet<K>>,
    /// What each change has replaced, in order.
    replaced: Vec<(K, Option<V>)>,
}

impl<K, V: Entry> Default for Table<K, V> {
    fn default() -> Self {
        Self {
            entries: BTreeMap::new(),
            by_second: BTreeMap::new(),
            replaced: Vec::new(),
        }
    }
}

impl<K: PartialEq, V: Entry + PartialEq> PartialEq for Table<K, V> {
    fn eq(&self, other: &Self) -> bool {
        self.entries == other.entries
    }
}

impl<K: Eq, V: Entry + Eq> Eq for Table<K, V> {}

impl<K: Copy + Ord, V: Entry> Table<K, V> {
    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn get(&self, key: &K) -> Option<&V> {
        self.entries.get(key)
    }

    pub(super) fn contains_key(&self, key: &K) -> bool {
        self.entries.contains_key(key)
    }

    pub(super) fn keys(&self) -> impl Iterator<Item = &K> {
        self.entries.keys()
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &V> {
        self.entries.values()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        self.entries.iter()
    }

    /// The keys within bounds.
    pub(super) fn keys_in(&self, bounds: impl RangeBounds<K>) -> impl Iterator<Item = K> {
        self.entries.range(bounds).map(|(key, _)| *key)
    }

    /// The keys of the entries that have this second key.
    pub(super) fn keys_with<'a>(
        &'a self,
        second: &V::Second,
    ) -> impl Iterator<Item = K> + use<'a, K, V> {
        self.by_second.get(second).into_iter().flatten().copied()
    }

    /// Adds an entry for good.
    pub(super) fn load(&mut self, key: K, value: V) {
        self.put(key, Some(value));
    }

    pub(super) fn insert(&mut self, key: K, value: V) {
        let replaced = self.put(key, Some(value));
        self.replaced.push((key, replaced));
    }

    /// Removes an entry. Returns whether there was one.
    pub(super) fn remove(&mut self, key: &K) -> bool {
        let Some(removed) = self.put(*key, None) else {
            return false;
        };
        self.replaced.push((*key, Some(removed)));
        true
    }

    pub(super) fn keep(&mut self) {
        self.replaced.clear();
    }

    pub(super) fn take_back(&mut self) {
        while let Some((key, value)) = self.replaced.pop() {
            self.put(key, value);
        }
    }

    fn put(&mut self, key: K, value: Option<V>) -> Option<V> {
        let second = value.as_ref().and_then(Entry::second);
        let replaced = match value {
            Some(value) => self.entries.insert(key, value),
            None => self.entries.remove(&key),
        };
        if let Some(former) = replaced.as_ref().and_then(Entry::second)
            && let Some(keys) = self.by_second.get_mut(&former)
        {
            keys.remove(&key);
            if keys.is_empty() {
                self.by_second.remove(&former);
            }
        }
        if let Some(second) = second {
            self.by_second.entry(second).or_default().insert(key);
        }
        replaced
    }
}
