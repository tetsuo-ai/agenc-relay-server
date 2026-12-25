//! Large objects that were read lately: groups and Welcomes as clients download them.
//!
//! A client downloads an object in parts, several devices join at the same time, and each commit is
//! checked with the group before it.

use std::collections::BTreeMap;

use agenc_relay_conversations::identity::ConversationId;

use super::rows::DataKind;
use crate::connection::ServiceObject;
use crate::sync::Arc;

/// An object.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct ObjectKey {
    pub(super) conversation: ConversationId,
    /// The number of the [group](super::state::Group::number) to which it belongs.
    pub(super) group: u64,
    pub(super) kind: DataKind,
    /// The number of its commit.
    pub(super) sequence: u64,
}

/// The objects that were read lately.
#[derive(Default)]
pub(super) struct Objects {
    all: BTreeMap<ObjectKey, (Arc<ServiceObject>, u64)>,
    /// The same objects in the order of their last use.
    by_use: BTreeMap<u64, ObjectKey>,
    bytes: usize,
    uses: u64,
}

impl Objects {
    /// The most bytes that are kept.
    const MAX_BYTES: usize = 32 * 1_024 * 1_024;

    pub(super) fn get(&mut self, key: ObjectKey) -> Option<Arc<ServiceObject>> {
        let (object, used) = self.all.get_mut(&key)?;
        self.uses += 1;
        self.by_use.remove(used);
        self.by_use.insert(self.uses, key);
        *used = self.uses;
        Some(Arc::clone(object))
    }

    pub(super) fn insert(&mut self, key: ObjectKey, object: Arc<ServiceObject>) {
        self.remove(key);
        self.uses += 1;
        self.bytes += object.bytes().len();
        self.by_use.insert(self.uses, key);
        self.all.insert(key, (object, self.uses));
        while self.bytes > Self::MAX_BYTES
            && let Some((_, oldest)) = self.by_use.first_key_value()
        {
            self.remove(*oldest);
        }
    }

    /// Forgets everything, so that the memory can be used for something else.
    pub(super) fn clear(&mut self) {
        *self = Self::default();
    }

    fn remove(&mut self, key: ObjectKey) {
        if let Some((object, used)) = self.all.remove(&key) {
            self.by_use.remove(&used);
            self.bytes -= object.bytes().len();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_objects_that_nobody_used_for_the_longest_time_go_first() {
        let key = |sequence| ObjectKey {
            conversation: ConversationId::from_bytes([1; 32]),
            group: 1,
            kind: DataKind::Group,
            sequence,
        };
        let object = |bytes: usize| Arc::new(ServiceObject::new(vec![0; bytes], None));
        let mut objects = Objects::default();
        for number in 0..4 {
            objects.insert(key(number), object(Objects::MAX_BYTES / 4));
        }
        assert!(objects.get(key(0)).is_some());
        objects.insert(key(4), object(1));
        assert!(objects.get(key(1)).is_none());
        assert!(objects.get(key(0)).is_some());
        assert_eq!(objects.by_use.len(), 4);
        assert_eq!(objects.bytes, 3 * (Objects::MAX_BYTES / 4) + 1);

        // The same object again.
        objects.insert(key(4), object(2));
        assert_eq!(objects.bytes, 3 * (Objects::MAX_BYTES / 4) + 2);
        objects.clear();
        assert!(objects.get(key(0)).is_none());
        // One that is too large is not kept.
        objects.insert(key(5), object(Objects::MAX_BYTES + 1));
        assert_eq!((objects.bytes, objects.by_use.len()), (0, 0));
    }
}
