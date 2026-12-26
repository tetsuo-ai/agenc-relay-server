//! Connections at the listener for relays that have not shown yet that they come from one.
//!
//! This listener has few places. Without a limit somebody who only opens connections and says
//! nothing could take all of them, and no edge would get in.

use std::collections::HashMap;

use crate::state_core::inbox::SourceAddressKey;
use crate::sync::{Arc, Mutex, lock};

/// How many such connections an IPv4 address or an IPv6 /64 can have at a time.
const PER_ADDRESS: usize = 8;

/// How many there are from each address.
#[derive(Clone, Default)]
pub(crate) struct Strangers(Arc<Mutex<HashMap<SourceAddressKey, usize>>>);

impl Strangers {
    /// Lets one more in, unless the address has too many already.
    pub(crate) fn enter(&self, source: SourceAddressKey) -> Option<Stranger> {
        let mut counts = lock(&self.0);
        let count = counts.entry(source).or_default();
        if *count >= PER_ADDRESS {
            return None;
        }
        *count += 1;
        Some(Stranger {
            all: self.clone(),
            source,
        })
    }
}

/// One of them. It counts until this is dropped.
pub(crate) struct Stranger {
    all: Strangers,
    source: SourceAddressKey,
}

impl Drop for Stranger {
    fn drop(&mut self) {
        let mut counts = lock(&self.all.0);
        if let Some(count) = counts.get_mut(&self.source) {
            *count -= 1;
            if *count == 0 {
                counts.remove(&self.source);
            }
        }
    }
}
