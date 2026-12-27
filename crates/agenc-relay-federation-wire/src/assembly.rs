//! Cuts objects into parts for the lines between relays, and puts them together again.
//!
//! The parts of an object come in order, and those of several objects can come in turn. Whoever
//! reads the link says what time it is.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use agenc_relay_types::{
    BASE_FRAGMENT_BYTES, BASE_FRAGMENT_IDLE_SECONDS, BASE_FRAGMENT_TOTAL_SECONDS,
    BASE_INCOMPLETE_OBJECTS_PER_LINK, BASE_OBJECT_BYTES, BASE_REASSEMBLY_BYTES_PER_LINK,
};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::objects::federation_object_id;
use crate::text::{FederationFragment, FederationHash32, FederationTextError};

const FRAGMENT_BYTES: usize = BASE_FRAGMENT_BYTES as usize;
const MAX_INCOMPLETE: usize = BASE_INCOMPLETE_OBJECTS_PER_LINK as usize;

/// Why the parts of an object cannot be put together.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssemblyError {
    /// Too many objects of the link are unfinished.
    TooManyIncomplete,
    /// The line has other parameters than the one with the first part.
    DescriptorMismatch,
    /// The object has another length than the first part said.
    HeaderMismatch,
    /// The part was there before.
    DuplicatePart,
    /// A part before this one is missing.
    OutOfOrder,
    /// The next part or the last one has not come in time.
    Timeout,
    /// The object has another ID than its lines say.
    ObjectIdMismatch,
    /// There is no memory for the object.
    AllocationFailed,
}

impl fmt::Display for AssemblyError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::TooManyIncomplete => "too many incomplete federation objects",
            Self::DescriptorMismatch => "federation fragment descriptor mismatch",
            Self::HeaderMismatch => "federation fragment header mismatch",
            Self::DuplicatePart => "duplicate federation fragment",
            Self::OutOfOrder => "federation fragment out of order",
            Self::Timeout => "federation fragment assembly timed out",
            Self::ObjectIdMismatch => "federation object identity mismatch",
            Self::AllocationFailed => "federation assembly allocation failed",
        })
    }
}

impl Error for AssemblyError {}

/// Stands for the command and all parameters of a line. All parts of an object have the same.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FragmentDescriptorKey([u8; 32]);

impl FragmentDescriptorKey {
    /// The key of a line. The length goes in front of each word, so that no two lines have the same
    /// key.
    #[must_use]
    pub fn derive(form: &str, parameters: &[&str]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"agenc-chat federation descriptor key v1");
        hash_component(&mut hasher, form.as_bytes());
        for parameter in parameters {
            hash_component(&mut hasher, parameter.as_bytes());
        }
        Self(hasher.finalize().into())
    }
}

fn hash_component(hasher: &mut Sha256, bytes: &[u8]) {
    let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    hasher.update(length.to_be_bytes());
    hasher.update(bytes);
}

/// An object with all its parts, which has the ID that its lines say.
#[must_use]
pub struct AssembledObject {
    object_id: FederationHash32,
    bytes: Zeroizing<Vec<u8>>,
}

impl AssembledObject {
    /// The ID of the object.
    #[must_use]
    pub const fn object_id(&self) -> FederationHash32 {
        self.object_id
    }

    /// The object as it was encoded.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }
}

/// What there is of an object after another part.
pub enum AssemblyProgress {
    /// More parts have to come.
    Incomplete,
    /// This was the last one.
    Complete(AssembledObject),
}

/// An object without its last parts.
struct Incomplete {
    descriptor: FragmentDescriptorKey,
    count: u32,
    total: u32,
    next_part: u32,
    bytes: Zeroizing<Vec<u8>>,
    started_at_millis: u64,
    last_fragment_millis: u64,
}

impl Incomplete {
    fn expired(&self, now_millis: u64) -> bool {
        let idle = now_millis.saturating_sub(self.last_fragment_millis);
        let age = now_millis.saturating_sub(self.started_at_millis);
        idle >= BASE_FRAGMENT_IDLE_SECONDS * 1_000 || age >= BASE_FRAGMENT_TOTAL_SECONDS * 1_000
    }

    /// Whether this part is the next one of the object.
    fn check(
        &self,
        descriptor: FragmentDescriptorKey,
        fragment: &FederationFragment,
        now_millis: u64,
    ) -> Result<(), AssemblyError> {
        if self.expired(now_millis) {
            return Err(AssemblyError::Timeout);
        }
        if self.descriptor != descriptor {
            return Err(AssemblyError::DescriptorMismatch);
        }
        if (self.count, self.total) != (fragment.count(), fragment.total()) {
            return Err(AssemblyError::HeaderMismatch);
        }
        match fragment.part().cmp(&self.next_part) {
            Ordering::Less => Err(AssemblyError::DuplicatePart),
            Ordering::Equal => Ok(()),
            Ordering::Greater => Err(AssemblyError::OutOfOrder),
        }
    }
}

/// The objects have their greatest length together when each has it. So nobody has to count bytes.
const _: () =
    assert!(BASE_INCOMPLETE_OBJECTS_PER_LINK * BASE_OBJECT_BYTES == BASE_REASSEMBLY_BYTES_PER_LINK);

/// The unfinished objects of a link.
#[derive(Default)]
pub struct FragmentAssembler {
    incomplete: BTreeMap<FederationHash32, Incomplete>,
}

impl FragmentAssembler {
    /// Of a link that has not received anything.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Takes the next part of an object. After an error nothing is left of the object, and the link
    /// has to end.
    pub fn admit(
        &mut self,
        descriptor: FragmentDescriptorKey,
        fragment: &FederationFragment,
        now_millis: u64,
    ) -> Result<AssemblyProgress, AssemblyError> {
        let object_id = fragment.object_id();
        let mut object = match self.incomplete.remove(&object_id) {
            Some(object) => {
                object.check(descriptor, fragment, now_millis)?;
                object
            }
            None => self.begin(descriptor, fragment, now_millis)?,
        };
        object.bytes.extend_from_slice(fragment.segment());
        object.next_part += 1;
        object.last_fragment_millis = now_millis;
        if object.next_part < object.count {
            self.incomplete.insert(object_id, object);
            return Ok(AssemblyProgress::Incomplete);
        }
        if federation_object_id(&object.bytes) != object_id {
            return Err(AssemblyError::ObjectIdMismatch);
        }
        Ok(AssemblyProgress::Complete(AssembledObject {
            object_id,
            bytes: object.bytes,
        }))
    }

    /// Drops the objects whose next or last part is late, and says how many there were.
    pub fn expire(&mut self, now_millis: u64) -> usize {
        let before = self.incomplete.len();
        self.incomplete
            .retain(|_, object| !object.expired(now_millis));
        before - self.incomplete.len()
    }

    fn begin(
        &self,
        descriptor: FragmentDescriptorKey,
        fragment: &FederationFragment,
        now_millis: u64,
    ) -> Result<Incomplete, AssemblyError> {
        if fragment.part() != 0 {
            return Err(AssemblyError::OutOfOrder);
        }
        if self.incomplete.len() >= MAX_INCOMPLETE {
            return Err(AssemblyError::TooManyIncomplete);
        }
        // All at once, so that the bytes never move and leave a copy in the memory.
        let mut bytes = Zeroizing::new(Vec::new());
        bytes
            .try_reserve_exact(fragment.total() as usize)
            .map_err(|_| AssemblyError::AllocationFailed)?;
        Ok(Incomplete {
            descriptor,
            count: fragment.count(),
            total: fragment.total(),
            next_part: 0,
            bytes,
            started_at_millis: now_millis,
            last_fragment_millis: now_millis,
        })
    }
}

/// Cuts an encoded object into its parts.
pub fn split_fragments(
    object_id: FederationHash32,
    encoded: &[u8],
) -> Result<Vec<FederationFragment>, FederationTextError> {
    let total = u32::try_from(encoded.len()).map_err(|_| FederationTextError::FragmentRange)?;
    let count = total.div_ceil(FRAGMENT_BYTES as u32);
    let segments = encoded.chunks(FRAGMENT_BYTES);
    (0..count)
        .zip(segments)
        .map(|(part, segment)| FederationFragment::new(object_id, part, count, total, segment))
        .collect()
}

#[cfg(test)]
#[path = "tests/assembly.rs"]
mod tests;
