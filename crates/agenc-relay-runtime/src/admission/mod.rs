//! What the relay accepts: rates, connections of an address, and what it does while the memory or
//! the disk is short.

pub mod buckets;
pub mod overload;
mod transport;

pub use buckets::{
    AdmissionRefused, BucketDemand, BucketKey, BucketTable, LoginHashKey, domain_bucket,
};
pub use overload::{
    EvictionCandidate, OverloadClass, OverloadState, admit_backup, admit_write, has_evicted_enough,
    required_reserve, sort_for_eviction, usage_reaches,
};
pub use transport::TransportAdmission;
