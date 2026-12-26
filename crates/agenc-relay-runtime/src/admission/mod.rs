//! What the relay accepts: rates, connections of an address, and what it does while the memory is
//! short.

pub mod buckets;
pub mod overload;
mod transport;

pub use buckets::{BucketDemand, BucketKey, BucketTable, LoginHashKey, domain_bucket};
pub use overload::{
    EvictionCandidate, OverloadClass, OverloadState, has_evicted_enough, sort_for_eviction,
    usage_reaches,
};
pub use transport::TransportAdmission;
