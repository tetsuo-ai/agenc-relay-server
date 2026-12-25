//! Hierarchical rate buckets, prefix keys, and memory-overload classification.

pub mod buckets;
pub mod overload;
pub mod prefix;
mod transport;

pub use buckets::{
    AdmissionRefused, BucketDemand, BucketKey, BucketKind, BucketRate, BucketTable, LoginHashKey,
    RateLimits, TokenBucket, domain_bucket,
};
pub use overload::{
    EvictionCandidate, OverloadClass, OverloadState, admit_backup, admit_write, has_evicted_enough,
    required_reserve, sort_for_eviction, usage_reaches,
};
pub use prefix::PrefixRegistry;
pub use transport::TransportAdmission;
