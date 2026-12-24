//! Trust-boundary and end-to-end tests of the durable storage crate.

#![forbid(unsafe_code)]

mod backup_phases;
mod bounded_operation;
mod bounded_scratch;
mod codec_matrix;
mod construction_admission;
mod construction_executor;
mod construction_plan;
mod construction_source;
mod crypto_adapters;
mod domain_records;
mod faults;
mod federation_records;
mod fuzz_seeds;
mod guard_reopen;
mod history_records;
mod initialization_guard;
mod login_index;
mod open_mismatch;
mod owner_lifecycle;
mod platform;
mod record_schema;
mod recovery_matrix;
mod rekey;
mod restore;
mod startup;
mod support;
