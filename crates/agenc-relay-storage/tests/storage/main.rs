//! Tests that use the storage as the relay does.

#![forbid(unsafe_code)]

mod backup_phases;
mod bulk_tables;
mod checkpoints;
mod codec_matrix;
mod domain_records;
mod faults;
mod federation_records;
mod fuzz_seeds;
mod guard_reopen;
mod history_fixtures;
mod history_records;
mod initialization_guard;
mod login_index;
mod open_mismatch;
mod owner_lifecycle;
mod record_schema;
mod restore;
mod speed;
mod startup;
mod support;
