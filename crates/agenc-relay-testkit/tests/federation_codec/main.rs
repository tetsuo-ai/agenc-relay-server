#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! The codec of federation objects, against objects that another encoder wrote.

mod boundaries;
mod generated;
mod golden;
mod vectors;
