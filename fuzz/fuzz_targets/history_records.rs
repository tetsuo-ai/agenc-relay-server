#![no_main]
#![forbid(unsafe_code)]

//! What the relay stores of the messages in a channel. The input is read as each kind of row. Each
//! has one encoding, so what is accepted is written again byte for byte.

use agenc_relay_storage::history_records::{
    HistoryControlRecord, HistoryCoordinatorResultRecord, HistoryMessageRecord,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(record) = HistoryMessageRecord::decode(data) {
        assert_eq!(record.encode().ok().as_deref(), Some(data));
    }
    if let Ok(record) = HistoryControlRecord::decode(data) {
        assert_eq!(record.encode().ok().as_deref(), Some(data));
    }
    if let Ok(record) = HistoryCoordinatorResultRecord::decode(data) {
        assert_eq!(record.encode().ok().as_deref(), Some(data));
    }
});
