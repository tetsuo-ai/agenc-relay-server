#![forbid(unsafe_code)]

//! The client wire crate restates limits that the federation registry owns.
//! A client that uses the client wire copies must read the same values as the
//! daemon, so every copy is held equal to its owner here and a change to one
//! side alone fails.

use agenc_relay_client_wire::{
    MAX_CLIENT_TAG_DATA_BYTES, MAX_COMBINED_TAG_SECTION_BYTES, MAX_PHYSICAL_LINE_BYTES,
    MAX_SERVER_TAG_DATA_BYTES,
};
use agenc_relay_types::{
    CLIENT_PHYSICAL_LINE_BYTES, CLIENT_TAG_BYTES, COMBINED_TAG_SECTION_BYTES, SERVER_TAG_BYTES,
};

/// The tag budgets: each side 4,094 bytes, the combined section 8,191 with
/// its `@` and space, and the physical line 8,703 with its CRLF.
#[test]
fn tag_and_line_limits_agree() -> Result<(), std::num::TryFromIntError> {
    for (client_wire, registry) in [
        (MAX_CLIENT_TAG_DATA_BYTES, CLIENT_TAG_BYTES),
        (MAX_SERVER_TAG_DATA_BYTES, SERVER_TAG_BYTES),
        (MAX_COMBINED_TAG_SECTION_BYTES, COMBINED_TAG_SECTION_BYTES),
        (MAX_PHYSICAL_LINE_BYTES, CLIENT_PHYSICAL_LINE_BYTES),
    ] {
        assert_eq!(u64::try_from(client_wire)?, registry);
    }
    Ok(())
}
