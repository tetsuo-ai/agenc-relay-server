#![forbid(unsafe_code)]

use agenc_relay_domain::federation::MAX_EDGE_ENTRIES;
use agenc_relay_types::{QUERY_CURSOR_SECONDS, QUERY_SNAPSHOT_ABSOLUTE_SECONDS};

use super::super::{retention::RETENTION_SECONDS, snapshot::SNAPSHOT_TOKEN_MILLIS};
use crate::federation::dial::{RECONNECT_MAX, RECONNECT_MIN};
use crate::federation::{MAX_COPY_BYTES, MAX_FEDERATION_PEERS};
use crate::query_pages::MAX_PAGE_BYTES;

/// The other numbers of the document are checked in `agenc-relay-federation-wire`.
#[test]
fn the_document_names_the_limits_of_the_relays() {
    let document = include_str!("../../../../../../docs/federation-protocol.md").replace(',', "");
    let document = document.split_whitespace().collect::<Vec<_>>().join(" ");
    let (first, longest) = (RECONNECT_MIN.as_secs(), RECONNECT_MAX.as_secs());
    let minutes = SNAPSHOT_TOKEN_MILLIS / 60_000;
    assert_eq!(RETENTION_SECONDS, 24 * 60 * 60);
    for sentence in [
        format!("A network can have {MAX_FEDERATION_PEERS} edges."),
        format!("waits a random number of seconds from {first} up to a limit."),
        format!("The limit is {} after the first failure", 2 * first),
        format!("and never more than {longest}."),
        format!("After a link that has lasted {longest} seconds the edge begins again"),
        format!("A copy has at most {MAX_EDGE_ENTRIES} entries with {MAX_COPY_BYTES} bytes."),
        format!("`FSNAPSHOT READY` must come within {minutes} minutes"),
        "What is left when a connection has ended goes a day later.".to_owned(),
        format!("in pages of at most {MAX_PAGE_BYTES} bytes"),
        format!("A cursor can be used once and for {QUERY_CURSOR_SECONDS} seconds"),
        format!("all pages must be read within {QUERY_SNAPSHOT_ABSOLUTE_SECONDS}."),
    ] {
        assert!(document.contains(&sentence), "{sentence}");
    }
}
