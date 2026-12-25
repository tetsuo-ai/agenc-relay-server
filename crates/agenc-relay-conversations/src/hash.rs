//! The labelled hash of section 2.3.

use sha2::{Digest as _, Sha256};

const PREFIX: &str = "ARC-MLS/1 ";

/// `Hash(label, data)`, where `data` is given in pieces. The label is written without its common
/// prefix, as in the specification.
pub(crate) fn hash(label: &str, data: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new()
        .chain_update([label_length(label)])
        .chain_update(PREFIX)
        .chain_update(label);
    for piece in data {
        hash.update(piece);
    }
    hash.finalize().into()
}

/// The length of a complete label. All labels are short constants.
pub(crate) fn label_length(label: &str) -> u8 {
    let [.., length] = (PREFIX.len() + label.len()).to_be_bytes();
    length
}

/// The first 16 bytes of a hash, for the identifiers that are cut from one.
pub(crate) fn first_half(hash: &[u8; 32]) -> [u8; 16] {
    let mut half = [0; 16];
    for (to, from) in half.iter_mut().zip(hash) {
        *to = *from;
    }
    half
}
