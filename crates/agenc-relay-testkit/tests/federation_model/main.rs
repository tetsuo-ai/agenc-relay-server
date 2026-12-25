#![forbid(unsafe_code)]

//! What the edges of a small network know after every sequence of a few client actions.

mod network;

use network::{ModelBounds, ModelError, ModelReport, alphabet, explore};

/// A change here means that clients can reach other states than before.
const REACHED: ModelReport = ModelReport {
    states: 1_528,
    transitions: 4_845,
    paths: 4_167,
    refusals: 19_599,
};

#[test]
fn every_edge_knows_what_the_coordinator_says_it_knows() -> Result<(), ModelError> {
    assert_eq!(explore(ModelBounds { depth: 5 })?, REACHED);
    Ok(())
}

#[test]
fn the_alphabet_names_every_action_once() {
    let mut actions: Vec<_> = alphabet()
        .iter()
        .map(|action| format!("{action:?}"))
        .collect();
    actions.sort_unstable();
    actions.dedup();
    assert_eq!(actions.len(), 36);
}
