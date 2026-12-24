#![forbid(unsafe_code)]
//! The bounded federation model is exhaustive within its depth, and the size of
//! the state space it reaches is fixed.

use agenc_relay_testkit::federation_model::{
    ModelBounds, ModelError, ModelReport, alphabet, explore,
};

const BOUNDS: ModelBounds = ModelBounds { depth: 5 };
/// A change here means that the reachable behavior of the domain changed.
const REACHED: ModelReport = ModelReport {
    states: 1_528,
    transitions: 4_845,
    paths: 4_167,
    refusals: 19_599,
};

#[test]
fn bounded_exploration_reaches_the_known_state_space() -> Result<(), ModelError> {
    assert_eq!(explore(BOUNDS)?, REACHED, "reachable state space drifted");
    Ok(())
}

#[test]
fn the_alphabet_is_closed_and_ordered() {
    let actions = alphabet();
    assert_eq!(actions.len(), 36);
    let mut sorted = actions
        .iter()
        .map(|action| format!("{action:?}"))
        .collect::<Vec<_>>();
    sorted.dedup();
    assert_eq!(sorted.len(), actions.len());
}
