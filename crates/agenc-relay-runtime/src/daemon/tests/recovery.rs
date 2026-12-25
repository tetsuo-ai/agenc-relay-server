//! What a start does with the state that the last run left in the storage.
#![forbid(unsafe_code)]

use agenc_relay_storage::{LIVE_RECORD_KIND, StorageError, StoredKey, TableId};

use super::relay::{Row, Start, run};
use super::*;
use crate::RuntimeError;
use crate::daemon::ReconstructionSurface;

#[tokio::test]
async fn people_can_come_back_under_their_names_after_a_crash() -> TestResult {
    let relay = Relay::new()?;
    run(&relay.config()?, async |relay| {
        for nickname in ["alice", "bob", "carol"] {
            let mut guest = relay.enter(nickname).await?;
            guest.say("JOIN #room").await?;
            guest.hear(" 366 ").await?;
        }
        Ok(())
    })
    .await?;
    run(&relay.config()?, async |relay| {
        let mut alice = relay.enter("alice").await?;
        alice.say("JOIN #room").await?;
        let names = alice.hear(" 353 alice ").await?;
        assert!(names.ends_with(" #room :~alice"), "{names}");
        Ok(())
    })
    .await
}

#[test]
fn rows_that_make_no_sense_stop_the_start() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    // The row of a used invitation says when it may be forgotten.
    let endless = Row {
        table: TableId::SpentInvite,
        key: StoredKey::new(vec![3; 16])?,
        kind: LIVE_RECORD_KIND,
        body: Vec::new(),
    };
    endless.store(&config)?;
    let refused = Start::new(&config)?.open_storage().err();
    assert!(
        matches!(
            refused,
            Some(DaemonError::Reconstruction(
                ReconstructionSurface::DurableState,
                RuntimeError::Storage(StorageError::StaleState)
            ))
        ),
        "{refused:?}"
    );
    Ok(())
}
