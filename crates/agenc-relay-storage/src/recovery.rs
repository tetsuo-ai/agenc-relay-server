//! Whether an opened database is as far as its guard says.

use agenc_relay_crypto::StorageDigest;

use crate::control::verify_header_binding;
use crate::{
    DatabaseHeader, NonceReservationState, RollbackGuard, RollbackGuardTbs, StateMeta, StorageError,
};

/// What has to be done before an opened database may be used.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RecoveryDisposition {
    /// The guard names the step at which the database is: nothing.
    Exact,
    /// The database is further than its guard: write the guard of its step.
    InstallGuard,
}

/// Accepts a database that is at the step which its guard names, or further.
///
/// A step is on the disk before a guard names it, and most steps get no guard. So after a crash
/// the database can be further than its guard, but never behind it: then it is an older copy. At
/// the same step there is only one control record, and a copy that went on by itself has another
/// one. Both are refused, and so is the guard of another database.
pub(crate) fn classify_recovery_state(
    header: &DatabaseHeader,
    state_meta: &StateMeta,
    state_meta_record_id: StorageDigest,
    reservation: &NonceReservationState,
    guard: &RollbackGuard,
) -> Result<RecoveryDisposition, StorageError> {
    verify_header_binding(header, reservation)?;
    let step = reservation.tbs();
    if step.state_meta_record_id != state_meta_record_id
        || step.storage_commit_sequence != state_meta.tbs().storage_commit_sequence
    {
        return Err(StorageError::StaleState);
    }
    let named = *guard.tbs();
    let reached = RollbackGuardTbs::new(header, reservation)?;
    if named == reached {
        return Ok(RecoveryDisposition::Exact);
    }
    let is_same_database = named
        == RollbackGuardTbs {
            storage_commit_sequence: named.storage_commit_sequence,
            nonces_reserved: named.nonces_reserved,
            nonce_reservation_state_hash: named.nonce_reservation_state_hash,
            ..reached
        };
    let is_same_step = named.storage_commit_sequence == reached.storage_commit_sequence
        && named.nonces_reserved == reached.nonces_reserved;
    let is_behind = named.storage_commit_sequence > reached.storage_commit_sequence
        || named.nonces_reserved > reached.nonces_reserved;
    if !is_same_database || is_same_step || is_behind {
        return Err(StorageError::StaleState);
    }
    Ok(RecoveryDisposition::InstallGuard)
}

#[cfg(test)]
mod tests {
    use agenc_relay_crypto::{
        RollbackGuardRootKey, StorageIntegrityContext, StorageIntegrityKeys,
        derive_storage_integrity_keys,
    };
    use agenc_relay_types::{DatabaseId, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation};

    use super::*;
    use crate::{DatabaseHeaderTbs, NonceReservationTbs, StateMetaTbs};

    const STATE_RECORD_ID: StorageDigest = StorageDigest::from_bytes([7; 32]);

    struct Fixture {
        header: DatabaseHeader,
        keys: StorageIntegrityKeys,
    }

    impl Fixture {
        fn new() -> Result<Self, StorageError> {
            let tbs = DatabaseHeaderTbs::new(
                NetworkId::from_bytes([1; 32]),
                ServerId::from_bytes([2; 16]),
                ServerIncarnation::from_bytes([3; 16]),
                DatabaseId::from_bytes([4; 16]),
                1,
                crate::SCHEMA_GENERATION,
                RecoveryEpoch::from_bytes([5; 16]),
            )?;
            let keys = derive_storage_integrity_keys(
                &RollbackGuardRootKey::from_bytes([8; 32]),
                StorageIntegrityContext::new(
                    tbs.network_id,
                    tbs.server_id,
                    tbs.database_instance_id,
                ),
            )?;
            Ok(Self {
                header: DatabaseHeader::new(tbs, StorageDigest::from_bytes([6; 32])),
                keys,
            })
        }

        /// What the control record says after this many commits and reserved nonces.
        fn step(
            &self,
            commits: u64,
            nonces_reserved: u64,
        ) -> Result<NonceReservationTbs, StorageError> {
            Ok(NonceReservationTbs {
                database_instance_id: self.header.tbs().database_instance_id,
                nonces_reserved,
                storage_commit_sequence: commits,
                database_header_hash: self.header.complete_hash()?,
                state_meta_record_id: STATE_RECORD_ID,
            })
        }

        /// The guard that names this step.
        fn guard(&self, step: NonceReservationTbs) -> Result<RollbackGuardTbs, StorageError> {
            RollbackGuardTbs::new(
                &self.header,
                &NonceReservationState::authenticate(step, &self.keys)?,
            )
        }

        fn state(&self, commits: u64) -> Result<StateMeta, StorageError> {
            StateMeta::authenticate(
                StateMetaTbs {
                    storage_commit_sequence: commits,
                    manifest_sequence: 0,
                    state_generation: 0,
                    logical_database_bytes: 1,
                    bulk_database_bytes: 0,
                    backup_stream_bytes: 1,
                    checkpoint_manifest_sequence: 0,
                    latest_manifest_hash: StorageDigest::from_bytes([0; 32]),
                    checkpoint_hash: StorageDigest::from_bytes([9; 32]),
                },
                self.header.complete_hash()?,
                &self.keys,
            )
        }

        /// Opens a database that is at `step`, next to `guard`.
        fn classify(
            &self,
            step: NonceReservationTbs,
            guard: RollbackGuardTbs,
        ) -> Result<RecoveryDisposition, StorageError> {
            classify_recovery_state(
                &self.header,
                &self.state(step.storage_commit_sequence)?,
                STATE_RECORD_ID,
                &NonceReservationState::authenticate(step, &self.keys)?,
                &RollbackGuard::authenticate(guard, &self.keys)?,
            )
        }
    }

    #[test]
    fn a_database_may_be_at_the_step_of_its_guard_or_further_but_not_behind()
    -> Result<(), StorageError> {
        let fixture = Fixture::new()?;
        let guard = fixture.guard(fixture.step(10, 100)?)?;
        let at = |commits, nonces| fixture.classify(fixture.step(commits, nonces)?, guard);
        assert_eq!(at(10, 100), Ok(RecoveryDisposition::Exact));
        for (commits, nonces) in [(11, 100), (10, 101), (74, 100), (900, 9_000)] {
            assert_eq!(at(commits, nonces), Ok(RecoveryDisposition::InstallGuard));
        }
        for (commits, nonces) in [(9, 100), (10, 99), (0, 4), (11, 99), (9, 101)] {
            assert_eq!(at(commits, nonces), Err(StorageError::StaleState));
        }
        Ok(())
    }

    #[test]
    fn one_step_has_one_control_record() -> Result<(), StorageError> {
        let fixture = Fixture::new()?;
        let step = fixture.step(10, 100)?;
        let guard = fixture.guard(NonceReservationTbs {
            state_meta_record_id: StorageDigest::from_bytes([42; 32]),
            ..step
        })?;
        assert_eq!(fixture.classify(step, guard), Err(StorageError::StaleState));
        Ok(())
    }

    #[test]
    fn a_guard_of_another_database_is_refused_at_any_step() -> Result<(), StorageError> {
        let fixture = Fixture::new()?;
        let changes: [fn(&mut RollbackGuardTbs); 5] = [
            |guard| guard.network_id = NetworkId::from_bytes([90; 32]),
            |guard| guard.server_id = ServerId::from_bytes([91; 16]),
            |guard| guard.database_instance_id = DatabaseId::from_bytes([92; 16]),
            |guard| guard.storage_key_generation = 2,
            |guard| guard.recovery_epoch = RecoveryEpoch::from_bytes([93; 16]),
        ];
        for change in changes {
            let mut other = fixture.guard(fixture.step(10, 100)?)?;
            change(&mut other);
            for commits in [10, 11] {
                assert_eq!(
                    fixture.classify(fixture.step(commits, 100)?, other),
                    Err(StorageError::StaleState)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn a_control_record_must_belong_to_its_header_and_state() -> Result<(), StorageError> {
        let fixture = Fixture::new()?;
        let step = fixture.step(10, 100)?;
        let reservation = NonceReservationState::authenticate(step, &fixture.keys)?;
        let guard = RollbackGuard::authenticate(fixture.guard(step)?, &fixture.keys)?;
        let classify = |commits, state_record_id| {
            classify_recovery_state(
                &fixture.header,
                &fixture.state(commits)?,
                state_record_id,
                &reservation,
                &guard,
            )
        };
        assert_eq!(
            classify(10, STATE_RECORD_ID),
            Ok(RecoveryDisposition::Exact)
        );
        // A StateMeta of another commit, or another envelope of it.
        for (commits, state_record_id) in [
            (9, STATE_RECORD_ID),
            (10, StorageDigest::from_bytes([42; 32])),
        ] {
            assert_eq!(
                classify(commits, state_record_id),
                Err(StorageError::StaleState)
            );
        }
        for foreign in [
            NonceReservationTbs {
                database_instance_id: DatabaseId::from_bytes([99; 16]),
                ..step
            },
            NonceReservationTbs {
                database_header_hash: StorageDigest::from_bytes([98; 32]),
                ..step
            },
        ] {
            for guard in [fixture.guard(step)?, fixture.guard(foreign)?] {
                assert_eq!(
                    fixture.classify(foreign, guard),
                    Err(StorageError::StaleState)
                );
            }
        }
        Ok(())
    }
}
