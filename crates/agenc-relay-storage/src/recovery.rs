//! What a database and its guard say about the last durable step when they are opened.

use agenc_relay_crypto::StorageDigest;

use crate::control::{verify_guard_pair, verify_header_binding};
use crate::{DatabaseHeader, NonceReservationState, RollbackGuard, StateMeta, StorageError};

/// What has to be done before an opened database may be used.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RecoveryDisposition {
    /// The guard names the control record of the database: nothing.
    Exact,
    /// The last step reached the database but not the guard: write the guard of that step.
    InstallGuard,
}

/// Accepts a guard that names the control record or that is exactly one step behind it.
///
/// Every step writes the control record of the database durably before it replaces the guard, so
/// a crash leaves one of these two states. The control record names the guard of the step before
/// it by its hash. An older copy of the database, a guard of another database and a guard that is
/// further behind all fail that comparison and are refused.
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
    if verify_guard_pair(header, reservation, guard).is_ok() {
        return Ok(RecoveryDisposition::Exact);
    }
    if step.previous_guard_hash == guard.complete_hash()? {
        return Ok(RecoveryDisposition::InstallGuard);
    }
    Err(StorageError::StaleState)
}

#[cfg(test)]
mod tests {
    use agenc_relay_crypto::{
        RollbackGuardRootKey, StorageIntegrityContext, StorageIntegrityKeys,
        derive_storage_integrity_keys,
    };
    use agenc_relay_types::{DatabaseId, NetworkId, RecoveryEpoch, ServerId, ServerIncarnation};

    use super::*;
    use crate::{DatabaseHeaderTbs, NonceReservationTbs, RollbackGuardTbs, StateMetaTbs};

    const ZERO: StorageDigest = StorageDigest::from_bytes([0; 32]);
    const STATE_RECORD_ID: StorageDigest = StorageDigest::from_bytes([7; 32]);

    struct Fixture {
        header: DatabaseHeader,
        keys: StorageIntegrityKeys,
    }

    impl Fixture {
        fn new(database_instance: u8) -> Result<Self, StorageError> {
            let tbs = DatabaseHeaderTbs::new(
                NetworkId::from_bytes([1; 32]),
                ServerId::from_bytes([2; 16]),
                ServerIncarnation::from_bytes([3; 16]),
                DatabaseId::from_bytes([database_instance; 16]),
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

        fn fields(
            &self,
            nonces_reserved: u64,
            storage_commit_sequence: u64,
            previous_guard_hash: StorageDigest,
        ) -> Result<NonceReservationTbs, StorageError> {
            Ok(NonceReservationTbs {
                database_instance_id: self.header.tbs().database_instance_id,
                nonces_reserved,
                storage_commit_sequence,
                database_header_hash: self.header.complete_hash()?,
                state_meta_record_id: STATE_RECORD_ID,
                previous_guard_hash,
            })
        }

        /// Takes one durable step after `previous`: its control record and its guard.
        fn step(
            &self,
            nonces_reserved: u64,
            storage_commit_sequence: u64,
            previous: Option<&RollbackGuard>,
        ) -> Result<(NonceReservationState, RollbackGuard), StorageError> {
            let previous_guard_hash = previous.map_or(Ok(ZERO), RollbackGuard::complete_hash)?;
            self.authenticate(self.fields(
                nonces_reserved,
                storage_commit_sequence,
                previous_guard_hash,
            )?)
        }

        fn authenticate(
            &self,
            fields: NonceReservationTbs,
        ) -> Result<(NonceReservationState, RollbackGuard), StorageError> {
            let reservation = NonceReservationState::authenticate(fields, &self.keys)?;
            let guard = RollbackGuard::authenticate(
                RollbackGuardTbs::new(&self.header, &reservation)?,
                &self.keys,
            )?;
            Ok((reservation, guard))
        }

        fn state(&self, storage_commit_sequence: u64) -> Result<StateMeta, StorageError> {
            StateMeta::authenticate(
                StateMetaTbs {
                    storage_commit_sequence,
                    manifest_sequence: 0,
                    state_generation: 0,
                    logical_database_bytes: 1,
                    bulk_database_bytes: 0,
                    backup_stream_bytes: 1,
                    checkpoint_manifest_sequence: 0,
                    latest_manifest_hash: ZERO,
                    checkpoint_hash: StorageDigest::from_bytes([9; 32]),
                },
                self.header.complete_hash()?,
                &self.keys,
            )
        }

        fn classify(
            &self,
            commit: u64,
            reservation: &NonceReservationState,
            guard: &RollbackGuard,
        ) -> Result<RecoveryDisposition, StorageError> {
            classify_recovery_state(
                &self.header,
                &self.state(commit)?,
                STATE_RECORD_ID,
                reservation,
                guard,
            )
        }
    }

    #[test]
    fn the_guard_of_the_last_step_or_of_the_one_before_is_accepted() -> Result<(), StorageError> {
        let fixture = Fixture::new(4)?;
        let (created, created_guard) = fixture.step(4, 0, None)?;
        let (block, block_guard) = fixture.step(100, 0, Some(&created_guard))?;
        let (commit, commit_guard) = fixture.step(100, 1, Some(&block_guard))?;

        for (sequence, reservation, guard) in [
            (0, &created, &created_guard),
            (0, &block, &block_guard),
            (1, &commit, &commit_guard),
        ] {
            assert_eq!(
                fixture.classify(sequence, reservation, guard),
                Ok(RecoveryDisposition::Exact)
            );
        }
        for (sequence, reservation, guard) in
            [(0, &block, &created_guard), (1, &commit, &block_guard)]
        {
            assert_eq!(
                fixture.classify(sequence, reservation, guard),
                Ok(RecoveryDisposition::InstallGuard)
            );
        }
        Ok(())
    }

    #[test]
    fn every_other_pair_of_guard_and_control_record_is_refused() -> Result<(), StorageError> {
        let fixture = Fixture::new(4)?;
        let (created, created_guard) = fixture.step(4, 0, None)?;
        let (block, block_guard) = fixture.step(100, 0, Some(&created_guard))?;
        let (commit, commit_guard) = fixture.step(100, 1, Some(&block_guard))?;
        // Another step after the same guard, as on a copy of the database.
        let (_other, other_guard) = fixture.step(200, 0, Some(&created_guard))?;
        let foreign = Fixture::new(5)?;
        let (_foreign, foreign_guard) = foreign.step(100, 0, Some(&created_guard))?;

        for (sequence, reservation, guard) in [
            // An older copy of the database next to the current guard.
            (0, &created, &block_guard),
            (0, &created, &commit_guard),
            (0, &block, &commit_guard),
            // A guard that is two steps behind.
            (1, &commit, &created_guard),
            // Guards that belong to another history or to another database.
            (0, &block, &other_guard),
            (1, &commit, &other_guard),
            (0, &block, &foreign_guard),
        ] {
            assert_eq!(
                fixture.classify(sequence, reservation, guard),
                Err(StorageError::StaleState)
            );
        }
        Ok(())
    }

    #[test]
    fn a_control_record_must_belong_to_its_header_and_state() -> Result<(), StorageError> {
        let fixture = Fixture::new(4)?;
        let (_created, created_guard) = fixture.step(4, 0, None)?;
        let successor = fixture.fields(100, 0, created_guard.complete_hash()?)?;
        let (reservation, _guard) = fixture.authenticate(successor)?;
        assert_eq!(
            fixture.classify(0, &reservation, &created_guard),
            Ok(RecoveryDisposition::InstallGuard)
        );

        // A StateMeta of another commit, or another envelope of it.
        assert_eq!(
            fixture.classify(1, &reservation, &created_guard),
            Err(StorageError::StaleState)
        );
        assert_eq!(
            classify_recovery_state(
                &fixture.header,
                &fixture.state(0)?,
                StorageDigest::from_bytes([42; 32]),
                &reservation,
                &created_guard,
            ),
            Err(StorageError::StaleState)
        );

        let mut wrong_instance = successor;
        wrong_instance.database_instance_id = DatabaseId::from_bytes([99; 16]);
        let mut wrong_header = successor;
        wrong_header.database_header_hash = StorageDigest::from_bytes([98; 32]);
        for fields in [wrong_instance, wrong_header] {
            let (reservation, own_guard) = fixture.authenticate(fields)?;
            for guard in [&created_guard, &own_guard] {
                assert_eq!(
                    fixture.classify(0, &reservation, guard),
                    Err(StorageError::StaleState)
                );
            }
        }
        Ok(())
    }
}
