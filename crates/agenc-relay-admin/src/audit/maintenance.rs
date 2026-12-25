//! Events of maintenance that ran while the relay was stopped.
//!
//! No operator signs them: whoever runs the maintenance holds the audit key itself.

use agenc_relay_crypto::{
    CryptoError, SignatureDomain, StorageDigest, maintenance_audit_event_hash,
};
use agenc_relay_types::{DatabaseId, RecoveryEpoch, ServerIncarnation};

use super::{AuditContent, AuditLink, AuditRecord};
use crate::encoding::Reader;
use crate::{AdminError, RelayIdentity};

/// The first field of the content.
pub(super) const KIND: u16 = 2;
/// The second field of the content.
const LAYOUT: u16 = 1;

/// The maintenance that can be recorded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MaintenanceOperation {
    /// A new login-index key becomes current. The one before stays until its entries are moved.
    LoginIndexRotateStart = 1,
    /// The previous login-index key has no entries left and is dropped.
    LoginIndexRotateFinish = 2,
}

impl MaintenanceOperation {
    fn read(reader: &mut Reader<'_>) -> Result<Self, AdminError> {
        match reader.u16() {
            Ok(1) => Ok(Self::LoginIndexRotateStart),
            Ok(2) => Ok(Self::LoginIndexRotateFinish),
            _ => Err(AdminError::Audit),
        }
    }
}

/// The login-index keys of a database at one moment, without the keys themselves.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MaintenanceKeyState {
    current_generation: u32,
    current_key_id: [u8; 32],
    previous_generation: u32,
    previous_key_id: [u8; 32],
    previous_entry_count: u64,
}

impl MaintenanceKeyState {
    /// Checks that the previous key is another key of the generation before the current one.
    ///
    /// Without a previous key its generation, ID and entry count are zero.
    pub fn new(
        current_generation: u32,
        current_key_id: [u8; 32],
        previous_generation: u32,
        previous_key_id: [u8; 32],
        previous_entry_count: u64,
    ) -> Result<Self, AdminError> {
        let consistent = if previous_generation == 0 {
            current_generation != 0 && previous_key_id == [0; 32] && previous_entry_count == 0
        } else {
            previous_generation.checked_add(1) == Some(current_generation)
                && previous_key_id != current_key_id
        };
        if !consistent {
            return Err(AdminError::Audit);
        }
        Ok(Self {
            current_generation,
            current_key_id,
            previous_generation,
            previous_key_id,
            previous_entry_count,
        })
    }

    /// The generation of the current key, from one.
    #[must_use]
    pub const fn current_generation(self) -> u32 {
        self.current_generation
    }

    /// The ID of the current key.
    #[must_use]
    pub const fn current_key_id(self) -> [u8; 32] {
        self.current_key_id
    }

    /// Generation, ID and remaining entries of the previous key, if there is one.
    #[must_use]
    pub const fn previous(self) -> Option<(u32, [u8; 32], u64)> {
        if self.previous_generation == 0 {
            return None;
        }
        Some((
            self.previous_generation,
            self.previous_key_id,
            self.previous_entry_count,
        ))
    }

    fn encode(self) -> Vec<u8> {
        [
            self.current_generation.to_be_bytes().as_slice(),
            &self.current_key_id,
            &self.previous_generation.to_be_bytes(),
            &self.previous_key_id,
            &self.previous_entry_count.to_be_bytes(),
        ]
        .concat()
    }

    fn read(reader: &mut Reader<'_>) -> Result<Self, AdminError> {
        Self::new(
            reader.u32()?,
            reader.bytes()?,
            reader.u32()?,
            reader.bytes()?,
            reader.u64()?,
        )
    }
}

/// One operation with the keys before and after it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MaintenanceTransition {
    operation: MaintenanceOperation,
    preceding: MaintenanceKeyState,
    resulting: MaintenanceKeyState,
}

impl MaintenanceTransition {
    /// Checks that the operation leads from the one state to the other.
    pub fn new(
        operation: MaintenanceOperation,
        preceding: MaintenanceKeyState,
        resulting: MaintenanceKeyState,
    ) -> Result<Self, AdminError> {
        let current = |state: MaintenanceKeyState| (state.current_generation, state.current_key_id);
        let consistent = match operation {
            // The current key becomes the previous one. The state after it checks the new key.
            MaintenanceOperation::LoginIndexRotateStart => {
                preceding.previous().is_none()
                    && resulting
                        .previous()
                        .is_some_and(|(generation, id, _)| (generation, id) == current(preceding))
            }
            // The previous key goes, the current one stays.
            MaintenanceOperation::LoginIndexRotateFinish => {
                preceding
                    .previous()
                    .is_some_and(|(_, _, entries)| entries == 0)
                    && resulting.previous().is_none()
                    && current(resulting) == current(preceding)
            }
        };
        if !consistent {
            return Err(AdminError::Audit);
        }
        Ok(Self {
            operation,
            preceding,
            resulting,
        })
    }

    /// The operation.
    #[must_use]
    pub const fn operation(self) -> MaintenanceOperation {
        self.operation
    }

    /// The keys before the operation.
    #[must_use]
    pub const fn preceding(self) -> MaintenanceKeyState {
        self.preceding
    }

    /// The keys after the operation.
    #[must_use]
    pub const fn resulting(self) -> MaintenanceKeyState {
        self.resulting
    }
}

/// The database on which the maintenance ran.
///
/// A database that is restored or moved gets new values. Older events keep the old ones.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MaintenanceAuditScope {
    /// The relay that owns the database.
    pub relay: RelayIdentity,
    /// The database.
    pub database_instance_id: DatabaseId,
    /// The installation of the relay.
    pub server_incarnation: ServerIncarnation,
    /// The period since the last recovery.
    pub recovery_epoch: RecoveryEpoch,
}

/// The place of a maintenance event in the log and in the history of the database.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MaintenanceAuditPosition {
    audit_sequence: u64,
    created_at: u64,
    preceding_state_generation: u64,
    resulting_state_generation: u64,
    previous_event_hash: [u8; 32],
}

impl MaintenanceAuditPosition {
    /// Checks that the database moved on by one state, that another event can follow, and that the
    /// first event of a log names no event before it.
    pub fn new(
        audit_sequence: u64,
        created_at: u64,
        preceding_state_generation: u64,
        resulting_state_generation: u64,
        previous_event_hash: [u8; 32],
    ) -> Result<Self, AdminError> {
        if audit_sequence == u64::MAX
            || preceding_state_generation.checked_add(1) != Some(resulting_state_generation)
            || (audit_sequence == 0 && previous_event_hash != [0; 32])
        {
            return Err(AdminError::Audit);
        }
        Ok(Self {
            audit_sequence,
            created_at,
            preceding_state_generation,
            resulting_state_generation,
            previous_event_hash,
        })
    }

    /// The number of the event in the log.
    #[must_use]
    pub const fn audit_sequence(self) -> u64 {
        self.audit_sequence
    }

    /// The Unix second of the event.
    #[must_use]
    pub const fn created_at(self) -> u64 {
        self.created_at
    }

    /// The state of the database before the maintenance.
    #[must_use]
    pub const fn preceding_state_generation(self) -> u64 {
        self.preceding_state_generation
    }

    /// The state of the database that holds the result and this event.
    #[must_use]
    pub const fn resulting_state_generation(self) -> u64 {
        self.resulting_state_generation
    }

    /// The hash of the event before.
    #[must_use]
    pub const fn previous_event_hash(self) -> [u8; 32] {
        self.previous_event_hash
    }
}

/// The content of a [`MaintenanceAuditEvent`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MaintenanceAuditEventTbs {
    /// The database.
    pub scope: MaintenanceAuditScope,
    /// The fingerprint of the audit key that signs the event.
    pub audit_key_fingerprint: [u8; 32],
    /// The place of the event.
    pub position: MaintenanceAuditPosition,
    /// What changed.
    pub transition: MaintenanceTransition,
}

/// An event of maintenance that ran while the relay was stopped.
pub type MaintenanceAuditEvent = AuditRecord<MaintenanceAuditEventTbs>;

impl AuditContent for MaintenanceAuditEventTbs {
    const DOMAIN: SignatureDomain = SignatureDomain::MaintenanceAuditEvent;

    fn encode(&self) -> Vec<u8> {
        [
            KIND.to_be_bytes().as_slice(),
            &LAYOUT.to_be_bytes(),
            &self.scope.relay.to_bytes(),
            &self.audit_key_fingerprint,
            &self.position.audit_sequence.to_be_bytes(),
            &self.position.created_at.to_be_bytes(),
            self.scope.database_instance_id.as_bytes(),
            self.scope.server_incarnation.as_bytes(),
            self.scope.recovery_epoch.as_bytes(),
            &self.position.preceding_state_generation.to_be_bytes(),
            &self.position.resulting_state_generation.to_be_bytes(),
            &(self.transition.operation as u16).to_be_bytes(),
            &self.transition.preceding.encode(),
            &self.transition.resulting.encode(),
            &self.position.previous_event_hash,
        ]
        .concat()
    }

    fn decode_exact(bytes: &[u8]) -> Result<Self, AdminError> {
        let mut reader = Reader::new(bytes);
        if (reader.u16()?, reader.u16()?) != (KIND, LAYOUT) {
            return Err(AdminError::Audit);
        }
        let relay = RelayIdentity::read(&mut reader)?;
        let audit_key_fingerprint = reader.bytes()?;
        let audit_sequence = reader.u64()?;
        let created_at = reader.u64()?;
        let scope = MaintenanceAuditScope {
            relay,
            database_instance_id: DatabaseId::from_bytes(reader.bytes()?),
            server_incarnation: ServerIncarnation::from_bytes(reader.bytes()?),
            recovery_epoch: RecoveryEpoch::from_bytes(reader.bytes()?),
        };
        let preceding_state_generation = reader.u64()?;
        let resulting_state_generation = reader.u64()?;
        let transition = MaintenanceTransition::new(
            MaintenanceOperation::read(&mut reader)?,
            MaintenanceKeyState::read(&mut reader)?,
            MaintenanceKeyState::read(&mut reader)?,
        )?;
        let position = MaintenanceAuditPosition::new(
            audit_sequence,
            created_at,
            preceding_state_generation,
            resulting_state_generation,
            reader.bytes()?,
        )?;
        reader.finish()?;
        Ok(Self {
            scope,
            audit_key_fingerprint,
            position,
            transition,
        })
    }

    fn hash(encoded: &[u8]) -> Result<StorageDigest, CryptoError> {
        maintenance_audit_event_hash(encoded)
    }

    fn relay(&self) -> RelayIdentity {
        self.scope.relay
    }

    fn audit_key_fingerprint(&self) -> [u8; 32] {
        self.audit_key_fingerprint
    }
}

impl MaintenanceAuditEvent {
    /// The place of the event in the chain.
    #[must_use]
    pub const fn link(&self) -> AuditLink {
        AuditLink {
            audit_sequence: self.tbs.position.audit_sequence,
            previous_event_hash: self.tbs.position.previous_event_hash,
            event_hash: self.hash,
        }
    }
}

#[cfg(test)]
mod tests {
    use agenc_relay_types::{NetworkId, ServerId};

    use super::*;

    const OLD: [u8; 32] = [11; 32];
    const NEW: [u8; 32] = [12; 32];
    const NONE: [u8; 32] = [0; 32];

    type State = (u32, [u8; 32], u32, [u8; 32], u64);

    fn state(state: State) -> Result<MaintenanceKeyState, AdminError> {
        let (current, id, previous, previous_id, entries) = state;
        MaintenanceKeyState::new(current, id, previous, previous_id, entries)
    }

    fn start() -> Result<MaintenanceTransition, AdminError> {
        MaintenanceTransition::new(
            MaintenanceOperation::LoginIndexRotateStart,
            state((5, OLD, 0, NONE, 0))?,
            state((6, NEW, 5, OLD, 9))?,
        )
    }

    fn tbs() -> Result<MaintenanceAuditEventTbs, AdminError> {
        Ok(MaintenanceAuditEventTbs {
            scope: MaintenanceAuditScope {
                relay: RelayIdentity {
                    network_id: NetworkId::from_bytes([1; 32]),
                    server_id: ServerId::from_bytes([2; 16]),
                },
                database_instance_id: DatabaseId::from_bytes([3; 16]),
                server_incarnation: ServerIncarnation::from_bytes([4; 16]),
                recovery_epoch: RecoveryEpoch::from_bytes([5; 16]),
            },
            audit_key_fingerprint: [7; 32],
            position: MaintenanceAuditPosition::new(0x0102, 1000, 10, 11, [6; 32])?,
            transition: start()?,
        })
    }

    #[test]
    fn a_previous_key_is_absent_or_of_the_generation_before() -> Result<(), AdminError> {
        assert_eq!(state((5, OLD, 0, NONE, 0))?.previous(), None);
        let rotating = state((6, NEW, 5, OLD, 9))?;
        assert_eq!(rotating.current_generation(), 6);
        assert_eq!(rotating.current_key_id(), NEW);
        assert_eq!(rotating.previous(), Some((5, OLD, 9)));
        for refused in [
            (0, OLD, 0, NONE, 0),
            (1, OLD, 0, NEW, 0),
            (1, OLD, 0, NONE, 1),
            (3, OLD, 1, NEW, 0),
            (2, OLD, 1, OLD, 0),
            (0, OLD, u32::MAX, NEW, 0),
        ] {
            assert_eq!(state(refused), Err(AdminError::Audit), "{refused:?}");
        }
        Ok(())
    }

    #[test]
    fn an_operation_leads_from_one_state_to_one_other() -> Result<(), AdminError> {
        const STABLE: State = (5, OLD, 0, NONE, 0);
        const ROTATING: State = (6, NEW, 5, OLD, 9);
        const MOVED: State = (6, NEW, 5, OLD, 0);
        const FINISHED: State = (6, NEW, 0, NONE, 0);
        let change = |operation, before, after| {
            MaintenanceTransition::new(operation, state(before)?, state(after)?).map(|_| ())
        };
        let start = MaintenanceOperation::LoginIndexRotateStart;
        let finish = MaintenanceOperation::LoginIndexRotateFinish;
        change(start, STABLE, ROTATING)?;
        change(start, STABLE, MOVED)?;
        change(finish, MOVED, FINISHED)?;
        for (operation, before, after) in [
            // Nothing changes, no key before, another key before, a skipped generation.
            (start, STABLE, STABLE),
            (start, STABLE, FINISHED),
            (start, STABLE, (6, NEW, 5, [13; 32], 0)),
            (start, STABLE, (7, NEW, 6, OLD, 0)),
            // A rotation cannot start in the middle of another one.
            (start, ROTATING, (7, [13; 32], 6, NEW, 0)),
            // Entries are left, nothing to finish, another key or generation stays.
            (finish, ROTATING, FINISHED),
            (finish, FINISHED, FINISHED),
            (finish, MOVED, MOVED),
            (finish, MOVED, STABLE),
            (finish, MOVED, (6, OLD, 0, NONE, 0)),
        ] {
            assert_eq!(
                change(operation, before, after),
                Err(AdminError::Audit),
                "{operation:?} {before:?} {after:?}"
            );
        }
        Ok(())
    }

    #[test]
    fn a_position_moves_the_database_on_by_one() {
        let position = MaintenanceAuditPosition::new;
        assert!(position(0, 0, 0, 1, NONE).is_ok());
        assert!(position(u64::MAX - 1, 0, u64::MAX - 1, u64::MAX, OLD).is_ok());
        assert_eq!(position(0, 0, 0, 1, OLD), Err(AdminError::Audit));
        assert_eq!(position(u64::MAX, 0, 0, 1, OLD), Err(AdminError::Audit));
        assert_eq!(position(1, 0, u64::MAX, 0, OLD), Err(AdminError::Audit));
        assert_eq!(position(1, 0, 10, 10, OLD), Err(AdminError::Audit));
        assert_eq!(position(1, 0, 10, 12, OLD), Err(AdminError::Audit));
    }

    #[test]
    fn the_content_has_a_fixed_layout() -> Result<(), AdminError> {
        let encoded = tbs()?.encode();
        let expected = [
            [0, 2, 0, 1].as_slice(),
            &[1; 32],
            &[2; 16],
            &[7; 32],
            &[0, 0, 0, 0, 0, 0, 1, 2],
            &1000_u64.to_be_bytes(),
            &[3; 16],
            &[4; 16],
            &[5; 16],
            &10_u64.to_be_bytes(),
            &11_u64.to_be_bytes(),
            &[0, 1],
            &[0, 0, 0, 5],
            &OLD,
            &[0; 4],
            &NONE,
            &[0; 8],
            &[0, 0, 0, 6],
            &NEW,
            &[0, 0, 0, 5],
            &OLD,
            &9_u64.to_be_bytes(),
            &[6; 32],
        ]
        .concat();
        assert_eq!(encoded, expected);
        assert_eq!(MaintenanceAuditEventTbs::decode_exact(&encoded)?, tbs()?);

        let finish = MaintenanceAuditEventTbs {
            transition: MaintenanceTransition::new(
                MaintenanceOperation::LoginIndexRotateFinish,
                state((6, NEW, 5, OLD, 0))?,
                state((6, NEW, 0, NONE, 0))?,
            )?,
            ..tbs()?
        };
        assert_eq!(finish.encode()[164..166], [0, 2]);
        assert_eq!(
            MaintenanceAuditEventTbs::decode_exact(&finish.encode())?,
            finish
        );
        Ok(())
    }

    #[test]
    fn reading_applies_every_rule() -> Result<(), AdminError> {
        let encoded = tbs()?.encode();
        for length in 0..encoded.len() {
            assert_eq!(
                MaintenanceAuditEventTbs::decode_exact(&encoded[..length]),
                Err(AdminError::Audit),
                "{length} bytes"
            );
        }
        assert_eq!(
            MaintenanceAuditEventTbs::decode_exact(&[encoded.as_slice(), &[0]].concat()),
            Err(AdminError::Audit)
        );
        for (offset, value, what) in [
            (1, 1, "the kind"),
            (3, 2, "the layout"),
            (163, 12, "the state of the database"),
            (165, 0, "no operation"),
            (165, 2, "the other operation"),
            (165, 3, "an unknown operation"),
            (169, 0, "the generation before"),
            (173, 99, "the key before"),
            (205, 1, "a previous generation before"),
            (241, 1, "the entries before"),
            (249, 7, "the generation after"),
            (285, 99, "the previous generation after"),
            (286, 99, "the previous key after"),
        ] {
            let mut changed = encoded.clone();
            changed[offset] = value;
            assert_eq!(
                MaintenanceAuditEventTbs::decode_exact(&changed),
                Err(AdminError::Audit),
                "{what}"
            );
        }
        Ok(())
    }
}
