//! The operators of a relay and the rule by which one of them may log in.

use std::collections::HashSet;
use std::hash::Hash;

use agenc_relay_types::{AdminPermissionSet, OperatorId};

use crate::{AdminError, AdminTransport};

/// Most operators of one relay.
const MAX_OPERATORS: usize = 64;

/// One operator, as the configuration names it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorRecord {
    /// The name of the operator in the audit log.
    pub operator_id: OperatorId,
    /// The fingerprint of the key with which the operator signs.
    pub signing_key_fingerprint: [u8; 32],
    /// SHA-256 of the TLS key with which the operator connects from another machine.
    pub tls_spki_sha256: Option<[u8; 32]>,
    /// The users that may connect for the operator on the machine of the relay.
    pub local_uids: Vec<u32>,
    /// The groups that may connect for the operator on the machine of the relay.
    pub local_gids: Vec<u32>,
    /// What the operator may do.
    pub permissions: AdminPermissionSet,
    /// Whether the operator may log in at all.
    pub enabled: bool,
}

impl OperatorRecord {
    fn admits(&self, peer: &AdminPeer) -> bool {
        self.enabled
            && match peer {
                AdminPeer::Local { uid, gid } => {
                    self.local_uids.contains(uid) || self.local_gids.contains(gid)
                }
                AdminPeer::Tls { spki_sha256, .. } => self.tls_spki_sha256 == Some(*spki_sha256),
            }
    }
}

/// Who is at the other end of a connection, as the transport tells the relay.
#[derive(Clone, Copy)]
pub enum AdminPeer {
    /// A process on the machine of the relay, with the credentials that the kernel reports.
    Local {
        /// Its user.
        uid: u32,
        /// Its group.
        gid: u32,
    },
    /// A client that proved over TLS that it holds a key.
    Tls {
        /// SHA-256 of that key.
        spki_sha256: [u8; 32],
        /// The value that the relay derived under [`crate::ADMIN_EXPORTER_LABEL`].
        exporter: [u8; 32],
    },
}

impl AdminPeer {
    pub(crate) const fn transport(&self) -> AdminTransport {
        match *self {
            Self::Local { .. } => AdminTransport::Local,
            Self::Tls { exporter, .. } => AdminTransport::Tls { exporter },
        }
    }
}

/// All operators of a relay.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OperatorRegistry(Vec<OperatorRecord>);

impl OperatorRegistry {
    /// Takes one to 64 records.
    ///
    /// Every operator needs a permission, and no two may share an ID, a key, a TLS key, a user or
    /// a group: whatever a connection shows belongs to one operator at most.
    pub fn from_records(records: Vec<OperatorRecord>) -> Result<Self, AdminError> {
        if records.is_empty() || records.len() > MAX_OPERATORS {
            return Err(AdminError::Limit);
        }
        let unambiguous = all_different(records.iter().map(|record| record.operator_id))
            && all_different(records.iter().map(|record| record.signing_key_fingerprint))
            && all_different(records.iter().filter_map(|record| record.tls_spki_sha256))
            && all_different(records.iter().flat_map(|record| &record.local_uids))
            && all_different(records.iter().flat_map(|record| &record.local_gids));
        if !unambiguous || records.iter().any(|record| record.permissions.is_empty()) {
            return Err(AdminError::Operator);
        }
        Ok(Self(records))
    }

    /// Finds the operator with this key, if it may log in over this connection.
    pub(crate) fn select(
        &self,
        key_fingerprint: &[u8; 32],
        peer: &AdminPeer,
    ) -> Option<&OperatorRecord> {
        self.0
            .iter()
            .find(|record| record.signing_key_fingerprint == *key_fingerprint)
            .filter(|record| record.admits(peer))
    }
}

fn all_different<T: Eq + Hash>(mut values: impl Iterator<Item = T>) -> bool {
    let mut seen = HashSet::new();
    values.all(|value| seen.insert(value))
}

#[cfg(test)]
mod tests {
    use agenc_relay_types::AdminPermission;

    use super::*;

    /// An operator with no way to connect yet.
    fn record(name: u8) -> OperatorRecord {
        let mut permissions = AdminPermissionSet::EMPTY;
        permissions.insert(AdminPermission::Observe);
        OperatorRecord {
            operator_id: OperatorId::from_bytes([name; 16]),
            signing_key_fingerprint: [name; 32],
            tls_spki_sha256: None,
            local_uids: vec![],
            local_gids: vec![],
            permissions,
            enabled: true,
        }
    }

    const fn local(uid: u32, gid: u32) -> AdminPeer {
        AdminPeer::Local { uid, gid }
    }

    const fn tls(key: u8) -> AdminPeer {
        AdminPeer::Tls {
            spki_sha256: [key; 32],
            exporter: [0; 32],
        }
    }

    #[test]
    fn an_operator_needs_the_key_and_the_connection_of_one_record() -> Result<(), AdminError> {
        let registry = OperatorRegistry::from_records(vec![
            OperatorRecord {
                tls_spki_sha256: Some([9; 32]),
                local_uids: vec![1000, 1001],
                ..record(1)
            },
            OperatorRecord {
                local_gids: vec![2000],
                ..record(2)
            },
            OperatorRecord {
                tls_spki_sha256: Some([8; 32]),
                local_uids: vec![3000],
                enabled: false,
                ..record(3)
            },
            record(4),
        ])?;
        for (key, peer, admitted) in [
            (1, local(1000, 5), true),
            (1, local(1001, 5), true),
            (1, tls(9), true),
            (2, local(7, 2000), true),
            // The connection of nobody, of another operator and of the other kind.
            (1, local(1002, 1000), false),
            (1, local(7, 2000), false),
            (1, tls(8), false),
            (2, local(1000, 5), false),
            (2, tls(9), false),
            // Disabled, without a way to connect, and unknown.
            (3, local(3000, 0), false),
            (3, tls(8), false),
            (4, local(0, 0), false),
            (4, tls(0), false),
            (5, local(1000, 2000), false),
        ] {
            let selected = registry.select(&[key; 32], &peer);
            assert_eq!(
                selected.map(|record| record.operator_id),
                admitted.then_some(OperatorId::from_bytes([key; 16])),
                "operator {key}"
            );
        }
        Ok(())
    }

    #[test]
    fn records_that_share_something_are_refused() {
        let two = |change: fn(&mut OperatorRecord)| {
            let mut records = vec![record(1), record(2)];
            records.iter_mut().for_each(change);
            OperatorRegistry::from_records(records).err()
        };
        assert_eq!(two(|_| ()), None);
        for change in [
            (|record| record.operator_id = OperatorId::from_bytes([7; 16]))
                as fn(&mut OperatorRecord),
            |record| record.signing_key_fingerprint = [7; 32],
            |record| record.tls_spki_sha256 = Some([7; 32]),
            |record| record.local_uids = vec![7],
            |record| record.local_gids = vec![7],
            |record| record.permissions = AdminPermissionSet::EMPTY,
        ] {
            assert_eq!(two(change), Some(AdminError::Operator));
        }
        let twice = OperatorRecord {
            local_uids: vec![7, 7],
            ..record(1)
        };
        assert_eq!(
            OperatorRegistry::from_records(vec![twice]).err(),
            Some(AdminError::Operator)
        );
    }

    #[test]
    fn a_relay_has_one_to_sixty_four_operators() {
        let count = |count: u8| OperatorRegistry::from_records((0..count).map(record).collect());
        assert_eq!(count(0).err(), Some(AdminError::Limit));
        assert!(count(1).is_ok());
        assert!(count(64).is_ok());
        assert_eq!(count(65).err(), Some(AdminError::Limit));
    }
}
