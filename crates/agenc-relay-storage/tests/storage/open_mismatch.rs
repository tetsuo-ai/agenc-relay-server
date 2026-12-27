//! Which database a relay opens.

use std::error::Error;

use agenc_relay_crypto::{LoginIndexKey, RollbackGuardRootKey, StorageMasterKey};
use agenc_relay_storage::{StateDirectory, StorageError, StorageOpenConfig, StorageOwner};
use agenc_relay_types::{NetworkId, ServerId};

use crate::support::{live_open_config, new_database};

type Change = fn(&mut StorageOpenConfig);

#[test]
fn a_database_opens_only_with_its_own_identity_and_keys() -> Result<(), Box<dyn Error>> {
    let database = new_database()?;
    let open = |change: Change| {
        let mut config = live_open_config(StateDirectory::open(database.path())?);
        change(&mut config);
        StorageOwner::start(config)?.shutdown()
    };
    let changes: [(&str, Change); 5] = [
        ("network", |config| {
            config.expected_network_id = NetworkId::from_bytes([99; 32]);
        }),
        ("server", |config| {
            config.expected_server_id = ServerId::from_bytes([99; 16]);
        }),
        ("master key", |config| {
            config.storage_master_key = StorageMasterKey::from_bytes([99; 32]);
        }),
        ("key of the guard", |config| {
            config.rollback_guard_root_key = RollbackGuardRootKey::from_bytes([99; 32]);
        }),
        ("key of the login index", |config| {
            config.login_index_key = LoginIndexKey::from_bytes([99; 32]);
        }),
    ];
    for (other, change) in changes {
        assert_eq!(
            open(change),
            Err(StorageError::AuthenticationFailed),
            "another {other}"
        );
    }
    Ok(open(|_| {})?)
}
