//! The deterministic restore transform and the stopped-daemon restore command.

use std::error::Error;

use agenc_relay_crypto::{
    DatabaseBinding, Ed25519SecretKey, LoginIndexKey, StorageMasterKey, derive_login_index,
};
use agenc_relay_storage::{
    ConstructionSourceRecord, ConstructionTransformer as _, ExactCopyTransformer,
    LoginIndexStoredKey, LoginIndexValue, LoginIndexValueKind, PersistentRecordValue,
    RecordReference, RestoreCommandRequest, RestoreTransformer, RestoreTrustKey, SealedRecord,
    StateDirectory, StorageConstructionAction, StorageConstructionKind,
    StorageConstructionPlanEntry, StorageConstructionSource, StorageConstructionSourceKind,
    StorageError, StorageOwner, StorageSealContext, StoredKey, TableId, execute_restore_command,
    restore_transform_prefix,
};
use agenc_relay_types::{DatabaseId, NetworkId, NormalizedLogin, ServerId, ServerIncarnation};

use crate::support::{
    TestDirectory, account_key_bytes, initialized_live_fixture, live_open_config,
    protected_key_file, test_limits,
};

#[test]
fn restore_transform_preserves_deleted_accounts_and_rejects_creation_reservations()
-> Result<(), Box<dyn Error>> {
    let tombstone =
        PersistentRecordValue::new(TableId::Account, 2, 0, 0, None, Vec::new(), vec![1, 2, 3])?;
    assert_eq!(
        restore_transform_prefix(TableId::Account, &tombstone.encode()?)?,
        tombstone.encode()?
    );
    let channel = PersistentRecordValue::new(
        TableId::Channel,
        1,
        4,
        0,
        None,
        vec![
            RecordReference::new(TableId::Account, StoredKey::new(account_key_bytes(1))?)?,
            RecordReference::new(TableId::Session, StoredKey::new(vec![b's'; 16])?)?,
            RecordReference::new(TableId::RegistrationInvite, StoredKey::new(vec![b'i'; 16])?)?,
        ],
        crate::domain_records::live_body(TableId::Channel, 4)?,
    )?;
    let transformed_channel = PersistentRecordValue::decode(
        TableId::Channel,
        &restore_transform_prefix(TableId::Channel, &channel.encode()?)?,
    )?;
    assert_eq!(transformed_channel.revision(), 5);
    assert_eq!(transformed_channel.references().len(), 1);
    assert_eq!(
        transformed_channel
            .references()
            .first()
            .ok_or("retained account role reference is missing")?
            .table(),
        TableId::Account
    );

    let network = NetworkId::from_bytes([70; 32]);
    let login_key = LoginIndexKey::from_bytes([71; 32]);
    let normalized = NormalizedLogin::prepare("restore-reservation")?;
    let index_key =
        LoginIndexStoredKey::new(1, derive_login_index(&login_key, network, &normalized)?)?;
    let stored_key = index_key.encode()?;
    let plaintext = LoginIndexValue::new(
        &index_key,
        LoginIndexValueKind::CreationReservation {
            transaction_id: agenc_relay_types::TransactionId::from_bytes([72; 16]),
            expires_at: 73,
        },
    )?
    .encode()?;
    let master = StorageMasterKey::from_bytes([74; 32]);
    let binding = DatabaseBinding::new(
        network,
        ServerId::from_bytes([75; 16]),
        ServerIncarnation::from_bytes([76; 16]),
        DatabaseId::from_bytes([77; 16]),
    );
    let sealed = StorageSealContext::new(&master, binding, 1)?
        .seal(TableId::LoginIndex, 1, [78; 24], &stored_key, &plaintext)?
        .encode()?;
    let record_id = agenc_relay_storage::SealedRecord::decode(&sealed)?.record_id()?;
    let source_reference = StorageConstructionSource::new(
        StorageConstructionSourceKind::BackupRecord,
        TableId::LoginIndex,
        StoredKey::new(stored_key.as_bytes().to_vec())?,
        1,
        record_id,
        1,
    )?;
    let entry = StorageConstructionPlanEntry::new(
        StorageConstructionKind::Restore,
        vec![source_reference],
        TableId::LoginIndex,
        StoredKey::new(stored_key.as_bytes().to_vec())?,
        1,
        StorageConstructionAction::RestoreCopy,
        0,
    )?;
    let source = ConstructionSourceRecord::open(
        entry.sources().first().ok_or("missing source")?,
        &sealed,
        &master,
        binding,
        1,
    )?;
    assert_eq!(
        ExactCopyTransformer.transform(StorageConstructionKind::Restore, &entry, &[source]),
        Err(StorageError::StaleState)
    );

    let live_account = PersistentRecordValue::new(
        TableId::Account,
        1,
        9,
        4,
        None,
        Vec::new(),
        crate::domain_records::live_body(TableId::Account, 4)?,
    )?;
    let transformed_account = PersistentRecordValue::decode(
        TableId::Account,
        &restore_transform_prefix(TableId::Account, &live_account.encode()?)?,
    )?;
    assert_eq!(transformed_account.revision(), 10);
    assert_eq!(transformed_account.generation(), 5);

    Ok(())
}

#[test]
fn restore_transform_covers_every_closed_action_and_source_mismatch() -> Result<(), Box<dyn Error>>
{
    let account_key = StoredKey::new(account_key_bytes(1))?;
    let live_account = PersistentRecordValue::new(
        TableId::Account,
        1,
        7,
        9,
        None,
        Vec::new(),
        crate::domain_records::live_body(TableId::Account, 1)?,
    )?
    .encode()?;
    let (account_reference, account_source) =
        opened_domain_source(TableId::Account, account_key, live_account, 230)?;
    let account_entry = StorageConstructionPlanEntry::new(
        StorageConstructionKind::Restore,
        vec![account_reference],
        TableId::Account,
        StoredKey::new(account_key_bytes(1))?,
        1,
        StorageConstructionAction::RestoreAccount,
        0,
    )?;
    let mut transformer = RestoreTransformer;
    assert!(
        transformer
            .transform(
                StorageConstructionKind::Restore,
                &account_entry,
                &[account_source],
            )
            .is_ok()
    );
    assert_eq!(
        transformer.transform(StorageConstructionKind::Rekey, &account_entry, &[]),
        Err(StorageError::InvalidEncoding)
    );
    assert_eq!(
        transformer.transform(StorageConstructionKind::Restore, &account_entry, &[]),
        Err(StorageError::StaleState)
    );

    let invitation_key = StoredKey::new(vec![1; 16])?;
    let redeemed_invitation = PersistentRecordValue::new(
        TableId::RegistrationInvite,
        2,
        0,
        0,
        None,
        Vec::new(),
        vec![2],
    )?
    .encode()?;
    let (invitation_reference, invitation_source) = opened_domain_source(
        TableId::RegistrationInvite,
        invitation_key,
        redeemed_invitation,
        233,
    )?;
    let invitation_entry = StorageConstructionPlanEntry::new(
        StorageConstructionKind::Restore,
        vec![invitation_reference],
        TableId::RegistrationInvite,
        StoredKey::new(vec![1; 16])?,
        1,
        StorageConstructionAction::RestoreCopy,
        0,
    )?;
    assert!(
        ExactCopyTransformer
            .transform(
                StorageConstructionKind::Restore,
                &invitation_entry,
                &[invitation_source],
            )
            .is_ok()
    );
    assert_eq!(
        ExactCopyTransformer.transform(StorageConstructionKind::Restore, &invitation_entry, &[]),
        Err(StorageError::StaleState)
    );

    let active_invitation = PersistentRecordValue::new(
        TableId::RegistrationInvite,
        1,
        1,
        0,
        None,
        Vec::new(),
        vec![3],
    )?
    .encode()?;
    let (_, active_invitation_source) = opened_domain_source(
        TableId::RegistrationInvite,
        StoredKey::new(vec![2; 16])?,
        active_invitation,
        234,
    )?;
    assert_eq!(
        ExactCopyTransformer.transform(
            StorageConstructionKind::Restore,
            &invitation_entry,
            &[active_invitation_source],
        ),
        Err(StorageError::StaleState)
    );

    let channel_key = StoredKey::new(vec![4; 16])?;
    let channel_plaintext = PersistentRecordValue::new(
        TableId::Channel,
        1,
        10,
        0,
        None,
        Vec::new(),
        crate::domain_records::live_body(TableId::Channel, 4)?,
    )?
    .encode()?;
    let (channel_reference, channel_source) =
        opened_domain_source(TableId::Channel, channel_key, channel_plaintext, 235)?;
    let name_plaintext = PersistentRecordValue::new(
        TableId::ChannelName,
        1,
        8,
        0,
        None,
        vec![RecordReference::new(
            TableId::Channel,
            StoredKey::new(vec![4; 16])?,
        )?],
        crate::domain_records::channel_name_body(4, "#fixture")?,
    )?
    .encode()?;
    let (name_reference, name_source) = opened_domain_source(
        TableId::ChannelName,
        StoredKey::new(vec![5; 32])?,
        name_plaintext,
        236,
    )?;
    let name_entry = StorageConstructionPlanEntry::new(
        StorageConstructionKind::Restore,
        vec![name_reference, channel_reference],
        TableId::ChannelName,
        StoredKey::new(vec![5; 32])?,
        1,
        StorageConstructionAction::RestoreChannelName,
        0,
    )?;
    let transformed_name = transformer.transform(
        StorageConstructionKind::Restore,
        &name_entry,
        &[name_source, channel_source],
    )?;
    assert_eq!(
        PersistentRecordValue::decode(TableId::ChannelName, &transformed_name)?.revision(),
        11
    );
    assert_eq!(
        transformer.transform(StorageConstructionKind::Restore, &name_entry, &[]),
        Err(StorageError::StaleState)
    );

    let maximum_account_revision = PersistentRecordValue::new(
        TableId::Account,
        1,
        u64::MAX,
        1,
        None,
        Vec::new(),
        crate::domain_records::live_body(TableId::Account, 8)?,
    )?
    .encode()?;
    assert!(restore_transform_prefix(TableId::Account, &maximum_account_revision).is_err());
    let maximum_account_generation = PersistentRecordValue::new(
        TableId::Account,
        1,
        1,
        u64::MAX,
        None,
        Vec::new(),
        crate::domain_records::live_body(TableId::Account, 9)?,
    )?
    .encode()?;
    assert!(restore_transform_prefix(TableId::Account, &maximum_account_generation).is_err());
    let audit = PersistentRecordValue::new(TableId::Audit, 1, 1, 0, None, Vec::new(), vec![10])?
        .encode()?;
    assert!(restore_transform_prefix(TableId::Audit, &audit).is_err());
    Ok(())
}

fn opened_domain_source(
    table: TableId,
    key: StoredKey,
    plaintext: Vec<u8>,
    nonce_byte: u8,
) -> Result<(StorageConstructionSource, ConstructionSourceRecord), StorageError> {
    let master = StorageMasterKey::from_bytes([240; 32]);
    let binding = DatabaseBinding::new(
        NetworkId::from_bytes([241; 32]),
        ServerId::from_bytes([242; 16]),
        ServerIncarnation::from_bytes([243; 16]),
        DatabaseId::from_bytes([244; 16]),
    );
    let sealed = StorageSealContext::new(&master, binding, 1)?
        .seal(table, 1, [nonce_byte; 24], &key, &plaintext)?
        .encode()?;
    let reference = StorageConstructionSource::new(
        StorageConstructionSourceKind::BackupRecord,
        table,
        key,
        1,
        SealedRecord::decode(&sealed)?.record_id()?,
        u64::from(nonce_byte),
    )?;
    let record = ConstructionSourceRecord::open(&reference, &sealed, &master, binding, 1)?;
    Ok((reference, record))
}

#[test]
fn stopped_daemon_restore_installs_and_reverifies_a_signed_backup() -> Result<(), Box<dyn Error>> {
    let source = initialized_live_fixture()?;
    let owner = StorageOwner::start(live_open_config(StateDirectory::open(
        source.directory.path(),
    )?))?;
    let backup_directory = TestDirectory::create()?;
    let signing_key = Ed25519SecretKey::from_bytes([151; 32]);
    let public_key = signing_key.public_key();
    let backup_name = "restore-source.agenc";
    let backup_path = backup_directory.path().join(backup_name);
    owner
        .port()
        .try_backup(
            agenc_relay_storage::BackupDestination::new(backup_directory.path(), backup_name)?,
            signing_key,
            1_000,
            [152; 16],
        )?
        .wait()?;
    owner.shutdown()?;

    let command_directory = TestDirectory::create()?;
    let source_master =
        protected_key_file(command_directory.path(), "source-master.key", [207; 32])?;
    let source_guard = protected_key_file(command_directory.path(), "source-guard.key", [208; 32])?;
    let login_key = protected_key_file(command_directory.path(), "login.key", [203; 32])?;
    let target_guard = protected_key_file(command_directory.path(), "target-guard.key", [153; 32])?;
    let output = command_directory.path().join("restored-state");
    let trusted = agenc_relay_storage::BackupTrustKey::new(public_key)?.key_id;
    let request = || RestoreCommandRequest {
        network_id: NetworkId::from_bytes([201; 32]),
        server_id: ServerId::from_bytes([202; 16]),
        current_state_directory: source.directory.path().to_path_buf(),
        current_master_key_file: source_master.clone(),
        current_rollback_guard_key_file: source_guard.clone(),
        backup_path: backup_path.clone(),
        source_master_key_file: source_master.clone(),
        source_rollback_guard_key_file: source_guard.clone(),
        login_index_key_file: login_key.clone(),
        login_index_previous_key_file: None,
        output_state_directory: output.clone(),
        target_rollback_guard_key_file: target_guard.clone(),
        target_master_key_file: None,
        resume: false,
        declare_recovery_epoch: true,
        trusted_backup_keys: vec![RestoreTrustKey::new(
            *trusted.as_bytes(),
            *public_key.as_bytes(),
            900,
            1_100,
        )],
        limits: test_limits(),
    };
    let locked_owner = StorageOwner::start(live_open_config(StateDirectory::open(
        source.directory.path(),
    )?))?;
    let mut locked_current = request();
    locked_current.output_state_directory = command_directory.path().join("locked-current");
    assert_eq!(
        execute_restore_command(locked_current),
        Err(StorageError::WriterLocked)
    );
    locked_owner.shutdown()?;

    let divergent = initialized_live_fixture()?;
    let mut mismatched_current = request();
    mismatched_current.current_state_directory = divergent.directory.path().to_path_buf();
    mismatched_current.output_state_directory = command_directory.path().join("mismatched-current");
    assert_eq!(
        execute_restore_command(mismatched_current),
        Err(StorageError::StaleState)
    );

    let receipt =
        execute_restore_command(request()).map_err(|e| format!("restore command failed: {e:?}"))?;
    assert_eq!(receipt.output_state_directory, output);
    assert_eq!(receipt.current_state_generation, Some(0));
    assert_eq!(receipt.source_state_generation, 0);
    assert_eq!(receipt.target_state_generation, 0);
    assert_ne!(receipt.source_recovery_epoch, receipt.target_recovery_epoch);
    assert_ne!(
        receipt.source_server_incarnation,
        receipt.target_server_incarnation
    );
    assert!(
        receipt
            .output_state_directory
            .join("database.redb")
            .is_file()
    );

    let mut resumed = request();
    resumed.resume = true;
    assert_eq!(execute_restore_command(resumed)?, receipt);

    // A process that died after finalizing the construction but before the
    // rename leaves a finalized staging directory with no marker row. Recreate
    // that state from the installed output and prove resume still installs it.
    let staging = command_directory
        .path()
        .join(".restored-state.agenc-construction-v1");
    std::fs::rename(&output, &staging)?;
    let mut finalized = request();
    finalized.resume = true;
    assert_eq!(execute_restore_command(finalized)?, receipt);
    assert!(output.join("database.redb").is_file());
    assert!(!staging.exists());

    let mut undeclared = request();
    undeclared.output_state_directory = command_directory.path().join("undeclared");
    undeclared.declare_recovery_epoch = false;
    assert_eq!(
        execute_restore_command(undeclared),
        Err(StorageError::InvalidEncoding)
    );
    Ok(())
}
