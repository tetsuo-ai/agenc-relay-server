//! The two steps that change the key, on the files of a whole relay.
#![forbid(unsafe_code)]

mod faults;
mod refusals;

use std::path::PathBuf;

use agenc_relay_admin::{AuditEvent, MaintenanceAuditEventTbs};
use agenc_relay_crypto::LoginIndexKey;
use agenc_relay_storage::{LoginIndexStoredKey, PersistentRecordValue};

use super::*;
use crate::daemon::tests::relay::{Relay, Start, TestResult, rows, run};

const OLD_KEY: &str = "login-index-g1.key";
const NEW_KEY: &str = "login-index-g2.key";
const NEW_KEY_BYTES: [u8; 32] = [2; 32];

impl Relay {
    fn login_index_key(&self, name: &str) -> TestResult<String> {
        let state_dir = self.config()?.storage.state_dir;
        let data_dir = state_dir.parent().ok_or("no data directory")?;
        Ok(data_dir.join("keys").join(name).display().to_string())
    }

    fn new_login_index_key(&self) -> TestResult<PathBuf> {
        self.secret_file(NEW_KEY, &NEW_KEY_BYTES)
    }

    /// Makes the new key the current one in the configuration.
    fn name_both_keys(&self) -> TestResult {
        let old = self.login_index_key(OLD_KEY)?;
        let new = self.login_index_key(NEW_KEY)?;
        self.edit(
            &format!("login_index_key_file = \"{old}\""),
            &format!("login_index_key_file = \"{new}\"\nlogin_index_previous_key_file = \"{old}\""),
        )
    }

    fn forget_the_old_key(&self) -> TestResult {
        let old = self.login_index_key(OLD_KEY)?;
        self.edit(&format!("login_index_previous_key_file = \"{old}\"\n"), "")
    }
}

fn new_key_id(config: &Config) -> LoginIndexKeyId {
    LoginIndexKey::from_bytes(NEW_KEY_BYTES).key_id(config.network.network_id)
}

/// What a step may change.
#[derive(Clone, Debug, PartialEq)]
struct Stored {
    keys: LoginIndexKeyState,
    /// The generation of the key of every entry.
    entries: Vec<u32>,
    state_generation: u64,
    /// The events of the steps in the audit log.
    events: Vec<MaintenanceAuditEventTbs>,
}

/// Opens the storage as the next start of the relay does, which also checks the audit log.
fn stored(relay: &Relay) -> TestResult<Stored> {
    let config = relay.config()?;
    let storage = Start::new(&config)?.open_storage()?;
    let mut entries = Vec::new();
    for (key, _) in rows(&storage, TableId::LoginIndex)? {
        entries.push(LoginIndexStoredKey::decode(key.as_bytes())?.generation());
    }
    let mut events = Vec::new();
    for (_, row) in rows(&storage, TableId::Audit)? {
        let value = PersistentRecordValue::decode(TableId::Audit, &row)?;
        if let AuditEvent::Maintenance(event) = AuditEvent::decode_exact(value.body())? {
            events.push(*event.tbs());
        }
    }
    let stored = Stored {
        keys: storage.reconstruction.account_service.login_index_key_state,
        entries,
        state_generation: storage.reconstruction.head.state_generation,
        events,
    };
    storage.owner.shutdown()?;
    Ok(stored)
}

#[tokio::test]
async fn an_entry_moves_to_the_new_key_when_its_owner_logs_in() -> TestResult {
    let relay = Relay::new()?;
    let accounts = run(&relay.config()?, async |relay| {
        let alice = relay.create_account("alice").await?;
        Ok((alice, relay.create_account("bob").await?))
    })
    .await?;

    let started = execute_login_index_start(relay.config_file(), &relay.new_login_index_key()?)?;
    relay.name_both_keys()?;
    let after_start = stored(&relay)?;
    assert_eq!(after_start.keys, started.key_state);
    assert_eq!(after_start.entries, [1, 1]);

    let alice = run(&relay.config()?, async |relay| relay.log_in("alice").await).await?;
    assert_eq!(alice, accounts.0);
    assert_eq!(stored(&relay)?.entries, [1, 2]);
    let early = execute_login_index_finish(relay.config_file());
    assert!(matches!(
        early,
        Err(LoginIndexRotationError::EntriesLeft(1))
    ));

    let bob = run(&relay.config()?, async |relay| relay.log_in("bob").await).await?;
    assert_eq!(bob, accounts.1);
    let finished = execute_login_index_finish(relay.config_file())?;
    relay.forget_the_old_key()?;
    let after_finish = stored(&relay)?;
    assert_eq!(after_finish.keys, finished.key_state);
    assert_eq!(after_finish.entries, [2, 2]);

    let again = run(&relay.config()?, async |relay| {
        Ok((relay.log_in("alice").await?, relay.log_in("bob").await?))
    })
    .await?;
    assert_eq!(again, accounts);
    Ok(())
}

#[tokio::test]
async fn each_step_leaves_an_event_in_the_audit_log() -> TestResult {
    let relay = Relay::new()?;
    run(&relay.config()?, async |relay| {
        relay.create_account("alice").await
    })
    .await?;
    let before = stored(&relay)?;
    let old = *before.keys.current_key_id().as_bytes();
    let new = *new_key_id(&relay.config()?).as_bytes();

    let earliest = SystemWallClock.utc_now()?.get();
    let started = execute_login_index_start(relay.config_file(), &relay.new_login_index_key()?)?;
    relay.name_both_keys()?;
    let after_start = stored(&relay)?;
    run(&relay.config()?, async |relay| relay.log_in("alice").await).await?;
    let before_finish = stored(&relay)?;
    let finished = execute_login_index_finish(relay.config_file())?;
    relay.forget_the_old_key()?;
    let latest = SystemWallClock.utc_now()?.get();

    let steps = [started, finished].map(|step| (step.storage, step.audit));
    let events = steps.each_ref().map(|(_, event)| *event.tbs());
    assert_eq!(stored(&relay)?.events, events);
    assert_eq!(after_start.events, events[..1]);
    for (sequence, (commit, event)) in steps.iter().enumerate() {
        let position = event.tbs().position;
        assert_eq!(position.audit_sequence(), u64::try_from(sequence)?);
        assert!((earliest..=latest).contains(&position.created_at()));
        assert_eq!(
            position.resulting_state_generation(),
            commit.state_generation
        );
    }
    let [start, finish] = events;
    assert_eq!(
        start.position.preceding_state_generation(),
        before.state_generation
    );
    assert_eq!(
        finish.position.preceding_state_generation(),
        before_finish.state_generation
    );
    assert_eq!(
        finish.position.previous_event_hash(),
        steps[0].1.link().event_hash
    );
    assert_eq!(
        start.transition,
        MaintenanceTransition::new(
            MaintenanceOperation::LoginIndexRotateStart,
            MaintenanceKeyState::new(1, old, 0, [0; 32], 0)?,
            MaintenanceKeyState::new(2, new, 1, old, 1)?,
        )?
    );
    assert_eq!(
        finish.transition,
        MaintenanceTransition::new(
            MaintenanceOperation::LoginIndexRotateFinish,
            MaintenanceKeyState::new(2, new, 1, old, 0)?,
            MaintenanceKeyState::new(2, new, 0, [0; 32], 0)?,
        )?
    );
    Ok(())
}
