//! A command that reads the keys of a relay keeps them out of core dumps and, if the operator wants
//! it, out of the swap space.
#![forbid(unsafe_code)]

use agenc_relay_config::SecretSet;
use rustix::process::{
    DumpableBehavior, Resource, Rlimit, dumpable_behavior, geteuid, getrlimit, setrlimit,
};

use super::*;
use crate::daemon::login_index::{
    LoginIndexRotationError, execute_login_index_finish, execute_login_index_start,
};
use crate::daemon::prepare::check_configuration;

#[test]
fn a_relay_leaves_no_core_dump() -> TestResult {
    let relay = Relay::new()?;
    let config = relay.config()?;
    check_configuration(&config, &SecretSet::load(&config)?)?;
    assert_eq!(dumpable_behavior()?, DumpableBehavior::NotDumpable);
    assert_eq!(getrlimit(Resource::Core).current, Some(0));
    Ok(())
}

#[test]
fn a_relay_that_must_lock_its_memory_does_nothing_without() -> TestResult {
    let name = "daemon::tests::hardening::a_relay_that_must_lock_its_memory_does_nothing_without";
    alone(name, || {
        if geteuid().is_root() {
            // Nobody can forbid it to root.
            return Ok(());
        }
        let little = Rlimit {
            current: Some(65_536),
            maximum: Some(65_536),
        };
        setrlimit(Resource::Memlock, little)?;
        let relay = Relay::new()?;
        let config = relay.config()?;
        let secrets = SecretSet::load(&config)?;
        check_configuration(&config, &secrets)?;

        relay.edit(
            "require_locked_secrets = false",
            "require_locked_secrets = true",
        )?;
        let config = relay.config()?;
        assert!(matches!(
            check_configuration(&config, &secrets),
            Err(DaemonError::UnlockedMemory)
        ));
        let key = relay.secret_file("login-index-g2.key", &[2; 32])?;
        let start = execute_login_index_start(relay.config_file(), &key);
        let finish = execute_login_index_finish(relay.config_file());
        for step in [start, finish] {
            assert!(matches!(
                step,
                Err(LoginIndexRotationError::Refused(
                    DaemonError::UnlockedMemory
                ))
            ));
        }
        Ok(())
    })
}
