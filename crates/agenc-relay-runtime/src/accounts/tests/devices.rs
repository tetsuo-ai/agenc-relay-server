//! Logins of devices, and the lists that they bring.
#![forbid(unsafe_code)]

use agenc_relay_config::RegistrationPolicy;
use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::identity::Roster;
use agenc_relay_conversations::login::DeviceLoginStart;
use agenc_relay_storage::TableId;

use super::support::{CONNECTION, Desk, NODE, NOW, TestResult};
use super::*;
use crate::test_support::{AccountOwner, LoginDevice as _, TestDevice};

/// An account with the phone in its first list.
struct Home {
    desk: Desk,
    owner: AccountOwner,
    account: AccountId,
    phone: TestDevice,
    /// Only the phone, under number 5.
    first: Roster,
}

impl Home {
    async fn new() -> TestResult<Self> {
        let mut desk = Desk::new(RegistrationPolicy::Open)?;
        let owner = AccountOwner::new(desk.network(), 5);
        let phone = TestDevice::new(1);
        let account = desk.new_account("quinn", owner.root()).await?;
        let first = owner.roster(account, 5, &[&phone])?;
        assert!(desk.log_in_device(&phone, &first).await?.is_some());
        desk.take_steps();
        Ok(Self {
            desk,
            owner,
            account,
            phone,
            first,
        })
    }
}

/// The list that the relay has.
fn stored(desk: &mut Desk, account: AccountId) -> TestResult<Vec<u8>> {
    let row = desk.row_of(TableId::Roster, account)?;
    row.ok_or_else(|| "no list".into())
}

#[tokio::test]
async fn the_first_device_brings_the_first_list() -> TestResult {
    let mut desk = Desk::new(RegistrationPolicy::Open)?;
    let owner = AccountOwner::new(desk.network(), 5);
    let (phone, laptop) = (TestDevice::new(1), TestDevice::new(2));
    let account = desk.new_account("quinn", owner.root()).await?;
    assert_eq!(desk.row_of(TableId::Roster, account)?, None);
    let list = owner.roster(account, 1, &[&phone])?;

    for steps in [&[Step::Crypto, Step::Commit][..], &[Step::Crypto]] {
        desk.take_steps();
        let login = desk.log_in_device(&phone, &list).await?;
        let expected = AcceptedLogin {
            account_id: account,
            device: Some(phone.id()),
            generation: Generation::new(1)?,
        };
        assert_eq!(login, Some(expected));
        assert_eq!(desk.take_steps(), steps);
        let stored = desk.row_of(TableId::Roster, account)?;
        assert_eq!(stored.as_deref(), Some(list.as_bytes()));
    }
    assert_eq!(desk.log_in_device(&laptop, &list).await?, None);
    Ok(())
}

#[tokio::test]
async fn a_newer_list_counts_whoever_brings_it() -> TestResult {
    let Home {
        mut desk,
        owner,
        account,
        phone,
        ..
    } = Home::new().await?;
    let laptop = TestDevice::new(2);
    let both = owner.roster(account, 6, &[&phone, &laptop])?;
    assert!(desk.log_in_device(&laptop, &both).await?.is_some());
    assert_eq!(stored(&mut desk, account)?, both.as_bytes());

    // The phone hears first that it does not belong to the account any more.
    let without = owner.roster(account, 7, &[&laptop])?;
    assert_eq!(desk.log_in_device(&phone, &without).await?, None);
    assert_eq!(stored(&mut desk, account)?, without.as_bytes());

    // An older list does no harm, but it does not help either.
    assert_eq!(desk.log_in_device(&phone, &both).await?, None);
    assert!(desk.log_in_device(&laptop, &both).await?.is_some());
    assert_eq!(stored(&mut desk, account)?, without.as_bytes());
    Ok(())
}

#[tokio::test]
async fn a_list_that_the_root_key_did_not_sign_for_now_does_not_count() -> TestResult {
    let Home {
        mut desk,
        owner,
        account,
        phone,
        first,
    } = Home::new().await?;
    let network = desk.network();
    let intruder = TestDevice::new(9);
    let other = desk.new_account("ada", owner.root()).await?;
    let latest = desk.context()?.utc_milliseconds()?.get() + 60_000;
    let elsewhere = AccountOwner::new(NetworkId::from_bytes([7; 32]), 5);
    let devices = [&phone, &intruder];
    for list in [
        AccountOwner::new(network, 6).roster(account, 6, &devices)?,
        owner.roster(account, 5, &devices)?,
        owner.roster(account, 4, &devices)?,
        owner.roster(account, latest + 1, &devices)?,
        owner.roster(other, 6, &devices)?,
        elsewhere.roster(account, 6, &devices)?,
    ] {
        for (device, is_known) in [(&intruder, false), (&phone, true)] {
            let start = DeviceLoginStart::new(network, account, device.id());
            let login = desk.log_in_from(device, &start, &list).await?;
            assert_eq!(login.is_some(), is_known, "{}", list.number());
        }
    }
    assert_eq!(stored(&mut desk, account)?, first.as_bytes());

    // One minute is for clocks that differ. After that the numbers go on by one.
    for number in [latest, latest + 1] {
        let list = owner.roster(account, number, &devices)?;
        let login = desk.log_in_device(&intruder, &list).await?;
        assert!(login.is_some(), "{number}");
        assert_eq!(stored(&mut desk, account)?, list.as_bytes());
    }
    Ok(())
}

/// Whoever brings an account back does not know the number of its last list, and signs one for the
/// time that the relay tells. The last list can be from the same second.
#[tokio::test]
async fn an_account_can_be_brought_back_right_after_its_last_list() -> TestResult {
    let Home {
        mut desk,
        owner,
        account,
        phone,
        ..
    } = Home::new().await?;
    let now = NOW * 1_000 + 750;
    desk.context()?.set_wall_milliseconds_for_test(now);
    let last = owner.roster(account, now, &[&phone])?;
    assert!(desk.log_in_device(&phone, &last).await?.is_some());

    desk.context()?.set_wall_milliseconds_for_test(now + 1);
    let laptop = TestDevice::new(2);
    let start = DeviceLoginStart::new(desk.network(), account, laptop.id());
    let challenge = desk.challenge_device(&start, CONNECTION).await?;
    let list = owner.roster(account, challenge.time, &[&laptop])?;
    let message = laptop.finish_login(&start, &challenge, &CONNECTION, &list)?;
    assert!(desk.finish_device(message, CONNECTION).await?.is_some());
    assert_eq!(stored(&mut desk, account)?, list.as_bytes());
    Ok(())
}

#[tokio::test]
async fn a_signature_is_good_for_one_connection_and_once() -> TestResult {
    let Home {
        mut desk,
        phone,
        first: list,
        ..
    } = Home::new().await?;
    let start = phone.start_login(&list);
    let elsewhere: ChannelBinding = [2; 32];

    let challenge = desk.challenge_device(&start, CONNECTION).await?;
    assert_eq!(challenge.server, NODE);
    let epoch = desk.fixture.identity.recovery_epoch;
    assert_eq!(challenge.recovery_epoch, epoch);
    assert_eq!(challenge.time, desk.context()?.utc_milliseconds()?.get());
    let signed = phone.finish_login(&start, &challenge, &CONNECTION, &list)?;
    let stolen = desk.finish_device(signed.clone(), elsewhere).await?;
    assert_eq!(stolen, None, "this connection has no challenge");
    desk.challenge_device(&start, elsewhere).await?;
    let stolen = desk.finish_device(signed.clone(), elsewhere).await?;
    assert_eq!(stolen, None, "the signature names another connection");
    let login = desk.finish_device(signed.clone(), CONNECTION).await?;
    assert!(login.is_some());
    let again = desk.finish_device(signed, CONNECTION).await?;
    assert_eq!(again, None);

    // Only the last challenge of a connection counts.
    let first = desk.challenge_device(&start, CONNECTION).await?;
    let last = desk.challenge_device(&start, CONNECTION).await?;
    assert_ne!(first.challenge, last.challenge);
    let signed = phone.finish_login(&start, &first, &CONNECTION, &list)?;
    assert_eq!(desk.finish_device(signed, CONNECTION).await?, None);

    let late = desk.challenge_device(&start, CONNECTION).await?;
    let signed = phone.finish_login(&start, &late, &CONNECTION, &list)?;
    desk.advance(60)?;
    assert_eq!(desk.finish_device(signed, CONNECTION).await?, None);
    Ok(())
}

#[tokio::test]
async fn a_first_message_has_to_name_this_network_and_a_connection() -> TestResult {
    let Home {
        mut desk,
        account,
        phone,
        first,
        ..
    } = Home::new().await?;
    let elsewhere = NetworkId::from_bytes([7; 32]);
    let device = phone.id();
    let foreign = DeviceLoginStart::new(elsewhere, account, device).encode()?;
    let good = phone.start_login(&first).encode()?;
    let nothing = LoginReply::Refused(Vec::new());
    for (message, binding) in [
        (foreign, Some(CONNECTION)),
        (good[1..].to_vec(), Some(CONNECTION)),
        (Vec::new(), Some(CONNECTION)),
        (good, None),
    ] {
        let mechanism = LoginMechanism::Device;
        let reply = desk.ask(mechanism, true, message, binding).await?;
        assert_eq!(reply, nothing);
    }
    assert_eq!(desk.take_steps(), []);

    // A second message that is no signature.
    let start = phone.start_login(&first);
    desk.challenge_device(&start, CONNECTION).await?;
    assert_eq!(desk.finish_device(vec![1; 100], CONNECTION).await?, None);
    Ok(())
}

#[tokio::test]
async fn an_unknown_account_gets_a_challenge_like_every_other() -> TestResult {
    let Home {
        mut desk,
        owner,
        phone,
        ..
    } = Home::new().await?;
    let nobody = AccountId::from_random(AccountRandomId::from_bytes([9; 16]));
    let list = owner.roster(nobody, 1, &[&phone])?;
    let login = desk.log_in_device(&phone, &list).await?;
    assert_eq!(login, None);
    assert_eq!(desk.take_steps(), [Step::Crypto]);
    Ok(())
}
