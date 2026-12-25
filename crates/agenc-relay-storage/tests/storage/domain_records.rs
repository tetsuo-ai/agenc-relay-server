//! Persisted-domain body codecs: golden vectors, round trips, and rejections.

use std::error::Error;

use agenc_relay_domain::{
    ChannelKeyVerifier, ChannelModes, ChannelNameValue, DirectMessagePolicy, DisplayNameValue,
    DomainError, DurableAccount, DurableChannel, DurableInvite, DurableListEntry,
    DurableMembership, DurableSession, DurableTopic, GuestDirectMessagePolicy, HistoryPolicy,
    MAX_CHANNELS_PER_SESSION, MAX_CONTACTS_PER_ACCOUNT, MAX_MASK_ENTRIES_PER_LIST,
    MAX_RESERVED_NICKNAMES, NicknameValue, PersistencePolicy, PresencePolicy, Principal, Role,
    Visibility,
};
use agenc_relay_storage::{
    AccountRecordBody, ChannelNameRecordBody, ChannelRecordBody, LIVE_RECORD_KIND,
    MAX_ACCOUNT_RECORD_BODY_BYTES, MAX_CHANNEL_NAME_RECORD_BODY_BYTES,
    MAX_CHANNEL_RECORD_BODY_BYTES, MAX_SESSION_RECORD_BODY_BYTES, PersistentRecordValue,
    SessionRecordBody, StorageError, TableId,
};
use agenc_relay_types::{
    AccountDevice, AccountId, AccountRandomId, ChannelInstanceId, DeviceId, DeviceList, EntryId,
    Generation, InviteId, MAX_DEVICES_PER_ACCOUNT, MessageId, PublicCloak, Revision, ServerId,
    SessionId, UserId, UtcSecond,
};

/// Returns the smallest valid live body for a strict domain table, or an empty body for
/// tables whose live bodies remain opaque to storage.
pub(crate) fn live_body(table: TableId, seed: u8) -> Result<Vec<u8>, StorageError> {
    match table {
        TableId::Account => AccountRecordBody::encode(&minimal_account(seed)?),
        TableId::Session => SessionRecordBody::encode(&minimal_session(seed)?),
        TableId::Channel => ChannelRecordBody::encode(&minimal_channel(seed)?),
        _ => Ok(Vec::new()),
    }
}

pub(crate) fn channel_name_body(seed: u8, spelling: &str) -> Result<Vec<u8>, StorageError> {
    let name = ChannelNameValue::parse(spelling).map_err(|_| StorageError::InvalidEncoding)?;
    ChannelNameRecordBody::encode(ChannelInstanceId::from_bytes([seed; 16]), &name)
}

fn minimal_session(seed: u8) -> Result<DurableSession, StorageError> {
    Ok(DurableSession {
        session_id: SessionId::from_bytes([seed; 16]),
        user_id: UserId::from_bytes([seed.wrapping_add(1); 16]),
        home_server_id: ServerId::from_bytes([seed.wrapping_add(2); 16]),
        account_id: Some(account_id(seed)),
        device: None,
        account_session_generation: quantity(Generation::new(1))?,
        nickname: NicknameValue::parse("fixture").map_err(|_| StorageError::InvalidEncoding)?,
        display_name: DisplayNameValue::prepare("Fixture")
            .map_err(|_| StorageError::InvalidEncoding)?,
        public_cloak: PublicCloak::parse("aaaaaaaaaa", "bbbbbbbbbbbbbbbb")
            .map_err(|_| StorageError::InvalidEncoding)?,
        away: None,
        joined_channels: Vec::new(),
        created_at_utc: UtcSecond::from_unix_seconds(1),
        revision: quantity(Revision::new(1))?,
    })
}

fn set(bytes: &mut [u8], index: usize, value: u8) -> Result<(), StorageError> {
    *bytes.get_mut(index).ok_or(StorageError::InvalidEncoding)? = value;
    Ok(())
}

fn account_id(seed: u8) -> AccountId {
    AccountRandomId::from_bytes([seed; 16]).to_account_id()
}

fn quantity<T>(value: Result<T, agenc_relay_types::ValidationError>) -> Result<T, StorageError> {
    value.map_err(|_| StorageError::InvalidEncoding)
}

fn minimal_account(seed: u8) -> Result<DurableAccount, StorageError> {
    Ok(DurableAccount {
        account_id: account_id(seed),
        root: [seed.wrapping_add(1); 32],
        roster_number: 0,
        devices: DeviceList::default(),
        label: None,
        presence: PresencePolicy::Private,
        guest_direct_messages: GuestDirectMessagePolicy::Allow,
        direct_messages: DirectMessagePolicy::Allow,
        contacts: Vec::new(),
        reserved_nicknames: Vec::new(),
        session_generation: quantity(Generation::new(1))?,
        revision: quantity(Revision::new(1))?,
        admin_suspension_expires_at: None,
    })
}

fn minimal_channel(seed: u8) -> Result<DurableChannel, StorageError> {
    Ok(DurableChannel {
        channel_id: ChannelInstanceId::from_bytes([seed; 16]),
        name: ChannelNameValue::parse("#fixture").map_err(|_| StorageError::InvalidEncoding)?,
        visibility: Visibility::Listed,
        persistence: PersistencePolicy::Registered,
        creator: Principal::Account(account_id(seed)),
        created_at: UtcSecond::from_unix_seconds(1),
        revision: quantity(Revision::new(1))?,
        modes: ChannelModes::default(),
        key_verifier: None,
        member_limit: None,
        topic: None,
        memberships: Vec::new(),
        role_grants: vec![(account_id(seed), Role::Owner)],
        bans: Vec::new(),
        exceptions: Vec::new(),
        invite_exceptions: Vec::new(),
        invites: Vec::new(),
        history: HistoryPolicy::Off,
        admin_quarantined: false,
    })
}

fn replace_encoded_text(bytes: &mut [u8], before: &str, after: &str) -> Result<(), StorageError> {
    assert_eq!(before.len(), after.len());
    let offsets = bytes
        .windows(before.len())
        .enumerate()
        .filter_map(|(offset, bytes)| (bytes == before.as_bytes()).then_some(offset))
        .collect::<Vec<_>>();
    assert_eq!(offsets.len(), 1);
    let offset = *offsets.first().ok_or(StorageError::InvalidEncoding)?;
    bytes
        .get_mut(offset..offset + after.len())
        .ok_or(StorageError::InvalidEncoding)?
        .copy_from_slice(after.as_bytes());
    Ok(())
}

#[test]
fn channel_codec_rejects_invalid_topic_text() -> Result<(), StorageError> {
    for invalid in [
        "bad\ntext",
        "bad\rtext",
        "bad\0text",
        "bad\u{1b}text",
        "bad\u{7f}text",
    ] {
        let mut channel = minimal_channel(73)?;
        let placeholder = "x".repeat(invalid.len());
        channel.topic = Some(DurableTopic {
            text: placeholder.clone(),
            message_id: MessageId::from_bytes([74; 16]),
            setter: UserId::from_bytes([75; 16]),
            set_at: UtcSecond::from_unix_seconds(1),
        });
        let mut bytes = ChannelRecordBody::encode(&channel)?;
        replace_encoded_text(&mut bytes, &placeholder, invalid)?;
        assert_eq!(
            ChannelRecordBody::decode(&bytes).map(|_| ()),
            Err(StorageError::InvalidEncoding)
        );
        channel
            .topic
            .as_mut()
            .ok_or(StorageError::InvalidEncoding)?
            .text = invalid.to_owned();
        assert!(ChannelRecordBody::encode(&channel).is_err());
    }
    Ok(())
}

#[test]
fn channel_codec_rejects_an_empty_topic() -> Result<(), StorageError> {
    let mut channel = minimal_channel(73)?;
    channel.topic = Some(DurableTopic {
        text: String::new(),
        message_id: MessageId::from_bytes([74; 16]),
        setter: UserId::from_bytes([75; 16]),
        set_at: UtcSecond::from_unix_seconds(1),
    });
    assert!(ChannelRecordBody::encode(&channel).is_err());
    Ok(())
}

#[test]
fn channel_codec_rejects_invalid_or_noncanonical_masks_in_every_list() -> Result<(), StorageError> {
    for invalid in [
        "$n:a\nb",
        "$n:a\tb",
        "$n:ABC",
        "$n:a**b",
        "$q:$n:ABC",
        "$q:$c:a**b",
        "$q:$q:$n:a",
        "$x:abc",
        "$a:bad",
        "$u:bad",
    ] {
        for list in 0..3 {
            let mut channel = minimal_channel(73)?;
            let placeholder = format!("$n:{}", "x".repeat(invalid.len() - 3));
            let entries = match list {
                0 => &mut channel.bans,
                1 => &mut channel.exceptions,
                _ => &mut channel.invite_exceptions,
            };
            entries.push(DurableListEntry {
                entry_id: EntryId::from_bytes([76; 16]),
                mask: placeholder.clone(),
                setter: channel.creator,
                created_at: channel.created_at,
            });
            let mut bytes = ChannelRecordBody::encode(&channel)?;
            replace_encoded_text(&mut bytes, &placeholder, invalid)?;
            assert_eq!(
                ChannelRecordBody::decode(&bytes).map(|_| ()),
                Err(StorageError::InvalidEncoding)
            );
            let entries = match list {
                0 => &mut channel.bans,
                1 => &mut channel.exceptions,
                _ => &mut channel.invite_exceptions,
            };
            entries
                .first_mut()
                .ok_or(StorageError::InvalidEncoding)?
                .mask = invalid.to_owned();
            assert!(ChannelRecordBody::encode(&channel).is_err());
        }
    }
    Ok(())
}

#[test]
fn channel_codec_preserves_valid_topic_and_mask_forms() -> Result<(), Box<dyn Error>> {
    let masks = [
        format!("$a:{}", account_id(73).random().to_text()),
        format!("$u:{}", UserId::from_bytes([74; 16]).to_base64url()),
        "$n:a*b?".to_owned(),
        "$c:AbC*".to_owned(),
    ];
    for topic in ["a\tb", "café"] {
        for mask in masks
            .iter()
            .flat_map(|mask| [mask.clone(), format!("$q:{mask}")])
        {
            let mut channel = minimal_channel(73)?;
            channel.topic = Some(DurableTopic {
                text: topic.to_owned(),
                message_id: MessageId::from_bytes([74; 16]),
                setter: UserId::from_bytes([75; 16]),
                set_at: channel.created_at,
            });
            channel.bans.push(DurableListEntry {
                entry_id: EntryId::from_bytes([76; 16]),
                mask: mask.clone(),
                setter: channel.creator,
                created_at: channel.created_at,
            });
            let encoded = ChannelRecordBody::encode(&channel)?;
            let restored = ChannelRecordBody::decode(&encoded)?;
            assert_eq!(
                restored
                    .topic
                    .as_ref()
                    .ok_or(StorageError::InvalidEncoding)?
                    .text,
                topic
            );
            assert_eq!(
                restored
                    .bans
                    .first()
                    .ok_or(StorageError::InvalidEncoding)?
                    .mask,
                mask
            );
            assert_eq!(ChannelRecordBody::encode(&restored)?, encoded);
        }
    }
    Ok(())
}

fn full_account() -> Result<DurableAccount, Box<dyn Error>> {
    let mut contacts: Vec<AccountId> = (1..=3_u8).map(account_id).collect();
    contacts.sort();
    let device = |seed: u8| AccountDevice {
        leaf_hash: [seed; 32],
        login_hash: [seed.wrapping_add(100); 32],
    };
    Ok(DurableAccount {
        account_id: account_id(9),
        root: [45; 32],
        roster_number: 6,
        devices: DeviceList::new(vec![device(46), device(47)])?,
        label: Some(agenc_relay_domain::AccountLabelValue::parse("Alice.9")?),
        presence: PresencePolicy::Public,
        guest_direct_messages: GuestDirectMessagePolicy::Deny,
        direct_messages: DirectMessagePolicy::Contacts,
        contacts,
        reserved_nicknames: vec![NicknameValue::parse("Alice")?, NicknameValue::parse("bob")?],
        session_generation: Generation::new(7)?,
        revision: Revision::new(42)?,
        admin_suspension_expires_at: Some(UtcSecond::from_unix_seconds(1_700_000_100)),
    })
}

fn full_channel() -> Result<DurableChannel, Box<dyn Error>> {
    let entry = |seed: u8, mask: &str| -> Result<DurableListEntry, Box<dyn Error>> {
        Ok(DurableListEntry {
            entry_id: EntryId::from_bytes([seed; 16]),
            mask: mask.to_owned(),
            setter: Principal::Guest(UserId::from_bytes([seed; 16])),
            created_at: UtcSecond::from_unix_seconds(u64::from(seed)),
        })
    };
    Ok(DurableChannel {
        channel_id: ChannelInstanceId::from_bytes([3; 16]),
        name: ChannelNameValue::parse("#Full-Channel")?,
        visibility: Visibility::Secret,
        persistence: PersistencePolicy::Registered,
        creator: Principal::Account(account_id(1)),
        created_at: UtcSecond::from_unix_seconds(1_700_000_000),
        revision: Revision::new(99)?,
        modes: ChannelModes {
            invite_only: true,
            moderated: true,
            topic_protected: false,
            join_key: true,
        },
        key_verifier: Some(ChannelKeyVerifier::new([14; 16], [15; 32])),
        member_limit: Some(512),
        topic: Some(DurableTopic {
            text: "topic text".to_owned(),
            message_id: MessageId::from_bytes([5; 16]),
            setter: UserId::from_bytes([6; 16]),
            set_at: UtcSecond::from_unix_seconds(1_700_000_001),
        }),
        memberships: Vec::new(),
        role_grants: vec![(account_id(1), Role::Owner), (account_id(2), Role::Voice)],
        bans: vec![entry(10, "$q:$n:spam*")?, entry(11, "$c:*.example")?],
        exceptions: vec![entry(12, "$u:AAAAAAAAAAAAAAAAAAAAAA")?],
        invite_exceptions: vec![entry(13, "$a:a_AQEBAQEBAQEBAQEBAQEBAQ")?],
        invites: Vec::new(),
        history: HistoryPolicy::Off,
        admin_quarantined: true,
    })
}

fn complete_channel() -> Result<DurableChannel, Box<dyn Error>> {
    let mut channel = full_channel()?;
    channel.memberships = vec![
        DurableMembership {
            user_id: UserId::from_bytes([20; 16]),
            account_id: Some(account_id(1)),
            session_role: Role::Member,
            effective_role: Role::Owner,
            membership_revision: Revision::new(80)?,
            joined_at: UtcSecond::from_unix_seconds(1_700_000_010),
        },
        DurableMembership {
            user_id: UserId::from_bytes([21; 16]),
            account_id: Some(account_id(2)),
            session_role: Role::Member,
            effective_role: Role::Voice,
            membership_revision: Revision::new(90)?,
            joined_at: UtcSecond::from_unix_seconds(1_700_000_020),
        },
    ];
    channel.invites = vec![DurableInvite {
        invite_id: InviteId::from_bytes([30; 16]),
        target: Principal::Account(account_id(2)),
        inviter: UserId::from_bytes([20; 16]),
        creation_revision: Revision::new(99)?,
        expires_at_utc: UtcSecond::from_unix_seconds(1_700_000_600),
    }];
    Ok(channel)
}

fn full_session() -> Result<DurableSession, Box<dyn Error>> {
    Ok(DurableSession {
        session_id: SessionId::from_bytes([40; 16]),
        user_id: UserId::from_bytes([41; 16]),
        home_server_id: ServerId::from_bytes([42; 16]),
        account_id: Some(account_id(1)),
        device: Some(DeviceId::from_bytes([43; 16])),
        account_session_generation: Generation::new(7)?,
        nickname: NicknameValue::parse("Alice")?,
        display_name: DisplayNameValue::prepare("Alice Example")?,
        public_cloak: PublicCloak::parse("abcdefghij", "abcdefghijklmnop")?,
        away: Some("reviewing storage".to_owned()),
        joined_channels: vec![
            ChannelInstanceId::from_bytes([3; 16]),
            ChannelInstanceId::from_bytes([4; 16]),
        ],
        created_at_utc: UtcSecond::from_unix_seconds(1_700_000_000),
        revision: Revision::new(99)?,
    })
}

/// A full database has no room for a larger row, but its accounts can be suspended.
#[test]
fn an_account_takes_the_same_space_with_and_without_a_suspension() -> Result<(), Box<dyn Error>> {
    let mut account = minimal_account(7)?;
    let mut free = AccountRecordBody::encode(&account)?;
    account.admin_suspension_expires_at = Some(UtcSecond::from_unix_seconds(20));
    assert_eq!(AccountRecordBody::encode(&account)?.len(), free.len());
    *free.last_mut().ok_or("no body")? = 1;
    assert!(AccountRecordBody::decode(&free).is_err());
    Ok(())
}

#[test]
fn minimal_bodies_match_their_golden_vectors() -> Result<(), Box<dyn Error>> {
    let account = AccountRecordBody::encode(&minimal_account(7)?)?;
    let mut expected = vec![0, 1];
    expected.extend_from_slice(&[7; 16]);
    expected.extend_from_slice(&[8; 32]);
    expected.extend_from_slice(&0_u64.to_be_bytes());
    expected.extend_from_slice(&0_u32.to_be_bytes());
    expected.extend_from_slice(&[0, 1, 0, 0]);
    expected.extend_from_slice(&[0; 4]);
    expected.extend_from_slice(&[0; 4]);
    expected.extend_from_slice(&1_u64.to_be_bytes());
    expected.extend_from_slice(&1_u64.to_be_bytes());
    expected.extend_from_slice(&[0; 9]);
    assert_eq!(account, expected);
    assert_eq!(account.len(), 99);

    let session = SessionRecordBody::encode(&minimal_session(7)?)?;
    let mut expected = vec![0, 1];
    expected.extend_from_slice(&[7; 16]);
    expected.extend_from_slice(&[8; 16]);
    expected.extend_from_slice(&[9; 16]);
    expected.push(1);
    expected.extend_from_slice(&[7; 16]);
    expected.push(0);
    expected.extend_from_slice(&1_u64.to_be_bytes());
    expected.extend_from_slice(&7_u32.to_be_bytes());
    expected.extend_from_slice(b"fixture");
    expected.extend_from_slice(&7_u32.to_be_bytes());
    expected.extend_from_slice(b"Fixture");
    expected.extend_from_slice(b"aaaaaaaaaa");
    expected.extend_from_slice(b"bbbbbbbbbbbbbbbb");
    expected.push(0);
    expected.extend_from_slice(&0_u32.to_be_bytes());
    expected.extend_from_slice(&1_u64.to_be_bytes());
    expected.extend_from_slice(&1_u64.to_be_bytes());
    assert_eq!(session, expected);
    assert_eq!(session.len(), 145);

    let channel = ChannelRecordBody::encode(&minimal_channel(7)?)?;
    let mut expected = vec![0, 1];
    expected.extend_from_slice(&[7; 16]);
    expected.extend_from_slice(&8_u32.to_be_bytes());
    expected.extend_from_slice(b"#fixture");
    expected.extend_from_slice(&[0, 1]);
    expected.push(1);
    expected.extend_from_slice(&[7; 16]);
    expected.extend_from_slice(&1_u64.to_be_bytes());
    expected.extend_from_slice(&1_u64.to_be_bytes());
    expected.extend_from_slice(&[0b0100, 0, 0, 0]);
    expected.extend_from_slice(&0_u32.to_be_bytes());
    expected.extend_from_slice(&1_u32.to_be_bytes());
    expected.extend_from_slice(&[7; 16]);
    expected.push(5);
    expected.extend_from_slice(&[0; 18]);
    assert_eq!(channel, expected);
    assert_eq!(channel.len(), 112);

    Ok(())
}

#[test]
fn full_bodies_round_trip_and_admit_through_the_envelope() -> Result<(), Box<dyn Error>> {
    let account = full_account()?;
    let encoded = AccountRecordBody::encode(&account)?;
    assert!(AccountRecordBody::decode(&encoded)? == account);
    PersistentRecordValue::new(
        TableId::Account,
        LIVE_RECORD_KIND,
        42,
        7,
        None,
        Vec::new(),
        encoded,
    )?;

    let session = full_session()?;
    let encoded = SessionRecordBody::encode(&session)?;
    assert!(SessionRecordBody::decode(&encoded)? == session);
    PersistentRecordValue::new(
        TableId::Session,
        LIVE_RECORD_KIND,
        99,
        1,
        None,
        Vec::new(),
        encoded,
    )?;

    let channel = complete_channel()?;
    let encoded = ChannelRecordBody::encode(&channel)?;
    assert!(ChannelRecordBody::decode(&encoded)? == channel);
    PersistentRecordValue::new(
        TableId::Channel,
        LIVE_RECORD_KIND,
        99,
        0,
        None,
        Vec::new(),
        encoded,
    )?;

    Ok(())
}

#[test]
fn channel_body_carries_a_key_verifier_exactly_with_the_join_key_mode() -> Result<(), Box<dyn Error>>
{
    for channel in [minimal_channel(7)?, full_channel()?] {
        assert_eq!(
            ChannelRecordBody::decode(&ChannelRecordBody::encode(&channel)?)?,
            channel
        );
    }

    let mut missing = full_channel()?;
    missing.key_verifier = None;
    assert_eq!(
        ChannelRecordBody::encode(&missing),
        Err(StorageError::LimitExceeded)
    );
    let mut stray = minimal_channel(7)?;
    stray.key_verifier = Some(ChannelKeyVerifier::new([1; 16], [2; 32]));
    assert_eq!(
        ChannelRecordBody::encode(&stray),
        Err(StorageError::LimitExceeded)
    );
    Ok(())
}

#[test]
fn channel_name_body_requires_an_explicit_channel_identity() -> Result<(), Box<dyn Error>> {
    let channel_id = ChannelInstanceId::from_bytes([70; 16]);
    let name = ChannelNameValue::parse("#Stable-Name")?;
    let encoded = ChannelNameRecordBody::encode(channel_id, &name)?;
    let decoded = ChannelNameRecordBody::decode(&encoded)?;
    assert_eq!(decoded.channel_id, channel_id);
    assert!(decoded.name == name);

    assert!(ChannelNameRecordBody::decode(b"#Stable-Name").is_err());

    let mut trailing = encoded;
    trailing.push(0);
    assert!(matches!(
        ChannelNameRecordBody::decode(&trailing),
        Err(StorageError::InvalidEncoding)
    ));
    assert!(matches!(
        ChannelNameRecordBody::decode(&[0; MAX_CHANNEL_NAME_RECORD_BODY_BYTES + 1]),
        Err(StorageError::LimitExceeded)
    ));
    Ok(())
}

#[test]
fn every_strict_table_rejects_truncation_trailing_bytes_version_and_opaque_bodies()
-> Result<(), Box<dyn Error>> {
    let bodies = [
        (
            TableId::Account,
            AccountRecordBody::encode(&full_account()?)?,
        ),
        (
            TableId::Session,
            SessionRecordBody::encode(&full_session()?)?,
        ),
        (
            TableId::Channel,
            ChannelRecordBody::encode(&complete_channel()?)?,
        ),
    ];
    for (table, encoded) in bodies {
        let admit = |body: Vec<u8>| {
            PersistentRecordValue::new(table, LIVE_RECORD_KIND, 1, 1, None, Vec::new(), body)
                .map(|_| ())
        };
        assert!(admit(encoded.clone()).is_ok());
        for cut in 0..encoded.len() {
            assert_eq!(
                admit(encoded.get(..cut).unwrap_or_default().to_vec()),
                Err(StorageError::InvalidEncoding),
                "truncation at {cut} admitted for {table:?}"
            );
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(admit(trailing), Err(StorageError::InvalidEncoding));
        let mut wrong_version = encoded.clone();
        set(&mut wrong_version, 1, 0xff)?;
        assert_eq!(admit(wrong_version), Err(StorageError::UnsupportedVersion));
        assert_eq!(admit(vec![1]), Err(StorageError::InvalidEncoding));
        assert_eq!(admit(Vec::new()), Err(StorageError::InvalidEncoding));
    }
    Ok(())
}

#[test]
fn decoders_reject_each_closed_enum_ordering_and_ceiling_violation() -> Result<(), Box<dyn Error>> {
    let mut account = full_account()?;
    account.contacts.reverse();
    assert_eq!(
        AccountRecordBody::encode(&account),
        Err(StorageError::LimitExceeded)
    );
    let encoded = AccountRecordBody::encode(&full_account()?)?;
    let mut bad_presence = encoded.clone();
    let presence_offset = 2 + 16 + 32 + 8 + 4 + 2 * 64 + 1 + 4 + "Alice.9".len();
    set(&mut bad_presence, presence_offset, 9)?;
    assert_eq!(
        AccountRecordBody::decode(&bad_presence),
        Err(StorageError::InvalidEncoding)
    );
    let mut oversized = full_account()?;
    oversized.contacts = (0..=MAX_CONTACTS_PER_ACCOUNT)
        .map(|index| {
            let [high, low] = u16::try_from(index).unwrap_or(u16::MAX).to_be_bytes();
            let mut bytes = [0_u8; 16];
            bytes[0] = high;
            bytes[1] = low;
            AccountRandomId::from_bytes(bytes).to_account_id()
        })
        .collect();
    assert_eq!(
        AccountRecordBody::encode(&oversized),
        Err(StorageError::LimitExceeded)
    );
    let mut too_many_nicknames = full_account()?;
    too_many_nicknames.reserved_nicknames = (0..=MAX_RESERVED_NICKNAMES)
        .map(|index| NicknameValue::parse(&format!("nick{index}")))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(
        AccountRecordBody::encode(&too_many_nicknames),
        Err(StorageError::LimitExceeded)
    );
    assert_eq!(
        AccountRecordBody::decode(&vec![0; MAX_ACCOUNT_RECORD_BODY_BYTES + 1]),
        Err(StorageError::LimitExceeded)
    );

    let mut unsorted_session = full_session()?;
    unsorted_session.joined_channels.reverse();
    assert_eq!(
        SessionRecordBody::encode(&unsorted_session),
        Err(StorageError::LimitExceeded)
    );
    let mut empty_away = full_session()?;
    empty_away.away = Some(String::new());
    assert_eq!(
        SessionRecordBody::encode(&empty_away),
        Err(StorageError::LimitExceeded)
    );
    let mut guest_generation = full_session()?;
    guest_generation.account_id = None;
    guest_generation.device = None;
    assert_eq!(
        SessionRecordBody::encode(&guest_generation),
        Err(StorageError::LimitExceeded)
    );
    let mut zero_revision = full_session()?;
    zero_revision.revision = Revision::new(0)?;
    assert_eq!(
        SessionRecordBody::encode(&zero_revision),
        Err(StorageError::LimitExceeded)
    );
    assert_eq!(
        SessionRecordBody::decode(&vec![0; MAX_SESSION_RECORD_BODY_BYTES + 1]),
        Err(StorageError::LimitExceeded)
    );

    let mut ephemeral = minimal_channel(7)?;
    ephemeral.persistence = PersistencePolicy::Ephemeral;
    ephemeral.role_grants.clear();
    assert_eq!(
        ChannelRecordBody::encode(&ephemeral),
        Err(StorageError::LimitExceeded)
    );
    ephemeral.memberships.push(DurableMembership {
        user_id: UserId::from_bytes([8; 16]),
        account_id: None,
        session_role: Role::Owner,
        effective_role: Role::Owner,
        membership_revision: Revision::new(1)?,
        joined_at: UtcSecond::from_unix_seconds(1),
    });
    assert!(ChannelRecordBody::encode(&ephemeral).is_ok());
    let mut too_many_bans = full_channel()?;
    too_many_bans.bans = (0..=MAX_MASK_ENTRIES_PER_LIST)
        .map(|index| DurableListEntry {
            entry_id: EntryId::from_bytes([1; 16]),
            mask: format!("$n:m{index}"),
            setter: Principal::Guest(UserId::from_bytes([1; 16])),
            created_at: UtcSecond::from_unix_seconds(1),
        })
        .collect();
    assert_eq!(
        ChannelRecordBody::encode(&too_many_bans),
        Err(StorageError::LimitExceeded)
    );
    let encoded = ChannelRecordBody::encode(&full_channel()?)?;
    let mut bad_modes = encoded.clone();
    let modes_offset = 2 + 16 + 4 + "#Full-Channel".len() + 3 + 17 + 8 + 8;
    set(&mut bad_modes, modes_offset, 0b1_0000)?;
    assert_eq!(
        ChannelRecordBody::decode(&bad_modes),
        Err(StorageError::InvalidEncoding)
    );
    // Nobody is given the role that everybody has.
    let mut granted = full_channel()?;
    let holder = account_id(77);
    granted.role_grants = vec![(holder, Role::Operator)];
    let mut encoded = ChannelRecordBody::encode(&granted)?;
    let id = holder.random();
    let at = encoded.windows(16).position(|bytes| bytes == id.as_bytes());
    set(&mut encoded, at.ok_or("no grant")? + 16, 0)?;
    assert_eq!(
        ChannelRecordBody::decode(&encoded),
        Err(StorageError::InvalidEncoding)
    );
    granted.role_grants = vec![(holder, Role::Member)];
    assert_eq!(
        ChannelRecordBody::encode(&granted),
        Err(StorageError::LimitExceeded)
    );
    assert_eq!(
        ChannelRecordBody::decode(&vec![0; MAX_CHANNEL_RECORD_BODY_BYTES + 1]),
        Err(StorageError::LimitExceeded)
    );

    Ok(())
}

#[test]
fn body_ceilings_are_derived_from_the_domain_limits() {
    assert_eq!(MAX_ACCOUNT_RECORD_BODY_BYTES, 17_339);
    assert_eq!(MAX_SESSION_RECORD_BODY_BYTES, 4_599);
    assert_eq!(MAX_CHANNEL_RECORD_BODY_BYTES, 4_775_789);
}

/// Distinct identifiers in ascending order.
fn many_ids(count: usize) -> impl Iterator<Item = [u8; 16]> {
    (0..count).map(|index| {
        let mut bytes = [0_u8; 16];
        bytes[..8].copy_from_slice(&(index as u64).to_be_bytes());
        bytes
    })
}

#[test]
fn the_largest_account_and_session_fit_their_ceilings_exactly() -> Result<(), Box<dyn Error>> {
    let mut account = full_account()?;
    account.label = Some(agenc_relay_domain::AccountLabelValue::parse(
        &"a".repeat(32),
    )?);
    account.devices = DeviceList::new(
        (0..MAX_DEVICES_PER_ACCOUNT)
            .map(|index| {
                let seed = u8::try_from(index)?;
                Ok(AccountDevice {
                    leaf_hash: [seed; 32],
                    login_hash: [seed; 32],
                })
            })
            .collect::<Result<_, std::num::TryFromIntError>>()?,
    )?;
    account.contacts = many_ids(MAX_CONTACTS_PER_ACCOUNT)
        .map(|id| AccountRandomId::from_bytes(id).to_account_id())
        .collect();
    account.reserved_nicknames = (0..MAX_RESERVED_NICKNAMES)
        .map(|index| NicknameValue::parse(&format!("{}{index}", "n".repeat(31))))
        .collect::<Result<_, _>>()?;
    let encoded = AccountRecordBody::encode(&account)?;
    assert_eq!(encoded.len(), MAX_ACCOUNT_RECORD_BODY_BYTES);
    assert!(AccountRecordBody::decode(&encoded)? == account);

    let mut session = full_session()?;
    session.nickname = NicknameValue::parse(&"n".repeat(32))?;
    session.display_name = DisplayNameValue::prepare(&"d".repeat(64))?;
    session.away = Some("a".repeat(256));
    session.joined_channels = many_ids(MAX_CHANNELS_PER_SESSION)
        .map(ChannelInstanceId::from_bytes)
        .collect();
    let encoded = SessionRecordBody::encode(&session)?;
    assert_eq!(encoded.len(), MAX_SESSION_RECORD_BODY_BYTES);
    assert!(SessionRecordBody::decode(&encoded)? == session);
    Ok(())
}

#[test]
fn a_persisted_session_rebuilds_only_from_a_consistent_record() -> Result<(), Box<dyn Error>> {
    assert!(full_session()?.into_state().is_ok());
    let mut unsorted = full_session()?;
    unsorted.joined_channels.reverse();
    assert_eq!(
        unsorted.into_state().err(),
        Some(DomainError::InvalidArgument),
        "unsorted channels"
    );
    let mut guest_with_generation = full_session()?;
    guest_with_generation.account_id = None;
    guest_with_generation.device = None;
    assert_eq!(
        guest_with_generation.into_state().err(),
        Some(DomainError::InvalidArgument),
        "a guest with an account generation"
    );
    let mut account_without_generation = full_session()?;
    account_without_generation.account_session_generation = Generation::new(0)?;
    assert_eq!(
        account_without_generation.into_state().err(),
        Some(DomainError::InvalidArgument),
        "an account without a generation"
    );
    let mut guest_with_device = full_session()?;
    guest_with_device.account_id = None;
    guest_with_device.account_session_generation = Generation::new(0)?;
    assert_eq!(
        guest_with_device.into_state().err(),
        Some(DomainError::InvalidArgument),
        "a guest with a device"
    );
    Ok(())
}

#[test]
fn a_channel_record_needs_live_membership_and_invite_revisions() -> Result<(), Box<dyn Error>> {
    assert!(ChannelRecordBody::encode(&complete_channel()?).is_ok());
    let mut unborn_membership = complete_channel()?;
    if let Some(membership) = unborn_membership.memberships.first_mut() {
        membership.membership_revision = Revision::new(0)?;
    }
    assert_eq!(
        ChannelRecordBody::encode(&unborn_membership),
        Err(StorageError::LimitExceeded),
        "a membership at revision zero"
    );
    let mut unborn_invite = complete_channel()?;
    if let Some(invite) = unborn_invite.invites.first_mut() {
        invite.creation_revision = Revision::new(0)?;
    }
    assert_eq!(
        ChannelRecordBody::encode(&unborn_invite),
        Err(StorageError::LimitExceeded),
        "an invite created at revision zero"
    );
    Ok(())
}
