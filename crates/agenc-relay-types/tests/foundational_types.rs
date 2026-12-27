#![forbid(unsafe_code)]

//! What the shared values accept, and that the registries are those of the protocols.

use std::error::Error;
use std::hash::{BuildHasher, Hash, RandomState};

use agenc_relay_types::{
    AccountDevice, AccountId, AccountLabel, AccountRandomId, BoundedUtf8, ChannelInstanceId,
    ChannelName, ControlPolicy, DatabaseId, DeviceId, DeviceList, DisplayName, ENUM_REGISTRY,
    EntropyError, EntropySource, EntryId, EnumEntry, EventId, Generation, InviteId,
    MAX_DEVICES_PER_ACCOUNT, MAX_GLOB_BYTES, MAX_TYPED_MASK_BYTES, MaskSubject, MessageId,
    MonotonicTick, NetworkId, Nickname, NormalizedLogin, OperatorId, OriginId, PublicCloak,
    PublicErrorCode, RecoveryEpoch, RequestId, Revision, STANDARD_REPLY_CODES, ServerId,
    ServerIncarnation, ServerName, SessionId, TransactionId, TypedMask, UserId, UtcMillisecond,
    UtcSecond, ValidationError, validate_dns_name,
};

fn device(leaf: [u8; 32]) -> AccountDevice {
    AccountDevice {
        leaf_hash: leaf,
        login_hash: [9; 32],
    }
}

/// A device whose identity consists of `front` and whose leaf hash ends in `back`.
fn device_from(front: u8, back: u8) -> AccountDevice {
    let mut leaf = [front; 32];
    leaf[16..].fill(back);
    device(leaf)
}

#[test]
fn a_device_is_named_by_the_front_of_its_leaf_hash() {
    let mut leaf = [0; 32];
    for (index, byte) in leaf.iter_mut().enumerate() {
        *byte = u8::try_from(index).unwrap();
    }
    let id = device(leaf).id();
    assert_eq!(id.as_bytes(), &leaf[..16]);
    assert_eq!(id, DeviceId::from_bytes(*id.as_bytes()));
    assert_eq!(device_from(3, 1).id(), device_from(3, 2).id());
    assert_eq!(format!("{id:?}"), "DeviceId([redacted])");
    assert_eq!(
        format!("{:?}", DeviceList::new(vec![device(leaf)]).unwrap()),
        "DeviceList([AccountDevice([redacted])])"
    );
}

#[test]
fn a_device_list_has_at_most_16_devices_in_order_and_none_twice() {
    let devices: Vec<_> = (0..17).map(|index| device_from(index, 0)).collect();
    let full = DeviceList::new(devices[..MAX_DEVICES_PER_ACCOUNT].to_vec()).unwrap();
    assert_eq!(full.as_slice(), &devices[..16]);
    assert_eq!(full.get(devices[15].id()), Some(&devices[15]));
    assert_eq!(full.get(devices[16].id()), None);
    assert_eq!(
        DeviceList::new(devices.clone()),
        Err(ValidationError::TooLong)
    );
    assert_eq!(DeviceList::new(Vec::new()), Ok(DeviceList::default()));

    for refused in [
        vec![devices[1], devices[0]],
        vec![devices[1], devices[1]],
        // Sorted by leaf hash, but both devices have the same identity.
        vec![device_from(1, 0), device_from(1, 1)],
    ] {
        assert_eq!(DeviceList::new(refused), Err(ValidationError::NonCanonical));
    }
}

struct IncrementingEntropy(u8);

impl EntropySource for IncrementingEntropy {
    fn fill_exact(&mut self, destination: &mut [u8]) -> Result<(), EntropyError> {
        for byte in destination {
            *byte = self.0;
            self.0 = self.0.wrapping_add(1);
        }
        Ok(())
    }
}

macro_rules! round_trip_identifier {
    ($type:ty, $size:expr) => {{
        let value = <$type>::from_bytes([$size; std::mem::size_of::<$type>()]);
        let encoded = value.to_base64url();
        assert_eq!(<$type>::parse(&encoded)?, value);
    }};
}

#[test]
fn the_enumerations_are_those_of_the_registry() {
    let registry = include_str!("../../../protocol/federation.registry");
    let lines: Vec<_> = registry
        .lines()
        .filter_map(|line| line.strip_prefix("enum|"))
        .collect();
    let of_the_relay: Vec<_> = ENUM_REGISTRY
        .iter()
        .map(|descriptor| {
            let entry = |entry: &EnumEntry| format!("{}={}", entry.name, entry.value);
            let entries: Vec<_> = descriptor.entries.iter().map(entry).collect();
            format!("{}|{}", descriptor.name, entries.join(","))
        })
        .collect();
    assert_eq!(of_the_relay, lines);
}

#[test]
fn an_enumeration_has_no_other_numbers_than_the_registry() {
    let mut checked = 0;
    macro_rules! check {
        ($($name:ident)*) => {$({
            let name = stringify!($name);
            let descriptor = ENUM_REGISTRY.iter().find(|descriptor| descriptor.name == name);
            let entries = descriptor.expect(name).entries;
            for number in 0..=u16::MAX {
                let is_known = entries.iter().any(|entry| entry.value == number);
                let value = agenc_relay_types::$name::from_wire(number);
                let again = value.map(agenc_relay_types::$name::wire_value).ok();
                assert_eq!(again, is_known.then_some(number), "{name}");
            }
            checked += 1;
        })*};
    }
    check!(
        ChannelMode
        FederationAwayKind
        FederationEventKind
        FederationHistoryPolicy
        FederationInviteRemovalKind
        FederationMaskKind
        FederationMessageKind
        FederationOpcode
        FederationPersistence
        FederationProjectionKind
        FederationResultKind
        FederationRoleLevel
        FederationRole
        FederationSessionHideKind
        FederationVisibility
        LoginMechanism
        LoginOutcome
        ModeDirection
        Presence
        PrincipalKind
        TargetKind
    );
    assert_eq!(checked, ENUM_REGISTRY.len());
}

#[test]
fn a_reply_code_has_one_name() {
    for name in STANDARD_REPLY_CODES {
        let code = PublicErrorCode::parse(name).map(PublicErrorCode::as_str);
        assert_eq!(code, Ok(*name));
    }
    for name in ["invalid_argument", "UNKNOWN", ""] {
        assert!(PublicErrorCode::parse(name).is_err(), "{name}");
    }
}

#[test]
fn quantities_do_not_wrap_around() -> Result<(), ValidationError> {
    macro_rules! quantity {
        ($constructor:path) => {{
            assert_eq!($constructor(7).get(), 7);
            assert_eq!($constructor(7).checked_add(2)?.get(), 9);
            let last = $constructor(u64::MAX);
            assert_eq!(last.checked_add(1), Err(ValidationError::Overflow));
        }};
    }

    quantity!(UtcSecond::from_unix_seconds);
    quantity!(UtcMillisecond::from_unix_milliseconds);
    quantity!(MonotonicTick::from_ticks);
    quantity!(Revision::new);
    quantity!(Generation::new);
    Ok(())
}

#[test]
fn a_moment_belongs_to_the_second_that_has_begun() {
    for (moment, second) in [(0, 0), (999, 0), (1_000, 1), (1_999, 1), (2_000, 2)] {
        let begun = UtcMillisecond::from_unix_milliseconds(moment).second();
        assert_eq!(begun, UtcSecond::from_unix_seconds(second), "{moment}");
    }
}

#[test]
fn an_identifier_can_be_read_from_its_text() -> Result<(), Box<dyn Error>> {
    round_trip_identifier!(NetworkId, 1_u8);
    round_trip_identifier!(ServerId, 2_u8);
    round_trip_identifier!(ServerIncarnation, 3_u8);
    round_trip_identifier!(RecoveryEpoch, 4_u8);
    round_trip_identifier!(SessionId, 5_u8);
    round_trip_identifier!(UserId, 6_u8);
    round_trip_identifier!(ChannelInstanceId, 7_u8);
    round_trip_identifier!(MessageId, 8_u8);
    round_trip_identifier!(RequestId, 9_u8);
    round_trip_identifier!(EventId, 10_u8);
    round_trip_identifier!(OriginId, 11_u8);
    round_trip_identifier!(TransactionId, 12_u8);
    round_trip_identifier!(DatabaseId, 13_u8);
    round_trip_identifier!(InviteId, 15_u8);
    round_trip_identifier!(EntryId, 16_u8);
    round_trip_identifier!(OperatorId, 17_u8);
    round_trip_identifier!(DeviceId, 18_u8);
    let account = AccountRandomId::from_bytes([19_u8; 16]);
    assert_eq!(AccountRandomId::parse(&account.to_text())?, account);
    assert_eq!(
        AccountRandomId::parse("a_AAAAAAAAAAAAAAAAAAAAAA="),
        Err(ValidationError::IdentifierLength)
    );
    let account_id = AccountId::from_random(account);
    assert_eq!(AccountId::parse(&account_id.to_text())?, account_id);
    assert_eq!(
        AccountId::parse_wire_bytes(account_id.to_text().as_bytes())?,
        account_id
    );
    assert!(AccountId::parse("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA").is_err());

    let mut entropy = IncrementingEntropy(1);
    let generated = NetworkId::generate(&mut entropy)?;
    let random: Vec<u8> = (1..=32).collect();
    assert_eq!(generated.as_bytes().as_slice(), random);
    Ok(())
}

#[test]
fn a_bounded_text_has_the_right_length_and_no_control_characters() -> Result<(), ValidationError> {
    let empty = BoundedUtf8::<1, 3>::try_from_str("", ControlPolicy::RejectAll);
    assert_eq!(empty.err(), Some(ValidationError::Empty));
    let short = BoundedUtf8::<2, 3>::try_from_str("x", ControlPolicy::RejectAll);
    assert_eq!(short.err(), Some(ValidationError::TooShort));
    let long = BoundedUtf8::<1, 3>::try_from_str("four", ControlPolicy::RejectAll);
    assert_eq!(long.err(), Some(ValidationError::TooLong));
    let fitting = BoundedUtf8::<1, 3>::try_from_str("ok", ControlPolicy::RejectAll)?;
    assert_eq!(fitting.as_str(), "ok");
    assert!(matches!(
        BoundedUtf8::<0, 8>::try_from_str("a\0b", ControlPolicy::RejectAll),
        Err(ValidationError::Nul)
    ));
    for control in ['\n', '\t', '\u{7f}', '\u{9b}'] {
        let text = format!("a{control}b");
        assert_eq!(
            BoundedUtf8::<0, 8>::try_from_str(&text, ControlPolicy::RejectAll).err(),
            Some(ValidationError::Control),
            "{text:?}"
        );
    }
    assert_eq!(
        BoundedUtf8::<0, 8>::try_from_str("a\tb", ControlPolicy::PermitHorizontalTab)?.as_str(),
        "a\tb"
    );
    assert_eq!(
        BoundedUtf8::<0, 8>::try_from_str("a\nb", ControlPolicy::PermitHorizontalTab).err(),
        Some(ValidationError::Control)
    );
    Ok(())
}

/// Whether every kind of map takes two spellings for one name.
fn is_one_name<Name: Hash + Ord>(first: &Name, second: &Name) -> bool {
    let hasher = RandomState::new();
    first == second
        && first.cmp(second).is_eq()
        && hasher.hash_one(first) == hasher.hash_one(second)
}

#[test]
fn a_name_keeps_its_spelling_and_is_compared_in_lower_case() -> Result<(), ValidationError> {
    let upper = Nickname::parse("Alice")?;
    let lower = Nickname::parse("alice")?;
    assert!(is_one_name(&upper, &lower));
    assert_eq!(upper.presentation(), "Alice");
    assert_eq!(
        Nickname::parse("9alice").err(),
        Some(ValidationError::InvalidCharacter)
    );

    let channel = ChannelName::parse("#Rust.Chat")?;
    assert!(is_one_name(&channel, &ChannelName::parse("#rust.CHAT")?));
    assert_eq!(channel.canonical(), "#rust.chat");
    for name in ["+room", "&room", "room"] {
        assert_eq!(
            ChannelName::parse(name).err(),
            Some(ValidationError::InvalidPrefix)
        );
    }

    assert_eq!(NormalizedLogin::prepare("UsEr")?.as_str(), "user");
    assert_eq!(AccountLabel::parse("Public.Name")?.as_str(), "Public.Name");
    assert_eq!(
        DisplayName::prepare("  Élodie\u{00a0}  Example  ")?.as_str(),
        "Élodie Example"
    );
    assert_eq!(DisplayName::prepare("é ")?.as_str(), "é");
    assert_eq!(
        ServerName::parse("irc.example.invalid")?.as_str(),
        "irc.example.invalid"
    );
    assert!(ServerName::parse("IRC.example.invalid").is_err());
    Ok(())
}

#[test]
fn each_kind_of_name_has_its_length_and_its_characters() -> Result<(), ValidationError> {
    assert_eq!(Nickname::parse("").err(), Some(ValidationError::Empty));
    assert_eq!(
        Nickname::parse(&"a".repeat(33)).err(),
        Some(ValidationError::TooLong)
    );
    assert_eq!(Nickname::parse("_valid")?.canonical(), "_valid");
    for name in ["a!", "-a"] {
        assert_eq!(
            Nickname::parse(name).err(),
            Some(ValidationError::InvalidCharacter),
            "{name}"
        );
    }

    assert_eq!(ChannelName::parse("").err(), Some(ValidationError::Empty));
    assert_eq!(
        ChannelName::parse("#").err(),
        Some(ValidationError::TooShort)
    );
    assert_eq!(
        ChannelName::parse(&format!("#{}", "a".repeat(64))).err(),
        Some(ValidationError::TooLong)
    );
    assert_eq!(
        ChannelName::parse("#bad!").err(),
        Some(ValidationError::InvalidCharacter)
    );
    assert_eq!(ChannelName::parse("#.c++_-")?.presentation(), "#.c++_-");

    assert_eq!(
        NormalizedLogin::prepare("ab").err(),
        Some(ValidationError::TooShort)
    );
    assert_eq!(
        NormalizedLogin::prepare(&"a".repeat(65)).err(),
        Some(ValidationError::TooLong)
    );
    assert_eq!(
        NormalizedLogin::prepare(&"a".repeat(257)).err(),
        Some(ValidationError::TooLong)
    );

    assert_eq!(AccountLabel::parse("").err(), Some(ValidationError::Empty));
    assert_eq!(
        AccountLabel::parse(&"a".repeat(33)).err(),
        Some(ValidationError::TooLong)
    );
    for label in ["a!", "-a", ".a"] {
        assert_eq!(
            AccountLabel::parse(label).err(),
            Some(ValidationError::InvalidCharacter),
            "{label}"
        );
    }
    assert_eq!(
        DisplayName::prepare(&"a".repeat(65)).err(),
        Some(ValidationError::TooLong)
    );
    assert_eq!(
        DisplayName::prepare(&"a".repeat(257)).err(),
        Some(ValidationError::TooLong)
    );

    assert_eq!(ServerName::parse("").err(), Some(ValidationError::Empty));
    for invalid in [
        "localhost",
        ".invalid",
        "bad-.invalid",
        "-bad.invalid",
        "BAD.invalid",
    ] {
        assert_eq!(
            ServerName::parse(invalid).err(),
            Some(ValidationError::InvalidCharacter)
        );
    }
    assert_eq!(ServerName::parse("123.example")?.as_str(), "123.example");

    assert_eq!(
        PublicCloak::parse("short", "abcdefghijklmnop").err(),
        Some(ValidationError::IdentifierLength)
    );
    assert_eq!(
        PublicCloak::parse("abcdefghij", "short").err(),
        Some(ValidationError::IdentifierLength)
    );
    assert_eq!(
        PublicCloak::parse("abcdefghi0", "abcdefghijklmnop").err(),
        Some(ValidationError::InvalidCharacter)
    );
    Ok(())
}

#[test]
fn a_server_name_has_short_labels_and_at_most_127_characters() -> Result<(), ValidationError> {
    let maximum_label = "a".repeat(63);
    let valid = format!("{maximum_label}.invalid");
    assert_eq!(ServerName::parse(&valid)?.as_str(), valid);

    let oversized_label = format!("{}.invalid", "a".repeat(64));
    assert_eq!(
        ServerName::parse(&oversized_label).err(),
        Some(ValidationError::InvalidCharacter)
    );

    let longest = format!("{maximum_label}.{}", "b".repeat(63));
    assert_eq!(longest.len(), 127);
    assert_eq!(ServerName::parse(&longest)?.as_str(), longest);
    let too_long = format!("{maximum_label}.{}.c", "b".repeat(62));
    assert_eq!(too_long.len(), 128);
    assert_eq!(
        ServerName::parse(&too_long).err(),
        Some(ValidationError::TooLong)
    );

    // Other hosts can have longer names.
    let longest_host = format!("{longest}.{maximum_label}.{}", "d".repeat(61));
    assert_eq!(longest_host.len(), 253);
    assert_eq!(validate_dns_name(&longest_host), Ok(()));
    assert_eq!(
        validate_dns_name(&format!("{longest_host}d")),
        Err(ValidationError::TooLong)
    );
    Ok(())
}

#[test]
fn the_text_of_a_mask_is_read_as_the_same_mask() -> Result<(), ValidationError> {
    let user = UserId::from_bytes([7; 16]).to_base64url();
    let account = AccountRandomId::from_bytes([8; 16]).to_text();
    for text in [
        format!("$u:{user}"),
        format!("$a:{account}"),
        "$n:spam*".to_owned(),
        "$c:*.example".to_owned(),
        format!("$q:$u:{user}"),
        "$q:$n:lo?d".to_owned(),
    ] {
        assert_eq!(TypedMask::parse(&text)?.to_text(), text);
    }
    for (written, text) in [("$n:a**b", "$n:a*b"), ("$n:Spam", "$n:spam")] {
        assert_eq!(TypedMask::parse(written)?.to_text(), text);
    }
    Ok(())
}

#[test]
fn a_mask_names_users_by_a_pattern() -> Result<(), ValidationError> {
    let cloak = PublicCloak::parse("abcdefghij", "abcdefghijklmnop")?;
    assert_eq!(cloak.user_component(), b"abcdefghij");
    assert_eq!(cloak.host_component(), b"abcdefghijklmnop");

    let matches = |mask: &TypedMask, text: &str| match mask.subject() {
        MaskSubject::Nickname(glob) | MaskSubject::Cloak(glob) => glob.is_match(text),
        MaskSubject::Account(_) | MaskSubject::User(_) => false,
    };
    let nicknames = TypedMask::parse("$n:A**?ce")?;
    assert!(!nicknames.is_quiet());
    assert!(matches(&nicknames, "Alice"));
    assert!(!matches(&nicknames, "ace"));
    // A star also stands for nothing.
    let stars = TypedMask::parse("$n:*al*ice*")?;
    for name in ["alice", "AlIce", "malice", "alarm_ice_"] {
        assert!(matches(&stars, name), "{name}");
    }
    for name in ["alic", "lice", "a"] {
        assert!(!matches(&stars, name), "{name}");
    }
    let quiet = TypedMask::parse("$q:$c:abc*")?;
    assert!(quiet.is_quiet());
    assert!(matches(&quiet, "abcdef"));
    for other in ["ABCDEF", "é"] {
        assert!(!matches(&quiet, other), "{other}");
    }
    assert_eq!(TypedMask::parse("$n:").err(), Some(ValidationError::Empty));
    for character in "[]!@+:é".chars() {
        assert_eq!(
            TypedMask::parse(&format!("$n:a{character}")).err(),
            Some(ValidationError::InvalidCharacter),
            "{character}"
        );
    }
    assert_eq!(
        TypedMask::parse("$x:value").err(),
        Some(ValidationError::InvalidPrefix)
    );
    assert_eq!(
        TypedMask::parse("$q:$q:$n:a").err(),
        Some(ValidationError::InvalidMask)
    );
    assert_eq!(
        TypedMask::parse(&format!("$n:{}", "a".repeat(MAX_GLOB_BYTES + 1))).err(),
        Some(ValidationError::TooLong)
    );
    assert_eq!(
        TypedMask::parse(&"x".repeat(MAX_TYPED_MASK_BYTES + 1)).err(),
        Some(ValidationError::TooLong)
    );
    Ok(())
}
