#![forbid(unsafe_code)]

//! Boundary and registry tests for the foundational values.

use std::error::Error;

use agenc_relay_types::{
    AccountDevice, AccountId, AccountLabel, AccountRandomId, BoundedUtf8, CAPABILITIES,
    CLIENT_COMMANDS, ChannelInstanceId, ChannelName, ClockError, ControlPolicy, DatabaseId,
    DeviceId, DeviceList, DisplayName, ENUM_REGISTRY, EntropyError, EntropySource, EntryId,
    EventId, Generation, InviteId, MAX_DEVICES_PER_ACCOUNT, MAX_GLOB_BYTES, MAX_TYPED_MASK_BYTES,
    MaskSubject, MessageId, MonotonicTick, NetworkId, Nickname, NormalizedLogin, OperatorId,
    OriginId, PublicCloak, PublicErrorCode, RecoveryEpoch, RequestId, Revision, SERVER_COMMANDS,
    SERVER_NUMERICS, STANDARD_REPLY_CODES, ServerId, ServerIncarnation, ServerName, SessionId,
    TransactionId, TypedMask, UserId, UtcSecond, ValidationError, validate_dns_name,
};

#[test]
fn capability_port_errors_have_closed_descriptions() {
    assert_eq!(
        EntropyError::Unavailable.to_string(),
        "entropy source is unavailable"
    );
    assert_eq!(
        ClockError::Unavailable.to_string(),
        "wall clock is unavailable"
    );
}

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
fn a_device_list_is_bounded_sorted_and_free_of_repeated_identities() {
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
fn generated_registries_cover_their_source() -> Result<(), Box<dyn Error>> {
    let registry = include_str!("../../../protocol/federation.registry");
    assert_eq!(
        ENUM_REGISTRY.len(),
        registry
            .lines()
            .filter(|line| line.starts_with("enum|"))
            .count()
    );
    for descriptor in ENUM_REGISTRY {
        let prefix = format!("enum|{}|", descriptor.name);
        let line = registry
            .lines()
            .find(|candidate| candidate.starts_with(&prefix))
            .ok_or("missing enum registry line")?;
        for entry in descriptor.entries {
            let rendered = format!("{}={}", entry.name, entry.value);
            assert!(
                line.split('|')
                    .next_back()
                    .is_some_and(|value| value.split(',').any(|item| item == rendered))
            );
        }
    }
    assert!(CLIENT_COMMANDS.contains(&"JOIN"));
    assert!(SERVER_COMMANDS.contains(&"FAIL"));
    assert!(SERVER_NUMERICS.contains(&1));
    assert!(CAPABILITIES.contains(&"agenc.ag/privacy"));
    Ok(())
}

#[test]
fn public_error_codes_map_exhaustively_without_input_context() -> Result<(), Box<dyn Error>> {
    for token in STANDARD_REPLY_CODES {
        let code = PublicErrorCode::parse(token)?;
        assert_eq!(code.as_str(), *token);
    }
    assert!(PublicErrorCode::parse("invalid_argument").is_err());
    assert!(PublicErrorCode::parse("UNKNOWN").is_err());
    Ok(())
}

#[test]
fn quantities_do_not_wrap_around() -> Result<(), ValidationError> {
    macro_rules! quantity {
        ($quantity:ty) => {{
            assert_eq!(<$quantity>::new(0)?.get(), 0);
            assert_eq!(<$quantity>::new(1)?.get(), 1);
            assert_eq!(<$quantity>::new(<$quantity>::MAX)?.get(), <$quantity>::MAX);
            assert_eq!(
                <$quantity>::new(<$quantity>::MAX)?.checked_add(1),
                Err(ValidationError::Overflow)
            );
            assert_eq!(
                <$quantity>::new(0)?.checked_sub(1),
                Err(ValidationError::Underflow)
            );
        }};
    }

    quantity!(UtcSecond);
    quantity!(MonotonicTick);
    quantity!(Revision);
    quantity!(Generation);
    Ok(())
}

#[test]
fn every_identifier_domain_round_trips_only_its_canonical_text() -> Result<(), Box<dyn Error>> {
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
    assert_ne!(generated.as_bytes(), &[0_u8; 32]);
    Ok(())
}

#[test]
fn bounded_values_validate_before_copying() -> Result<(), ValidationError> {
    let wrong_bounds = BoundedUtf8::<2, 1>::try_from_str("x", ControlPolicy::RejectAll);
    assert_eq!(wrong_bounds.err(), Some(ValidationError::OutOfRange));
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
    assert!(matches!(
        BoundedUtf8::<0, 8>::try_from_str("a\nb", ControlPolicy::RejectAll),
        Err(ValidationError::Control)
    ));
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

#[test]
fn names_preserve_presentation_but_compare_by_identity() -> Result<(), ValidationError> {
    let upper = Nickname::parse("Alice")?;
    let lower = Nickname::parse("alice")?;
    assert!(upper == lower);
    assert_eq!(upper.presentation(), "Alice");
    assert_eq!(
        Nickname::parse("9alice").err(),
        Some(ValidationError::InvalidCharacter)
    );

    let channel = ChannelName::parse("#Rust.Chat")?;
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
fn name_profiles_reject_every_length_and_grammar_boundary() -> Result<(), ValidationError> {
    assert_eq!(Nickname::parse("").err(), Some(ValidationError::Empty));
    assert_eq!(
        Nickname::parse(&"a".repeat(33)).err(),
        Some(ValidationError::TooLong)
    );
    assert_eq!(Nickname::parse("_valid")?.canonical(), "_valid");
    assert_eq!(
        Nickname::parse("a!").err(),
        Some(ValidationError::InvalidCharacter)
    );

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
    assert_eq!(
        AccountLabel::parse("a!").err(),
        Some(ValidationError::InvalidCharacter)
    );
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
fn validation_errors_render_only_closed_public_messages() {
    let cases = [
        (ValidationError::Empty, "value is empty"),
        (ValidationError::TooShort, "value is too short"),
        (ValidationError::TooLong, "value is too long"),
        (ValidationError::InvalidUtf8, "value is not valid UTF-8"),
        (ValidationError::Nul, "value contains NUL"),
        (
            ValidationError::Control,
            "value contains a forbidden control character",
        ),
        (
            ValidationError::InvalidCharacter,
            "value contains an invalid character",
        ),
        (ValidationError::NonCanonical, "value is not canonical"),
        (ValidationError::Overflow, "checked calculation overflowed"),
        (
            ValidationError::Underflow,
            "checked calculation underflowed",
        ),
        (ValidationError::OutOfRange, "value is outside its domain"),
        (
            ValidationError::AllocationFailed,
            "bounded allocation failed",
        ),
        (
            ValidationError::PrecisRejected,
            "value is rejected by its PRECIS profile",
        ),
        (
            ValidationError::InvalidPrefix,
            "value has an invalid type prefix",
        ),
        (ValidationError::InvalidMask, "typed mask is invalid"),
        (
            ValidationError::IdentifierLength,
            "identifier has an invalid decoded length",
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(error.to_string(), expected);
    }
}

#[test]
fn server_names_enforce_dns_label_and_total_boundaries() -> Result<(), ValidationError> {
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
fn cloaks_and_masks_use_closed_nonrecursive_grammars() -> Result<(), ValidationError> {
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
    let quiet = TypedMask::parse("$q:$c:abc*")?;
    assert!(quiet.is_quiet());
    assert!(matches(&quiet, "abcdef"));
    for other in ["ABCDEF", "é"] {
        assert!(!matches(&quiet, other), "{other}");
    }
    assert_eq!(TypedMask::parse("$n:").err(), Some(ValidationError::Empty));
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

#[test]
fn operator_id_uses_the_canonical_fixed_identifier_form() -> Result<(), ValidationError> {
    let operator = OperatorId::from_bytes([7_u8; 16]);
    let text = operator.to_base64url();
    assert_eq!(text.len(), 22);
    assert_eq!(OperatorId::parse(&text)?, operator);
    assert_eq!(operator.as_bytes(), &[7_u8; 16]);
    assert_eq!(
        OperatorId::parse("BwcHBwcHBwcHBwcHBwcHBw==").err(),
        Some(ValidationError::IdentifierLength)
    );
    assert_eq!(format!("{operator:?}"), "OperatorId([redacted])");
    Ok(())
}
