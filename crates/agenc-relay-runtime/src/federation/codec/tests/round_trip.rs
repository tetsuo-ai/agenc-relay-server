#![forbid(unsafe_code)]
//! What is read from an object is what was written into it.

use std::error::Error;

use agenc_relay_domain::Role;
use agenc_relay_domain::federation::{
    MembershipRecord, MembershipView, ProjectedModeChange, SourceView,
};
use agenc_relay_federation_wire::access::opaque_field;
use agenc_relay_federation_wire::{CanonicalEncode as _, DecodeBudget, SchemaObject};
use agenc_relay_types::{
    ChannelInstanceId, ChannelMode, DisplayName, FederationOpcode, LoginMechanism, ModeDirection,
    Nickname, Revision, SessionId, UserId, UtcSecond,
};
use zeroize::Zeroizing;

use crate::federation::codec::operations::{ClientCommand, FederatedOperation};
use crate::federation::codec::{projected_mode_change_object, projected_mode_change_of};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

const SESSION: SessionId = SessionId::from_bytes([3; 16]);

#[test]
fn projected_key_changes_carry_only_the_two_byte_presence_value() -> TestResult {
    for (direction, present, expected) in [
        (ModeDirection::Add, true, [0, 1]),
        (ModeDirection::Remove, false, [0, 0]),
    ] {
        let object =
            projected_mode_change_object(&ProjectedModeChange::Key { direction, present })?;
        assert_eq!(opaque_field(&object, "argument")?, expected);
        let decoded = projected_mode_change_of(&object, &mut DecodeBudget::new(4096, 64))?;
        assert!(
            matches!(decoded, ProjectedModeChange::Key { direction: actual_direction, present: actual_present }
            if actual_direction == direction && actual_present == present)
        );
    }
    Ok(())
}

/// One change of every mode.
fn mode_changes() -> TestResult<Vec<ProjectedModeChange>> {
    use ChannelMode as Mode;
    let user_id = UserId::from_bytes([3; 16]);
    let direction = ModeDirection::Add;
    let mut changes = vec![
        ProjectedModeChange::Key {
            direction,
            present: true,
        },
        ProjectedModeChange::Limit {
            direction,
            limit: 65_535,
        },
    ];
    for (mode, mask) in [
        (Mode::Ban, "$q:$n:loud*"),
        (Mode::BanException, "$n:friend"),
        (Mode::InviteException, "$u:BQUFBQUFBQUFBQUFBQUFBQ"),
    ] {
        changes.push(ProjectedModeChange::List {
            direction,
            mode,
            mask: mask.to_owned(),
        });
    }
    for mode in [
        Mode::InviteOnly,
        Mode::Moderated,
        Mode::Private,
        Mode::Secret,
        Mode::TopicProtected,
    ] {
        changes.push(ProjectedModeChange::Simple { direction, mode });
    }
    for (mode, role) in [
        (Mode::Owner, Role::Owner),
        (Mode::Admin, Role::Administrator),
        (Mode::Operator, Role::Operator),
        (Mode::Halfop, Role::HalfOperator),
        (Mode::Voice, Role::Voice),
    ] {
        changes.push(ProjectedModeChange::Prefix {
            direction,
            mode,
            view: MembershipView {
                membership: MembershipRecord {
                    channel_id: ChannelInstanceId::from_bytes([1; 16]),
                    user_id,
                    role,
                    membership_revision: Revision::new(4),
                    joined_at: UtcSecond::from_unix_seconds(5),
                },
                source: SourceView {
                    user_id,
                    nickname: Nickname::parse("Sam")?,
                    public_cloak: agenc_relay_testkit::deterministic_cloak(1)?,
                    account_label: None,
                },
            },
        });
    }
    Ok(changes)
}

#[test]
fn every_mode_change_is_read_as_it_was_written() -> TestResult {
    let mut modes = Vec::new();
    for change in mode_changes()? {
        let bytes = projected_mode_change_object(&change)?.encode_canonical()?;
        let object = SchemaObject::decode_exact(
            "FederationProjectedModeChange",
            bytes.as_slice(),
            &mut DecodeBudget::new(4_096, 64),
        )?;
        let decoded = projected_mode_change_of(&object, &mut DecodeBudget::new(4_096, 64))?;
        assert!(decoded == change, "{:?}", change.mode());
        modes.push(change.mode().wire_value());
    }
    modes.sort_unstable();
    assert_eq!(modes, (1..=15).collect::<Vec<u16>>());
    Ok(())
}

fn operations() -> [FederatedOperation; 6] {
    [
        FederatedOperation::Login {
            mechanism: LoginMechanism::Password,
            first: true,
            message: Zeroizing::new(vec![7; 1_648]),
            channel_binding: None,
        },
        FederatedOperation::Login {
            mechanism: LoginMechanism::Device,
            first: false,
            message: Zeroizing::new(vec![8; 12_464]),
            channel_binding: Some([9; 32]),
        },
        FederatedOperation::SessionOpen {
            logged_in: true,
            nickname: Nickname::parse("sam").unwrap(),
            realname: DisplayName::prepare("Sam Person").unwrap(),
        },
        FederatedOperation::SessionClose {
            session_id: SESSION,
            reason: "off to lunch".to_owned(),
        },
        FederatedOperation::Command(ClientCommand {
            session_id: SESSION,
            line: Zeroizing::new("@+draft/react=x PRIVMSG #a,bob :hello  there ".to_owned()),
            capabilities: "batch message-tags".to_owned(),
            charged: true,
            channel_keys: 3,
            cursor: None,
        }),
        FederatedOperation::Command(ClientCommand {
            session_id: SESSION,
            line: Zeroizing::new("LIST".to_owned()),
            capabilities: String::new(),
            charged: false,
            channel_keys: 0,
            cursor: Some([4; 32]),
        }),
    ]
}

#[test]
fn every_operation_is_read_as_it_was_written() -> TestResult {
    for operation in operations() {
        let opcode = operation.opcode();
        let object = operation.to_object()?;
        let decoded = FederatedOperation::from_object(opcode, &object)?;
        assert!(decoded == operation, "{opcode:?}");
        assert_eq!(decoded.opcode(), opcode);
    }
    Ok(())
}

#[test]
fn an_object_under_the_wrong_opcode_is_refused() -> TestResult {
    let [.., command] = operations();
    let object = command.to_object()?;
    assert!(FederatedOperation::from_object(FederationOpcode::SessionClose, &object).is_err());
    Ok(())
}
