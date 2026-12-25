//! What a `MODE` line shows, and when a warning comes before it.
#![forbid(unsafe_code)]

use agenc_relay_domain::federation::{MembershipRecord, MembershipView, SourceView};
use agenc_relay_domain::{NicknameValue, Role};
use agenc_relay_types::{AccountRandomId, ChannelInstanceId, Revision, UtcSecond};

use super::*;
use crate::test_support::TestResult;

const CHANNEL: ChannelInstanceId = ChannelInstanceId::from_bytes([1; 16]);

/// The command, parameters and text of each line for `changes`.
fn shown(changes: &[ProjectedModeChange]) -> TestResult<Vec<String>> {
    let lines = mode_lines("server.test", "actor!u@h.invalid", "#room", changes)?;
    let text = |line: &WireMessage| {
        let mut words = vec![line.command().to_owned()];
        words.extend_from_slice(line.middle());
        words.extend(line.trailing().map(|text| format!(":{text}")));
        words.join(" ")
    };
    Ok(lines.iter().map(text).collect())
}

fn list(direction: ModeDirection, mode: ChannelMode, mask: &str) -> ProjectedModeChange {
    ProjectedModeChange::List {
        direction,
        mode,
        mask: mask.to_owned(),
    }
}

fn role(direction: ModeDirection, mode: ChannelMode) -> TestResult<ProjectedModeChange> {
    let user_id = UserId::from_bytes([3; 16]);
    Ok(ProjectedModeChange::Prefix {
        direction,
        mode,
        view: MembershipView {
            membership: MembershipRecord {
                channel_id: CHANNEL,
                user_id,
                role: Role::Operator,
                membership_revision: Revision::new(1)?,
                joined_at: UtcSecond::from_unix_seconds(1),
            },
            source: SourceView {
                user_id,
                nickname: NicknameValue::parse("Sam")?,
                public_cloak: agenc_relay_testkit::deterministic_cloak(1)?,
                account_label: None,
            },
        },
    })
}

#[test]
fn a_line_shows_each_change_with_its_letter_and_argument() -> TestResult {
    use ChannelMode as Mode;
    use ModeDirection::{Add, Remove};
    let key = |direction, present| ProjectedModeChange::Key { direction, present };
    let limit = |direction, limit| ProjectedModeChange::Limit { direction, limit };
    let simple = |direction, mode| ProjectedModeChange::Simple { direction, mode };
    let account = format!("$a:{}", AccountRandomId::from_bytes([4; 16]).to_text());
    assert_eq!(
        shown(&[
            list(Add, Mode::Ban, &account),
            list(Remove, Mode::BanException, &account),
            list(Remove, Mode::InviteException, &account),
        ])?,
        [format!("MODE #room +b-eI {account} {account} {account}")]
    );
    assert_eq!(
        shown(&[
            key(Add, true),
            limit(Add, 7),
            simple(Remove, Mode::InviteOnly),
            simple(Remove, Mode::Moderated),
            simple(Add, Mode::Private),
            simple(Remove, Mode::Secret),
        ])?,
        ["MODE #room +kl-im+p-s * 7"]
    );
    assert_eq!(
        shown(&[
            key(Remove, false),
            limit(Remove, 0),
            simple(Add, Mode::TopicProtected)
        ])?,
        ["MODE #room -kl+t"]
    );
    let roles = [
        Mode::Owner,
        Mode::Admin,
        Mode::Operator,
        Mode::Halfop,
        Mode::Voice,
    ]
    .map(|mode| role(Add, mode));
    assert_eq!(
        shown(&roles.into_iter().collect::<Result<Vec<_>, _>>()?)?,
        ["MODE #room +qaohv Sam Sam Sam Sam Sam"]
    );
    Ok(())
}

#[test]
fn a_warning_comes_before_a_line_that_concerns_a_weak_mask() -> TestResult {
    let warning = "NOTICE #room :Nickname and cloak masks are weak, reconnectable rules";
    for mask in ["$n:new*", "$c:h-*.invalid", "$q:$c:h-quiet.invalid"] {
        for (direction, sign) in [(ModeDirection::Add, '+'), (ModeDirection::Remove, '-')] {
            assert_eq!(
                shown(&[list(direction, ChannelMode::Ban, mask)])?,
                [warning.to_owned(), format!("MODE #room {sign}b {mask}")]
            );
        }
    }
    let account = format!("$a:{}", AccountRandomId::from_bytes([4; 16]).to_text());
    let user = format!("$u:{}", UserId::from_bytes([5; 16]).to_base64url());
    for mask in [account, user] {
        assert_eq!(
            shown(&[list(ModeDirection::Add, ChannelMode::Ban, &mask)])?,
            [format!("MODE #room +b {mask}")]
        );
    }
    Ok(())
}
