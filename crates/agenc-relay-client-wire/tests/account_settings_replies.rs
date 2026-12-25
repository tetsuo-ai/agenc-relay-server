#![forbid(unsafe_code)]

//! The lines that answer `ACCT SETTINGS` carry only the words of the commands
//! that change a setting, in a fixed order.

use std::error::Error;

use agenc_relay_client_wire::{
    CapabilityState, OutputBudget, RenderError, ReplyKind, SafeReplyContext, SafeReplyDescription,
    StandardReplies,
};
use agenc_relay_types::{AccountId, AccountLabel, AccountRandomId, Nickname, PublicErrorCode};

type TestResult = Result<(), Box<dyn Error>>;

struct AnyBudget;

impl OutputBudget for AnyBudget {
    type Permit = ();

    fn try_reserve_exact(&mut self, _bytes: usize) -> Result<Self::Permit, RenderError> {
        Ok(())
    }
}

fn note(code: PublicErrorCode, context: &[SafeReplyContext<'_>]) -> Result<String, RenderError> {
    let capabilities = CapabilityState::with_enabled("standard-replies");
    let capabilities = capabilities.map_err(|_| RenderError::CapabilityRequired)?;
    let line = StandardReplies::negotiated(&capabilities)
        .render(
            "relay.example",
            ReplyKind::Note,
            "ACCT",
            code,
            context,
            SafeReplyDescription::new("Account settings")?,
        )?
        .measure()?
        .encode(&mut AnyBudget)?;
    Ok(String::from_utf8_lossy(line.as_bytes()).into_owned())
}

fn settings(
    label: Option<&AccountLabel>,
    presence: &'static str,
    guests: &'static str,
    senders: &'static str,
) -> Result<String, RenderError> {
    note(
        PublicErrorCode::SETTINGS,
        &[
            SafeReplyContext::AccountLabel(label),
            SafeReplyContext::Word(presence),
            SafeReplyContext::Word(guests),
            SafeReplyContext::Word(senders),
        ],
    )
}

#[test]
fn settings_name_the_label_or_an_asterisk_and_each_policy() -> TestResult {
    let label = AccountLabel::parse("heron")?;
    assert_eq!(
        settings(Some(&label), "PRIVATE", "DENY", "CONTACTS")?,
        ":relay.example NOTE ACCT SETTINGS heron PRIVATE DENY CONTACTS :Account settings\r\n"
    );
    assert_eq!(
        settings(None, "PUBLIC", "ALLOW", "ALLOW")?,
        ":relay.example NOTE ACCT SETTINGS * PUBLIC ALLOW ALLOW :Account settings\r\n"
    );
    Ok(())
}

#[test]
fn every_setting_accepts_only_the_words_of_its_command() {
    for presence in ["PUBLIC", "PRIVATE"] {
        for guests in ["ALLOW", "DENY"] {
            for senders in ["ALLOW", "CONTACTS", "DENY"] {
                assert!(settings(None, presence, guests, senders).is_ok());
            }
        }
    }
    for (presence, guests, senders) in [
        ("ALLOW", "ALLOW", "ALLOW"),
        ("PUBLIC", "CONTACTS", "ALLOW"),
        ("PUBLIC", "ALLOW", "PRIVATE"),
        ("public", "ALLOW", "ALLOW"),
        ("", "ALLOW", "ALLOW"),
    ] {
        assert_eq!(
            settings(None, presence, guests, senders).err(),
            Some(RenderError::InapplicableReply),
            "{presence} {guests} {senders}"
        );
    }
}

#[test]
fn each_line_of_the_answer_has_one_shape() -> TestResult {
    let nickname = Nickname::parse("Heron")?;
    let contact = AccountId::from_random(AccountRandomId::from_bytes([0; 16]));
    assert_eq!(
        note(
            PublicErrorCode::NICKNAME,
            &[SafeReplyContext::Nickname(&nickname)]
        )?,
        ":relay.example NOTE ACCT NICKNAME Heron :Account settings\r\n"
    );
    assert_eq!(
        note(
            PublicErrorCode::CONTACT,
            &[SafeReplyContext::AccountId(contact)]
        )?,
        ":relay.example NOTE ACCT CONTACT a_AAAAAAAAAAAAAAAAAAAAAA :Account settings\r\n"
    );
    let label = SafeReplyContext::AccountLabel(None);
    let refused: [(PublicErrorCode, Vec<SafeReplyContext<'_>>); 5] = [
        (PublicErrorCode::SETTINGS, vec![label]),
        (PublicErrorCode::NICKNAME, vec![]),
        (PublicErrorCode::NICKNAME, vec![label]),
        (PublicErrorCode::CONTACT, vec![]),
        (
            PublicErrorCode::CONTACT,
            vec![SafeReplyContext::Nickname(&nickname)],
        ),
    ];
    for (code, context) in refused {
        assert_eq!(
            note(code, &context).err(),
            Some(RenderError::InapplicableReply),
            "{code:?}"
        );
    }
    Ok(())
}
