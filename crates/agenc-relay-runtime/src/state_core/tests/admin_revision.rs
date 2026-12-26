//! Administration leaves the same revisions in storage and in memory.
#![forbid(unsafe_code)]

use super::support::{change, join};
use super::*;
use crate::state_core::StateCore;
use crate::state_core::admin::AdminMutation;
use crate::state_core::durable::AdminMutationAfterImage;
use crate::test_support::{seed_account, seed_session};
use agenc_relay_domain::{CanonicalCommand, ChannelCommand};
use agenc_relay_types::UtcSecond;

#[tokio::test]
async fn account_admin_after_images_match_committed_revisions() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let (account_id, _) = seed_account(fixture.context_mut()?, 31, 1)?;
    let mutations = [
        AdminMutation::SuspendAccount {
            account_id,
            expires_at: UtcSecond::from_unix_seconds(1_800_000_000),
        },
        AdminMutation::RestoreAccount(account_id),
    ];
    for mutation in mutations {
        let state = fixture.state_mut()?;
        let before = state.context.domain.revision();
        let expected = before.checked_add(1)?;
        let after_image = state
            .prepare_admin_after_image(mutation)
            .map_err(|error| format!("prepare: {error:?}"))?;
        let AdminMutationAfterImage::Account(after_image) = after_image else {
            return Err("account administration produced a channel after-image".into());
        };
        assert_eq!(after_image.revision, expected);
        state.apply_admin_mutation(mutation)?;
        let live = state
            .context
            .domain
            .durable_account(account_id)
            .ok_or("account")?;
        assert_eq!(live.revision, expected);
        assert_eq!(live, after_image);
    }
    Ok(())
}

/// The edges hear of neither, and would refuse an event with a revision that they do not know.
#[test]
fn a_channel_keeps_its_revision_when_an_operator_closes_it_or_empties_its_history() -> TestResult {
    let mut fixture = StateCoreFixture::new(Vec::new())?;
    let context = fixture.context_mut()?;
    let account = seed_account(context, 9, 1)?;
    let owner = seed_session(context, 1, "Warden", Some(account))?;
    let channel = join(context, owner, "#room")?;
    change(context, owner, &|| {
        Ok(CanonicalCommand::channel(ChannelCommand::Register(channel)))
    })?;
    let state = fixture.state_mut()?;
    let live = |state: &StateCore| {
        let channel = state.context.domain.durable_channel(channel);
        channel.ok_or("no channel")
    };
    let mut expected = live(state)?;
    for (mutation, is_closed) in [
        (AdminMutation::PurgeChannelHistory(channel), false),
        (AdminMutation::QuarantineChannel(channel), true),
    ] {
        let before = state.context.domain.revision();
        let after_image = state
            .prepare_admin_after_image(mutation)
            .map_err(|error| format!("prepare: {error:?}"))?;
        state.apply_admin_mutation(mutation)?;
        assert_eq!(state.context.domain.revision(), before.checked_add(1)?);
        expected.admin_quarantined = is_closed;
        assert_eq!(live(state)?, expected);
        match after_image {
            AdminMutationAfterImage::OnlyHistory => assert!(!is_closed),
            AdminMutationAfterImage::Channel(stored) => assert_eq!(stored, expected),
            _ => return Err("the row of something else".into()),
        }
    }
    Ok(())
}
