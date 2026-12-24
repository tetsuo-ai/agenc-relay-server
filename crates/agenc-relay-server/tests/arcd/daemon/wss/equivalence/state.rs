//! Authenticated stored state compared after all sessions have closed.

use agenc_relay_storage::{AccountRecordBody, ChannelRecordBody, LIVE_RECORD_KIND, TableId};
use agenc_relay_types::{
    AccountId, AccountRandomId, ChannelInstanceId, MessageId, UserId, UtcSecond,
};

use crate::support::{NodeDatabase, NodeFixture, TestResult, failure};

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Snapshot {
    account: Vec<u8>,
    channels: Vec<(String, Vec<u8>)>,
    live_sessions: usize,
    session_tombstones: usize,
}

pub(super) fn snapshot(fixture: &NodeFixture, account: AccountId) -> TestResult<Snapshot> {
    let database = NodeDatabase::open(fixture)?;
    let accounts = database.values(TableId::Account)?;
    assert_eq!(accounts.len(), 1);
    let mut stored = AccountRecordBody::decode(
        accounts
            .first()
            .ok_or_else(|| failure("account missing"))?
            .1
            .body(),
    )?;
    assert_eq!(stored.account_id, account);
    let canonical = AccountId::from_random(AccountRandomId::from_bytes([1; 16]));
    stored.account_id = canonical;
    let account_body = AccountRecordBody::encode(&stored)?;
    let mut channels = Vec::new();
    for (_, row) in database.values(TableId::Channel)? {
        let mut channel = ChannelRecordBody::decode(row.body())?;
        assert_eq!(channel.creator.account_id(), Some(account));
        assert!(channel.memberships.is_empty());
        assert_eq!(channel.role_grants.len(), 1);
        for (id, _) in &mut channel.role_grants {
            assert_eq!(*id, account);
            *id = canonical;
        }
        let name = channel.name.presentation().to_owned();
        let seed = match name.as_str() {
            "#public" => 2,
            "#secret" => 3,
            _ => return Err(failure("unexpected durable channel")),
        };
        channel.channel_id = ChannelInstanceId::from_bytes([seed; 16]);
        assert!(channel.created_at.get() > 0);
        channel.created_at = UtcSecond::from_unix_seconds(1);
        let topic = channel
            .topic
            .as_mut()
            .ok_or_else(|| failure("retained topic missing"))?;
        assert_eq!(topic.text, format!("{name} retained topic"));
        assert!(topic.set_at.get() > 0);
        topic.set_at = UtcSecond::from_unix_seconds(1);
        topic.message_id = MessageId::from_bytes([seed; 16]);
        topic.setter = UserId::from_bytes([4; 16]);
        let mut body = ChannelRecordBody::encode(&channel)?;
        replace_creator(&mut body, account, canonical)?;
        let decoded = ChannelRecordBody::decode(&body)?;
        assert_eq!(decoded.creator.account_id(), Some(canonical));
        channels.push((name, body));
    }
    channels.sort_by(|left, right| left.0.cmp(&right.0));
    assert_eq!(channels.len(), 2);
    let sessions = database.values(TableId::Session)?;
    let live_sessions = sessions
        .iter()
        .filter(|(_, row)| row.record_kind() == LIVE_RECORD_KIND)
        .count();
    let session_tombstones = sessions.len() - live_sessions;
    assert_eq!(live_sessions, 0);
    database.close()?;
    Ok(Snapshot {
        account: account_body,
        channels,
        live_sessions,
        session_tombstones,
    })
}

fn replace_creator(body: &mut [u8], actual: AccountId, canonical: AccountId) -> TestResult {
    let positions: Vec<_> = body
        .windows(16)
        .enumerate()
        .filter_map(|(position, bytes)| (bytes == actual.random().as_bytes()).then_some(position))
        .collect();
    assert_eq!(
        positions.len(),
        1,
        "only the already-validated creator remains unnormalized"
    );
    let position = *positions
        .first()
        .ok_or_else(|| failure("creator bytes missing"))?;
    body.get_mut(position..position + 16)
        .ok_or_else(|| failure("creator bounds"))?
        .copy_from_slice(canonical.random().as_bytes());
    Ok(())
}
