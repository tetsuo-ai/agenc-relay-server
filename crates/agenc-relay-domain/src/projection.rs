//! What one user may see of the others and of the channels.

use agenc_relay_types::{
    AccountId, AccountLabel, ChannelInstanceId, ChannelName, DisplayName, Nickname, PublicCloak,
    UserId,
};

use crate::{AccountState, ChannelState, DomainState, PresencePolicy, SessionState, Visibility};

/// How many channels a `LIST` without names shows at most.
const MAX_LIST_RESULTS: usize = 200;
/// How many channels a `LIST` looks up for one token of the expensive queries.
const LIST_CHANNELS_PER_TOKEN: usize = 20;

/// What a user sees of somebody.
pub struct SessionProjection<'a> {
    nickname: &'a Nickname,
    display_name: &'a DisplayName,
    public_cloak: PublicCloak,
    account_label: Option<&'a AccountLabel>,
    away_text: Option<&'a str>,
}

impl SessionProjection<'_> {
    /// The nickname.
    #[must_use]
    pub const fn nickname(&self) -> &Nickname {
        self.nickname
    }

    /// The real name.
    #[must_use]
    pub const fn display_name(&self) -> &DisplayName {
        self.display_name
    }

    /// The part of the mask that is random for each connection.
    #[must_use]
    pub const fn public_cloak(&self) -> PublicCloak {
        self.public_cloak
    }

    /// What the account calls itself.
    #[must_use]
    pub const fn account_label(&self) -> Option<&AccountLabel> {
        self.account_label
    }

    /// Why the person is away. Only those in a common channel see it.
    #[must_use]
    pub const fn away_text(&self) -> Option<&str> {
        self.away_text
    }
}

/// What a `LIST` shows of a channel.
pub struct ChannelListProjection<'a> {
    name: &'a ChannelName,
    member_count_lower_bound: u16,
    topic: Option<&'a str>,
}

impl<'a> ChannelListProjection<'a> {
    /// The name of the channel.
    #[must_use]
    pub const fn name(&self) -> &'a ChannelName {
        self.name
    }

    /// So many members the channel has at least. How many there are exactly is not told.
    #[must_use]
    pub const fn member_count_lower_bound(&self) -> u16 {
        self.member_count_lower_bound
    }

    /// The topic.
    #[must_use]
    pub const fn topic(&self) -> Option<&'a str> {
        self.topic
    }
}

impl DomainState {
    /// What a user sees of somebody. `None` if there is nobody or the user may not know of them.
    #[must_use]
    pub fn project_session(
        &self,
        requester: UserId,
        target: UserId,
    ) -> Option<SessionProjection<'_>> {
        let watcher = self.session(requester);
        let person = self.session(target)?;
        if !may_see(watcher, person, |account| self.accounts.get(&account)) {
            return None;
        }
        let account = person.account_id.and_then(|id| self.accounts.get(&id));
        let is_near =
            requester == target || watcher.is_some_and(|watcher| share_a_channel(watcher, person));
        let away = person.away.as_ref().filter(|_| is_near);
        Some(SessionProjection {
            nickname: &person.nickname,
            display_name: &person.display_name,
            public_cloak: person.public_cloak,
            account_label: account.and_then(|account| account.label.as_ref()),
            away_text: away.map(|away| away.as_str()),
        })
    }

    /// A channel that this user may see: one that is not hidden, or in which the user is.
    #[must_use]
    pub fn channel_seen_by(
        &self,
        user_id: UserId,
        channel_id: ChannelInstanceId,
    ) -> Option<&ChannelState> {
        self.channels.get(&channel_id).filter(|channel| {
            channel.visibility == Visibility::Listed || channel.memberships.contains_key(&user_id)
        })
    }

    /// How many tokens of the expensive queries a `LIST` costs. Hidden channels do not count, so
    /// nobody learns from it how many there are.
    pub(crate) fn list_query_tokens(&self, selected: &[ChannelName]) -> u64 {
        let channels = if selected.is_empty() {
            self.listed_channels.len().min(MAX_LIST_RESULTS)
        } else {
            selected.len()
        };
        let tokens = channels.div_ceil(LIST_CHANNELS_PER_TOKEN).max(1);
        u64::try_from(tokens).unwrap_or(u64::MAX)
    }

    /// The channels that a `LIST` shows: the listed ones among those that it names, or the first
    /// ones of all. It leaves a hidden channel out like one that does not exist.
    #[must_use]
    pub fn select_channel_list(&self, selected: &[ChannelName]) -> Vec<ChannelListProjection<'_>> {
        let row = |id| self.channels.get(id).map(list_row);
        if selected.is_empty() {
            let shown = self.listed_channels.iter().take(MAX_LIST_RESULTS);
            return shown.filter_map(row).collect();
        }
        let named = selected
            .iter()
            .filter_map(|name| self.channel_names.get(name));
        let shown = named.filter(|id| self.listed_channels.contains(id));
        shown.filter_map(row).collect()
    }
}

fn list_row(channel: &ChannelState) -> ChannelListProjection<'_> {
    ChannelListProjection {
        name: &channel.name,
        member_count_lower_bound: member_bucket(channel.memberships.len()),
        topic: channel.topic.as_ref().map(|topic| topic.text.as_str()),
    }
}

/// Whether a watcher may learn that somebody is online: they are the same
/// person, they share a channel, the person's account shows its presence to
/// everybody, or both accounts hold each other as contacts.
pub(crate) fn may_see<'a>(
    watcher: Option<&SessionState>,
    person: &SessionState,
    account: impl Fn(AccountId) -> Option<&'a AccountState>,
) -> bool {
    if watcher.is_some_and(|watcher| {
        watcher.user_id == person.user_id || share_a_channel(watcher, person)
    }) {
        return true;
    }
    let Some(person) = person.account_id.and_then(&account) else {
        return false;
    };
    person.presence == PresencePolicy::Public
        || watcher
            .and_then(|watcher| watcher.account_id)
            .and_then(&account)
            .is_some_and(|watcher| {
                watcher.contacts.contains(&person.account_id)
                    && person.contacts.contains(&watcher.account_id)
            })
}

fn share_a_channel(left: &SessionState, right: &SessionState) -> bool {
    !left.joined_channels.is_disjoint(&right.joined_channels)
}

/// The number of members as a `LIST` tells it.
fn member_bucket(count: usize) -> u16 {
    match count {
        0 => 0,
        1 => 1,
        2..=4 => 2,
        5..=9 => 5,
        10..=24 => 10,
        25..=49 => 25,
        50..=99 => 50,
        _ => 100,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_list_rounds_the_number_of_members_down() {
        for (members, shown) in [
            (0, 0),
            (1, 1),
            (2, 2),
            (4, 2),
            (5, 5),
            (9, 5),
            (10, 10),
            (24, 10),
            (25, 25),
            (49, 25),
            (50, 50),
            (99, 50),
            (100, 100),
            (4_096, 100),
        ] {
            assert_eq!(member_bucket(members), shown);
        }
    }
}
