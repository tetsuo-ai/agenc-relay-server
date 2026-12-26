//! Finds what an operator asks for with `SHOW`.

use agenc_relay_admin::ShowTarget;
use agenc_relay_domain::federation::EdgeReplica;
use agenc_relay_domain::{
    ChannelNameValue, DomainError, DomainState, HistoryPolicy, NicknameValue, PersistencePolicy,
};
use agenc_relay_types::{
    AccountId, ChannelInstanceId, ChannelName, Nickname, ServerId, UserId, UtcSecond,
};

use super::{AdminCoreFailure, AdminCoreResult};
use crate::conversations::Conversation;
use crate::state_core::{StateCore, StateCoreContext};

/// What there is to tell about the user, account or channel that an operator asked for.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Shown {
    User(ShownUser),
    /// Nobody uses the nickname, but an account has reserved it.
    Reservation {
        nickname: String,
        account: AccountId,
    },
    Account(ShownAccount),
    Channel(ShownChannel),
    EncryptedChannel(ShownEncryptedChannel),
}

/// A user who is connected.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ShownUser {
    pub(crate) user: UserId,
    pub(crate) nickname: String,
    /// A guest has none.
    pub(crate) account: Option<AccountId>,
    /// The relay that has the connection.
    pub(crate) relay: ServerId,
}

/// An account with its sessions.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ShownAccount {
    pub(crate) account: AccountId,
    pub(crate) label: Option<String>,
    /// Only while a suspension lasts.
    pub(crate) suspended_until: Option<UtcSecond>,
    pub(crate) devices: usize,
    /// The encrypted conversations in which the account takes part.
    pub(crate) conversations: usize,
    pub(crate) sessions: Vec<ShownUser>,
}

/// A channel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ShownChannel {
    pub(crate) channel: ChannelInstanceId,
    pub(crate) name: String,
    pub(crate) is_registered: bool,
    pub(crate) members: usize,
    /// An operator has closed it.
    pub(crate) is_closed: bool,
    pub(crate) history: HistoryPolicy,
}

/// An encrypted channel. The relay cannot see who has written what, only how much there is.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct ShownEncryptedChannel {
    pub(crate) name: String,
    /// It has to be replaced, because the relay has lost its group.
    pub(crate) is_frozen: bool,
    pub(crate) accounts: usize,
    pub(crate) devices: usize,
    /// The entries that the relay still keeps.
    pub(crate) entries: u64,
    pub(crate) bytes: u64,
}

impl StateCore {
    /// An edge knows the users that are connected to it. What accounts and channels there are, only
    /// the coordinator knows.
    pub(in crate::state_core) fn admin_show(&self, target: &ShowTarget) -> AdminCoreResult<Shown> {
        let shown = match (self.router.edge_replica(), target) {
            (None, _) => find(&self.context, target)?,
            (Some(replica), ShowTarget::User(nickname)) => user_of_edge(replica, nickname),
            (Some(_), _) => return Err(AdminCoreFailure::Unavailable),
        };
        shown.ok_or(AdminCoreFailure::InvalidTarget)
    }
}

fn find(context: &StateCoreContext, target: &ShowTarget) -> AdminCoreResult<Option<Shown>> {
    let domain = context.domain();
    let shown = match target {
        ShowTarget::User(nickname) => {
            let nickname = NicknameValue::from_validated(nickname).map_err(no_memory)?;
            match domain.resolve_nickname(&nickname) {
                Some(user) => connected(domain, user).map(Shown::User),
                None => reservation(domain, &nickname),
            }
        }
        ShowTarget::Account(id) => {
            let now = context.utc_now();
            let now = now.map_err(|_| AdminCoreFailure::Unavailable)?;
            account(context, *id, now).map(Shown::Account)
        }
        ShowTarget::NamedChannel(name) => {
            if let Some((_, conversation)) = context.conversations().channel(name.canonical()) {
                return Ok(Some(encrypted_channel(name, conversation)));
            }
            let name = ChannelNameValue::from_validated(name).map_err(no_memory)?;
            let id = domain.resolve_channel(&name);
            id.and_then(|id| channel(context, id)).map(Shown::Channel)
        }
        ShowTarget::Channel(id) => channel(context, *id).map(Shown::Channel),
    };
    Ok(shown)
}

const fn no_memory(_error: DomainError) -> AdminCoreFailure {
    AdminCoreFailure::Busy
}

fn connected(domain: &DomainState, user: UserId) -> Option<ShownUser> {
    let session = domain.session(user)?;
    Some(ShownUser {
        user,
        nickname: session.nickname().presentation().to_owned(),
        account: session.account_id(),
        relay: session.home_server_id(),
    })
}

fn user_of_edge(replica: &EdgeReplica, nickname: &Nickname) -> Option<Shown> {
    let mut sessions = replica.sessions();
    let session = sessions.find(|other| other.nickname.canonical() == nickname.canonical())?;
    Some(Shown::User(ShownUser {
        user: session.user_id,
        nickname: session.nickname.presentation().to_owned(),
        account: session.account.map(|(account, _)| account),
        relay: session.home_server_id,
    }))
}

fn reservation(domain: &DomainState, nickname: &NicknameValue) -> Option<Shown> {
    let account = domain.account(domain.nickname_reserved_by(nickname)?)?;
    let reserved = account.reserved_nicknames().find(|own| *own == nickname)?;
    Some(Shown::Reservation {
        nickname: reserved.presentation().to_owned(),
        account: account.account_id(),
    })
}

fn account(context: &StateCoreContext, id: AccountId, now: UtcSecond) -> Option<ShownAccount> {
    let domain = context.domain();
    let account = domain.account(id)?;
    let users = domain.users_for_account(id);
    Some(ShownAccount {
        account: id,
        label: account.label().map(|label| label.as_str().to_owned()),
        suspended_until: account.suspended_until(now),
        devices: account.devices().as_slice().len(),
        conversations: context.conversations().count_of(id),
        sessions: users
            .into_iter()
            .filter_map(|user| connected(domain, user))
            .collect(),
    })
}

fn encrypted_channel(name: &ChannelName, conversation: &Conversation) -> Shown {
    let log = conversation.log();
    Shown::EncryptedChannel(ShownEncryptedChannel {
        name: name.canonical().to_owned(),
        is_frozen: conversation.is_frozen(),
        accounts: conversation.record.accounts().len(),
        devices: conversation.members().count(),
        entries: log.map_or(0, |log| log.head() + 1 - log.first()),
        bytes: conversation.bytes(),
    })
}

fn channel(context: &StateCoreContext, id: ChannelInstanceId) -> Option<ShownChannel> {
    let domain = context.domain();
    let channel = domain.channel(id)?;
    Some(ShownChannel {
        channel: id,
        name: channel.name().presentation().to_owned(),
        is_registered: channel.persistence_policy() == PersistencePolicy::Registered,
        members: channel.member_count(),
        is_closed: domain.channel_is_quarantined(id),
        history: if context.history_enabled() {
            channel.history_policy()
        } else {
            HistoryPolicy::Off
        },
    })
}
