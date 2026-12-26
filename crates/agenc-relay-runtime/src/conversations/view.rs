//! What a device gets to see: the state of its conversations, other accounts and channels.

use std::collections::BTreeSet;

use agenc_relay_conversations::identity::{ConversationId, Device, Principal};
use agenc_relay_conversations::limits::{MAX_ACCOUNT_CONVERSATIONS, MAX_LISTED};
use agenc_relay_conversations::policy::Visibility;
use agenc_relay_conversations::service::{
    Answer, ChannelInfo, ChannelList, ConversationState, DescribeAccounts, Description,
    Descriptions, Download, Failure, Fetch, FindAccount, FindChannel, FoundAccount, Item,
    ListChannels, Standing, SyncResult,
};
use agenc_relay_conversations::stored::{EpochRows, PackageEntry};
use agenc_relay_domain::{AccountState, DomainState, NicknameValue};
use agenc_relay_types::{AccountId, UtcMillisecond};

use super::objects::ObjectKey;
use super::rows::{DataKind, DeviceKey};
use super::state::{Conversation, Conversations, certifies};
use super::update::device_key;
use crate::state_core::StateCoreContext;

/// The relay at one moment. Every request is judged by it.
#[derive(Clone, Copy)]
pub(super) struct View<'a> {
    pub(super) known: &'a Conversations,
    pub(super) domain: &'a DomainState,
    /// The beginning of Unix time if the relay does not know the time.
    pub(super) now: UtcMillisecond,
}

/// Consecutive entries of a log.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Span {
    pub(super) first: u64,
    /// The number behind the last one.
    pub(super) end: u64,
}

impl Span {
    /// Entries that are read at once.
    pub(super) const MAX_ROWS: u16 = 4_096;
}

impl<'a> View<'a> {
    pub(super) fn of(context: &'a StateCoreContext) -> Self {
        Self {
            known: context.conversations(),
            domain: context.domain(),
            now: context
                .utc_milliseconds()
                .unwrap_or(UtcMillisecond::from_unix_milliseconds(0)),
        }
    }

    /// Whether `account` lets `caller` start or continue a conversation with it.
    pub(super) fn accepts(&self, account: AccountId, caller: AccountId) -> bool {
        self.domain.accepts(account, caller, self.now.second())
    }

    /// Whether the account still has the root key of this principal.
    pub(super) fn is_current(&self, principal: &Principal) -> bool {
        let account = self.domain.account(principal.account);
        account.is_some_and(|account| *account.root() == principal.root)
    }

    pub(super) fn certifies(&self, device: &Device) -> bool {
        certifies(self.domain, device)
    }

    /// The conversation, if this principal may know about it: the policy admits it, or names its
    /// account with an earlier root key.
    pub(super) fn known_to(
        &self,
        id: ConversationId,
        caller: &Principal,
    ) -> Answer<&'a Conversation> {
        let conversation = self.known.get(id).filter(|conversation| {
            let policy = conversation.policy();
            policy.admits(caller) || policy.named(caller.account).is_some()
        });
        conversation.ok_or(Failure::NotFound)
    }

    /// The conversation, if the relay delivers it to this device.
    pub(super) fn read_by(&self, id: ConversationId, device: &Device) -> Option<&'a Conversation> {
        let conversation = self.known.get(id);
        conversation.filter(|conversation| conversation.reads(self.domain, device))
    }

    pub(super) const fn is_good(&self, expires_at: u64) -> bool {
        expires_at > self.now.second().get()
    }

    /// Whether the caller gets the roster of an account.
    fn may_see(&self, account: AccountId, caller: &Principal) -> bool {
        account == caller.account
            || self.accepts(account, caller.account)
            || self.known.of_account(account).any(|(_, conversation)| {
                conversation.policy().admits(caller) && conversation.record.has(account)
            })
    }

    /// Those of these accounts whose rosters the caller gets. A request may name an account many
    /// times. It is looked at only once, because it may have many conversations.
    pub(super) fn visible(
        &self,
        accounts: impl Iterator<Item = AccountId>,
        caller: &Principal,
    ) -> BTreeSet<AccountId> {
        let mut accounts: BTreeSet<_> = accounts.collect();
        accounts.retain(|account| self.may_see(*account, caller));
        accounts
    }

    pub(super) fn sync(&self, caller: &Device) -> SyncResult {
        let account = caller.principal.account;
        let mut conversations = Vec::new();
        // There is no limit for those that were replaced, but nobody needs so many.
        let mut replaced = 0;
        for (id, one) in self.known.of_account(account) {
            if one.is_replaced() && replaced == MAX_ACCOUNT_CONVERSATIONS {
                continue;
            }
            if let Some(state) = self.state(id, one, caller) {
                replaced += usize::from(one.is_replaced());
                conversations.push(state);
            }
        }
        let packages = self.known.packages(device_key(caller));
        let one_time = packages.map_or(0, |packages| self.good_packages(packages).count());
        let last_resort = packages.and_then(|packages| packages.last_resort);
        SyncResult {
            roster_number: self
                .domain
                .account(account)
                .map_or(0, |account| account.roster_number()),
            one_time: u16::try_from(one_time).unwrap_or(u16::MAX),
            last_resort: last_resort
                .filter(|expires_at| self.is_good(*expires_at))
                .unwrap_or(0),
            conversations,
        }
    }

    pub(super) fn good_packages<'b>(
        &'b self,
        packages: &'b super::state::DevicePackages,
    ) -> impl Iterator<Item = &'b PackageEntry> {
        let packages = packages.one_time.packages.iter();
        packages.filter(|package| self.is_good(package.expires_at))
    }

    fn state(
        &self,
        id: ConversationId,
        conversation: &Conversation,
        caller: &Device,
    ) -> Option<ConversationState> {
        let account = caller.principal.account;
        let record = &conversation.record;
        let member = conversation.member(caller);
        let member = member.filter(|_| conversation.reads(self.domain, caller));
        let is_linked = || match &conversation.group {
            Some(_) => conversation
                .members_of(account)
                .any(|device| conversation.reads(self.domain, device)),
            // Which devices were in the group is not known any more.
            None => record.present.contains(&account) && record.has(account),
        };
        let standing = if member.is_some() {
            Standing::Member
        } else if is_linked() {
            Standing::Linked
        } else if record.policy.named(account).is_some() && record.has(account) {
            Standing::Invited
        } else {
            return None;
        };
        let frozen = !conversation.is_open();
        let log = conversation.log();
        let log = log.filter(|log| !frozen || !log.is_empty());
        if conversation.is_replaced() && (log.is_none() || member.is_none()) {
            return None;
        }
        let welcome = member.zip(log).is_some_and(|(member, log)| {
            let mut epochs = log.epochs().filter(|epoch| epoch.welcome > 0);
            epochs.any(|epoch| member.waits_for(epoch.sequence))
        });
        Some(ConversationState {
            conversation: id,
            epoch: log.map_or(0, |log| log.epoch()),
            head: log.map_or(0, |log| log.head()),
            first: member
                .zip(log)
                .map_or(0, |(member, log)| member.first().max(log.first())),
            frozen,
            welcome,
            standing,
        })
    }

    /// The label and a nickname of each account that the caller may see.
    pub(super) fn describe(&self, caller: &Device, request: &DescribeAccounts) -> Descriptions {
        let visible = self.visible(request.accounts.iter().copied(), &caller.principal);
        let describe = |id: &AccountId| {
            let account = self.domain.account(*id);
            let account = account.filter(|_| visible.contains(id));
            let Some(account) = account else {
                return Description {
                    label: String::new(),
                    nickname: String::new(),
                };
            };
            Description {
                label: account
                    .label()
                    .map(|label| label.as_str().to_owned())
                    .unwrap_or_default(),
                nickname: self
                    .nickname_of(account)
                    .map(|nickname| nickname.presentation().to_owned())
                    .unwrap_or_default(),
            }
        };
        Descriptions {
            descriptions: request.accounts.iter().map(describe).collect(),
        }
    }

    /// The nickname under which others know an account: a reserved one, if possible one that it
    /// uses now, and otherwise that of its oldest session.
    fn nickname_of(&self, account: &'a AccountState) -> Option<&'a NicknameValue> {
        let users = self.domain.users_for_account(account.account_id());
        let sessions = users.iter().filter_map(|user| self.domain.session(*user));
        let sessions: Vec<_> = sessions.collect();
        let is_used = |nickname: &&NicknameValue| {
            let mut sessions = sessions.iter();
            sessions.any(|session| session.nickname() == *nickname)
        };
        let reserved = account.reserved_nicknames().find(is_used);
        let reserved = reserved.or_else(|| account.reserved_nicknames().next());
        reserved.or_else(|| {
            let oldest = sessions.iter().min_by_key(|one| one.created_at_utc());
            oldest.map(|session| session.nickname())
        })
    }

    /// The account that uses or reserved a nickname.
    pub(super) fn find_account(
        &self,
        caller: &Device,
        request: &FindAccount,
    ) -> Answer<FoundAccount> {
        let nickname = NicknameValue::parse(&request.nickname).map_err(|_| Failure::NotFound)?;
        let session = self.domain.resolve_nickname(&nickname);
        let session = session.and_then(|user| self.domain.session(user));
        session
            .and_then(|session| session.account_id())
            .or_else(|| self.domain.nickname_reserved_by(&nickname))
            .filter(|account| self.accepts(*account, caller.principal.account))
            .map(|account| FoundAccount { account })
            .ok_or(Failure::NotFound)
    }

    pub(super) fn find_channel(
        &self,
        caller: &Device,
        request: &FindChannel,
    ) -> Answer<ChannelInfo> {
        let is_listed = |conversation: &Conversation| {
            let channel = conversation.channel();
            channel.is_some_and(|channel| channel.visibility == Visibility::Listed)
        };
        self.known
            .channel(&request.name)
            .filter(|(_, channel)| is_listed(channel) || channel.policy().admits(&caller.principal))
            .and_then(|(id, channel)| describe_channel(id, channel))
            .ok_or(Failure::NotFound)
    }

    pub(super) fn list_channels(&self, request: &ListChannels) -> ChannelList {
        let mut channels = self.known.listed_after(&request.after);
        let listed = channels.by_ref().take(MAX_LISTED);
        let listed = listed.filter_map(|(id, channel)| describe_channel(id, channel));
        ChannelList {
            channels: listed.collect(),
            more: channels.next().is_some(),
        }
    }

    /// The entries that a device asks for.
    pub(super) fn entries(&self, caller: &Device, request: &Fetch) -> Answer<Span> {
        let conversation = self.read_by(request.conversation, caller);
        let (member, log) = conversation
            .and_then(|conversation| conversation.member(caller).zip(conversation.log()))
            .ok_or(Failure::NotFound)?;
        let oldest = member.first().max(log.first());
        let first = request.after.saturating_add(1);
        if first < oldest {
            return Err(Failure::Trimmed { first: oldest });
        }
        let end = log.head() + 1;
        Ok(Span {
            first: first.min(end),
            end,
        })
    }

    /// The group or the Welcome that a device downloads.
    pub(super) fn object(
        &self,
        caller: &Device,
        request: &Download,
    ) -> Answer<(ObjectKey, EpochRows)> {
        let id = request.conversation;
        // Somebody who is named with an earlier root key needs the group to replace it.
        let conversation = self.known_to(id, &caller.principal)?;
        let group = conversation.group.as_ref();
        let (kind, epoch) = match request.item {
            Item::Welcome => {
                let conversation = self.read_by(id, caller).ok_or(Failure::NotFound)?;
                let member = conversation.member(caller);
                let epochs = conversation.log().into_iter().flat_map(|log| log.epochs());
                let mut epochs = epochs.filter(|epoch| epoch.welcome > 0);
                let epoch = epochs
                    .find(|epoch| member.is_some_and(|member| member.waits_for(epoch.sequence)));
                (DataKind::Welcome, epoch)
            }
            Item::Group => {
                let log = conversation.open_log().ok_or(Failure::Frozen)?;
                (DataKind::Group, log.group())
            }
        };
        let (epoch, group) = epoch.zip(group).ok_or(Failure::NotFound)?;
        let key = ObjectKey {
            conversation: id,
            group: group.number,
            kind,
            sequence: epoch.sequence,
        };
        Ok((key, *epoch))
    }
}

fn describe_channel(id: ConversationId, conversation: &Conversation) -> Option<ChannelInfo> {
    let channel = conversation.channel()?;
    Some(ChannelInfo {
        conversation: id,
        name: channel.name.clone(),
        topic: channel.topic.clone(),
        join: channel.join,
        accounts: u32::try_from(conversation.record.present.len()).unwrap_or(u32::MAX),
    })
}

/// The key packages that a claim hands out: which device, and the hash of its one-time package, or
/// `None` for the last resort.
pub(super) type Pick = (DeviceKey, Option<[u8; 16]>);
