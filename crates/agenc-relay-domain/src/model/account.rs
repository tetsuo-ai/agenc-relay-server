//! An account and what its owner decided about it.

use std::collections::BTreeSet;

use agenc_relay_types::{
    AccountId, AccountLabel, DeviceList, Generation, Nickname, Revision, UserId, UtcSecond,
};

/// Somebody who can hold a right: a guest as long as they are there, or an account.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Principal {
    /// A guest. The user ID ends with the session.
    Guest(UserId),
    /// An account, whichever of its sessions acts.
    Account(AccountId),
}

impl Principal {
    /// The account, if it is not a guest.
    #[must_use]
    pub const fn account_id(self) -> Option<AccountId> {
        match self {
            Self::Guest(_) => None,
            Self::Account(account_id) => Some(account_id),
        }
    }
}

/// Who can see that the owner of an account is there.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PresencePolicy {
    /// Everybody.
    Public,
    /// Those in a common channel, and contacts who have each other.
    Private,
}

/// Whether guests can write to an account.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum GuestDirectMessagePolicy {
    /// They can.
    Allow,
    /// They cannot.
    Deny,
}

/// Which accounts can write to an account.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DirectMessagePolicy {
    /// Every account.
    Allow,
    /// Only those that it has as contacts.
    Contacts,
    /// None but itself.
    Deny,
}

/// An account, and what its owner has set.
#[derive(Clone)]
pub struct AccountState {
    pub(crate) account_id: AccountId,
    pub(crate) root: [u8; 32],
    pub(crate) roster_number: u64,
    pub(crate) devices: DeviceList,
    pub(crate) label: Option<AccountLabel>,
    pub(crate) presence: PresencePolicy,
    pub(crate) guest_direct_messages: GuestDirectMessagePolicy,
    pub(crate) direct_messages: DirectMessagePolicy,
    pub(crate) contacts: BTreeSet<AccountId>,
    pub(crate) reserved_nicknames: BTreeSet<Nickname>,
    pub(crate) session_generation: Generation,
    pub(crate) revision: Revision,
    pub(crate) admin_suspension_expires_at: Option<UtcSecond>,
}

impl AccountState {
    /// A new account with the settings that a relay has by default.
    ///
    /// `root` is the fingerprint of the key that signs the account's list of devices.
    #[must_use]
    pub fn new(
        account_id: AccountId,
        root: [u8; 32],
        session_generation: Generation,
        revision: Revision,
    ) -> Self {
        Self::with_policies(
            account_id,
            root,
            session_generation,
            revision,
            PresencePolicy::Private,
            GuestDirectMessagePolicy::Allow,
            DirectMessagePolicy::Allow,
        )
    }

    /// A new account with the settings that the operator chose for new accounts.
    #[must_use]
    pub fn with_policies(
        account_id: AccountId,
        root: [u8; 32],
        session_generation: Generation,
        revision: Revision,
        presence: PresencePolicy,
        guest_direct_messages: GuestDirectMessagePolicy,
        direct_messages: DirectMessagePolicy,
    ) -> Self {
        Self {
            account_id,
            root,
            roster_number: 0,
            devices: DeviceList::default(),
            label: None,
            presence,
            guest_direct_messages,
            direct_messages,
            contacts: BTreeSet::new(),
            reserved_nicknames: BTreeSet::new(),
            session_generation,
            revision,
            admin_suspension_expires_at: None,
        }
    }

    /// The ID of the account. It never changes.
    #[must_use]
    pub const fn account_id(&self) -> AccountId {
        self.account_id
    }

    /// The fingerprint of the root key, which signs the account's list of devices.
    #[must_use]
    pub const fn root(&self) -> &[u8; 32] {
        &self.root
    }

    /// The number of the newest accepted list of devices, 0 before the first.
    #[must_use]
    pub const fn roster_number(&self) -> u64 {
        self.roster_number
    }

    /// The devices of the account.
    #[must_use]
    pub const fn devices(&self) -> &DeviceList {
        &self.devices
    }

    /// The name that others see, if it has one.
    #[must_use]
    pub const fn label(&self) -> Option<&AccountLabel> {
        self.label.as_ref()
    }

    /// The number of its password: 1 at first, and one more with each change. A login with an older
    /// number does not count any more.
    #[must_use]
    pub const fn session_generation(&self) -> Generation {
        self.session_generation
    }

    /// The revision of the last change.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// Who can see that its owner is there.
    #[must_use]
    pub const fn presence_policy(&self) -> PresencePolicy {
        self.presence
    }

    /// Whether guests can write to it.
    #[must_use]
    pub const fn guest_direct_message_policy(&self) -> GuestDirectMessagePolicy {
        self.guest_direct_messages
    }

    /// Which accounts can write to it.
    #[must_use]
    pub const fn direct_message_policy(&self) -> DirectMessagePolicy {
        self.direct_messages
    }

    /// Until when an operator has suspended the account, if the suspension lasts at `now`.
    #[must_use]
    pub fn suspended_until(&self, now: UtcSecond) -> Option<UtcSecond> {
        self.admin_suspension_expires_at
            .filter(|expires_at| now < *expires_at)
    }

    /// Whether an operator has suspended the account and the suspension lasts at `now`.
    pub(crate) fn is_suspended(&self, now: UtcSecond) -> bool {
        self.suspended_until(now).is_some()
    }
}

impl AccountState {
    /// The nicknames that nobody else can take, in their order.
    pub fn reserved_nicknames(&self) -> impl Iterator<Item = &Nickname> {
        self.reserved_nicknames.iter()
    }

    /// Its contacts, in the order of their IDs. They need not have it as a contact.
    pub fn contacts(&self) -> impl Iterator<Item = AccountId> + '_ {
        self.contacts.iter().copied()
    }
}
