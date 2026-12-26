//! An account and what its owner decided about it.

use std::collections::BTreeSet;

use agenc_relay_types::{AccountId, DeviceList, Generation, Revision, UserId, UtcSecond};

use super::names::{AccountLabelValue, NicknameValue};

/// Domain authority carried by one session or durable channel creator.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum Principal {
    /// Authority belonging only to one live guest user.
    Guest(UserId),
    /// Authority belonging to one immutable account.
    Account(AccountId),
}

impl Principal {
    /// Returns the account authority when this principal is authenticated.
    #[must_use]
    pub const fn account_id(self) -> Option<AccountId> {
        match self {
            Self::Guest(_) => None,
            Self::Account(account_id) => Some(account_id),
        }
    }
}

/// Account-wide presence visibility.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum PresencePolicy {
    /// Presence may be projected under the documented visibility rules.
    Public,
    /// Presence is visible only through shared or mutual-contact context.
    Private,
}

/// Policy for direct messages sent by guests.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum GuestDirectMessagePolicy {
    /// Permit a guest sender.
    Allow,
    /// Reject every guest sender.
    Deny,
}

/// Policy for direct messages sent by another account.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DirectMessagePolicy {
    /// Permit every authenticated sender.
    Allow,
    /// Permit only accounts in the recipient's unilateral contact set.
    Contacts,
    /// Reject messages from other accounts.
    Deny,
}

/// One account's public and authorization-relevant domain state.
#[derive(Clone)]
pub struct AccountState {
    pub(crate) account_id: AccountId,
    pub(crate) root: [u8; 32],
    pub(crate) roster_number: u64,
    pub(crate) devices: DeviceList,
    pub(crate) label: Option<AccountLabelValue>,
    pub(crate) presence: PresencePolicy,
    pub(crate) guest_direct_messages: GuestDirectMessagePolicy,
    pub(crate) direct_messages: DirectMessagePolicy,
    pub(crate) contacts: BTreeSet<AccountId>,
    pub(crate) reserved_nicknames: BTreeSet<NicknameValue>,
    pub(crate) session_generation: Generation,
    pub(crate) revision: Revision,
    pub(crate) admin_suspension_expires_at: Option<UtcSecond>,
}

impl AccountState {
    /// Creates an account with the default policies.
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

    /// Creates an account with the policies that the operator chose for new accounts.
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

    /// Returns the immutable account authority.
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

    /// Borrows the optional public label.
    #[must_use]
    pub const fn label(&self) -> Option<&AccountLabelValue> {
        self.label.as_ref()
    }

    /// Returns the account-session fence.
    #[must_use]
    pub const fn session_generation(&self) -> Generation {
        self.session_generation
    }

    /// Returns the account revision.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// Returns the account-wide presence policy.
    #[must_use]
    pub const fn presence_policy(&self) -> PresencePolicy {
        self.presence
    }

    /// Returns the guest direct-message policy.
    #[must_use]
    pub const fn guest_direct_message_policy(&self) -> GuestDirectMessagePolicy {
        self.guest_direct_messages
    }

    /// Returns the authenticated direct-message policy.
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
    /// Iterates reserved nicknames in canonical order.
    pub fn reserved_nicknames(&self) -> impl Iterator<Item = &NicknameValue> {
        self.reserved_nicknames.iter()
    }

    /// Iterates unilateral contacts in ascending Account ID order.
    pub fn contacts(&self) -> impl Iterator<Item = AccountId> + '_ {
        self.contacts.iter().copied()
    }
}
