//! How accounts and sessions begin, change and end.
//!
//! A session belongs to a guest, to an account or to one device of an account,
//! and that never changes while it lives. Whatever takes an authority away
//! closes the sessions that rested on it in the same plan. Such a plan reports
//! one `SessionHidden` for each closed session, which also reaches the edge
//! that holds the connection.

use std::collections::BTreeSet;

use agenc_relay_types::{
    AccountDevice, AccountId, DeviceId, DeviceList, Generation, Revision, UserId, UtcSecond,
};

use super::{DomainEvent, Mutation, MutationPlan, PlanDecision, PlanParts, RecipientSet};
use crate::{
    AccountCommand, AccountLabelValue, AccountState, DirectMessagePolicy, DomainError, DomainState,
    GuestDirectMessagePolicy, NicknameValue, PersistencePolicy, PresencePolicy, Principal, Role,
    SessionSeed, SessionState,
};

/// One change of the record of an account.
#[derive(Clone)]
pub(super) enum AccountChange {
    Label(Option<AccountLabelValue>),
    Presence(PresencePolicy),
    GuestDirectMessages(GuestDirectMessagePolicy),
    DirectMessages(DirectMessagePolicy),
    ContactAdd(AccountId),
    ContactRemove(AccountId),
    NickReserve(NicknameValue),
    NickRelease(NicknameValue),
    SessionGeneration(Generation),
    Devices { number: u64, devices: DeviceList },
    Root([u8; 32]),
}

impl DomainState {
    /// Plans insertion of one account created by the authentication service.
    pub fn plan_account_created(&self, account: AccountState) -> Result<MutationPlan, DomainError> {
        if self.accounts.contains_key(&account.account_id) {
            return Err(DomainError::BadState);
        }
        let account_id = account.account_id;
        self.assemble_plan(PlanParts {
            mutations: vec![Mutation::InsertAccount(account)],
            events: vec![DomainEvent::AccountCreated(account_id)],
            recipients: RecipientSet::new(),
            failures: Vec::new(),
            message_batch: None,
        })
    }

    /// Plans one session that a registration accepted.
    ///
    /// A device has at most one session, so an older session of the same device
    /// is closed in the same plan, and the new session may take over its
    /// nickname.
    ///
    /// Refusals: `BadState` if the nickname is taken, `NotFound` if the account
    /// is gone or does not list the device, `StaleGeneration` if the password
    /// changed after the login, and `LimitExceeded` if the account has too many
    /// sessions without a device.
    pub fn plan_session_opened(&self, seed: SessionSeed) -> Result<MutationPlan, DomainError> {
        let replaced = self.validate_session_seed(&seed)?;
        let user_id = seed.user_id;
        let mut parts = self.closing(replaced)?;
        parts
            .mutations
            .push(Mutation::InsertSession(SessionState::from_seed(seed)));
        parts.events.push(DomainEvent::SessionOpened(user_id));
        parts.recipients.insert(user_id);
        self.assemble_plan(parts)
    }

    /// Plans the end of a session whose connection is gone.
    pub fn plan_session_disconnected(&self, user_id: UserId) -> Result<MutationPlan, DomainError> {
        self.plan_sessions_disconnected([user_id])
    }

    /// Plans the end of many sessions whose connections are gone.
    ///
    /// The cost of a plan grows with the members of the channels that the sessions are in, not
    /// with the number of sessions in the state.
    pub fn plan_sessions_disconnected(
        &self,
        users: impl IntoIterator<Item = UserId>,
    ) -> Result<MutationPlan, DomainError> {
        self.assemble_plan(self.closing(users)?)
    }

    /// Plans a new list of devices for an account.
    ///
    /// The caller has checked the signature of the list and that its root key
    /// is the one of the account. `StaleRevision` refuses a list whose number
    /// is not greater than the present one.
    ///
    /// The plan closes the sessions of the devices that the new list drops and
    /// reports each of these devices with `DeviceDropped`.
    pub fn plan_roster_installed(
        &self,
        account_id: AccountId,
        number: u64,
        devices: DeviceList,
    ) -> Result<MutationPlan, DomainError> {
        let account = self.account_or_not_found(account_id)?;
        if number <= account.roster_number {
            return Err(DomainError::StaleRevision);
        }
        let dropped: Vec<&AccountDevice> = account
            .devices
            .as_slice()
            .iter()
            .filter(|device| !devices.as_slice().contains(device))
            .collect();
        let mut parts = self.closing(self.sessions_of(account_id).filter_map(|session| {
            let device = session.device?;
            dropped
                .iter()
                .any(|dropped| dropped.id() == device)
                .then_some(session.user_id)
        }))?;
        parts.events.push(DomainEvent::AccountUpdated(account_id));
        parts.events.extend(device_drops(account_id, dropped));
        parts.mutations.push(Mutation::ChangeAccount {
            account_id,
            change: AccountChange::Devices { number, devices },
        });
        self.add_account_session_recipients(account_id, &mut parts.recipients);
        self.assemble_plan(parts)
    }

    /// Plans a new root key for an account, or nothing if the account has it already.
    ///
    /// All devices leave the account, each reported with `DeviceDropped`, and
    /// all its sessions are closed. The number of the last list of devices
    /// stays, so that no older list can come back.
    ///
    /// `expected_generation` is the one of the account when the password was
    /// checked. `StaleGeneration` refuses a login from before the last change
    /// of the password.
    pub fn plan_root_replaced(
        &self,
        account_id: AccountId,
        expected_generation: Generation,
        root: [u8; 32],
    ) -> Result<Option<MutationPlan>, DomainError> {
        let account = self.account_at_generation(account_id, expected_generation)?;
        if account.root == root {
            return Ok(None);
        }
        let mut parts = self.closing_account(account_id)?;
        parts
            .events
            .push(DomainEvent::AccountRootReplaced(account_id));
        parts
            .events
            .extend(device_drops(account_id, account.devices.as_slice()));
        parts.mutations.push(Mutation::ChangeAccount {
            account_id,
            change: AccountChange::Root(root),
        });
        self.assemble_plan(parts).map(Some)
    }

    /// Plans the effects of a changed password: the account gets the next
    /// session generation, which is returned, and all its sessions are closed.
    ///
    /// `expected_generation` is the one of the account when the old password
    /// was checked.
    pub fn plan_account_credential_replaced(
        &self,
        account_id: AccountId,
        expected_generation: Generation,
    ) -> Result<(MutationPlan, Generation), DomainError> {
        let account = self.account_at_generation(account_id, expected_generation)?;
        let next = account.session_generation.checked_add(1)?;
        let mut parts = self.closing_account(account_id)?;
        parts
            .events
            .push(DomainEvent::AccountCredentialReplaced(account_id));
        parts.mutations.push(Mutation::ChangeAccount {
            account_id,
            change: AccountChange::SessionGeneration(next),
        });
        Ok((self.assemble_plan(parts)?, next))
    }

    /// Plans the deletion of an account.
    ///
    /// All its sessions are closed, whatever channels they are in. Its label,
    /// its reserved nicknames, its roles and the invitations to it go with it.
    /// `BadState` refuses the deletion while the account is the only owner of a
    /// registered channel.
    ///
    /// `expected_generation` is the one of the account when the password was
    /// checked.
    pub fn plan_account_deleted(
        &self,
        account_id: AccountId,
        expected_generation: Generation,
    ) -> Result<MutationPlan, DomainError> {
        self.account_at_generation(account_id, expected_generation)?;
        self.validate_account_deletion_roles(account_id)?;
        let mut parts = self.closing_account(account_id)?;
        parts.events.push(DomainEvent::AccountDeleted(account_id));
        parts.mutations.push(Mutation::DeleteAccount(account_id));
        self.assemble_plan(parts)
    }

    /// Whether the account `target` lets the account `caller` write to it,
    /// directly or in an encrypted conversation.
    ///
    /// An account accepts itself, and others as its setting for direct messages
    /// says. While an account is suspended it accepts nobody and nobody accepts
    /// it.
    #[must_use]
    pub fn accepts(&self, target: AccountId, caller: AccountId, now: UtcSecond) -> bool {
        let (Some(target), Some(caller)) = (self.accounts.get(&target), self.accounts.get(&caller))
        else {
            return false;
        };
        if target.is_suspended(now) || caller.is_suspended(now) {
            return false;
        }
        target.account_id == caller.account_id
            || match target.direct_messages {
                DirectMessagePolicy::Allow => true,
                DirectMessagePolicy::Contacts => target.contacts.contains(&caller.account_id),
                DirectMessagePolicy::Deny => false,
            }
    }

    /// Whether the account `target` lets guests write to it.
    pub(super) fn accepts_guests(&self, target: AccountId, now: UtcSecond) -> bool {
        self.accounts.get(&target).is_some_and(|target| {
            !target.is_suspended(now)
                && target.guest_direct_messages == GuestDirectMessagePolicy::Allow
        })
    }

    pub(super) fn plan_account(
        &self,
        principal: Principal,
        command: AccountCommand,
    ) -> Result<PlanDecision, DomainError> {
        let account_id = principal
            .account_id()
            .ok_or(DomainError::RegistrationRequired)?;
        let is_label = matches!(command, AccountCommand::Label(_));
        let change = account_change(self, account_id, command)?;
        let mut recipients = RecipientSet::new();
        self.add_account_session_recipients(account_id, &mut recipients);
        if is_label {
            for session in self.sessions_of(account_id) {
                for peer in self.session_recipients(session.user_id)?.iter() {
                    recipients.insert(peer);
                }
            }
        }
        self.command_plan(
            vec![Mutation::ChangeAccount { account_id, change }],
            vec![DomainEvent::AccountUpdated(account_id)],
            recipients,
        )
    }

    pub(super) fn add_account_session_recipients(
        &self,
        account_id: AccountId,
        recipients: &mut RecipientSet,
    ) {
        for session in self.sessions_of(account_id) {
            recipients.insert(session.user_id);
        }
    }

    fn account_or_not_found(&self, account_id: AccountId) -> Result<&AccountState, DomainError> {
        self.accounts.get(&account_id).ok_or(DomainError::NotFound)
    }

    fn account_at_generation(
        &self,
        account_id: AccountId,
        generation: Generation,
    ) -> Result<&AccountState, DomainError> {
        let account = self.account_or_not_found(account_id)?;
        if account.session_generation != generation {
            return Err(DomainError::StaleGeneration);
        }
        Ok(account)
    }

    /// Starts a durable plan that closes the given sessions.
    pub(super) fn closing(
        &self,
        users: impl IntoIterator<Item = UserId>,
    ) -> Result<PlanParts, DomainError> {
        let users: Vec<UserId> = users.into_iter().collect();
        let events = users.iter().copied().map(DomainEvent::SessionHidden);
        Ok(PlanParts {
            events: events.collect(),
            recipients: self.recipients_of_ends(&users)?,
            mutations: if users.is_empty() {
                Vec::new()
            } else {
                vec![Mutation::CloseSessions(users)]
            },
            failures: Vec::new(),
            message_batch: None,
        })
    }

    /// Everybody who learns that these sessions end, and the sessions themselves.
    fn recipients_of_ends(&self, users: &[UserId]) -> Result<RecipientSet, DomainError> {
        let mut recipients = RecipientSet::new();
        let mut channels = BTreeSet::new();
        for user_id in users {
            let session = self.sessions.get(user_id).ok_or(DomainError::NotFound)?;
            channels.extend(&session.joined_channels);
            recipients.insert(*user_id);
        }
        for channel_id in channels {
            let channel = self.channels.get(channel_id);
            let channel = channel.ok_or(DomainError::InvariantViolation)?;
            for member in channel.memberships.keys() {
                recipients.insert(*member);
            }
        }
        Ok(recipients)
    }

    /// Starts a durable plan that closes all sessions of an account.
    fn closing_account(&self, account_id: AccountId) -> Result<PlanParts, DomainError> {
        self.closing(self.sessions_of(account_id).map(|session| session.user_id))
    }

    /// Whether a new session may take this nickname. Nobody else may use it, and
    /// no other account may reserve it. An older session of the same device does
    /// not count, because the new one replaces it.
    #[must_use]
    pub fn nickname_is_free(
        &self,
        nickname: &NicknameValue,
        account_id: Option<AccountId>,
        device: Option<DeviceId>,
    ) -> bool {
        let is_held = self.nicknames.get(nickname).is_some_and(|holder| {
            let replaced = account_id
                .zip(device)
                .and_then(|(account, device)| self.session_of_device(account, device));
            Some(*holder) != replaced
        });
        let is_reserved = self
            .reserved_nicknames
            .get(nickname)
            .is_some_and(|owner| Some(*owner) != account_id);
        !is_held && !is_reserved
    }

    /// Checks a new session and returns the older session that it replaces.
    fn validate_session_seed(&self, seed: &SessionSeed) -> Result<Option<UserId>, DomainError> {
        let replaced = self.validate_seed_account(seed)?;
        if !self.nickname_is_free(&seed.nickname, seed.account_id, seed.device)
            || self.sessions.contains_key(&seed.user_id)
            || self.session_ids.contains_key(&seed.session_id)
            || self.public_cloaks.contains_key(&seed.public_cloak)
        {
            return Err(DomainError::BadState);
        }
        Ok(replaced)
    }

    /// Checks the account and the device of a new session and returns the
    /// older session of the same device.
    fn validate_seed_account(&self, seed: &SessionSeed) -> Result<Option<UserId>, DomainError> {
        let Some(account_id) = seed.account_id else {
            if seed.device.is_some() || seed.account_session_generation.get() != 0 {
                return Err(DomainError::InvalidArgument);
            }
            return Ok(None);
        };
        let account = self.account_at_generation(account_id, seed.account_session_generation)?;
        let Some(device) = seed.device else {
            let live = self
                .sessions_of(account_id)
                .filter(|session| session.device.is_none())
                .count();
            if live >= self.operational_limits.sessions_per_account() {
                return Err(DomainError::LimitExceeded);
            }
            return Ok(None);
        };
        if account.devices.get(device).is_none() {
            return Err(DomainError::NotFound);
        }
        Ok(self.session_of_device(account_id, device))
    }

    pub(super) fn validate_account_deletion_roles(
        &self,
        account_id: AccountId,
    ) -> Result<(), DomainError> {
        for channel in self.channels.values() {
            if channel.persistence != PersistencePolicy::Registered
                || channel.role_grants.get(&account_id) != Some(&Role::Owner)
            {
                continue;
            }
            let another_owner = channel
                .role_grants
                .iter()
                .any(|(owner, role)| *owner != account_id && *role == Role::Owner);
            if !another_owner {
                return Err(DomainError::BadState);
            }
        }
        Ok(())
    }

    pub(super) fn apply_account(&mut self, mut account: AccountState, revision: Revision) {
        account.revision = revision;
        self.insert_account(account);
    }

    pub(super) fn apply_account_change(
        &mut self,
        account_id: AccountId,
        change: AccountChange,
        revision: Revision,
    ) {
        let Some(account) = self.accounts.get_mut(&account_id) else {
            return;
        };
        match change {
            AccountChange::Label(label) => account.label = label,
            AccountChange::Presence(policy) => account.presence = policy,
            AccountChange::GuestDirectMessages(policy) => account.guest_direct_messages = policy,
            AccountChange::DirectMessages(policy) => account.direct_messages = policy,
            AccountChange::ContactAdd(contact) => {
                account.contacts.insert(contact);
            }
            AccountChange::ContactRemove(contact) => {
                account.contacts.remove(&contact);
            }
            AccountChange::NickReserve(nickname) => {
                self.reserved_nicknames.insert(nickname.clone(), account_id);
                account.reserved_nicknames.insert(nickname);
            }
            AccountChange::NickRelease(nickname) => {
                if account.reserved_nicknames.remove(&nickname) {
                    self.reserved_nicknames.remove(&nickname);
                }
            }
            AccountChange::SessionGeneration(generation) => {
                account.session_generation = generation;
            }
            AccountChange::Devices { number, devices } => {
                account.roster_number = number;
                account.devices = devices;
            }
            AccountChange::Root(root) => {
                account.root = root;
                account.devices = DeviceList::default();
            }
        }
        account.revision = revision;
    }

    pub(super) fn apply_account_deletion(&mut self, account_id: AccountId, revision: Revision) {
        if let Some(account) = self.accounts.remove(&account_id) {
            for nickname in &account.reserved_nicknames {
                self.reserved_nicknames.remove(nickname);
            }
        }
        for channel in self.channels.values_mut() {
            let grant_removed = channel.role_grants.remove(&account_id).is_some();
            let invite_count = channel.invites.len();
            channel
                .invites
                .retain(|_, invite| invite.target != Principal::Account(account_id));
            if grant_removed || channel.invites.len() != invite_count {
                channel.revision = revision;
            }
        }
    }

    pub(super) fn apply_session(&mut self, mut session: SessionState, revision: Revision) {
        session.revision = revision;
        self.insert_session(session);
    }

    pub(super) fn apply_close_sessions(&mut self, users: &[UserId], revision: Revision) {
        let mut guests = BTreeSet::new();
        for user_id in users {
            let Some(session) = self.remove_session(*user_id) else {
                continue;
            };
            if session.account_id.is_none() {
                guests.insert(Principal::Guest(*user_id));
            }
            for channel_id in session.joined_channels {
                self.apply_part(channel_id, *user_id, revision);
            }
        }
        if guests.is_empty() {
            return;
        }
        // An invitation to a guest ends with the only session it can mean.
        for channel in self.channels.values_mut() {
            let invite_count = channel.invites.len();
            channel
                .invites
                .retain(|_, invite| !guests.contains(&invite.target));
            if channel.invites.len() != invite_count {
                channel.revision = revision;
            }
        }
    }
}

fn device_drops<'a>(
    account_id: AccountId,
    devices: impl IntoIterator<Item = &'a AccountDevice>,
) -> impl Iterator<Item = DomainEvent> {
    devices
        .into_iter()
        .map(move |device| DomainEvent::DeviceDropped(account_id, device.id()))
}

/// Checks one command against the account that gives it.
pub(super) fn account_change(
    state: &DomainState,
    account_id: AccountId,
    command: AccountCommand,
) -> Result<AccountChange, DomainError> {
    let account = state.account_or_not_found(account_id)?;
    match command {
        AccountCommand::Label(label) => Ok(AccountChange::Label(label)),
        AccountCommand::Presence(policy) => Ok(AccountChange::Presence(policy)),
        AccountCommand::GuestDirectMessages(policy) => {
            Ok(AccountChange::GuestDirectMessages(policy))
        }
        AccountCommand::DirectMessages(policy) => Ok(AccountChange::DirectMessages(policy)),
        AccountCommand::ContactAdd(contact) => {
            if contact == account_id {
                return Err(DomainError::InvalidArgument);
            }
            let limit = state.operational_limits.contacts_per_account();
            if account.contacts.len() >= limit && !account.contacts.contains(&contact) {
                return Err(DomainError::TooManyContacts);
            }
            Ok(AccountChange::ContactAdd(contact))
        }
        AccountCommand::ContactRemove(contact) => Ok(AccountChange::ContactRemove(contact)),
        AccountCommand::NickReserve(nickname) => {
            if state.reserved_nicknames.contains_key(&nickname) {
                return Err(DomainError::BadState);
            }
            if account.reserved_nicknames.len() >= crate::model::MAX_RESERVED_NICKNAMES {
                return Err(DomainError::TooManyNicknames);
            }
            if state.nicknames.get(&nickname).is_some_and(|user_id| {
                state
                    .sessions
                    .get(user_id)
                    .is_none_or(|session| session.account_id != Some(account_id))
            }) {
                return Err(DomainError::BadState);
            }
            Ok(AccountChange::NickReserve(nickname))
        }
        AccountCommand::NickRelease(nickname) => Ok(AccountChange::NickRelease(nickname)),
    }
}
