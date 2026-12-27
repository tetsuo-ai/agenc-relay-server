//! A domain state whose plans get what they ask for.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_domain::{
    ApplyReceipt, CanonicalCommand, ChannelCommand, ChannelKeyVerifier, ChannelState, DomainError,
    DomainState, EntropyPurpose, ExternalInputRequest, ExternalInputs, MutationPlan,
    OperationalLimitValues, OperationalLimits, PlanDecision, Principal, Role, SessionState,
    TargetFailure,
};
use agenc_relay_testkit::{DomainTestIdentity, apply_plan, create_account, open_session, plan};
use agenc_relay_types::{
    AccountId, ChannelInstanceId, ChannelName, EntryId, Generation, InviteId, MessageId,
    MonotonicTick, UtcMillisecond, UtcSecond,
};

use crate::commands::{Command, channel, nick};
use crate::stored_rows::Rows;

/// The second at which everything in a [`World`] happens.
pub(crate) const NOW: UtcSecond = MILLISECOND.second();
/// The same time as messages have it.
pub(crate) const MILLISECOND: UtcMillisecond =
    UtcMillisecond::from_unix_milliseconds(1_710_000_000_250);
/// The same moment on the clock that only counts, unless a test lets [`World::tick`] go on.
pub(crate) const TICK: u64 = 50;
/// The verifier that a [`World`] derives from every new channel key.
pub(crate) const KEY_VERIFIER: ChannelKeyVerifier = ChannelKeyVerifier::new([0xa5; 16], [0x5a; 32]);
/// The session generation of every account.
const SESSION_GENERATION: u64 = 7;

/// A domain state, and the answers to what its plans ask for. Its time stands still, unless a test
/// moves it, and the bytes of new identifiers count up.
pub(crate) struct World {
    pub(crate) state: DomainState,
    /// The time on the clock that only counts.
    pub(crate) tick: u64,
    /// Whether the channel keys that a `JOIN` brings are the right ones, or none if nobody tries
    /// them.
    pub(crate) key_verdict: Option<bool>,
    /// The names that encrypted channels have.
    pub(crate) encrypted_channels: BTreeSet<ChannelName>,
    /// When the last messages of channels came.
    pub(crate) last_messages: BTreeMap<ChannelInstanceId, UtcMillisecond>,
    last_person: u8,
    last_identifier: u16,
}

impl World {
    pub(crate) fn new() -> Self {
        Self {
            state: DomainState::new(),
            tick: TICK,
            key_verdict: Some(true),
            encrypted_channels: BTreeSet::new(),
            last_messages: BTreeMap::new(),
            last_person: 0,
            last_identifier: 0,
        }
    }

    /// Opens the session of a guest.
    pub(crate) fn guest(&mut self, nickname: &str) -> DomainTestIdentity {
        self.last_person += 1;
        open_session(&mut self.state, self.last_person, nickname, None).unwrap()
    }

    /// Creates an account and opens its first session.
    pub(crate) fn person(&mut self, nickname: &str) -> DomainTestIdentity {
        self.last_person += 1;
        let seed = self.last_person;
        let account = create_account(&mut self.state, seed, SESSION_GENERATION).unwrap();
        open_session(&mut self.state, seed, nickname, Some(account)).unwrap()
    }

    /// Opens another session of the account of somebody.
    pub(crate) fn another_session(
        &mut self,
        of: DomainTestIdentity,
        nickname: &str,
    ) -> DomainTestIdentity {
        self.last_person += 1;
        let account = (of.account_id.unwrap(), Generation::new(SESSION_GENERATION));
        open_session(&mut self.state, self.last_person, nickname, Some(account)).unwrap()
    }

    /// Plans a command with the answers it asks for.
    pub(crate) fn decide(
        &mut self,
        who: DomainTestIdentity,
        command: impl Command,
    ) -> Result<PlanDecision, DomainError> {
        match plan(&self.state, who, command.make(), None)? {
            PlanDecision::NeedsExternal(requests) => {
                let answers = self.answers(&requests);
                plan(&self.state, who, command.make(), Some(answers))
            }
            decision => Ok(decision),
        }
    }

    /// Plans a command that changes the state.
    pub(crate) fn plan(&mut self, who: DomainTestIdentity, command: impl Command) -> MutationPlan {
        match self.decide(who, command).unwrap() {
            PlanDecision::Mutation(plan) => plan,
            PlanDecision::Rejected(plan) => panic!("refused: {:?}", reasons(plan.failures())),
            PlanDecision::NeedsExternal(_) | PlanDecision::Query(_) => panic!("changes nothing"),
        }
    }

    /// Carries out a command that changes the state.
    pub(crate) fn run(&mut self, who: DomainTestIdentity, command: impl Command) -> ApplyReceipt {
        let plan = self.plan(who, command);
        self.apply(plan)
    }

    /// Registers the channel that somebody has made.
    pub(crate) fn register(&mut self, owner: DomainTestIdentity, name: &str) {
        let channel = self.channel_id(name);
        self.run(owner, || {
            CanonicalCommand::channel(ChannelCommand::Register(channel))
        });
    }

    /// Sets the limits of the relay, of which a test changes some.
    pub(crate) fn limit(&mut self, change: impl FnOnce(&mut OperationalLimitValues)) {
        let mut limits = OperationalLimits::HARD_MAX.values();
        change(&mut limits);
        let limits = OperationalLimits::new(limits).unwrap();
        self.state.set_operational_limits(limits);
    }

    /// Ends the session of somebody whose connection is gone.
    pub(crate) fn disconnect(&mut self, who: DomainTestIdentity) {
        let plan = self.state.plan_session_disconnected(who.user_id).unwrap();
        self.apply(plan);
    }

    /// Carries out a plan, and checks that the state still fits together, that the writes bring
    /// the stored rows up to date and that a restart makes the same state of them.
    pub(crate) fn apply(&mut self, plan: MutationPlan) -> ApplyReceipt {
        let mut rows = Rows::of(&self.state);
        rows.write(plan.durable_writes(), plan.resulting_revision());
        let receipt = apply_plan(&mut self.state, plan).unwrap();
        assert!(rows == Rows::of(&self.state), "a change is not stored");
        let restored = rows.restore(self.state.revision()).unwrap();
        assert!(rows == Rows::of(&restored), "a restart changes the state");
        let listed = [&self.state, &restored].map(DomainState::listed_channel_count);
        assert_eq!(listed[0], listed[1], "a restart counts other channels");
        receipt
    }

    /// The reason for which a command is refused, for all of its targets.
    pub(crate) fn refusal(
        &mut self,
        who: DomainTestIdentity,
        command: impl Command,
    ) -> DomainError {
        self.refused(who, command).expect("a refusal")
    }

    /// The same for a command that may be allowed.
    pub(crate) fn refused(
        &mut self,
        who: DomainTestIdentity,
        command: impl Command,
    ) -> Option<DomainError> {
        match self.decide(who, command) {
            Err(error) => Some(error),
            Ok(PlanDecision::Rejected(plan)) => {
                let [failure] = plan.failures() else {
                    panic!("more than one refusal: {:?}", reasons(plan.failures()));
                };
                Some(failure.error())
            }
            Ok(_) => None,
        }
    }

    /// The targets for which a command is refused, with the reason of each.
    pub(crate) fn refused_targets(
        &mut self,
        who: DomainTestIdentity,
        command: impl Command,
    ) -> Vec<(String, DomainError)> {
        match self.decide(who, command).unwrap() {
            PlanDecision::Rejected(plan) => reasons(plan.failures()),
            _ => panic!("not refused"),
        }
    }

    pub(crate) fn channel_id(&self, name: &str) -> ChannelInstanceId {
        self.state.resolve_channel(&channel(name)).unwrap()
    }

    pub(crate) fn channel(&self, name: &str) -> &ChannelState {
        self.state.channel(self.channel_id(name)).unwrap()
    }

    /// The people who are invited into a channel, with the identifiers of the invitations.
    pub(crate) fn invited(&self, name: &str) -> Vec<(InviteId, Principal)> {
        let channel = self.state.durable_channel(self.channel_id(name)).unwrap();
        let invites = channel.invites.into_iter();
        invites
            .map(|invite| (invite.invite_id, invite.target))
            .collect()
    }

    /// The role of a member, or none for somebody who is not in the channel.
    pub(crate) fn role(&self, name: &str, who: DomainTestIdentity) -> Option<Role> {
        self.channel(name).role_of(who.user_id)
    }

    pub(crate) fn session(&self, who: DomainTestIdentity) -> &SessionState {
        self.state.session(who.user_id).unwrap()
    }

    /// The person with a nickname.
    pub(crate) fn named(&self, nickname: &str) -> DomainTestIdentity {
        let user_id = self.state.resolve_nickname(&nick(nickname)).unwrap();
        let session = self.state.session(user_id).unwrap();
        DomainTestIdentity {
            session_id: session.session_id(),
            user_id,
            account_id: session.account_id(),
        }
    }

    /// The account of somebody, with its session generation.
    pub(crate) fn account(&self, who: DomainTestIdentity) -> (AccountId, Generation) {
        let account = who.account_id.unwrap();
        let generation = self.state.account(account).unwrap().session_generation();
        (account, generation)
    }

    /// What the runtime would bring back for these requests.
    pub(crate) fn answers(&mut self, requests: &[ExternalInputRequest]) -> ExternalInputs {
        let mut answers = ExternalInputs {
            encrypted_channels: self.encrypted_channels.clone(),
            last_messages: self.last_messages.clone(),
            ..ExternalInputs::default()
        };
        for request in requests {
            match request {
                ExternalInputRequest::UtcNow => answers.utc_now = Some(MILLISECOND),
                ExternalInputRequest::MonotonicNow => {
                    answers.monotonic_now = Some(MonotonicTick::from_ticks(self.tick));
                }
                ExternalInputRequest::Entropy(purpose) => {
                    self.last_identifier += 1;
                    let mut identifier = [0; 16];
                    identifier[..2].copy_from_slice(&self.last_identifier.to_be_bytes());
                    add_identifier(&mut answers, *purpose, identifier);
                }
                ExternalInputRequest::ChannelKeyVerification(place) => {
                    let verdict = self.key_verdict.map(|verdict| (*place, verdict));
                    answers.key_verdicts.extend(verdict);
                }
                ExternalInputRequest::ChannelKeyConstruction(_) => {
                    answers.key_verifiers.push(KEY_VERIFIER);
                }
            }
        }
        answers
    }
}

fn add_identifier(answers: &mut ExternalInputs, purpose: EntropyPurpose, bytes: [u8; 16]) {
    match purpose {
        EntropyPurpose::ChannelInstance => {
            answers
                .channel_ids
                .push(ChannelInstanceId::from_bytes(bytes));
        }
        EntropyPurpose::Message => answers.message_ids.push(MessageId::from_bytes(bytes)),
        EntropyPurpose::Invite => answers.invite_ids.push(InviteId::from_bytes(bytes)),
        EntropyPurpose::MaskEntry => answers.entry_ids.push(EntryId::from_bytes(bytes)),
    }
}

/// The names of the targets that failed, with the reasons.
pub(crate) fn reasons(failures: &[TargetFailure]) -> Vec<(String, DomainError)> {
    failures
        .iter()
        .map(|failure| (failure.target().name().to_owned(), failure.error()))
        .collect()
}
