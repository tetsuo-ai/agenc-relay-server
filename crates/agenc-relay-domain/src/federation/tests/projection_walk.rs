//! Long random sequences of what can happen to sessions, accounts and channels.
//!
//! `Harness::commit` checks the edges and the stored rows after every step.
#![forbid(unsafe_code)]

use super::*;
use crate::{
    AccountCommand, AccountLabelValue, AwayText, ChannelCommand, MutationPlan, PresenceCommand,
};
use agenc_relay_types::{AccountDevice, DeviceList};

const EDGE_C: ServerId = ServerId::from_bytes([12; 16]);
/// Where a client connects: to one of three edges or to the coordinator itself.
const HOMES: [ServerId; 4] = [EDGE_A, EDGE_B, EDGE_C, LOCAL];
const CHANNELS: [&str; 3] = ["#red", "#green", "#blue"];
const NICKNAMES: [&str; 8] = ["ann", "ben", "cat", "dan", "eve", "fay", "gus", "hal"];

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Step {
    Guest,
    Password,
    Device,
    Disconnect,
    Outage,
    Quit,
    Join,
    Part,
    Kick,
    Invite,
    Nick,
    Away,
    Topic,
    Label,
    Reserve,
    Release,
    Register,
    Unregister,
    Roster,
    Root,
    NewPassword,
    Delete,
}

/// How often each step is chosen. Most steps build something up, so that
/// accounts have several sessions and channels when something ends them.
const WEIGHTS: [(Step, usize); 22] = [
    (Step::Guest, 4),
    (Step::Password, 4),
    (Step::Device, 8),
    (Step::Disconnect, 1),
    (Step::Outage, 1),
    (Step::Quit, 1),
    (Step::Join, 16),
    (Step::Part, 1),
    (Step::Kick, 4),
    (Step::Invite, 4),
    (Step::Nick, 1),
    (Step::Away, 1),
    (Step::Topic, 2),
    (Step::Label, 1),
    (Step::Reserve, 2),
    (Step::Release, 1),
    (Step::Register, 4),
    (Step::Unregister, 3),
    (Step::Roster, 3),
    (Step::Root, 1),
    (Step::NewPassword, 1),
    (Step::Delete, 1),
];

/// A deterministic xorshift generator.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn pick<T: Copy>(&mut self, items: &[T]) -> Result<T, DomainError> {
        let count = u64::try_from(items.len()).map_err(|_| DomainError::Overflow)?;
        let index = self
            .next()
            .checked_rem(count)
            .ok_or(DomainError::NotFound)?;
        Ok(items[usize::try_from(index).map_err(|_| DomainError::Overflow)?])
    }
}

struct Walk {
    harness: Harness,
    random: Random,
    accounts: Vec<AccountId>,
    /// Names the next session. No two sessions of a walk have the same number.
    next_session: u8,
    next_account: u8,
}

impl Walk {
    fn new(seed: u64) -> Result<Self, DomainError> {
        let mut walk = Self {
            harness: Harness::new()?,
            random: Random(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15)),
            accounts: Vec::new(),
            next_session: 1,
            next_account: 1,
        };
        walk.harness
            .replicas
            .insert(EDGE_C, EdgeReplica::new(EDGE_C));
        walk.add_account()?;
        walk.add_account()?;
        Ok(walk)
    }

    fn add_account(&mut self) -> Result<(), DomainError> {
        self.accounts.push(self.harness.account(self.next_account)?);
        self.next_account += 1;
        Ok(())
    }

    fn user(&mut self) -> Result<UserId, DomainError> {
        let users: Vec<UserId> = self.harness.state.session_user_ids().collect();
        self.random.pick(&users)
    }

    fn channel(&mut self) -> Result<ChannelNameValue, DomainError> {
        ChannelNameValue::parse(self.random.pick(&CHANNELS)?)
    }

    fn nickname(&mut self) -> Result<NicknameValue, DomainError> {
        NicknameValue::parse(self.random.pick(&NICKNAMES)?)
    }

    fn device(&mut self) -> Result<AccountDevice, DomainError> {
        let number = self.random.pick(&[1, 2, 3, 4])?;
        Ok(AccountDevice {
            leaf_hash: [number; 32],
            login_hash: [number + 100; 32],
        })
    }

    /// The account and the generation that a login just found.
    fn login(&mut self) -> Result<(AccountId, Generation), DomainError> {
        let account_id = self.random.pick(&self.accounts)?;
        let account = self
            .harness
            .state
            .account(account_id)
            .ok_or(DomainError::NotFound)?;
        Ok((account_id, account.session_generation()))
    }

    fn open(&mut self, account: bool, device: bool) -> Result<MutationPlan, DomainError> {
        let home = self.random.pick(&HOMES)?;
        let mut seed = self.harness.seed(self.next_session, home)?;
        seed.nickname = self.nickname()?;
        if account {
            let (account_id, generation) = self.login()?;
            seed.account_id = Some(account_id);
            seed.account_session_generation = generation;
        }
        if device {
            seed.device = Some(self.device()?.id());
        }
        let plan = self.harness.state.plan_session_opened(seed)?;
        self.next_session += 1;
        Ok(plan)
    }

    /// A random client command of a random session.
    fn command(&mut self, step: Step) -> Result<(MutationPlan, MutationContext), DomainError> {
        let user = self.user()?;
        let channel = self.channel()?;
        let nickname = match step {
            Step::Kick | Step::Invite => {
                let target = self.user()?;
                let state = &self.harness.state;
                let target = state.session(target).ok_or(DomainError::NotFound)?;
                target.nickname().clone()
            }
            _ => self.nickname()?,
        };
        let topic = self.random.pick(&["", "Tea"])?;
        let state = &self.harness.state;
        let channel_id = state.resolve_channel(&channel);
        let build = || {
            Ok(match step {
                Step::Quit => CanonicalCommand::quit(None),
                Step::Join => {
                    CanonicalCommand::join(vec![ChannelTarget::new(channel.clone(), false)])?
                }
                Step::Part => CanonicalCommand::part(vec![channel.clone()], None)?,
                Step::Kick => {
                    CanonicalCommand::kick(channel.clone(), vec![nickname.clone()], None)?
                }
                Step::Invite => CanonicalCommand::invite(nickname.clone(), channel.clone()),
                Step::Nick => CanonicalCommand::nick(nickname.clone()),
                Step::Away => CanonicalCommand::presence(PresenceCommand::Away(Some(
                    AwayText::try_from_str(nickname.presentation(), ControlPolicy::RejectAll)?,
                )))?,
                Step::Topic => CanonicalCommand::topic_set(
                    channel.clone(),
                    TopicText::try_from_str(topic, ControlPolicy::RejectAll)?,
                ),
                Step::Label => CanonicalCommand::account(AccountCommand::Label(Some(
                    AccountLabelValue::parse(nickname.presentation())?,
                ))),
                Step::Reserve => {
                    CanonicalCommand::account(AccountCommand::NickReserve(nickname.clone()))
                }
                Step::Release => {
                    CanonicalCommand::account(AccountCommand::NickRelease(nickname.clone()))
                }
                Step::Register => CanonicalCommand::channel(ChannelCommand::Register(
                    channel_id.ok_or(DomainError::NotFound)?,
                )),
                Step::Unregister => CanonicalCommand::channel(ChannelCommand::Unregister(
                    channel_id.ok_or(DomainError::NotFound)?,
                )),
                _ => return Err(DomainError::InvalidArgument),
            })
        };
        let plan = self.harness.plan(user, build)?;
        let context = MutationContext {
            actor: Some(user),
            kicked: step == Step::Kick,
            hide_kind: (step == Step::Quit).then_some(SessionHideKind::ClientQuit),
            ..MutationContext::default()
        };
        Ok((plan, context))
    }

    /// A new list with some of four devices.
    fn roster(&mut self) -> Result<MutationPlan, DomainError> {
        let (account_id, _) = self.login()?;
        let mut devices = vec![self.device()?, self.device()?, self.device()?];
        devices.sort_by_key(AccountDevice::id);
        devices.dedup();
        let state = &self.harness.state;
        let account = state.account(account_id).ok_or(DomainError::NotFound)?;
        state.plan_roster_installed(
            account_id,
            account.roster_number() + 1,
            DeviceList::new(devices)?,
        )
    }

    /// The end of all sessions of one relay.
    fn outage(&mut self) -> Result<MutationPlan, DomainError> {
        let home = self.random.pick(&HOMES)?;
        let state = &self.harness.state;
        let users: Vec<UserId> = state
            .session_user_ids()
            .filter(|user| state.home_of(*user) == Some(home))
            .collect();
        if users.is_empty() {
            return Err(DomainError::NotFound);
        }
        state.plan_sessions_disconnected(users)
    }

    fn plan(&mut self, step: Step) -> Result<(MutationPlan, MutationContext), DomainError> {
        let plan = match step {
            Step::Guest => self.open(false, false)?,
            Step::Password => self.open(true, false)?,
            Step::Device => self.open(true, true)?,
            Step::Disconnect => {
                let user = self.user()?;
                self.harness.state.plan_session_disconnected(user)?
            }
            Step::Outage => self.outage()?,
            Step::Roster => self.roster()?,
            Step::Root => {
                let (account_id, generation) = self.login()?;
                let root = [self.random.pick(&[1, 2, 3])?; 32];
                let state = &self.harness.state;
                state
                    .plan_root_replaced(account_id, generation, root)?
                    .ok_or(DomainError::BadState)?
            }
            Step::NewPassword => {
                let (account_id, generation) = self.login()?;
                let state = &self.harness.state;
                state
                    .plan_account_credential_replaced(account_id, generation)?
                    .0
            }
            Step::Delete => {
                let (account_id, generation) = self.login()?;
                let state = &self.harness.state;
                state.plan_account_deleted(account_id, generation)?
            }
            _ => return self.command(step),
        };
        Ok((plan, MutationContext::default()))
    }

    /// Plans one step and carries it out. Returns whether the state allowed it.
    fn take(&mut self, step: Step) -> Result<bool, DomainError> {
        let Ok((plan, context)) = self.plan(step) else {
            return Ok(false);
        };
        self.harness.commit(plan, &context)?;
        let state = &self.harness.state;
        self.accounts.retain(|id| state.account(*id).is_some());
        if self.accounts.len() < 2 {
            self.add_account()?;
        }
        Ok(true)
    }
}

#[test]
fn edges_and_stored_rows_follow_every_step_of_a_random_walk() -> Result<(), DomainError> {
    let steps: Vec<Step> = WEIGHTS
        .into_iter()
        .flat_map(|(step, weight)| std::iter::repeat_n(step, weight))
        .collect();
    let mut taken = BTreeMap::<Step, usize>::new();
    for seed in 1..=200 {
        let mut walk = Walk::new(seed)?;
        for _ in 0..150 {
            let step = walk.random.pick(&steps)?;
            if walk.take(step)? {
                *taken.entry(step).or_default() += 1;
            }
        }
    }
    // A step that hardly ever happens would prove nothing.
    for (step, _) in WEIGHTS {
        let count = taken.get(&step).copied().unwrap_or_default();
        assert!(count >= 10, "{step:?} happened only {count} times");
    }
    Ok(())
}
