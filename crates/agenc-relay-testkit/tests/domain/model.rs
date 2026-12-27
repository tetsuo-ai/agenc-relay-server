//! Random commands, compared with a short model of who may do what in a channel.

use std::collections::{BTreeMap, BTreeSet};

use agenc_relay_domain::{DomainError, MaskList, PlanDecision, Principal, Role, Visibility};
use agenc_relay_testkit::DomainTestIdentity;
use agenc_relay_types::MaskSubject;

use crate::commands::channel;
use crate::world::World;

type Outcome = Result<(), DomainError>;

/// The people of the model. The first two have an account.
const PEOPLE: [&str; 4] = ["ann", "ben", "cat", "dan"];
const CHANNELS: [&str; 2] = ["#one", "#two"];
const ROLES: [(&str, Role); 5] = [
    ("v", Role::Voice),
    ("h", Role::HalfOperator),
    ("o", Role::Operator),
    ("a", Role::Administrator),
    ("q", Role::Owner),
];
const WALKS: u64 = 200;
const STEPS: usize = 150;
/// The commands that succeed and the reasons for which one is refused.
const OUTCOMES: usize = 16;

const fn has_account(person: usize) -> bool {
    person < 2
}

#[derive(Default, Debug, Eq, PartialEq)]
struct Room {
    members: BTreeMap<usize, Role>,
    invitations: Vec<usize>,
    banned: BTreeSet<usize>,
    muted: BTreeSet<usize>,
    invite_only: bool,
    moderated: bool,
    open_topic: bool,
    secret: bool,
    limit: Option<usize>,
}

/// One command, with the numbers of people and roles.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
enum Step {
    Join,
    Part,
    Say,
    Topic,
    Kick(usize),
    Invite(usize),
    InviteOnly(bool),
    Moderated(bool),
    TopicProtected(bool),
    Secret(bool),
    Limit(Option<usize>),
    Role(bool, usize, usize),
    Ban(bool, usize),
    Mute(bool, usize),
}

impl Step {
    fn command(self, channel: &str) -> String {
        let sign = |add| if add { '+' } else { '-' };
        match self {
            Self::Join => format!("JOIN {channel}"),
            Self::Part => format!("PART {channel}"),
            Self::Say => format!("PRIVMSG {channel} :text"),
            Self::Topic => format!("TOPIC {channel} :text"),
            Self::Kick(person) => format!("KICK {channel} {}", PEOPLE[person]),
            Self::Invite(person) => format!("INVITE {} {channel}", PEOPLE[person]),
            Self::InviteOnly(on) => format!("MODE {channel} {}i", sign(on)),
            Self::Moderated(on) => format!("MODE {channel} {}m", sign(on)),
            Self::TopicProtected(on) => format!("MODE {channel} {}t", sign(on)),
            Self::Secret(on) => format!("MODE {channel} {}s", sign(on)),
            Self::Limit(Some(limit)) => format!("MODE {channel} +l {limit}"),
            Self::Limit(None) => format!("MODE {channel} -l"),
            Self::Role(add, role, person) => {
                let (letter, _) = ROLES[role];
                format!("MODE {channel} {}{letter} {}", sign(add), PEOPLE[person])
            }
            Self::Ban(add, person) => {
                format!("MODE {channel} {}b $n:{}", sign(add), PEOPLE[person])
            }
            Self::Mute(add, person) => {
                format!("MODE {channel} {}b $q:$n:{}", sign(add), PEOPLE[person])
            }
        }
    }

    /// The least role for a command that is about the channel itself.
    fn required_role(self) -> Role {
        match self {
            Self::Secret(true) => Role::Owner,
            Self::Role(_, role, _) => ROLES[role].1.max(Role::HalfOperator),
            Self::Kick(_) | Self::TopicProtected(_) | Self::Ban(..) => Role::HalfOperator,
            _ => Role::Operator,
        }
    }
}

/// What the model says about a command, and the room after it.
fn expect(
    rooms: &mut BTreeMap<&'static str, Room>,
    name: &'static str,
    who: usize,
    step: Step,
) -> Outcome {
    if step == Step::Join {
        return join(rooms, name, who);
    }
    let room = rooms.get_mut(name).ok_or(DomainError::SecretUnavailable)?;
    let role = match room.members.get(&who) {
        Some(role) => *role,
        None if room.secret => return Err(DomainError::SecretUnavailable),
        None => return Err(DomainError::Forbidden),
    };
    match step {
        Step::Join => {}
        Step::Part => {
            room.members.remove(&who);
            if room.members.is_empty() {
                rooms.remove(name);
            }
        }
        Step::Say => {
            allow(!room.muted.contains(&who) && (!room.moderated || role >= Role::Voice))?;
        }
        Step::Topic => {
            allow(!room.muted.contains(&who) && (room.open_topic || role >= Role::HalfOperator))?;
        }
        _ => {
            if role >= Role::HalfOperator && step == Step::Secret(true) && !has_account(who) {
                return Err(DomainError::RegistrationRequired);
            }
            allow(role >= step.required_role())?;
            administer(room, who, role, step)?;
        }
    }
    Ok(())
}

fn allow(allowed: bool) -> Outcome {
    allowed.then_some(()).ok_or(DomainError::Forbidden)
}

fn join(rooms: &mut BTreeMap<&'static str, Room>, name: &'static str, who: usize) -> Outcome {
    let Some(room) = rooms.get_mut(name) else {
        let mut room = Room::default();
        room.members.insert(who, Role::Owner);
        rooms.insert(name, room);
        return Ok(());
    };
    let invitation = room.invitations.iter().position(|invited| *invited == who);
    let refusals = [
        (room.members.contains_key(&who), DomainError::BadState),
        (
            room.secret && (invitation.is_none() || !has_account(who)),
            DomainError::SecretUnavailable,
        ),
        (room.banned.contains(&who), DomainError::Banned),
        (
            room.invite_only && invitation.is_none(),
            DomainError::InviteOnly,
        ),
        (
            room.limit.is_some_and(|limit| room.members.len() >= limit),
            DomainError::ChannelFull,
        ),
    ];
    if let Some((_, error)) = refusals.into_iter().find(|(refused, _)| *refused) {
        return Err(error);
    }
    if let Some(invitation) = invitation {
        room.invitations.remove(invitation);
    }
    room.members.insert(who, Role::Member);
    Ok(())
}

/// A command of a member whose role is high enough.
fn administer(room: &mut Room, who: usize, role: Role, step: Step) -> Outcome {
    match step {
        Step::Kick(person) => {
            let other = room.members.get(&person).ok_or(DomainError::NotFound)?;
            allow(*other < role)?;
            room.members.remove(&person);
        }
        Step::Invite(person) => {
            allow(!room.muted.contains(&who))?;
            if room.members.contains_key(&person) {
                return Err(DomainError::BadState);
            }
            if room.secret && !has_account(person) {
                return Err(DomainError::RegistrationRequired);
            }
            room.invitations.retain(|invited| *invited != person);
            room.invitations.push(person);
        }
        Step::InviteOnly(on) => room.invite_only = on,
        Step::Moderated(on) => room.moderated = on,
        Step::TopicProtected(on) => room.open_topic = !on,
        Step::Secret(on) => room.secret = on,
        Step::Limit(limit) => room.limit = limit,
        Step::Role(add, wanted, person) => {
            let wanted = ROLES[wanted].1;
            let role = room.members.get_mut(&person).ok_or(DomainError::NotFound)?;
            if add {
                *role = wanted.max(*role);
            } else if wanted == *role {
                *role = role.next_lower().unwrap();
            } else {
                return Err(DomainError::RoleNotHeld);
            }
        }
        Step::Ban(add, person) => change(&mut room.banned, add, person),
        Step::Mute(add, person) => change(&mut room.muted, add, person),
        Step::Join | Step::Part | Step::Say | Step::Topic => {}
    }
    Ok(())
}

fn change(list: &mut BTreeSet<usize>, add: bool, person: usize) {
    if add {
        list.insert(person);
    } else {
        list.remove(&person);
    }
}

/// A deterministic generator (splitmix64).
struct Random(u64);

impl Random {
    fn below(&mut self, bound: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^= value >> 31;
        usize::try_from(value % u64::try_from(bound).unwrap()).unwrap()
    }

    /// Anybody, but every other time one of those who may do the most.
    fn actor(&mut self, room: Option<&Room>) -> usize {
        let strongest = room.and_then(|room| room.members.iter().max_by_key(|(_, role)| **role));
        match strongest {
            Some((person, _)) if self.below(2) == 0 => *person,
            _ => self.below(PEOPLE.len()),
        }
    }

    fn step(&mut self) -> Step {
        let on = self.below(2) == 0;
        let person = self.below(PEOPLE.len());
        match self.below(26) {
            0..=6 => Step::Join,
            7 => Step::Part,
            8 | 9 => Step::Say,
            10 => Step::Topic,
            11 => Step::Kick(person),
            12..=14 => Step::Invite(person),
            15 => Step::InviteOnly(on),
            16 => Step::Moderated(on),
            17 => Step::TopicProtected(on),
            18 => Step::Secret(on),
            19 => Step::Limit(on.then(|| self.below(4) + 1)),
            20 => Step::Ban(on, person),
            21 => Step::Mute(on, person),
            _ => Step::Role(on, self.below(ROLES.len()), person),
        }
    }
}

/// The rooms of the domain in the words of the model.
fn observed(world: &World, people: &[DomainTestIdentity]) -> BTreeMap<&'static str, Room> {
    let existing = CHANNELS
        .into_iter()
        .filter(|name| world.state.resolve_channel(&channel(name)).is_some());
    existing
        .map(|name| (name, observed_room(world, people, name)))
        .collect()
}

fn observed_room(world: &World, people: &[DomainTestIdentity], name: &str) -> Room {
    let state = world.channel(name);
    let roles = people.iter().enumerate();
    let members = roles.filter_map(|(person, who)| Some((person, state.role_of(who.user_id)?)));
    let mut room = Room {
        members: members.collect(),
        invite_only: state.modes().invite_only,
        moderated: state.modes().moderated,
        open_topic: !state.modes().topic_protected,
        secret: state.visibility() == Visibility::Secret,
        limit: state.member_limit().map(usize::from),
        ..Room::default()
    };
    for (_, invited) in world.invited(name) {
        let mut principals = people.iter().map(|who| match who.account_id {
            Some(account) => Principal::Account(account),
            None => Principal::Guest(who.user_id),
        });
        let person = principals.position(|principal| principal == invited);
        room.invitations.push(person.unwrap());
    }
    for entry in state.mask_list(MaskList::Ban) {
        let MaskSubject::Nickname(glob) = entry.mask().subject() else {
            panic!("only nicknames are banned here");
        };
        let person = PEOPLE.iter().position(|name| glob.is_match(name));
        let list = if entry.mask().is_quiet() {
            &mut room.muted
        } else {
            &mut room.banned
        };
        list.insert(person.unwrap());
    }
    room
}

#[test]
fn a_channel_obeys_the_rules_of_a_short_model_in_random_order() {
    let mut seen = BTreeMap::new();
    for seed in 0..WALKS {
        walk(seed, &mut seen);
    }
    // An outcome that hardly ever happens would prove nothing.
    assert!(seen.values().all(|count| *count >= 50), "{seen:#?}");
    assert_eq!(seen.len(), OUTCOMES, "{seen:#?}");
}

fn walk(seed: u64, seen: &mut BTreeMap<String, usize>) {
    let mut random = Random(seed);
    let mut world = World::new();
    let people: Vec<_> = PEOPLE
        .into_iter()
        .enumerate()
        .map(|(person, name)| {
            if has_account(person) {
                world.person(name)
            } else {
                world.guest(name)
            }
        })
        .collect();
    let mut rooms = BTreeMap::new();
    let mut history = Vec::new();
    for _ in 0..STEPS {
        let name = CHANNELS[random.below(CHANNELS.len())];
        let who = random.actor(rooms.get(name));
        let step = random.step();
        let command = step.command(name);
        history.push(format!("{}: {command}", PEOPLE[who]));
        let expected = expect(&mut rooms, name, who, step);
        let outcome = match world.decide(people[who], command.as_str()) {
            Ok(PlanDecision::Mutation(plan)) => {
                world.apply(plan);
                Ok(())
            }
            Ok(PlanDecision::Rejected(plan)) => Err(plan.failures()[0].error()),
            Ok(_) => panic!("a query"),
            Err(error) => Err(error),
        };
        assert_eq!(outcome, expected, "{history:#?}");
        assert_eq!(observed(&world, &people), rooms, "{history:#?}");
        let outcome = outcome.map(|()| command.split(' ').next().unwrap());
        *seen.entry(format!("{outcome:?}")).or_default() += 1;
    }
}
