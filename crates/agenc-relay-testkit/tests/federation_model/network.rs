//! One coordinator, two edges, three clients and two channels.
//!
//! Every sequence of client actions up to a depth runs through the real
//! planner, the projection of the coordinator and the replica of each edge,
//! from the empty network each time. After every change each replica must hold
//! exactly what the coordinator says it holds. Deliveries that are lost,
//! repeated or out of order are the business of the edge runtime.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use agenc_relay_domain::federation::{
    CoordinatorProjection, EdgeReplica, MutationContext, ProjectionKey, ProjectionRecord,
};
use agenc_relay_domain::{
    CanonicalCommand, ChannelTarget, CommandEnvelope, DepartureReason, DomainError, DomainState,
    EntropyPurpose, ExternalInputRequest, ExternalInputs, MessageCommand, MessageKind,
    MessageTarget, MessageText, MutationPlan, PlanDecision, SessionSeed,
};
use agenc_relay_types::{
    ChannelInstanceId, ChannelName, ControlPolicy, DisplayName, EntryId, Generation, InviteId,
    MessageId, MonotonicTick, Nickname, PublicCloak, ServerId, SessionId, UserId, UtcMillisecond,
    UtcSecond,
};

const COORDINATOR: ServerId = ServerId::from_bytes([200; 16]);
const EDGE_A: ServerId = ServerId::from_bytes([10; 16]);
const EDGE_B: ServerId = ServerId::from_bytes([11; 16]);
const EDGES: [ServerId; 2] = [EDGE_A, EDGE_B];
const CLIENTS: [Client; 3] = [
    Client {
        index: 1,
        home: EDGE_A,
    },
    Client {
        index: 2,
        home: EDGE_B,
    },
    Client {
        index: 3,
        home: EDGE_A,
    },
];
const CHANNELS: [&str; 2] = ["#one", "#two"];

/// One modelled client: a fixed nickname on a fixed home edge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Client {
    index: u8,
    home: ServerId,
}

/// What a client can do.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Action {
    /// A client registers on its home edge.
    Open(u8),
    /// A client disconnects.
    Close(u8),
    /// A client joins a channel by index.
    Join(u8, usize),
    /// A client parts a channel by index.
    Part(u8, usize),
    /// A client sends a channel message.
    Message(u8, usize),
    /// A client kicks another client from a channel.
    Kick(u8, u8, usize),
}

/// Why the model stopped before its end.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum ModelError {
    /// A domain operation failed where the model expected success.
    Domain(DomainError),
    /// An invariant failed on one path; the path is listed in order.
    Violation {
        /// The invariant that failed.
        invariant: &'static str,
        /// The actions leading to the failing state.
        path: Vec<Action>,
    },
}

impl fmt::Display for ModelError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Domain(error) => write!(formatter, "domain failure: {error:?}"),
            Self::Violation { invariant, path } => {
                write!(formatter, "{invariant} failed after {path:?}")
            }
        }
    }
}

impl std::error::Error for ModelError {}

impl From<DomainError> for ModelError {
    fn from(error: DomainError) -> Self {
        Self::Domain(error)
    }
}

/// How far the model goes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ModelBounds {
    /// The length of the longest sequence of actions.
    pub(crate) depth: usize,
}

/// What the model found.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct ModelReport {
    /// Different states of the network, the empty one included.
    pub(crate) states: usize,
    /// Actions that were carried out.
    pub(crate) transitions: usize,
    /// Sequences that have the full length, or that no action can follow.
    pub(crate) paths: usize,
    /// Actions that were refused, which is no fault.
    pub(crate) refusals: usize,
}

/// The domain of the coordinator, its index of what the edges hold, and the
/// replica of each edge. Every sequence of actions starts with a new one.
struct Network {
    state: DomainState,
    index: CoordinatorProjection,
    replicas: BTreeMap<ServerId, EdgeReplica>,
    next_id: u8,
}

impl Network {
    fn new() -> Self {
        let mut replicas = BTreeMap::new();
        for edge in EDGES {
            replicas.insert(edge, EdgeReplica::new(edge));
        }
        Self {
            state: DomainState::new(),
            index: CoordinatorProjection::new(COORDINATOR),
            replicas,
            next_id: 100,
        }
    }

    fn fresh_id(&mut self) -> [u8; 16] {
        self.next_id = self.next_id.wrapping_add(1);
        [self.next_id; 16]
    }

    fn user_of(client: Client) -> UserId {
        UserId::from_bytes([client.index.wrapping_add(64); 16])
    }

    fn seed(&self, client: Client) -> Result<SessionSeed, DomainError> {
        let n = client.index;
        // Cloak components use the lowercase base32 alphabet; the client
        // index selects one distinct letter.
        let letter = b'a'.wrapping_add(n % 26);
        let mut user = [b'a'; 10];
        let mut host = [b'b'; 16];
        if let Some(last) = user.last_mut() {
            *last = letter;
        }
        if let Some(last) = host.last_mut() {
            *last = letter;
        }
        Ok(SessionSeed {
            session_id: SessionId::from_bytes([n; 16]),
            user_id: Self::user_of(client),
            home_server_id: client.home,
            account_id: None,
            device: None,
            account_session_generation: Generation::new(0),
            nickname: Nickname::parse(&format!("user{n}"))?,
            display_name: DisplayName::prepare(&format!("User {n}"))?,
            public_cloak: PublicCloak::from_components(user, host)?,
            created_at_utc: UtcSecond::from_unix_seconds(10),
            revision: self.state.revision(),
        })
    }

    fn is_open(&self, client: Client) -> bool {
        self.state.session(Self::user_of(client)).is_some()
    }

    /// Carries a plan out at the coordinator, gives each edge its events, and
    /// checks what the edges hold then.
    fn commit(
        &mut self,
        plan: MutationPlan,
        context: &MutationContext,
        path: &[Action],
    ) -> Result<(), ModelError> {
        let projection = self.index.derive(&self.state, &plan, context)?;
        let receipt = self.state.apply(plan)?;
        self.index.apply(&projection);
        let generation = receipt.revision().get();
        for delta in &projection.edges {
            let replica = self
                .replicas
                .get_mut(&delta.target)
                .ok_or(DomainError::NotFound)?;
            for event in &delta.events {
                if replica.apply(event, generation).is_err() {
                    return Err(violation("event application", path));
                }
            }
        }
        self.check_standing(path)
    }

    /// The records of a replica fit together. Their keys are those that the
    /// coordinator has noted for the edge, and they are what the edge would
    /// get if it started anew.
    fn check_standing(&self, path: &[Action]) -> Result<(), ModelError> {
        for (edge, replica) in &self.replicas {
            let entries: Vec<ProjectionRecord> = replica.entries().collect();
            if EdgeReplica::new(*edge).install(1, entries.clone()).is_err() {
                return Err(violation("replica references", path));
            }
            let replica_keys: Vec<_> = entries.iter().map(ProjectionRecord::key).collect();
            let mut index_keys: Vec<ProjectionKey> = self
                .index
                .edge(*edge)
                .map(|standing| standing.keys().collect())
                .unwrap_or_default();
            index_keys.sort();
            if replica_keys != index_keys {
                return Err(violation("standing index", path));
            }
            let cut = CoordinatorProjection::standing_of(&self.state, *edge);
            if cut != entries {
                return Err(violation("snapshot cut", path));
            }
        }
        Ok(())
    }

    fn run(
        &mut self,
        client: Client,
        command: &dyn Fn() -> Result<CanonicalCommand, DomainError>,
        context: &MutationContext,
        path: &[Action],
    ) -> Result<bool, ModelError> {
        let user = Self::user_of(client);
        let Some(plan) = self.plan(user, command)? else {
            return Ok(false);
        };
        self.commit(plan, context, path)?;
        Ok(true)
    }

    /// Plans a command with a fixed time and with identifiers from a counter.
    /// `None` means that the domain refused it.
    fn plan(
        &mut self,
        user: UserId,
        command: &dyn Fn() -> Result<CanonicalCommand, DomainError>,
    ) -> Result<Option<MutationPlan>, DomainError> {
        let Some(session) = self.state.session(user) else {
            return Ok(None);
        };
        let built = command()?;
        let envelope =
            CommandEnvelope::new(session.session_id(), user, self.state.revision(), built);
        let Ok(authorized) = self.state.authorize(envelope) else {
            return Ok(None);
        };
        let decision = self.state.plan_authorized(authorized, None)?;
        let requests = match decision {
            PlanDecision::Mutation(plan) => return Ok(Some(plan)),
            PlanDecision::NeedsExternal(requests) => requests,
            PlanDecision::Query(_) | PlanDecision::Rejected(_) => return Ok(None),
        };
        let inputs = self.inputs(&requests)?;
        let Some(session) = self.state.session(user) else {
            return Ok(None);
        };
        let envelope = CommandEnvelope::new(
            session.session_id(),
            user,
            self.state.revision(),
            command()?,
        );
        let Ok(authorized) = self.state.authorize(envelope) else {
            return Ok(None);
        };
        match self.state.plan_authorized(authorized, Some(inputs))? {
            PlanDecision::Mutation(plan) => Ok(Some(plan)),
            PlanDecision::NeedsExternal(_) | PlanDecision::Query(_) | PlanDecision::Rejected(_) => {
                Ok(None)
            }
        }
    }

    fn inputs(&mut self, requests: &[ExternalInputRequest]) -> Result<ExternalInputs, DomainError> {
        let mut inputs = ExternalInputs::default();
        for request in requests {
            match request {
                ExternalInputRequest::UtcNow => {
                    inputs.utc_now = Some(UtcMillisecond::from_unix_milliseconds(20_000));
                }
                ExternalInputRequest::MonotonicNow => {
                    inputs.monotonic_now = Some(MonotonicTick::from_ticks(20));
                }
                ExternalInputRequest::Entropy(purpose) => {
                    self.entropy_input(purpose, &mut inputs);
                }
                ExternalInputRequest::ChannelKeyVerification(_)
                | ExternalInputRequest::ChannelKeyConstruction(_) => {
                    return Err(DomainError::InvariantViolation);
                }
            }
        }
        Ok(inputs)
    }

    fn entropy_input(&mut self, purpose: &EntropyPurpose, inputs: &mut ExternalInputs) {
        match purpose {
            EntropyPurpose::ChannelInstance => inputs
                .channel_ids
                .push(ChannelInstanceId::from_bytes(self.fresh_id())),
            EntropyPurpose::Message => inputs
                .message_ids
                .push(MessageId::from_bytes(self.fresh_id())),
            EntropyPurpose::Invite => inputs
                .invite_ids
                .push(InviteId::from_bytes(self.fresh_id())),
            EntropyPurpose::MaskEntry => {
                inputs.entry_ids.push(EntryId::from_bytes(self.fresh_id()))
            }
        }
    }

    /// Carries out one action. `false` means that it was refused.
    fn step(&mut self, action: Action, path: &[Action]) -> Result<bool, ModelError> {
        match action {
            Action::Open(index) => self.open(index, path),
            Action::Close(index) => self.close(index, path),
            Action::Join(index, channel) => {
                let (Some(client), Some(name)) = (client(index), channel_name(channel)) else {
                    return Ok(false);
                };
                let command =
                    move || CanonicalCommand::join(vec![ChannelTarget::new(name.clone(), false)]);
                self.run(client, &command, &MutationContext::default(), path)
            }
            Action::Part(index, channel) => {
                let (Some(client), Some(name)) = (client(index), channel_name(channel)) else {
                    return Ok(false);
                };
                let command = move || CanonicalCommand::part(vec![name.clone()], None);
                self.run(client, &command, &MutationContext::default(), path)
            }
            Action::Message(index, channel) => {
                let (Some(client), Some(name)) = (client(index), channel_name(channel)) else {
                    return Ok(false);
                };
                let command = move || {
                    Ok(CanonicalCommand::message(MessageCommand::new(
                        MessageKind::Privmsg,
                        vec![MessageTarget::Channel(name.clone())],
                        Some(MessageText::parse("hello")?),
                    )?))
                };
                self.run(client, &command, &MutationContext::default(), path)
            }
            Action::Kick(index, target, channel) => self.kick(index, target, channel, path),
        }
    }

    fn open(&mut self, index: u8, path: &[Action]) -> Result<bool, ModelError> {
        let Some(client) = client(index) else {
            return Ok(false);
        };
        if self.is_open(client) {
            return Ok(false);
        }
        let plan = self.state.plan_session_opened(self.seed(client)?)?;
        self.commit(plan, &MutationContext::default(), path)?;
        Ok(true)
    }

    fn close(&mut self, index: u8, path: &[Action]) -> Result<bool, ModelError> {
        let Some(client) = client(index) else {
            return Ok(false);
        };
        if !self.is_open(client) {
            return Ok(false);
        }
        let plan = self
            .state
            .plan_session_disconnected(Self::user_of(client))?;
        self.commit(plan, &MutationContext::default(), path)?;
        Ok(true)
    }

    fn kick(
        &mut self,
        index: u8,
        target: u8,
        channel: usize,
        path: &[Action],
    ) -> Result<bool, ModelError> {
        let (Some(actor), Some(victim), Some(name)) =
            (client(index), client(target), channel_name(channel))
        else {
            return Ok(false);
        };
        if index == target || !self.is_open(victim) {
            return Ok(false);
        }
        let nickname = Nickname::parse(&format!("user{}", victim.index));
        let nickname = nickname.map_err(DomainError::from)?;
        let command = move || {
            CanonicalCommand::kick(
                name.clone(),
                vec![nickname.clone()],
                Some(DepartureReason::try_from_str(
                    "out",
                    ControlPolicy::RejectAll,
                )?),
            )
        };
        let context = MutationContext {
            actor: Some(Self::user_of(actor)),
            kicked: true,
            reason: Some("out".to_owned()),
            ..MutationContext::default()
        };
        self.run(actor, &command, &context, path)
    }

    /// What the edges and their clients can see of the network: the records of
    /// each replica and the open sessions.
    fn fingerprint(&self) -> Fingerprint {
        let mut replicas = Vec::new();
        for (edge, replica) in &self.replicas {
            replicas.push((*edge, replica.entries().collect()));
        }
        let open: BTreeSet<UserId> = self.state.session_user_ids().collect();
        Fingerprint { replicas, open }
    }
}

#[derive(Clone, Eq, PartialEq)]
struct Fingerprint {
    replicas: Vec<(ServerId, Vec<ProjectionRecord>)>,
    open: BTreeSet<UserId>,
}

fn client(index: u8) -> Option<Client> {
    CLIENTS.iter().copied().find(|client| client.index == index)
}

fn channel_name(index: usize) -> Option<ChannelName> {
    CHANNELS
        .get(index)
        .and_then(|name| ChannelName::parse(name).ok())
}

fn violation(invariant: &'static str, path: &[Action]) -> ModelError {
    ModelError::Violation {
        invariant,
        path: path.to_vec(),
    }
}

/// All actions, in a fixed order.
#[must_use]
pub(crate) fn alphabet() -> Vec<Action> {
    let mut actions = Vec::new();
    for client in CLIENTS {
        actions.push(Action::Open(client.index));
        actions.push(Action::Close(client.index));
        for channel in 0..CHANNELS.len() {
            channel_actions(client, channel, &mut actions);
        }
    }
    actions
}

fn channel_actions(client: Client, channel: usize, actions: &mut Vec<Action>) {
    actions.push(Action::Join(client.index, channel));
    actions.push(Action::Part(client.index, channel));
    actions.push(Action::Message(client.index, channel));
    for target in CLIENTS {
        if target.index != client.index {
            actions.push(Action::Kick(client.index, target.index, channel));
        }
    }
}

/// The states that were reached. They are kept by their sizes, so that a new
/// one is compared with a few only.
#[derive(Default)]
struct StateSet {
    buckets: BTreeMap<(usize, Vec<usize>), Vec<Fingerprint>>,
}

impl StateSet {
    fn insert(&mut self, fingerprint: Fingerprint) -> bool {
        let summary = (
            fingerprint.open.len(),
            fingerprint
                .replicas
                .iter()
                .map(|(_, entries)| entries.len())
                .collect(),
        );
        let bucket = self.buckets.entry(summary).or_default();
        if bucket.contains(&fingerprint) {
            return false;
        }
        bucket.push(fingerprint);
        true
    }

    fn len(&self) -> usize {
        self.buckets.values().map(Vec::len).sum()
    }
}

/// Goes through every sequence of actions up to `bounds.depth`, each from the
/// empty network.
pub(crate) fn explore(bounds: ModelBounds) -> Result<ModelReport, ModelError> {
    let actions = alphabet();
    let mut states = StateSet::default();
    let mut report = ModelReport::default();
    states.insert(Network::new().fingerprint());
    let mut path: Vec<Action> = Vec::new();
    explore_from(&actions, bounds.depth, &mut path, &mut states, &mut report)?;
    report.states = states.len();
    Ok(report)
}

fn explore_from(
    actions: &[Action],
    remaining: usize,
    path: &mut Vec<Action>,
    states: &mut StateSet,
    report: &mut ModelReport,
) -> Result<(), ModelError> {
    if remaining == 0 {
        report.paths = report.paths.saturating_add(1);
        return Ok(());
    }
    let mut extended = false;
    for action in actions {
        path.push(*action);
        let executed = replay(path)?;
        match executed {
            Some(network) => {
                extended = true;
                report.transitions = report.transitions.saturating_add(1);
                states.insert(network.fingerprint());
                explore_from(actions, remaining - 1, path, states, report)?;
            }
            None => report.refusals = report.refusals.saturating_add(1),
        }
        path.pop();
    }
    if !extended {
        report.paths = report.paths.saturating_add(1);
    }
    Ok(())
}

/// Goes one path from the empty network. `None` means that its last action was
/// refused. Those before it were not: nothing is added to a refused path.
fn replay(path: &[Action]) -> Result<Option<Network>, ModelError> {
    let mut network = Network::new();
    for (index, action) in path.iter().enumerate() {
        let prefix = path.get(..=index).unwrap_or(path);
        if !network.step(*action, prefix)? {
            return Ok(None);
        }
    }
    Ok(Some(network))
}
