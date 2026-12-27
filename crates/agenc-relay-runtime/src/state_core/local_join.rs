//! Answers that are too long to be sent at once, until the router takes them: the names of the people
//! in a channel after a JOIN, which are read once the JOIN is stored, and the lines of a query. Their
//! memory is taken before anything happens, so a client that gets into a channel also gets its names.

use super::{StateCoreContext, session::BoundSession};
use crate::RuntimeError;
use crate::budget::{MemoryBudget, MemoryPermit, allocation_charge};
use crate::client_render::ReplyInput;
use crate::connection::{ConnectionGeneration, sink::QuerySnapshotPermit};
use crate::query_pages::{BATCH_TAG_BYTES, ReplySize, page_count, people_named};
use agenc_relay_client_wire::{ParsedMessage, WireMessage};
use agenc_relay_domain::{CanonicalCommand, CanonicalCommandView, DomainEvent, MutationPlan};
use agenc_relay_types::ChannelName;
use zeroize::Zeroizing;

const MAX_JOIN_CHANNELS: usize = 20;
/// The most answers that wait at one time, for the commit of their `JOIN` or to be opened.
const MAX_PENDING: usize = 256;
const NAMES_CHUNK_BYTES: usize = 8_000;
/// The sign of a role and the longest mask of a user: a nickname of 32 bytes, `!`, `u-<10>`, `@` and
/// `h-<16>.invalid`, 73 bytes in all.
const MAX_NAMES_TOKEN_BYTES: usize = 1 + agenc_relay_client_wire::MAX_USER_MASK_BYTES;
/// Every line but the last has at least so many people.
const MIN_FULL_CHUNK_ROWS: usize = NAMES_CHUNK_BYTES / (MAX_NAMES_TOKEN_BYTES + 1);
/// The client's line, the topic, the refusals, and what the relay needs while it writes the answer.
const FIXED_BACKING_BYTES: usize = 262_144;

#[derive(Default)]
pub(super) struct LocalJoins {
    pending: Vec<PreparedLocalJoin>,
    /// The memory of the list. Rust drops the fields in their order, so that is free before.
    capacity_permit: Option<MemoryPermit>,
}

/// A long answer whose memory is taken.
pub(crate) struct PreparedLocalJoin {
    generation: ConnectionGeneration,
    /// The change that it waits for.
    revision: agenc_relay_types::Revision,
    /// Whether that has happened.
    committed: bool,
    bound: BoundSession,
    channels: Vec<ChannelName>,
    include_userhost: bool,
    /// The client's line.
    request: Option<Box<ParsedMessage>>,
    /// What the client reads before the names.
    pub(crate) frames: Vec<WireMessage>,
    permit: QuerySnapshotPermit,
    max_rows: usize,
    max_frames: usize,
    /// The lines of a query. The names after a JOIN are read once it is stored.
    rendered: Option<Vec<WireMessage>>,
}

/// A long answer that can begin.
pub(crate) struct LocalJoinNamesSeed {
    /// The client's line.
    pub(crate) request: Box<ParsedMessage>,
    /// What the client reads first.
    pub(crate) frames: Vec<WireMessage>,
    pub(crate) source: LocalJoinNames,
}

/// The lines of a long answer that the client does not have yet.
pub(crate) struct LocalJoinNames {
    frames: Vec<WireMessage>,
    sizes: Vec<ReplySize>,
    permit: Option<QuerySnapshotPermit>,
}

impl LocalJoins {
    fn reserve(&mut self, budget: &MemoryBudget) -> Result<(), RuntimeError> {
        if self.capacity_permit.is_some() {
            return Ok(());
        }
        let bytes = MAX_PENDING * size_of::<PreparedLocalJoin>();
        let permit = budget.try_acquire(allocation_charge(bytes))?;
        self.pending
            .try_reserve_exact(MAX_PENDING)
            .map_err(|_| RuntimeError::MemoryExhausted)?;
        self.capacity_permit = Some(permit);
        Ok(())
    }

    /// This change has happened.
    pub(super) fn committed(&mut self, revision: agenc_relay_types::Revision) {
        for seed in &mut self.pending {
            if seed.revision == revision {
                seed.committed = true;
            }
        }
    }
}

impl LocalJoinNames {
    /// The next lines that can be sent together, and whether more follow.
    pub(crate) fn next_page(&mut self) -> Result<(Vec<WireMessage>, bool), RuntimeError> {
        let count = page_count(&self.sizes)?;
        self.sizes.drain(..count);
        let frames = self.frames.drain(..count).collect();
        Ok((frames, !self.frames.is_empty()))
    }

    /// The memory of the answer. It is free once the client has read the last line.
    pub(crate) fn take_permit(&mut self) -> Result<QuerySnapshotPermit, RuntimeError> {
        self.permit.take().ok_or(RuntimeError::InvalidValue)
    }
}

impl StateCoreContext {
    /// Whether a long answer for this client has not begun yet.
    pub(crate) fn has_local_join_seed(&self, generation: ConnectionGeneration) -> bool {
        self.local_joins
            .pending
            .iter()
            .any(|seed| seed.generation == generation)
    }

    /// Takes the memory for the names of the people in the channels that a JOIN leads into.
    pub(crate) fn prepare_local_join(
        &mut self,
        bound: BoundSession,
        reply: ReplyInput<'_>,
        command: &CanonicalCommand,
        plan: &MutationPlan,
    ) -> Result<Option<PreparedLocalJoin>, RuntimeError> {
        if self.sessions.has_left(reply.generation) {
            return Ok(None);
        }
        let channels = accepted_channels(command, plan, bound)?;
        if channels.is_empty() {
            return Ok(None);
        }
        if self.local_joins.pending.len() >= MAX_PENDING {
            return Err(RuntimeError::LimitExceeded);
        }
        let rows = maximum_rows(self, &channels)?;
        let max_frames = rows / MIN_FULL_CHUNK_ROWS + channels.len() * 2;
        let backing = backing_bytes(max_frames)?;
        let permit = self
            .prepare_query_snapshot(reply.generation, rows, backing)?
            .finish(rows, backing)?;
        self.local_joins.reserve(self.budget.as_ref())?;
        self.sessions
            .begin_active_query(reply.generation, permit.rows(), permit.bytes())?;
        Ok(Some(PreparedLocalJoin {
            generation: reply.generation,
            revision: plan.resulting_revision(),
            committed: false,
            bound,
            channels,
            include_userhost: reply.capabilities.enabled("userhost-in-names"),
            request: None,
            frames: Vec::new(),
            permit,
            max_rows: rows,
            max_frames,
            rendered: None,
        }))
    }

    /// Keeps what was prepared for a JOIN until that is stored, or gives the memory back if it was
    /// refused.
    pub(crate) fn settle_local_join(
        &mut self,
        prepared: Option<PreparedLocalJoin>,
        accepted: bool,
    ) {
        let Some(prepared) = prepared else {
            return;
        };
        if accepted {
            self.local_joins.pending.push(prepared);
        } else {
            self.sessions.end_active_query(prepared.generation);
        }
    }

    /// Keeps the line that asked for the answer, without the keys of the channels. The answer refers
    /// to its label.
    pub(crate) fn attach_local_join_request(
        &mut self,
        generation: ConnectionGeneration,
        mut request: ParsedMessage,
    ) {
        let Some(seed) = self
            .local_joins
            .pending
            .iter_mut()
            .find(|seed| seed.generation == generation)
        else {
            return;
        };
        let _erased_key = request.take_parameter(1).map(Zeroizing::new);
        seed.request = Some(Box::new(request));
    }

    /// The next long answer that can begin.
    pub(crate) fn take_local_join_seed(
        &mut self,
    ) -> Option<(
        ConnectionGeneration,
        Result<LocalJoinNamesSeed, RuntimeError>,
    )> {
        let index = self
            .local_joins
            .pending
            .iter()
            .position(|seed| seed.committed)?;
        let prepared = self.local_joins.pending.remove(index);
        let generation = prepared.generation;
        let seed = prepared.open(self);
        if seed.is_err() {
            self.sessions.end_active_query(generation);
        }
        Some((generation, seed))
    }

    /// Forgets the answer to the JOIN that storage has refused.
    pub(crate) fn discard_local_join_seeds(&mut self) {
        for seed in self.local_joins.pending.drain(..) {
            self.sessions.end_active_query(seed.generation);
        }
    }

    /// Forgets the answers for a client that has left.
    pub(crate) fn close_local_join_seed(&mut self, generation: ConnectionGeneration) {
        self.local_joins
            .pending
            .retain(|seed| seed.generation != generation);
        self.sessions.end_active_query(generation);
    }

    /// Keeps the answer to a query that is too long to be sent at once. `permit` is its memory. The
    /// router takes it after this step and sends it in parts. The next commands of the client wait
    /// until then.
    pub(crate) fn retain_local_reply(
        &mut self,
        generation: ConnectionGeneration,
        frames: Vec<WireMessage>,
        permit: QuerySnapshotPermit,
    ) -> Result<(), RuntimeError> {
        let bound = self
            .sessions
            .connection(generation)
            .and_then(|entry| entry.session())
            .ok_or(RuntimeError::InvalidValue)?;
        if self.has_local_join_seed(generation) {
            return Err(RuntimeError::InvalidValue);
        }
        if self.local_joins.pending.len() >= MAX_PENDING {
            return Err(RuntimeError::LimitExceeded);
        }
        let max_rows = usize::try_from(permit.rows()).map_err(|_| RuntimeError::Overflow)?;
        self.local_joins.reserve(self.budget.as_ref())?;
        self.sessions
            .begin_active_query(generation, permit.rows(), permit.bytes())?;
        self.local_joins.pending.push(PreparedLocalJoin {
            generation,
            revision: self.domain.revision(),
            committed: true,
            bound,
            channels: Vec::new(),
            include_userhost: false,
            request: None,
            frames: Vec::new(),
            permit,
            max_rows,
            max_frames: frames.len(),
            rendered: Some(frames),
        });
        Ok(())
    }
}

impl PreparedLocalJoin {
    fn open(mut self, context: &StateCoreContext) -> Result<LocalJoinNamesSeed, RuntimeError> {
        let bound = context
            .sessions
            .connection(self.generation)
            .and_then(|entry| entry.session());
        if bound != Some(self.bound) {
            return Err(RuntimeError::InvalidValue);
        }
        let frames = match self.rendered.take() {
            Some(frames) => frames,
            None => {
                let nickname =
                    crate::client_render::requester_nickname(context, self.bound.user_id);
                crate::query_render::render_names(
                    context.domain(),
                    context.server_prefix(),
                    &nickname,
                    self.bound.user_id,
                    self.include_userhost,
                    &self.channels,
                )?
            }
        };
        if frames.len() > self.max_frames {
            return Err(RuntimeError::LimitExceeded);
        }
        let sizes = measure_frames(&frames)?;
        let rows = sizes
            .iter()
            .try_fold(0_usize, |sum, size| sum.checked_add(size.names_users))
            .ok_or(RuntimeError::Overflow)?;
        if rows > self.max_rows {
            return Err(RuntimeError::LimitExceeded);
        }
        Ok(LocalJoinNamesSeed {
            request: self.request.take().ok_or(RuntimeError::InvalidValue)?,
            frames: self.frames,
            source: LocalJoinNames {
                frames,
                sizes,
                permit: Some(self.permit),
            },
        })
    }
}

fn accepted_channels(
    command: &CanonicalCommand,
    plan: &MutationPlan,
    bound: BoundSession,
) -> Result<Vec<ChannelName>, RuntimeError> {
    let CanonicalCommandView::Join(targets) = command.view() else {
        return Ok(Vec::new());
    };
    let accepted = plan
        .events()
        .iter()
        .filter(|event| matches!(event, DomainEvent::Joined(_, user) if *user == bound.user_id))
        .count();
    if accepted == 0 {
        return Ok(Vec::new());
    }
    let mut channels = Vec::new();
    channels
        .try_reserve_exact(accepted)
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    for (index, target) in targets.iter().enumerate() {
        if !plan
            .failures()
            .iter()
            .any(|failure| usize::from(failure.target_index()) == index)
        {
            channels.push(target.name().clone());
        }
    }
    if channels.len() != accepted || channels.len() > MAX_JOIN_CHANNELS {
        return Err(RuntimeError::InvalidValue);
    }
    Ok(channels)
}

fn maximum_rows(
    context: &StateCoreContext,
    channels: &[ChannelName],
) -> Result<usize, RuntimeError> {
    channels.iter().try_fold(0_usize, |sum, name| {
        let members = context
            .domain()
            .resolve_channel(name)
            .and_then(|id| context.domain().channel(id))
            .map_or(0, |channel| channel.members().count());
        sum.checked_add(members)
            .and_then(|sum| sum.checked_add(1))
            .ok_or(RuntimeError::Overflow)
    })
}

/// What an answer takes while it waits for its reader.
pub(crate) fn kept_bytes(frames: &[WireMessage]) -> Result<usize, RuntimeError> {
    let spare = std::mem::size_of::<WireMessage>() + std::mem::size_of::<ReplySize>();
    frames.iter().try_fold(FIXED_BACKING_BYTES, |bytes, frame| {
        bytes
            .checked_add(frame.memory_bytes())
            .and_then(|bytes| bytes.checked_add(spare))
            .ok_or(RuntimeError::Overflow)
    })
}

/// The most that the NAMES after a JOIN can take in `frames` frames, with the fixed request and
/// scratch allowance.
fn backing_bytes(frames: usize) -> Result<usize, RuntimeError> {
    let frame_bytes = agenc_relay_client_wire::MAX_COMMAND_BYTES
        + 2 * std::mem::size_of::<WireMessage>()
        + 3 * std::mem::size_of::<String>()
        + std::mem::size_of::<ReplySize>();
    frames
        .checked_mul(frame_bytes)
        .and_then(|bytes| bytes.checked_add(FIXED_BACKING_BYTES))
        .ok_or(RuntimeError::Overflow)
}

/// The size of each line, without and with the tag that it gets if the client has given its command a
/// label.
fn measure_frames(frames: &[WireMessage]) -> Result<Vec<ReplySize>, RuntimeError> {
    let mut sizes = Vec::new();
    sizes
        .try_reserve_exact(frames.len())
        .map_err(|_| RuntimeError::MemoryExhausted)?;
    for frame in frames {
        let rendered = frame
            .measure()
            .map_err(|_| RuntimeError::InvalidValue)?
            .bytes();
        sizes.push(ReplySize {
            encoded: rendered
                .checked_add(BATCH_TAG_BYTES)
                .ok_or(RuntimeError::Overflow)?,
            rendered,
            names_users: people_named(frame),
        });
    }
    Ok(sizes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_core::fanout::FanoutRequest;
    use crate::test_support::{self, StateCoreFixture, TestResult};
    use agenc_relay_client_wire::{FramedLine, parse_message};
    use agenc_relay_domain::{ChannelTarget, PlanDecision};
    use agenc_relay_types::Nickname;

    /// `NamesPeer` is in a channel. `NamesOwner` has asked to join it, and nothing is stored yet.
    struct JoinFixture {
        fixture: StateCoreFixture,
        prepared: PreparedLocalJoin,
        plan: MutationPlan,
        fanout: FanoutRequest,
        request: ParsedMessage,
        peer: agenc_relay_testkit::DomainTestIdentity,
        owner_sink: crate::sync::Arc<test_support::FrameSink>,
        peer_sink: crate::sync::Arc<test_support::FrameSink>,
    }

    async fn prepared_join() -> TestResult<JoinFixture> {
        let entropy = (0..8_192)
            .map(|value| u8::try_from(value % 251).unwrap_or(0))
            .collect();
        let mut fixture = StateCoreFixture::new(entropy)?;
        let context = fixture.context_mut()?;
        let owner = test_support::seed_session(context, 1, "NamesOwner", None)?;
        let peer = test_support::seed_session(context, 2, "NamesPeer", None)?;
        let channel = ChannelName::parse("#local-names")?;
        let command = || CanonicalCommand::join(vec![ChannelTarget::new(channel.clone(), false)]);
        let PlanDecision::Mutation(plan) = test_support::plan_live(context, peer, &command)? else {
            return Err("peer JOIN plan".into());
        };
        context
            .stage_durable(plan, FanoutRequest::empty(), None)
            .map_err(|error| format!("peer stage: {error:?}"))?;
        fixture.commit_staged_batch().await?;
        let context = fixture.context_mut()?;
        let caps = || {
            test_support::negotiated_capabilities(&[
                "message-tags",
                "batch",
                "labeled-response",
                "account-notify",
                "extended-join",
            ])
        };
        let owner_sink = test_support::bind_live_session(context, 1, owner, caps()?, true)?;
        let peer_sink = test_support::bind_live_session(context, 2, peer, caps()?, true)?;
        let capabilities = caps()?;
        let request = parse_message(FramedLine::new(
            "@label=joining JOIN #local-names key-material",
        )?)?
        .ok_or("request")?;
        let reply = ReplyInput {
            requester: owner.user_id,
            generation: ConnectionGeneration::new(1),
            capabilities: &capabilities,
            request: &request,
        };
        let command = command()?;
        let PlanDecision::Mutation(plan) = test_support::plan_live(context, owner, &|| {
            CanonicalCommand::join(vec![ChannelTarget::new(channel.clone(), false)])
        })?
        else {
            return Err("owner JOIN plan".into());
        };
        let mut prepared = context
            .prepare_local_join(test_support::bound(owner), reply, &command, &plan)?
            .ok_or("prepared snapshot")?;
        let (fanout, frames) = crate::mutation_render::render_mutation_and_answer(
            context,
            test_support::bound(owner),
            reply.asker(context),
            &command,
            &plan,
        )?;
        prepared.frames = frames;
        Ok(JoinFixture {
            fixture,
            prepared,
            plan,
            fanout,
            request,
            peer,
            owner_sink,
            peer_sink,
        })
    }

    #[tokio::test]
    async fn the_names_come_once_the_join_is_stored_and_are_those_of_this_moment() -> TestResult {
        let JoinFixture {
            mut fixture,
            prepared,
            plan,
            fanout,
            request,
            peer,
            owner_sink,
            peer_sink,
        } = prepared_join().await?;
        let generation = ConnectionGeneration::new(1);
        let context = fixture.context_mut()?;
        context
            .stage_durable(plan, fanout, None)
            .map_err(|error| format!("owner stage: {error:?}"))?;
        context.settle_local_join(Some(prepared), true);
        context.attach_local_join_request(generation, request);
        assert!(context.take_local_join_seed().is_none());
        assert!(owner_sink.lines().is_empty());
        assert!(peer_sink.lines().is_empty());
        assert_eq!(context.sessions.queue_snapshot().query_snapshots(), 1);
        fixture.commit_staged_batch().await?;
        let context = fixture.context_mut()?;
        let (_, seed) = context.take_local_join_seed().ok_or("committed seed")?;
        let mut seed = seed?;
        assert!(owner_sink.lines().is_empty(), "the JOIN goes before them");
        assert_eq!(peer_sink.lines().len(), 1);
        assert_eq!(
            seed.frames
                .iter()
                .map(WireMessage::command)
                .collect::<Vec<_>>(),
            vec!["JOIN", "331"]
        );
        let parameters = seed.request.parameters();
        assert_eq!(parameters.get(1).map(String::as_str), Some(""));
        let PlanDecision::Mutation(rename) = test_support::plan_live(context, peer, &|| {
            Ok(CanonicalCommand::nick(Nickname::parse("RenamedPeer")?))
        })?
        else {
            return Err("rename plan".into());
        };
        test_support::apply_live_plan(context, rename)?;
        let (page, more) = seed.source.next_page()?;
        assert!(!more);
        assert_eq!(
            page.iter().map(WireMessage::command).collect::<Vec<_>>(),
            vec!["353", "366"]
        );
        assert!(
            page.first()
                .and_then(WireMessage::trailing)
                .is_some_and(|text| text.contains("NamesPeer") && !text.contains("RenamedPeer"))
        );
        let permit = seed.source.take_permit()?;
        drop(seed);
        let before = context.budget.available();
        let bytes = permit.bytes();
        context.sessions.end_active_query(generation);
        drop(permit);
        assert_eq!(context.budget.available(), before + bytes);
        assert_eq!(context.sessions.queue_snapshot().query_snapshots(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn the_names_do_not_wait_for_the_next_change() -> TestResult {
        let JoinFixture {
            mut fixture,
            prepared,
            plan,
            fanout,
            request,
            peer,
            owner_sink: _owner_sink,
            peer_sink: _peer_sink,
        } = prepared_join().await?;
        let generation = ConnectionGeneration::new(1);
        let context = fixture.context_mut()?;
        context
            .stage_durable(plan, fanout, None)
            .map_err(|error| format!("JOIN stage: {error:?}"))?;
        context.settle_local_join(Some(prepared), true);
        context.attach_local_join_request(generation, request);
        assert!(context.take_local_join_seed().is_none());
        fixture.commit_staged_batch().await?;
        let context = fixture.context_mut()?;
        let PlanDecision::Mutation(next) = test_support::plan_live(context, peer, &|| {
            CanonicalCommand::presence(agenc_relay_domain::PresenceCommand::Away(Some(
                agenc_relay_domain::AwayText::try_from_str(
                    "next batch",
                    agenc_relay_types::ControlPolicy::RejectAll,
                )?,
            )))
        })?
        else {
            return Err("next plan".into());
        };
        context
            .stage_durable(next, FanoutRequest::empty(), None)
            .map_err(|error| format!("next stage: {error:?}"))?;
        assert!(context.is_storing());
        let (_, seed) = context
            .take_local_join_seed()
            .ok_or("the JOIN is already committed")?;
        let mut seed = seed?;
        let (page, more) = seed.source.next_page()?;
        assert!(!more);
        assert_eq!(
            page.iter().map(WireMessage::command).collect::<Vec<_>>(),
            vec!["353", "366"]
        );
        context.sessions.end_active_query(generation);
        drop(seed);
        assert!(context.is_storing());
        Ok(())
    }

    /// Whether nobody gets the names if the client has left, and if `replace`, although its
    /// connection belongs to somebody else now.
    async fn leaves_before_the_names(replace: bool) -> TestResult {
        let JoinFixture {
            mut fixture,
            prepared,
            plan,
            fanout,
            request,
            peer: _peer,
            owner_sink,
            peer_sink: _peer_sink,
        } = prepared_join().await?;
        let generation = ConnectionGeneration::new(1);
        let context = fixture.context_mut()?;
        context
            .stage_durable(plan, fanout, None)
            .map_err(|error| format!("JOIN stage: {error:?}"))?;
        context.settle_local_join(Some(prepared), true);
        context.attach_local_join_request(generation, request);
        fixture.commit_staged_batch().await?;
        let context = fixture.context_mut()?;
        let prepared = context.local_joins.pending.pop().ok_or("committed seed")?;
        assert!(prepared.committed);
        assert!(context.domain().session(prepared.bound.user_id).is_some());
        let _closed = context.sessions.close(generation).ok_or("old connection")?;
        let replacement = if replace {
            let stranger = test_support::seed_session(context, 3, "NamesStranger", None)?;
            Some(test_support::bind_live_session(
                context,
                1,
                stranger,
                test_support::negotiated_capabilities(&[])?,
                true,
            )?)
        } else {
            None
        };
        let before = context.budget.available();
        let bytes = prepared.permit.bytes();
        assert!(matches!(
            prepared.open(context),
            Err(RuntimeError::InvalidValue)
        ));
        assert_eq!(context.budget.available(), before + bytes);
        assert_eq!(context.sessions.queue_snapshot().query_snapshots(), 0);
        assert!(owner_sink.lines().is_empty());
        assert!(replacement.is_none_or(|sink| sink.lines().is_empty()));
        Ok(())
    }

    #[tokio::test]
    async fn nobody_gets_the_names_for_a_client_that_has_left() -> TestResult {
        leaves_before_the_names(false).await?;
        leaves_before_the_names(true).await
    }

    #[tokio::test]
    async fn a_refused_join_gives_the_memory_for_its_names_back() -> TestResult {
        let JoinFixture {
            mut fixture,
            prepared,
            plan: _plan,
            fanout: _fanout,
            request: _request,
            peer: _peer,
            owner_sink,
            peer_sink,
        } = prepared_join().await?;
        let context = fixture.context_mut()?;
        let before = context.budget.available();
        let bytes = prepared.permit.bytes();
        context.settle_local_join(Some(prepared), false);
        assert_eq!(context.budget.available(), before + bytes);
        assert_eq!(context.sessions.queue_snapshot().query_snapshots(), 0);
        assert!(context.take_local_join_seed().is_none());
        assert!(owner_sink.lines().is_empty());
        assert!(peer_sink.lines().is_empty());
        Ok(())
    }

    fn prepare_repeated_local_join(
        context: &mut StateCoreContext,
        bound: BoundSession,
        plan: &MutationPlan,
        request: &ParsedMessage,
    ) -> TestResult<PreparedLocalJoin> {
        let capabilities = test_support::negotiated_capabilities(&[])?;
        let reply = ReplyInput {
            requester: bound.user_id,
            generation: ConnectionGeneration::new(1),
            capabilities: &capabilities,
            request,
        };
        let command = CanonicalCommand::join(vec![ChannelTarget::new(
            ChannelName::parse("#local-names")?,
            false,
        )])?;
        context
            .prepare_local_join(bound, reply, &command, plan)?
            .ok_or_else(|| "repeated snapshot".into())
    }

    #[tokio::test]
    async fn the_list_of_waiting_answers_is_paid_for_as_long_as_it_exists() -> TestResult {
        let mut fixture = prepared_join().await?;
        let context = fixture.fixture.context_mut()?;
        let bound = fixture.prepared.bound;
        let available_without_snapshot =
            context.budget.available() + fixture.prepared.permit.bytes();
        let allocation = context.local_joins.pending.as_ptr();
        context.settle_local_join(Some(fixture.prepared), false);
        for close in [true, false, true, false] {
            assert_eq!(context.budget.available(), available_without_snapshot);
            let prepared =
                prepare_repeated_local_join(context, bound, &fixture.plan, &fixture.request)?;
            context.settle_local_join(Some(prepared), true);
            assert_eq!(context.local_joins.pending.len(), 1);
            if close {
                context.close_local_join_seed(ConnectionGeneration::new(1));
            } else {
                context.discard_local_join_seeds();
            }
            assert!(context.local_joins.pending.is_empty());
            assert_eq!(context.local_joins.pending.as_ptr(), allocation);
            assert_eq!(context.sessions.queue_snapshot().query_snapshots(), 0);
        }
        let backing = context
            .local_joins
            .pending
            .capacity()
            .checked_mul(size_of::<PreparedLocalJoin>())
            .ok_or("capacity overflow")?;
        let retained_charge = allocation_charge(backing);
        assert!(retained_charge > 0);
        assert_eq!(context.budget.available(), available_without_snapshot);
        drop(std::mem::take(&mut context.local_joins));
        assert_eq!(
            context.budget.available(),
            available_without_snapshot + retained_charge
        );
        assert!(fixture.owner_sink.lines().is_empty());
        assert!(fixture.peer_sink.lines().is_empty());
        Ok(())
    }

    /// A founder and 215 members with a voice have the longest names that there are, with a sign and
    /// the whole mask. A line has room for 108 of them. So the 217 people are three lines, and the
    /// line that ends the list is the fourth.
    #[test]
    fn the_longest_names_fit_the_lines_that_were_counted_for_them() -> TestResult {
        let entropy = (0..8_192)
            .map(|value| u8::try_from(value % 251).unwrap_or(0))
            .collect();
        let mut fixture = StateCoreFixture::new(entropy)?;
        let context = fixture.context_mut()?;
        let channel = ChannelName::parse("#voiced-tokens")?;
        let command = || CanonicalCommand::join(vec![ChannelTarget::new(channel.clone(), false)]);
        let mut founder = None;
        for seed in 1..=216_u8 {
            let nickname = format!("M{seed:031}");
            let member = test_support::seed_session(context, seed, &nickname, None)?;
            let PlanDecision::Mutation(plan) = test_support::plan_live(context, member, &command)?
            else {
                return Err("member JOIN plan".into());
            };
            test_support::apply_live_plan(context, plan)?;
            let Some(owner) = founder else {
                founder = Some(member);
                continue;
            };
            let target = Nickname::parse(&nickname)?;
            let voice = || {
                CanonicalCommand::mode(
                    channel.clone(),
                    vec![agenc_relay_domain::ModeChange::Role {
                        operation: agenc_relay_domain::ModeOperation::Add,
                        target: target.clone(),
                        role: agenc_relay_domain::Role::Voice,
                    }],
                )
            };
            let PlanDecision::Mutation(plan) = test_support::plan_live(context, owner, &voice)?
            else {
                return Err("voice plan".into());
            };
            test_support::apply_live_plan(context, plan)?;
        }
        let requester = test_support::seed_session(context, 217, &format!("R{:031}", 217), None)?;
        let names_caps = || test_support::negotiated_capabilities(&["userhost-in-names"]);
        let _sink = test_support::bind_live_session(context, 1, requester, names_caps()?, true)?;
        let capabilities = names_caps()?;
        let request = parse_message(FramedLine::new("JOIN #voiced-tokens")?)?.ok_or("request")?;
        let reply = ReplyInput {
            requester: requester.user_id,
            generation: ConnectionGeneration::new(1),
            capabilities: &capabilities,
            request: &request,
        };
        let PlanDecision::Mutation(plan) = test_support::plan_live(context, requester, &command)?
        else {
            return Err("requester JOIN plan".into());
        };
        let mut prepared = context
            .prepare_local_join(test_support::bound(requester), reply, &command()?, &plan)?
            .ok_or("prepared snapshot")?;
        let bounds = (prepared.max_rows, prepared.max_frames);
        test_support::apply_live_plan(context, plan)?;
        prepared.request = Some(Box::new(request));
        assert_eq!(bounds, (217, 4));
        let seed = prepared.open(context)?;
        let frames = &seed.source.frames;
        assert_eq!(
            frames.iter().map(WireMessage::command).collect::<Vec<_>>(),
            vec!["353", "353", "353", "366"]
        );
        let chunks: Vec<&str> = frames.iter().filter_map(WireMessage::trailing).collect();
        assert_eq!(
            chunks
                .iter()
                .take(3)
                .map(|chunk| chunk.split(' ').count())
                .collect::<Vec<_>>(),
            vec![108, 108, 1]
        );
        let tokens: Vec<&str> = chunks
            .iter()
            .take(3)
            .flat_map(|chunk| chunk.split(' '))
            .collect();
        assert_eq!(
            tokens
                .iter()
                .filter(|token| token.len() == MAX_NAMES_TOKEN_BYTES)
                .count(),
            216
        );
        assert!(
            tokens
                .iter()
                .all(|token| token.contains("!u-") && token.ends_with(".invalid"))
        );
        assert!(chunks.iter().all(|chunk| chunk.len() <= NAMES_CHUNK_BYTES));
        assert_eq!((MAX_NAMES_TOKEN_BYTES, MIN_FULL_CHUNK_ROWS), (73, 108));
        Ok(())
    }

    /// If the client has given its command a label, each line gets a tag and a last line comes behind
    /// them. These ten lines are 65,536 bytes at most without the tags and more with them.
    #[test]
    fn a_page_of_names_has_room_for_the_tags_of_its_lines() -> TestResult {
        use agenc_relay_client_wire::{Answer, numeric_reply};
        let line = |bytes: usize| {
            numeric_reply(
                "server.example",
                353,
                "alice",
                &["=", "#tagged"],
                Some(&"x".repeat(bytes)),
            )
        };
        let mut frames = Vec::new();
        for _ in 0..8 {
            frames.push(line(7_990)?);
        }
        frames.push(line(1_200)?);
        frames.push(numeric_reply(
            "server.example",
            366,
            "alice",
            &["#tagged"],
            Some("End of NAMES list"),
        )?);
        let bytes = |frames: &[WireMessage]| -> TestResult<usize> {
            let mut total = 0;
            for frame in frames {
                total += frame.measure()?.bytes();
            }
            Ok(total)
        };
        let tag = format!("@batch=r{} ", u64::MAX).len();
        assert_eq!(tag, BATCH_TAG_BYTES);
        let untagged = bytes(&frames)?;
        assert!(untagged <= crate::query_pages::MAX_PAGE_BYTES);
        assert!(untagged + frames.len() * tag > crate::query_pages::MAX_PAGE_BYTES);
        let sizes = measure_frames(&frames)?;
        let mut source = LocalJoinNames {
            frames,
            sizes,
            permit: None,
        };
        let mut answer = Answer::new(u64::MAX, Some("label".to_owned()));
        let _opening = answer.part("server.example", Vec::new())?;
        let mut pages = Vec::new();
        loop {
            let (page, more) = source.next_page()?;
            let count = page.len();
            let tagged = bytes(&answer.finish("server.example", page)?)?;
            assert!(
                tagged <= 65_536,
                "a page of {count} frames is {tagged} bytes"
            );
            pages.push(count);
            if !more {
                break;
            }
        }
        assert_eq!(pages, vec![8, 2]);
        Ok(())
    }

    #[test]
    fn the_list_of_waiting_answers_is_not_made_without_memory() -> TestResult {
        let bytes = MAX_PENDING
            .checked_mul(size_of::<PreparedLocalJoin>())
            .ok_or("capacity overflow")?;
        let charge = allocation_charge(bytes);
        let insufficient = MemoryBudget::new(charge - 1);
        let mut joins = LocalJoins::default();
        assert_eq!(
            joins.reserve(&insufficient),
            Err(RuntimeError::MemoryExhausted)
        );
        assert_eq!(joins.pending.capacity(), 0);
        assert!(joins.capacity_permit.is_none());
        assert_eq!(insufficient.available(), charge - 1);
        let exact = MemoryBudget::new(charge);
        joins.reserve(&exact)?;
        assert_eq!(joins.pending.capacity(), MAX_PENDING);
        assert_eq!(exact.available(), 0);
        joins.reserve(&exact)?;
        assert_eq!(exact.available(), 0);
        drop(joins);
        assert_eq!(exact.available(), charge);
        Ok(())
    }
}
