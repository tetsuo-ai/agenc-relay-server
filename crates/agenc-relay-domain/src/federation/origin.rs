//! The connections that the edges have declared, and which of their requests are next.
//!
//! An origin is the connection of a client to an edge. The table finds out what a declaration
//! changes and whether a request is new. The runtime stores the changes, and at the start it fills
//! the table again with [`OriginTable::restore_origin`].

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;
use std::ops::RangeInclusive;

use agenc_relay_types::{OriginId, RequestId, ServerId, ServerIncarnation, UserId};

/// The identity of one origin across its generations.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct OriginKey {
    /// The edge that owns the connection.
    pub home_server_id: ServerId,
    /// The edge incarnation that allocated the origin.
    pub server_incarnation: ServerIncarnation,
    /// The connection-scoped origin identity.
    pub origin_id: OriginId,
}

/// The replay key of one operation: an origin generation plus sequence.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct OperationKey {
    /// The origin.
    pub origin: OriginKey,
    /// The origin generation.
    pub generation: u64,
    /// The zero-based operation sequence within the generation.
    pub sequence: u64,
}

/// A complete origin declaration as carried by FORIGIN ADD or UPDATE.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OriginDeclaration {
    /// The origin.
    pub origin: OriginKey,
    /// The declared generation.
    pub generation: u64,
    /// The user whose session it names.
    pub session: Option<UserId>,
    /// The content identity of the declared object.
    pub object_id: [u8; 32],
}

/// Where one origin stands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginStatus {
    /// Requests execute while the edge is ready.
    Live,
    /// Its edge has deleted it. Only the requests from before that are still carried out.
    Deleted,
    /// The coordinator has ended it. No request of it is carried out any more.
    Fenced,
}

/// One origin's current generation, sequence, status, and session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OriginEntry {
    /// The current generation.
    pub generation: u64,
    /// The next expected operation sequence.
    pub next_sequence: u64,
    /// The object identity of the current declaration.
    pub object_id: [u8; 32],
    /// The user whose session the current declaration names.
    pub session: Option<UserId>,
    /// The lifecycle status.
    pub status: OriginStatus,
    /// The number that the next request of the edge would have had when it deleted the origin.
    /// Requests with lower numbers are from before that and are still carried out.
    pub deleted_after: Option<u64>,
}

/// Where an edge stands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EdgePhase {
    /// It has said RESET and declares its origins.
    Resetting,
    /// It has got READY. Its requests are carried out.
    Ready,
    /// Its link is lost. Its origins wait for it.
    Suspended,
    /// The edge stayed away too long, or another incarnation took its place.
    /// Its origins are fenced and are being ended.
    Expired,
    /// Everything about the incarnation has ended. It can start again, or
    /// another one takes its place.
    Ended,
}

/// The accepted incarnation and phase of one edge.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EdgeLink {
    /// The accepted incarnation.
    pub server_incarnation: ServerIncarnation,
    /// The current phase.
    pub phase: EdgePhase,
}

/// What a request is, seen from what is known of its origin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReplayDecision {
    /// The next request of the origin. It is carried out.
    Fresh,
    /// The same request as before. It gets its stored result again.
    ExactDuplicate,
    /// Another request with the number of one that is known. The link ends.
    Conflict,
    /// A request with the ID of another one whose result is stored. The link ends.
    RequestIdReuse,
    /// A later request than the next one. The link ends.
    Gap,
    /// An earlier request whose result is gone. The answer is `ORIGIN_EXPIRED`, and the origin
    /// ends.
    Expired,
}

/// By what the coordinator knows a request again whose result it has stored.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetainedRequest {
    /// The ID of the request.
    pub request_id: RequestId,
    /// The hash of the request.
    pub request_object_id: [u8; 32],
}

/// Why a declaration or a request is refused.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginError {
    /// The edge has no accepted incarnation or a different one.
    UnknownIncarnation,
    /// The edge is not in the phase that permits this operation.
    WrongPhase,
    /// The origin is not declared.
    UnknownOrigin,
    /// The origin has ended and does not come back.
    Conflict,
    /// Not the generation or the number that is next.
    WrongGeneration,
    /// The declaration names a session too early, or none when it has to.
    InvalidDeclaration,
    /// The origin is deleted or fenced.
    Fenced,
    /// A number is too large.
    Overflow,
}

impl fmt::Display for OriginError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = match self {
            Self::UnknownIncarnation => "federation edge incarnation is not accepted",
            Self::WrongPhase => "federation edge phase does not permit this operation",
            Self::UnknownOrigin => "federation origin is not declared",
            Self::Conflict => "federation origin declaration conflicts",
            Self::WrongGeneration => "federation origin generation is not the successor",
            Self::InvalidDeclaration => "federation origin declaration is invalid",
            Self::Fenced => "federation origin is deleted or fenced",
            Self::Overflow => "federation origin calculation overflowed",
        };
        formatter.write_str(message)
    }
}

impl Error for OriginError {}

/// The origins of all edges.
#[derive(Default)]
pub struct OriginTable {
    edges: BTreeMap<ServerId, EdgeLink>,
    origins: BTreeMap<OriginKey, OriginEntry>,
    /// The live origins that an edge has not declared again since its RESET, until its END.
    awaited: BTreeMap<ServerId, BTreeSet<OriginKey>>,
    request_ids: BTreeMap<RequestId, OperationKey>,
}

impl OriginTable {
    /// Creates an empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns one origin entry.
    #[must_use]
    pub fn origin(&self, key: &OriginKey) -> Option<OriginEntry> {
        self.origins.get(key).copied()
    }

    /// Iterates every origin of one edge incarnation in key order.
    pub fn origins_of(
        &self,
        edge: ServerId,
        incarnation: ServerIncarnation,
    ) -> impl Iterator<Item = (OriginKey, OriginEntry)> + '_ {
        self.origins
            .range(incarnation_range(edge, incarnation))
            .map(|(key, entry)| (*key, *entry))
    }

    /// Takes over what is stored of an origin: its row at the start, or a change that was checked
    /// before its batch.
    pub fn restore_origin(&mut self, key: OriginKey, entry: OriginEntry) {
        self.origins.insert(key, entry);
        self.declared_again(&key);
    }

    /// The edge has repeated what the table holds of an origin.
    pub fn declared_again(&mut self, key: &OriginKey) {
        if let Some(awaited) = self.awaited.get_mut(&key.home_server_id) {
            awaited.remove(key);
        }
    }

    /// Forgets an ended origin once its rows are deleted.
    pub fn forget(&mut self, key: &OriginKey) {
        self.origins.remove(key);
        self.declared_again(key);
    }

    /// Takes over what is stored of an edge.
    pub fn restore_edge(&mut self, edge: ServerId, link: EdgeLink) {
        self.edges.insert(edge, link);
    }

    /// Takes over the ID of a request whose result is stored.
    pub fn restore_request_id(&mut self, request_id: RequestId, key: OperationKey) {
        self.request_ids.insert(request_id, key);
    }

    /// The stored result of a request is deleted. Another request can have its ID now.
    pub fn retire_request_id(&mut self, request_id: RequestId, key: OperationKey) -> bool {
        if self.request_ids.get(&request_id) != Some(&key) {
            return false;
        }
        self.request_ids.remove(&request_id);
        true
    }

    /// Accepts FORIGIN RESET, once over each link: nothing executes until the
    /// edge has declared all of its origins again. An incarnation whose origins
    /// are being ended has to wait, and so has another one that takes its place.
    pub fn reset(
        &mut self,
        edge: ServerId,
        incarnation: ServerIncarnation,
    ) -> Result<(), OriginError> {
        let link = self.edges.get(&edge);
        let may_begin = link.is_none_or(|link| match link.phase {
            EdgePhase::Suspended => link.server_incarnation == incarnation,
            EdgePhase::Ended => true,
            EdgePhase::Resetting | EdgePhase::Ready | EdgePhase::Expired => false,
        });
        if !may_begin {
            return Err(OriginError::WrongPhase);
        }
        let live = self
            .origins_of(edge, incarnation)
            .filter(|(_, entry)| entry.status == OriginStatus::Live)
            .map(|(key, _)| key)
            .collect();
        self.awaited.insert(edge, live);
        self.edges.insert(
            edge,
            EdgeLink {
                server_incarnation: incarnation,
                phase: EdgePhase::Resetting,
            },
        );
        Ok(())
    }

    /// Accepts FORIGIN END: the edge has declared every origin that it still has. The other live
    /// ones are gone and end. Returns them, for their rows and sessions have to end as well.
    pub fn declarations_ended(
        &mut self,
        edge: ServerId,
        incarnation: ServerIncarnation,
    ) -> Result<BTreeSet<OriginKey>, OriginError> {
        let link = self.link_mut(edge, incarnation)?;
        if link.phase != EdgePhase::Resetting {
            return Err(OriginError::WrongPhase);
        }
        let gone = self.awaited.remove(&edge).ok_or(OriginError::WrongPhase)?;
        for key in &gone {
            if let Some(entry) = self.origins.get_mut(key) {
                entry.status = OriginStatus::Fenced;
            }
        }
        Ok(gone)
    }

    /// Whether the edge has declared all of its origins and waits for READY.
    #[must_use]
    pub fn awaits_ready(&self, edge: ServerId, incarnation: ServerIncarnation) -> bool {
        !self.awaited.contains_key(&edge)
            && self.edges.get(&edge).is_some_and(|link| {
                link.server_incarnation == incarnation && link.phase == EdgePhase::Resetting
            })
    }

    /// Lets the requests of an edge execute that has declared all of its
    /// origins.
    pub fn ready(
        &mut self,
        edge: ServerId,
        incarnation: ServerIncarnation,
    ) -> Result<(), OriginError> {
        if !self.awaits_ready(edge, incarnation) {
            return Err(OriginError::WrongPhase);
        }
        self.link_mut(edge, incarnation)?.phase = EdgePhase::Ready;
        Ok(())
    }

    /// What FORIGIN ADD changes: a new origin without a session, or nothing
    /// when the origin exists. [`Self::restore_origin`] puts a stored change
    /// in place, [`Self::declared_again`] takes note of a repetition.
    pub fn proposed_addition(
        &self,
        declaration: &OriginDeclaration,
    ) -> Result<Option<OriginEntry>, OriginError> {
        self.require_synchronizing(declaration.origin)?;
        if declaration.generation != 0 || declaration.session.is_some() {
            return Err(OriginError::InvalidDeclaration);
        }
        let Some(existing) = self.origins.get(&declaration.origin) else {
            return Ok(Some(OriginEntry {
                generation: 0,
                next_sequence: 0,
                object_id: declaration.object_id,
                session: None,
                status: OriginStatus::Live,
                deleted_after: None,
            }));
        };
        if existing.status == OriginStatus::Fenced {
            return Err(OriginError::Conflict);
        }
        Ok(None)
    }

    /// What FORIGIN UPDATE changes: a live origin names the session of its
    /// connection and keeps it from then on. It changes nothing when it
    /// repeats what the table holds.
    pub fn proposed_update(
        &self,
        declaration: &OriginDeclaration,
    ) -> Result<Option<OriginEntry>, OriginError> {
        self.require_synchronizing(declaration.origin)?;
        let entry = self
            .origin(&declaration.origin)
            .ok_or(OriginError::UnknownOrigin)?;
        if declaration.generation == entry.generation && declaration.object_id == entry.object_id {
            return Ok(None);
        }
        if entry.status != OriginStatus::Live {
            return Err(OriginError::Fenced);
        }
        if (entry.generation, declaration.generation) != (0, 1) {
            return Err(OriginError::WrongGeneration);
        }
        if declaration.session.is_none() {
            return Err(OriginError::InvalidDeclaration);
        }
        Ok(Some(OriginEntry {
            generation: 1,
            next_sequence: 0,
            object_id: declaration.object_id,
            session: declaration.session,
            ..entry
        }))
    }

    /// What FORIGIN DEL changes: it ends a live origin for good. An origin
    /// that has ended already, or that the table does not hold, stays as it is.
    pub fn proposed_deletion(
        &self,
        origin: OriginKey,
        generation: u64,
        next_sequence: u64,
    ) -> Result<Option<OriginEntry>, OriginError> {
        self.require_synchronizing(origin)?;
        let live = |entry: &OriginEntry| entry.status == OriginStatus::Live;
        let Some(entry) = self.origin(&origin).filter(live) else {
            return Ok(None);
        };
        if entry.generation != generation || next_sequence < entry.next_sequence {
            return Err(OriginError::WrongGeneration);
        }
        // Requests the edge sent before the deletion may still be in flight
        // or queued; they keep executing up to the deleted sequence.
        Ok(Some(OriginEntry {
            deleted_after: Some(next_sequence),
            status: OriginStatus::Deleted,
            ..entry
        }))
    }

    /// Finds out what a request is. `retained` is what is known of the request with its number.
    pub fn classify_request(
        &self,
        key: OperationKey,
        request_id: RequestId,
        request_object_id: [u8; 32],
        retained: Option<RetainedRequest>,
    ) -> Result<ReplayDecision, OriginError> {
        self.require_ready(key.origin)?;
        let entry = self
            .origins
            .get(&key.origin)
            .ok_or(OriginError::UnknownOrigin)?;
        match entry.status {
            OriginStatus::Live => {}
            OriginStatus::Deleted
                if entry
                    .deleted_after
                    .is_some_and(|deleted_after| key.sequence < deleted_after) => {}
            OriginStatus::Deleted | OriginStatus::Fenced => return Err(OriginError::Fenced),
        }
        if key.generation != entry.generation {
            return Err(OriginError::WrongGeneration);
        }
        if let Some(known) = self.request_ids.get(&request_id)
            && *known != key
        {
            return Ok(ReplayDecision::RequestIdReuse);
        }
        if key.sequence == entry.next_sequence {
            return Ok(match retained {
                None => ReplayDecision::Fresh,
                Some(_) => ReplayDecision::Conflict,
            });
        }
        if key.sequence > entry.next_sequence {
            return Ok(ReplayDecision::Gap);
        }
        Ok(match retained {
            None => ReplayDecision::Expired,
            Some(record)
                if record.request_id == request_id
                    && record.request_object_id == request_object_id =>
            {
                ReplayDecision::ExactDuplicate
            }
            Some(_) => ReplayDecision::Conflict,
        })
    }

    /// Takes note of a new request whose result is stored. The one after it is next.
    pub fn commit_request(
        &mut self,
        key: OperationKey,
        request_id: RequestId,
    ) -> Result<(), OriginError> {
        let entry = self
            .origins
            .get_mut(&key.origin)
            .ok_or(OriginError::UnknownOrigin)?;
        if entry.generation != key.generation || entry.next_sequence != key.sequence {
            return Err(OriginError::WrongGeneration);
        }
        entry.next_sequence = key.sequence.checked_add(1).ok_or(OriginError::Overflow)?;
        self.request_ids.insert(request_id, key);
        Ok(())
    }

    /// The link of an edge is lost. No request is carried out until the next READY.
    pub fn link_lost(
        &mut self,
        edge: ServerId,
        incarnation: ServerIncarnation,
    ) -> Result<(), OriginError> {
        let link = self.link_mut(edge, incarnation)?;
        if matches!(link.phase, EdgePhase::Expired | EdgePhase::Ended) {
            return Err(OriginError::Fenced);
        }
        link.phase = EdgePhase::Suspended;
        Ok(())
    }

    /// Ends every live origin of an edge that stayed away or was replaced. Returns them, for their
    /// rows and sessions have to end as well; [`Self::edge_ended`] tells when that is done.
    pub fn fence_edge(&mut self, edge: ServerId) -> Vec<OriginKey> {
        let Some(link) = self.edges.get_mut(&edge) else {
            return Vec::new();
        };
        link.phase = EdgePhase::Expired;
        let range = incarnation_range(edge, link.server_incarnation);
        self.awaited.remove(&edge);
        let mut fenced = Vec::new();
        for (key, entry) in self.origins.range_mut(range) {
            if entry.status == OriginStatus::Live {
                entry.status = OriginStatus::Fenced;
                fenced.push(*key);
            }
        }
        fenced
    }

    /// Nothing is left of an edge that was ended. It can come back.
    pub fn edge_ended(&mut self, edge: ServerId) {
        if let Some(link) = self.edges.get_mut(&edge)
            && link.phase == EdgePhase::Expired
        {
            link.phase = EdgePhase::Ended;
        }
    }

    fn link_mut(
        &mut self,
        edge: ServerId,
        incarnation: ServerIncarnation,
    ) -> Result<&mut EdgeLink, OriginError> {
        let link = self
            .edges
            .get_mut(&edge)
            .ok_or(OriginError::UnknownIncarnation)?;
        if link.server_incarnation != incarnation {
            return Err(OriginError::UnknownIncarnation);
        }
        Ok(link)
    }

    fn require_synchronizing(&self, origin: OriginKey) -> Result<(), OriginError> {
        let link = self
            .edges
            .get(&origin.home_server_id)
            .ok_or(OriginError::UnknownIncarnation)?;
        if link.server_incarnation != origin.server_incarnation {
            return Err(OriginError::UnknownIncarnation);
        }
        match link.phase {
            EdgePhase::Resetting | EdgePhase::Ready => Ok(()),
            EdgePhase::Suspended | EdgePhase::Expired | EdgePhase::Ended => {
                Err(OriginError::WrongPhase)
            }
        }
    }

    fn require_ready(&self, origin: OriginKey) -> Result<(), OriginError> {
        let link = self
            .edges
            .get(&origin.home_server_id)
            .ok_or(OriginError::UnknownIncarnation)?;
        if link.server_incarnation != origin.server_incarnation {
            return Err(OriginError::UnknownIncarnation);
        }
        if link.phase != EdgePhase::Ready {
            return Err(OriginError::WrongPhase);
        }
        Ok(())
    }
}

/// The keys of every origin of one edge incarnation.
fn incarnation_range(edge: ServerId, incarnation: ServerIncarnation) -> RangeInclusive<OriginKey> {
    let key = |origin| OriginKey {
        home_server_id: edge,
        server_incarnation: incarnation,
        origin_id: OriginId::from_bytes(origin),
    };
    key([0; 16])..=key([u8::MAX; 16])
}

#[cfg(test)]
#[path = "tests/origin.rs"]
mod tests;
