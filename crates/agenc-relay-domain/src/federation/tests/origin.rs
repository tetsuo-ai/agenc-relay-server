#![forbid(unsafe_code)]

//! Origin lifecycle: reset, add, update, delete, replay classification,
//! link loss, grace expiry, and incarnation fencing.

use agenc_relay_types::{
    AccountId, AccountRandomId, Generation, MonotonicTick, OriginId, RequestId, ServerId,
    ServerIncarnation, SessionId, UserId,
};

use super::*;

const EDGE: ServerId = ServerId::from_bytes([1; 16]);
const INCARNATION: ServerIncarnation = ServerIncarnation::from_bytes([2; 16]);
const NEXT_INCARNATION: ServerIncarnation = ServerIncarnation::from_bytes([3; 16]);

fn key(origin: u8) -> OriginKey {
    OriginKey {
        home_server_id: EDGE,
        server_incarnation: INCARNATION,
        origin_id: OriginId::from_bytes([origin; 16]),
    }
}

/// Changes that take effect at once, as if their batch were stored.
impl OriginTable {
    fn add(&mut self, declaration: OriginDeclaration) -> Result<(), OriginError> {
        let change = self.proposed_addition(&declaration)?;
        self.settle(declaration.origin, change);
        Ok(())
    }

    fn update(&mut self, declaration: OriginDeclaration) -> Result<(), OriginError> {
        let change = self.proposed_update(&declaration)?;
        self.settle(declaration.origin, change);
        Ok(())
    }

    fn delete(
        &mut self,
        origin: OriginKey,
        generation: u64,
        next_sequence: u64,
    ) -> Result<(), OriginError> {
        let change = self.proposed_deletion(origin, generation, next_sequence)?;
        self.settle(origin, change);
        Ok(())
    }

    fn fence_origin(&mut self, origin: OriginKey) -> Result<(), OriginError> {
        let entry = self.origin(&origin).ok_or(OriginError::UnknownOrigin)?;
        let status = OriginStatus::Fenced;
        self.restore_origin(origin, OriginEntry { status, ..entry });
        Ok(())
    }

    fn settle(&mut self, origin: OriginKey, change: Option<OriginEntry>) {
        match change {
            Some(entry) => self.restore_origin(origin, entry),
            None => self.declared_again(&origin),
        }
    }

    /// The edge has declared everything it has, and nothing that is gone waits to be ended.
    fn finish(
        &mut self,
        edge: ServerId,
        incarnation: ServerIncarnation,
    ) -> Result<(), OriginError> {
        self.declarations_ended(edge, incarnation)?;
        self.ready(edge, incarnation)
    }

    /// Ends the first incarnation and lets the next one take its place.
    fn replace_incarnation(&mut self) -> Result<(), OriginError> {
        self.fence_edge(EDGE);
        self.edge_ended(EDGE);
        self.reset(EDGE, NEXT_INCARNATION)
    }

    fn status(&self, origin: OriginKey) -> Option<OriginStatus> {
        self.origin(&origin).map(|entry| entry.status)
    }
}

fn add(origin: u8) -> OriginDeclaration {
    OriginDeclaration {
        origin: key(origin),
        generation: 0,
        principal: OriginPrincipal::UNREGISTERED,
        object_id: [origin; 32],
    }
}

fn registered(origin: u8) -> OriginPrincipal {
    OriginPrincipal {
        session: Some((
            SessionId::from_bytes([origin; 16]),
            UserId::from_bytes([origin.wrapping_add(64); 16]),
        )),
        account: None,
    }
}

fn update(origin: u8, generation: u64, principal: OriginPrincipal) -> OriginDeclaration {
    OriginDeclaration {
        origin: key(origin),
        generation,
        principal,
        object_id: [origin.wrapping_add(generation as u8); 32],
    }
}

fn operation(origin: u8, generation: u64, sequence: u64) -> OperationKey {
    OperationKey {
        origin: key(origin),
        generation,
        sequence,
    }
}

fn request(seed: u8) -> RequestId {
    RequestId::from_bytes([seed; 16])
}

fn ready_table() -> Result<OriginTable, OriginError> {
    let mut table = OriginTable::new();
    table.reset(EDGE, INCARNATION)?;
    table.add(add(1))?;
    table.finish(EDGE, INCARNATION)?;
    Ok(table)
}

#[test]
fn resync_partial_reset_does_not_extend_or_cancel_grace() -> Result<(), OriginError> {
    let mut table = ready_table()?;
    let deadline = table.link_lost(EDGE, INCARNATION, MonotonicTick::from_ticks(1_000))?;
    table.reset(EDGE, INCARNATION)?;
    assert!(
        table.grace_is_over(EDGE, deadline),
        "RESET is not completed synchronization"
    );
    assert_eq!(table.fence_edge(EDGE), [key(1)]);
    assert_eq!(table.status(key(1)), Some(OriginStatus::Fenced));
    let mut table = ready_table()?;
    let deadline = table.link_lost(EDGE, INCARNATION, MonotonicTick::from_ticks(1_000))?;
    table.reset(EDGE, INCARNATION)?;
    assert_eq!(
        table.link_lost(EDGE, INCARNATION, MonotonicTick::from_ticks(2_000))?,
        deadline
    );
    Ok(())
}

#[test]
fn an_edge_that_stayed_away_comes_back_when_everything_of_it_has_ended() -> Result<(), OriginError>
{
    let mut table = ready_table()?;
    table.link_lost(EDGE, INCARNATION, MonotonicTick::from_ticks(1_000))?;
    assert_eq!(table.fence_edge(EDGE), [key(1)]);
    assert_eq!(
        table.reset(EDGE, INCARNATION),
        Err(OriginError::WrongPhase),
        "its origins are being ended"
    );
    assert_eq!(table.add(add(2)), Err(OriginError::WrongPhase));

    table.edge_ended(EDGE);
    table.reset(EDGE, INCARNATION)?;
    table.finish(EDGE, INCARNATION)?;
    table.add(add(2))?;
    assert_eq!(table.status(key(2)), Some(OriginStatus::Live));
    assert_eq!(
        table.add(add(1)),
        Err(OriginError::Conflict),
        "an origin that has ended does not come back"
    );
    assert_eq!(table.status(key(1)), Some(OriginStatus::Fenced));
    assert!(table.fence_edge(OTHER_EDGE).is_empty());
    Ok(())
}

#[test]
fn retiring_an_exact_replay_identity_preserves_floors_and_matches_restart()
-> Result<(), OriginError> {
    let mut table = ready_table()?;
    let first = operation(1, 0, 0);
    let next = operation(1, 0, 1);
    let id = request(10);
    table.commit_request(first, id)?;
    let entry = table
        .origin(&first.origin)
        .ok_or(OriginError::UnknownOrigin)?;
    assert!(!table.retire_request_id(id, next));
    assert_eq!(
        table.classify_request(next, id, [11; 32], None)?,
        ReplayDecision::RequestIdReuse
    );
    assert!(table.retire_request_id(id, first));
    assert!(!table.retire_request_id(id, first));
    assert_eq!(table.origin(&first.origin), Some(entry));
    assert!(table.request_ids.is_empty());
    let mut restarted = OriginTable::new();
    restarted.restore_edge(
        EDGE,
        table.edge(EDGE).ok_or(OriginError::UnknownIncarnation)?,
    );
    restarted.restore_origin(first.origin, entry);
    for key in [first, next] {
        assert_eq!(
            table.classify_request(key, id, [11; 32], None),
            restarted.classify_request(key, id, [11; 32], None)
        );
    }
    assert_eq!(
        table.classify_request(first, id, [10; 32], None)?,
        ReplayDecision::Expired
    );
    Ok(())
}

#[test]
fn reset_add_ready_and_update_follow_the_declared_lifecycle() -> Result<(), OriginError> {
    let mut table = OriginTable::new();
    assert_eq!(table.add(add(1)), Err(OriginError::UnknownIncarnation));
    table.reset(EDGE, INCARNATION)?;
    assert_eq!(
        table.edge(EDGE),
        Some(EdgeLink {
            server_incarnation: INCARNATION,
            phase: EdgePhase::Resetting,
        })
    );
    assert_eq!(
        table.finish(EDGE, NEXT_INCARNATION),
        Err(OriginError::UnknownIncarnation)
    );
    table.add(add(1))?;
    table.add(add(1))?;
    let mut wrong_generation = add(2);
    wrong_generation.generation = 1;
    assert_eq!(
        table.add(wrong_generation),
        Err(OriginError::InvalidDeclaration)
    );
    assert_eq!(
        table.update(update(1, 2, registered(1))),
        Err(OriginError::WrongGeneration)
    );
    assert_eq!(
        table.update(update(1, 1, OriginPrincipal::UNREGISTERED)),
        Err(OriginError::InvalidDeclaration)
    );
    assert_eq!(table.update(update(1, 1, registered(1))), Ok(()));
    table.finish(EDGE, INCARNATION)?;
    assert_eq!(
        table.finish(EDGE, INCARNATION),
        Err(OriginError::WrongPhase)
    );
    let entry = table.origin(&key(1)).ok_or(OriginError::UnknownOrigin)?;
    assert_eq!(entry.generation, 1);
    assert_eq!(entry.status, OriginStatus::Live);
    assert_eq!(entry.principal, registered(1));
    assert_eq!(table.origins_of(EDGE, INCARNATION).count(), 1);

    assert_eq!(
        table.update(update(1, 2, registered(1))),
        Err(OriginError::WrongGeneration)
    );
    assert_eq!(
        table.update(update(2, 1, registered(2))),
        Err(OriginError::UnknownOrigin)
    );
    assert_eq!(table.update(update(1, 1, registered(1))), Ok(()));
    Ok(())
}

#[test]
fn replay_classification_covers_fresh_duplicate_conflict_gap_expired_and_reuse()
-> Result<(), OriginError> {
    let mut table = ready_table()?;
    let first = operation(1, 0, 0);
    assert_eq!(
        table.classify_request(first, request(10), [10; 32], None),
        Ok(ReplayDecision::Fresh)
    );
    let retained = RetainedRequest {
        request_id: request(10),
        request_object_id: [10; 32],
    };
    assert_eq!(
        table.classify_request(first, request(10), [10; 32], Some(retained)),
        Ok(ReplayDecision::Conflict)
    );
    table.commit_request(first, request(10))?;
    assert_eq!(
        table.commit_request(first, request(10)),
        Err(OriginError::WrongGeneration)
    );
    assert_eq!(
        table.classify_request(first, request(10), [10; 32], Some(retained)),
        Ok(ReplayDecision::ExactDuplicate)
    );
    assert_eq!(
        table.classify_request(first, request(11), [10; 32], Some(retained)),
        Ok(ReplayDecision::Conflict)
    );
    assert_eq!(
        table.classify_request(first, request(10), [11; 32], None),
        Ok(ReplayDecision::Expired)
    );
    assert_eq!(
        table.classify_request(operation(1, 0, 5), request(12), [12; 32], None),
        Ok(ReplayDecision::Gap)
    );
    assert_eq!(
        table.classify_request(operation(1, 0, 1), request(10), [13; 32], None),
        Ok(ReplayDecision::RequestIdReuse)
    );
    assert_eq!(
        table.classify_request(operation(1, 1, 1), request(14), [14; 32], None),
        Err(OriginError::WrongGeneration)
    );
    assert_eq!(
        table.classify_request(operation(2, 0, 0), request(14), [14; 32], None),
        Err(OriginError::UnknownOrigin)
    );
    table.fence_origin(key(1))?;
    assert_eq!(
        table.classify_request(operation(1, 0, 1), request(14), [14; 32], None),
        Err(OriginError::Fenced)
    );
    Ok(())
}

#[test]
fn a_deletion_names_what_the_table_holds_of_a_live_origin() -> Result<(), OriginError> {
    let mut table = ready_table()?;
    table.commit_request(operation(1, 0, 0), request(1))?;
    for (generation, next_sequence) in [(1, 1), (0, 0)] {
        assert_eq!(
            table.delete(key(1), generation, next_sequence),
            Err(OriginError::WrongGeneration)
        );
    }
    table.delete(key(1), 0, 4)?;
    let deleted = table.origin(&key(1)).ok_or(OriginError::UnknownOrigin)?;
    assert_eq!(deleted.status, OriginStatus::Deleted);
    assert_eq!(deleted.deleted_after, Some(4));
    assert_eq!(
        table.classify_request(operation(1, 0, 4), request(1), [1; 32], None),
        Err(OriginError::Fenced)
    );
    assert_eq!(
        table.update(update(1, 1, registered(1))),
        Err(OriginError::Fenced)
    );
    Ok(())
}

#[test]
fn a_deletion_changes_nothing_of_an_origin_that_is_not_live() -> Result<(), OriginError> {
    let mut table = ready_table()?;
    table.delete(key(1), 0, 1)?;
    let deleted = table.origin(&key(1));
    for (generation, next_sequence) in [(0, 1), (0, 0), (1, 0), (7, 7)] {
        table.delete(key(1), generation, next_sequence)?;
    }
    assert_eq!(table.origin(&key(1)), deleted);

    table.fence_origin(key(1))?;
    table.delete(key(1), 0, 1)?;
    assert_eq!(table.status(key(1)), Some(OriginStatus::Fenced));

    table.delete(key(2), 0, 0)?;
    assert_eq!(table.origin(&key(2)), None, "nobody has declared it");
    Ok(())
}

#[test]
fn operations_issued_before_a_deletion_still_execute_in_order() -> Result<(), OriginError> {
    let mut table = ready_table()?;
    // The edge sent sequences 0 and 1, then deleted the origin at 2: both
    // may still be queued behind the deletion and execute in order.
    table.delete(key(1), 0, 2)?;
    assert_eq!(
        table.classify_request(operation(1, 0, 0), request(1), [1; 32], None),
        Ok(ReplayDecision::Fresh)
    );
    table.commit_request(operation(1, 0, 0), request(1))?;
    assert_eq!(
        table.classify_request(operation(1, 0, 1), request(2), [2; 32], None),
        Ok(ReplayDecision::Fresh)
    );
    table.commit_request(operation(1, 0, 1), request(2))?;
    // Nothing at or beyond the deleted sequence executes.
    assert_eq!(
        table.classify_request(operation(1, 0, 2), request(3), [3; 32], None),
        Err(OriginError::Fenced)
    );
    Ok(())
}

#[test]
fn after_a_lost_link_requests_wait_for_ready_and_the_grace_ends_the_origins()
-> Result<(), OriginError> {
    let mut table = ready_table()?;
    table.update(update(1, 1, registered(1)))?;
    assert_eq!(
        table.link_lost(EDGE, NEXT_INCARNATION, MonotonicTick::from_ticks(0)),
        Err(OriginError::UnknownIncarnation)
    );
    let deadline = table.link_lost(EDGE, INCARNATION, MonotonicTick::from_ticks(1_000))?;
    assert_eq!(deadline, MonotonicTick::from_ticks(121_000));
    assert_eq!(
        table.classify_request(operation(1, 1, 0), request(1), [1; 32], None),
        Err(OriginError::WrongPhase)
    );
    assert!(!table.grace_is_over(EDGE, MonotonicTick::from_ticks(120_999)));
    assert!(table.grace_is_over(EDGE, deadline));
    assert!(!table.grace_is_over(ServerId::from_bytes([7; 16]), deadline));

    table.reset(EDGE, INCARNATION)?;
    table.add(add(1))?;
    let current = table.origin(&key(1)).ok_or(OriginError::UnknownOrigin)?;
    table.update(update(1, 1, registered(1)))?;
    assert_eq!(
        table.origin(&key(1)).map(|entry| entry.object_id),
        Some(current.object_id)
    );
    table.finish(EDGE, INCARNATION)?;
    assert_eq!(
        table.origin(&key(1)).map(|entry| entry.status),
        Some(OriginStatus::Live)
    );

    table.link_lost(EDGE, INCARNATION, MonotonicTick::from_ticks(200_000))?;
    assert_eq!(table.fence_edge(EDGE), [key(1)]);
    assert_eq!(table.fence_edge(EDGE), []);
    assert_eq!(table.status(key(1)), Some(OriginStatus::Fenced));
    assert_eq!(
        table.link_lost(EDGE, INCARNATION, MonotonicTick::from_ticks(1)),
        Err(OriginError::Fenced)
    );
    assert_eq!(table.add(add(1)), Err(OriginError::WrongPhase));

    table.edge_ended(EDGE);
    table.reset(EDGE, NEXT_INCARNATION)?;
    let mut next = add(1);
    next.origin.server_incarnation = NEXT_INCARNATION;
    table.add(next)?;
    table.finish(EDGE, NEXT_INCARNATION)?;
    assert_eq!(table.origins_of(EDGE, NEXT_INCARNATION).count(), 1);
    assert_eq!(
        table.origin(&key(1)).map(|entry| entry.status),
        Some(OriginStatus::Fenced)
    );
    Ok(())
}

#[test]
fn restore_rebuilds_durable_rows_without_protocol_checks() -> Result<(), OriginError> {
    let mut table = OriginTable::new();
    table.restore_edge(
        EDGE,
        EdgeLink {
            server_incarnation: INCARNATION,
            phase: EdgePhase::Ready,
        },
    );
    table.restore_origin(
        key(1),
        OriginEntry {
            generation: 1,
            next_sequence: 7,
            object_id: [3; 32],
            principal: registered(1),
            status: OriginStatus::Live,
            deleted_after: None,
        },
    );
    table.restore_request_id(request(5), operation(1, 1, 6));
    assert_eq!(
        table.classify_request(operation(1, 1, 7), request(9), [9; 32], None),
        Ok(ReplayDecision::Fresh)
    );
    assert_eq!(
        table.classify_request(operation(1, 1, 7), request(5), [9; 32], None),
        Ok(ReplayDecision::RequestIdReuse)
    );
    let mut fresh = OriginTable::new();
    fresh.restore_edge(
        EDGE,
        EdgeLink {
            server_incarnation: INCARNATION,
            phase: EdgePhase::Expired,
        },
    );
    assert_eq!(fresh.add(add(1)), Err(OriginError::WrongPhase));
    assert_eq!(
        fresh.classify_request(operation(1, 0, 0), request(1), [1; 32], None),
        Err(OriginError::WrongPhase)
    );
    assert_eq!(
        fresh.classify_request(
            OperationKey {
                origin: OriginKey {
                    server_incarnation: NEXT_INCARNATION,
                    ..key(1)
                },
                generation: 0,
                sequence: 0,
            },
            request(1),
            [1; 32],
            None
        ),
        Err(OriginError::UnknownIncarnation)
    );
    Ok(())
}

#[test]
fn an_incarnation_that_was_replaced_starts_again_like_any_other() -> Result<(), OriginError> {
    let mut table = ready_table()?;
    assert_eq!(
        table.reset(EDGE, NEXT_INCARNATION),
        Err(OriginError::WrongPhase),
        "the origins of the old incarnation end first"
    );
    table.replace_incarnation()?;
    assert_eq!(
        table.reset(EDGE, INCARNATION),
        Err(OriginError::WrongPhase),
        "the next one has not ended"
    );
    table.fence_edge(EDGE);
    table.edge_ended(EDGE);
    table.reset(EDGE, INCARNATION)?;
    table.finish(EDGE, INCARNATION)?;
    assert_eq!(
        table.status(key(1)),
        Some(OriginStatus::Fenced),
        "its old origins stay ended"
    );
    Ok(())
}

const OTHER_EDGE: ServerId = ServerId::from_bytes([5; 16]);

#[test]
fn a_restored_suspended_link_keeps_its_grace_deadline() -> Result<(), OriginError> {
    let mut table = OriginTable::new();
    table.restore_edge(
        EDGE,
        EdgeLink {
            server_incarnation: INCARNATION,
            phase: EdgePhase::Suspended {
                grace_deadline: MonotonicTick::from_ticks(50),
            },
        },
    );
    assert!(!table.grace_is_over(EDGE, MonotonicTick::from_ticks(49)));
    assert!(table.grace_is_over(EDGE, MonotonicTick::from_ticks(51)));
    Ok(())
}

#[test]
fn what_an_edge_does_not_declare_again_after_a_reset_has_ended() -> Result<(), OriginError> {
    let mut table = ready_table()?;
    for origin in 2..=4 {
        table.add(add(origin))?;
    }
    table.delete(key(4), 0, 0)?;
    assert_eq!(
        table.declarations_ended(EDGE, INCARNATION),
        Err(OriginError::WrongPhase),
        "there was no reset"
    );

    table.reset(EDGE, INCARNATION)?;
    table.add(add(1))?;
    table.add(add(2))?;
    table.delete(key(2), 0, 0)?;
    assert!(!table.awaits_ready(EDGE, INCARNATION));
    assert_eq!(table.ready(EDGE, INCARNATION), Err(OriginError::WrongPhase));

    let gone = table.declarations_ended(EDGE, INCARNATION)?;
    assert_eq!(gone.into_iter().collect::<Vec<_>>(), [key(3)]);
    assert_eq!(table.status(key(1)), Some(OriginStatus::Live));
    assert_eq!(table.status(key(3)), Some(OriginStatus::Fenced));
    assert_eq!(
        table.declarations_ended(EDGE, INCARNATION),
        Err(OriginError::WrongPhase),
        "the declarations end once"
    );
    table.add(add(5))?;
    assert!(table.awaits_ready(EDGE, INCARNATION));
    assert!(!table.awaits_ready(EDGE, NEXT_INCARNATION));
    table.ready(EDGE, INCARNATION)?;
    assert!(!table.awaits_ready(EDGE, INCARNATION));
    table.fence_edge(OTHER_EDGE);
    assert_eq!(table.edge(OTHER_EDGE), None);
    Ok(())
}

#[test]
fn a_fresh_origin_declares_no_principal() -> Result<(), OriginError> {
    let mut table = OriginTable::new();
    table.reset(EDGE, INCARNATION)?;
    let mut registered_at_birth = add(2);
    registered_at_birth.principal = registered(2);
    assert_eq!(
        table.add(registered_at_birth),
        Err(OriginError::InvalidDeclaration)
    );
    Ok(())
}

#[test]
fn a_registered_origin_keeps_its_session_and_account() -> Result<(), OriginError> {
    let account = |seed| {
        Ok::<_, OriginError>(Some((
            AccountId::from_random(AccountRandomId::from_bytes([seed; 16])),
            Generation::new(1).map_err(|_| OriginError::Overflow)?,
        )))
    };
    let with_account = |seed| {
        Ok::<_, OriginError>(OriginPrincipal {
            account: account(seed)?,
            ..registered(1)
        })
    };
    let mut table = ready_table()?;
    table.update(update(1, 1, with_account(1)?))?;
    for changed in [
        OriginPrincipal::UNREGISTERED,
        registered(1),
        with_account(2)?,
        OriginPrincipal {
            account: account(1)?,
            ..registered(2)
        },
    ] {
        let mut other = update(1, 1, changed);
        other.object_id = [77; 32];
        assert_eq!(table.update(other), Err(OriginError::WrongGeneration));
    }
    assert_eq!(
        table.origin(&key(1)).map(|entry| entry.principal),
        Some(with_account(1)?)
    );
    // A guest does not become an account.
    let mut table = ready_table()?;
    table.update(update(1, 1, registered(1)))?;
    let mut other = update(1, 1, with_account(1)?);
    other.object_id = [77; 32];
    assert_eq!(table.update(other), Err(OriginError::WrongGeneration));
    table.update(update(1, 1, registered(1)))
}

#[test]
fn a_retained_request_with_another_object_is_a_conflict() -> Result<(), OriginError> {
    let table = ready_table()?;
    let retained = RetainedRequest {
        request_id: request(10),
        request_object_id: [10; 32],
    };
    let mut table = table;
    table.commit_request(operation(1, 0, 0), request(10))?;
    assert_eq!(
        table.classify_request(operation(1, 0, 0), request(10), [11; 32], Some(retained)),
        Ok(ReplayDecision::Conflict)
    );
    assert_eq!(
        table.commit_request(operation(1, 5, 1), request(11)),
        Err(OriginError::WrongGeneration)
    );
    Ok(())
}

#[test]
fn link_loss_and_expiry_touch_only_the_named_incarnation_and_edge() -> Result<(), OriginError> {
    let mut table = ready_table()?;
    table.update(update(1, 1, registered(1)))?;
    table.reset(OTHER_EDGE, INCARNATION)?;
    let mut elsewhere = add(3);
    elsewhere.origin.home_server_id = OTHER_EDGE;
    table.add(elsewhere)?;
    table.finish(OTHER_EDGE, INCARNATION)?;
    table.replace_incarnation()?;
    let mut next = add(2);
    next.origin.server_incarnation = NEXT_INCARNATION;
    table.add(next)?;
    let mut deleted = add(4);
    deleted.origin.server_incarnation = NEXT_INCARNATION;
    table.add(deleted)?;
    table.finish(EDGE, NEXT_INCARNATION)?;
    let mut registered_then_deleted = update(4, 1, registered(4));
    registered_then_deleted.origin.server_incarnation = NEXT_INCARNATION;
    table.update(registered_then_deleted)?;
    let mut deleted_key = key(4);
    deleted_key.server_incarnation = NEXT_INCARNATION;
    table.delete(deleted_key, 1, 0)?;
    table.link_lost(EDGE, NEXT_INCARNATION, MonotonicTick::from_ticks(1_000))?;
    let mut declared_only = key(2);
    declared_only.server_incarnation = NEXT_INCARNATION;
    assert_eq!(table.fence_edge(EDGE), [declared_only]);
    assert_eq!(
        table.origin(&key(1)).map(|entry| entry.status),
        Some(OriginStatus::Fenced)
    );
    let mut elsewhere_key = key(3);
    elsewhere_key.home_server_id = OTHER_EDGE;
    assert_eq!(
        table.origin(&elsewhere_key).map(|entry| entry.status),
        Some(OriginStatus::Live)
    );
    Ok(())
}
