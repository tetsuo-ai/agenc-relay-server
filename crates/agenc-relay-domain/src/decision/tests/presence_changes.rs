//! What the watchers of a nickname learn from one plan, and the index that
//! finds them.
#![forbid(unsafe_code)]

use agenc_relay_types::{Generation, ServerId};

use super::*;

const EDGE: ServerId = ServerId::from_bytes([200; 16]);

/// Applies a plan and tells what each watcher learned, such as
/// `test3: -test1 +renamed`. A watcher named by two changes has two lines.
fn commit(state: &mut DomainState, plan: MutationPlan) -> Result<Vec<String>, DomainError> {
    let mut told = Vec::new();
    for change in plan.presence_changes() {
        assert!(change.watchers.is_sorted());
        let offline = change.offline.iter().map(|nickname| ('-', nickname));
        let online = change.online.iter().map(|nickname| ('+', nickname));
        let report: String = offline
            .chain(online)
            .map(|(sign, nickname)| format!(" {sign}{}", nickname.presentation()))
            .collect();
        for watcher in &change.watchers {
            let watcher = state.sessions.get(watcher).ok_or(DomainError::NotFound)?;
            told.push(format!("{}:{report}", watcher.nickname.presentation()));
        }
    }
    told.sort_unstable();
    let prepared = state.prepare_mutation(plan)?;
    state.apply_prepared(prepared)?;
    state.validate()?;
    Ok(told)
}

fn commit_command(
    state: &mut DomainState,
    decision: PlanDecision,
) -> Result<Vec<String>, DomainError> {
    commit(state, mutation_of(decision)?)
}

fn nicknames(names: &[&str]) -> Result<Vec<NicknameValue>, DomainError> {
    names
        .iter()
        .map(|name| NicknameValue::parse(name))
        .collect()
}

fn monitor(state: &mut DomainState, user: UserId, names: &[&str]) -> Result<(), DomainError> {
    let change = MonitorChange::Add(nicknames(names)?);
    let told = commit_command(state, state.plan_monitor(user, change, Vec::new())?)?;
    assert!(told.is_empty());
    Ok(())
}

fn open(state: &mut DomainState, seed: SessionSeed) -> Result<Vec<String>, DomainError> {
    commit(state, state.plan_session_opened(seed)?)
}

fn close(state: &mut DomainState, user: UserId) -> Result<Vec<String>, DomainError> {
    commit(state, state.plan_session_disconnected(user)?)
}

fn rename(
    state: &mut DomainState,
    user: UserId,
    nickname: &str,
) -> Result<Vec<String>, DomainError> {
    let nickname = NicknameValue::parse(nickname)?;
    commit_command(state, state.plan_nick(user, nickname, Vec::new())?)
}

fn join(
    state: &mut DomainState,
    member: &SessionState,
    name: &str,
) -> Result<Vec<String>, DomainError> {
    let name = ChannelNameValue::parse(name)?;
    let channel_ids = if state.channel_names.contains_key(&name) {
        Vec::new()
    } else {
        vec![ChannelInstanceId::from_bytes(bytes(150))]
    };
    let inputs = ExternalInputs {
        utc_now: Some(UtcSecond::from_unix_seconds(20)),
        monotonic_now: Some(MonotonicTick::from_ticks(20)),
        channel_ids,
        ..ExternalInputs::default()
    };
    let decision = state.plan_join(
        member.user_id,
        member.principal(),
        vec![crate::ChannelTarget::new(name, false)],
        Vec::new(),
        inputs,
    )?;
    commit_command(state, decision)
}

fn part(
    state: &mut DomainState,
    user: UserId,
    channel: ChannelInstanceId,
) -> Result<Vec<String>, DomainError> {
    let decision = state.plan_part_ids(user, vec![channel], Vec::new(), Vec::new())?;
    commit_command(state, decision)
}

fn set(
    state: &mut DomainState,
    member: &SessionState,
    command: AccountCommand,
) -> Result<Vec<String>, DomainError> {
    let decision = state.plan_account(
        member.user_id,
        member.principal(),
        command,
        Vec::new(),
        ExternalInputs::default(),
    )?;
    commit_command(state, decision)
}

#[test]
fn the_index_follows_every_list_until_its_session_ends() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let state = &mut f.state;
    let (first, second) = (f.owner.user_id, f.member.user_id);
    monitor(state, first, &["Alice", "Bob"])?;
    monitor(state, second, &["alice", "carol"])?;
    monitor(state, second, &["ALICE"])?;
    let watched = |state: &DomainState, name: &str| -> Result<Vec<UserId>, DomainError> {
        let nickname = NicknameValue::parse(name)?;
        Ok([first, second]
            .into_iter()
            .filter(|user| state.watchers.contains(&nickname, *user))
            .collect())
    };
    assert_eq!(watched(state, "alice")?, [first, second]);
    assert_eq!(watched(state, "bob")?, [first]);
    assert_eq!(state.watchers.len(), 4);

    let remove = MonitorChange::Remove(nicknames(&["aLiCe", "nobody"])?);
    commit_command(state, state.plan_monitor(first, remove, Vec::new())?)?;
    assert_eq!(watched(state, "alice")?, [second]);
    assert_eq!(state.watchers.len(), 3);

    commit_command(
        state,
        state.plan_monitor(first, MonitorChange::Clear, Vec::new())?,
    )?;
    assert_eq!(watched(state, "bob")?, []);
    assert_eq!(state.watchers.len(), 2);

    close(state, second)?;
    assert_eq!(state.watchers.len(), 0);
    Ok(())
}

#[test]
fn an_index_that_differs_from_the_lists_is_an_invariant_violation() -> Result<(), DomainError> {
    let nickname = NicknameValue::parse("alice")?;
    let mut f = fixture()?;
    monitor(&mut f.state, f.owner.user_id, &["alice"])?;
    f.state.watchers.insert(&nickname, f.member.user_id);
    assert_eq!(f.state.validate(), Err(DomainError::InvariantViolation));
    f.state.watchers.remove(&nickname, f.owner.user_id);
    assert_eq!(f.state.validate(), Err(DomainError::InvariantViolation));
    f.state.watchers.insert(&nickname, f.owner.user_id);
    f.state.watchers.remove(&nickname, f.member.user_id);
    f.state.validate()
}

#[test]
fn a_session_of_a_public_account_is_reported_when_it_opens_and_closes() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let state = &mut f.state;
    monitor(state, f.outsider.user_id, &["TEST4", "test5"])?;
    let seed = session_seed(4, Some(f.owner_account), 1)?;
    let user = seed.user_id;
    assert!(open(state, seed)?.is_empty(), "a private account is hidden");
    assert!(close(state, user)?.is_empty());

    set(
        state,
        &f.owner,
        AccountCommand::Presence(PresencePolicy::Public),
    )?;
    assert_eq!(
        open(state, session_seed(4, Some(f.owner_account), 1)?)?,
        ["test3: +test4"]
    );
    assert_eq!(close(state, user)?, ["test3: -test4"]);
    Ok(())
}

#[test]
fn nobody_learns_about_a_person_they_may_not_see() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let state = &mut f.state;
    // Neither the guest nor the private accounts may be seen from outside the channel.
    monitor(
        state,
        f.outsider.user_id,
        &["test1", "test2", "moved", "test4"],
    )?;
    monitor(state, f.owner.user_id, &["test3", "test4"])?;
    assert!(rename(state, f.member.user_id, "moved")?.is_empty());
    assert!(open(state, session_seed(4, None, 0)?)?.is_empty());
    let guest = session_seed(4, None, 0)?.user_id;
    assert!(close(state, guest)?.is_empty());
    assert!(part(state, f.member.user_id, f.channel_id)?.is_empty());
    assert!(close(state, f.owner.user_id)?.is_empty());
    assert!(close(state, f.member.user_id)?.is_empty());
    Ok(())
}

#[test]
fn a_nickname_change_ends_the_old_nickname_and_begins_the_new_one() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let state = &mut f.state;
    monitor(state, f.member.user_id, &["test1", "moved", "test2"])?;
    assert_eq!(
        rename(state, f.owner.user_id, "Moved")?,
        ["test2: -test1 +Moved"]
    );
    assert_eq!(rename(state, f.owner.user_id, "free")?, ["test2: -Moved"]);
    // A watcher sees itself as well.
    assert_eq!(rename(state, f.member.user_id, "away")?, ["test2: -test2"]);
    Ok(())
}

#[test]
fn sharing_a_first_and_leaving_a_last_channel_is_reported_to_both_sides() -> Result<(), DomainError>
{
    let mut f = fixture()?;
    let state = &mut f.state;
    monitor(state, f.outsider.user_id, &["test1", "test2", "nobody"])?;
    monitor(state, f.owner.user_id, &["test3"])?;
    assert_eq!(
        join(state, &f.outsider, "#test")?,
        ["test1: +test3", "test3: +test1 +test2"]
    );
    // A second shared channel changes nothing, and neither does leaving one of the two.
    assert!(join(state, &f.outsider, "#second")?.is_empty());
    assert!(join(state, &f.owner, "#second")?.is_empty());
    assert_eq!(
        part(state, f.outsider.user_id, f.channel_id)?,
        ["test3: -test2"]
    );
    let second = ChannelInstanceId::from_bytes(bytes(150));
    assert_eq!(
        part(state, f.owner.user_id, second)?,
        ["test1: -test3", "test3: -test1"]
    );
    Ok(())
}

#[test]
fn everybody_kicked_at_once_is_one_report() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let state = &mut f.state;
    join(state, &f.outsider, "#test")?;
    monitor(state, f.owner.user_id, &["test2", "test3"])?;
    monitor(state, f.member.user_id, &["test3"])?;
    let decision = state.plan_kick(
        f.owner.user_id,
        f.name.clone(),
        nicknames(&["test2", "test3"])?,
        Vec::new(),
    )?;
    assert_eq!(
        commit_command(state, decision)?,
        ["test1: -test2 -test3", "test2: -test3"]
    );
    Ok(())
}

#[test]
fn a_presence_policy_shows_and_hides_every_session_of_the_account() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let state = &mut f.state;
    open(state, session_seed(4, Some(f.owner_account), 1)?)?;
    monitor(state, f.outsider.user_id, &["test1", "test2", "test4"])?;
    monitor(state, f.member.user_id, &["test1", "test4"])?;
    // The member shares a channel with one of the two sessions all along.
    assert_eq!(
        set(
            state,
            &f.owner,
            AccountCommand::Presence(PresencePolicy::Public)
        )?,
        ["test2: +test4", "test3: +test1 +test4"]
    );
    assert!(
        set(
            state,
            &f.owner,
            AccountCommand::Presence(PresencePolicy::Public)
        )?
        .is_empty()
    );
    assert_eq!(
        set(
            state,
            &f.owner,
            AccountCommand::Presence(PresencePolicy::Private)
        )?,
        ["test2: -test4", "test3: -test1 -test4"]
    );
    Ok(())
}

#[test]
fn contacts_see_each_other_once_both_accounts_agree() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let state = &mut f.state;
    part(state, f.member.user_id, f.channel_id)?;
    monitor(state, f.owner.user_id, &["test2"])?;
    monitor(state, f.member.user_id, &["test1"])?;
    assert!(
        set(
            state,
            &f.owner,
            AccountCommand::ContactAdd(f.member_account)
        )?
        .is_empty(),
        "one side alone shows nothing"
    );
    assert_eq!(
        set(
            state,
            &f.member,
            AccountCommand::ContactAdd(f.owner_account)
        )?,
        ["test1: +test2", "test2: +test1"]
    );
    assert_eq!(
        set(
            state,
            &f.owner,
            AccountCommand::ContactRemove(f.member_account)
        )?,
        ["test1: -test2", "test2: -test1"]
    );
    Ok(())
}

#[test]
fn logging_in_and_out_changes_what_a_session_shows_and_sees() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let state = &mut f.state;
    part(state, f.member.user_id, f.channel_id)?;
    set(
        state,
        &f.owner,
        AccountCommand::ContactAdd(f.member_account),
    )?;
    set(
        state,
        &f.member,
        AccountCommand::ContactAdd(f.owner_account),
    )?;
    monitor(state, f.member.user_id, &["test3"])?;
    monitor(state, f.outsider.user_id, &["test1", "test2"])?;
    let login = state.plan_session_account_switch(
        f.outsider.user_id,
        f.outsider.generation,
        Some((f.owner_account, Generation::new(1)?)),
    )?;
    assert_eq!(commit(state, login)?, ["test2: +test3", "test3: +test2"]);
    let generation = state
        .session(f.outsider.user_id)
        .ok_or(DomainError::NotFound)?
        .generation;
    let logout = state.plan_session_account_switch(f.outsider.user_id, generation, None)?;
    assert_eq!(commit(state, logout)?, ["test2: -test3", "test3: -test2"]);
    Ok(())
}

#[test]
fn a_replaced_credential_reports_every_session_it_closes() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let state = &mut f.state;
    set(
        state,
        &f.owner,
        AccountCommand::Presence(PresencePolicy::Public),
    )?;
    open(state, session_seed(4, Some(f.owner_account), 1)?)?;
    monitor(state, f.outsider.user_id, &["test1", "test4"])?;
    monitor(state, f.owner.user_id, &["test4"])?;
    let revision = state
        .account(f.owner_account)
        .ok_or(DomainError::NotFound)?
        .revision;
    let (plan, _) =
        state.plan_account_credential_replaced(f.owner_account, Generation::new(1)?, revision)?;
    assert_eq!(
        commit(state, plan)?,
        ["test3: -test1 -test4"],
        "a session that ends as well learns nothing"
    );
    Ok(())
}

#[test]
fn a_session_behind_a_fence_is_reported_by_the_plan_that_removes_it() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let state = &mut f.state;
    set(
        state,
        &f.owner,
        AccountCommand::Presence(PresencePolicy::Public),
    )?;
    let mut person = session_seed(4, Some(f.owner_account), 1)?;
    person.home_server_id = EDGE;
    let mut watcher = session_seed(5, None, 0)?;
    watcher.home_server_id = EDGE;
    let (person_id, watcher_id) = (person.user_id, watcher.user_id);
    open(state, person)?;
    open(state, watcher)?;
    monitor(state, f.outsider.user_id, &["test4", "test1"])?;
    monitor(state, watcher_id, &["test4", "test1"])?;
    state.fence_federation_peer(EDGE);
    assert_eq!(close(state, person_id)?, ["test3: -test4"]);
    assert_eq!(
        close(state, f.owner.user_id)?,
        ["test3: -test1"],
        "a watcher behind the fence is not told"
    );
    Ok(())
}

#[test]
fn many_different_reports_become_one_for_each_nickname() -> Result<(), DomainError> {
    let mut f = fixture()?;
    let state = &mut f.state;
    let people = [
        "test10", "test11", "test12", "test13", "test14", "test15", "test16",
    ];
    for seed in 10..=16 {
        open(state, session_seed(seed, Some(f.owner_account), 1)?)?;
    }
    // Every watcher holds another subset of the seven nicknames.
    let mut expected = Vec::new();
    for subset in 1..128_u8 {
        let seed = subset.wrapping_add(64);
        let mut watcher = session_seed(seed, None, 0)?;
        watcher.nickname = NicknameValue::parse(&format!("watcher{subset}"))?;
        let user = watcher.user_id;
        open(state, watcher)?;
        let watched: Vec<&str> = people
            .into_iter()
            .enumerate()
            .filter(|(index, _)| subset & (1 << index) != 0)
            .map(|(_, name)| name)
            .collect();
        monitor(state, user, &watched)?;
        expected.extend(
            watched
                .iter()
                .map(|name| format!("watcher{subset}: +{name}")),
        );
    }
    expected.sort_unstable();
    let decision = state.plan_account(
        f.owner.user_id,
        f.owner.principal(),
        AccountCommand::Presence(PresencePolicy::Public),
        Vec::new(),
        ExternalInputs::default(),
    )?;
    let plan = mutation_of(decision)?;
    assert_eq!(plan.presence_changes().len(), people.len());
    assert_eq!(commit(state, plan)?, expected);
    Ok(())
}
