//! The power fails while the relay stores. Of everything that was done to the disk since the last
//! flush any part may be there afterwards, in any order, and of a write only some of its sectors.
//! Before that the process has often ended in another way, and the next start sees everything that it
//! has written. If it was killed, the disk can still lose what was not flushed. If a flush has failed,
//! the disk has lost some of it already, although every reader still sees it.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;

use super::crash::{Contents, contents};
use super::damaged_file::Files;
use super::*;
use crate::BulkWrite;
use crate::disk_log::{DiskEvent, DiskLog};

/// Threads that start the storage again after the power failures.
const WORKERS: usize = 16;
const DATA: TableId = TableId::ConversationData;

/// Numbers that look like thrown ones and are the same for the same seed.
struct Dice(u64);

impl Dice {
    fn number(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed ^ (mixed >> 31)
    }

    /// A number below `sides`.
    fn roll(&mut self, sides: usize) -> usize {
        usize::try_from(self.number() % u64::try_from(sides).unwrap()).unwrap()
    }

    fn byte(&mut self) -> u8 {
        self.number().to_be_bytes()[0]
    }
}

/// What a power failure must not take away.
struct State {
    contents: Contents,
    nonces_drawn: u64,
}

impl State {
    fn of(engine: &StorageEngine) -> Result<Self, StorageError> {
        Ok(Self {
            contents: contents(engine)?,
            nonces_drawn: engine.nonces_drawn,
        })
    }
}

/// How the work of a process ends.
enum End {
    PowerFailure,
    Kill,
    FailedFlush,
}

/// What a start finds.
struct Remains {
    /// What the disk cannot lose any more.
    files: Files,
    /// The changes of these files that it can still lose.
    unflushed: Vec<DiskEvent>,
    /// The files as a reader sees them.
    seen: Files,
}

/// The work of the storage from a start on, and what the disk sees of it.
struct Life {
    /// The files before all of the events.
    files: Files,
    /// The changes that the start has found unflushed, and then everything since the start.
    events: Vec<DiskEvent>,
    /// The state before the start, the one after it, and the one after each answer.
    states: Vec<State>,
    /// How many of the steps were an ordinary stop.
    stops: usize,
}

/// Opens and checks the database as every start does.
fn start(path: &Path, log: &DiskLog) -> Result<StorageEngine, StorageError> {
    let engine = open_fixture_engine(path, StorageFaultInjector::recording(log.clone()))?;
    engine.startup_scan()?;
    Ok(engine)
}

/// Stores a batch of tracked rows and bulk rows that are new, replaced or deleted.
fn store(engine: &mut StorageEngine, dice: &mut Dice) -> Result<(), StorageError> {
    let mut accounts = BTreeMap::new();
    for _ in 0..dice.roll(5) {
        let number = dice.byte() % 40;
        let key = account_key_for_test(number)?;
        let mutation = match existing_record(engine, TableId::Account, &key).ok() {
            Some(before) if dice.roll(3) == 0 => {
                RecordMutation::delete(TableId::Account, key, before)
            }
            before => {
                let plaintext = account_plaintext(1 + dice.number() % 1_000)?;
                RecordMutation::put(TableId::Account, key, 1, before, plaintext)?
            }
        };
        accounts.insert(number, mutation);
    }
    let mut bulk_writes = Vec::new();
    for _ in 0..=dice.roll(7) {
        let number = dice.byte() % 60;
        let key = |number| StoredKey::new(vec![number]);
        bulk_writes.push(match dice.roll(9) {
            0 => BulkWrite::delete(DATA, key(number)?)?,
            1 => {
                let end = number + 1 + dice.byte() % 20;
                BulkWrite::delete_range(DATA, key(number)?, key(end)?, 10)?
            }
            2 => BulkWrite::put(DATA, key(number)?, vec![dice.byte(); dice.roll(40_000)])?,
            _ => BulkWrite::put(DATA, key(number)?, vec![dice.byte(); dice.roll(500)])?,
        });
    }
    let batch = StorageMutationBatch::new(
        current_head(engine),
        engine.accounting(),
        accounts.into_values().collect(),
        bulk_writes,
    )?;
    match engine.commit(batch) {
        CommitOutcome::Committed(_) => Ok(()),
        CommitOutcome::Rejected(error) => Err(error),
        CommitOutcome::Indeterminate => Err(StorageError::Unavailable),
    }
}

impl Life {
    /// Starts with a new database.
    fn long(steps: usize, dice: &mut Dice) -> Result<Self, StorageError> {
        let mut fixture = EngineFixture::create()?;
        let state = State::of(fixture.engine_mut()?)?;
        drop(fixture.engine.take());
        let files = Files::read(&fixture.path)?;
        let remains = Remains {
            files: files.clone(),
            unflushed: Vec::new(),
            seen: files,
        };
        Self::live(&fixture.path, remains, state, steps, dice)
    }

    /// Almost every step stores a batch. The others make a checkpoint, at once or beside the next
    /// batches, let a reader begin or end, use up the reserved nonces, or are an ordinary stop with
    /// the next start.
    fn live(
        path: &Path,
        remains: Remains,
        before: State,
        steps: usize,
        dice: &mut Dice,
    ) -> Result<Self, StorageError> {
        remains.seen.write(path)?;
        let mut on_disk = remains.files.database.clone();
        for change in &remains.unflushed {
            change.apply(&mut on_disk, || true);
        }
        let log = DiskLog::new(path).with_database_on_disk(on_disk);
        let mut engine = start(path, &log)?;
        let mut states = vec![before, State::of(&engine)?];
        log.push(DiskEvent::Answer);
        let mut stops = 0;
        let mut reader = None;
        for _ in 0..steps {
            engine.service_checkpoint();
            match dice.roll(100) {
                _ if engine.checkpoint_is_scanned() => {
                    let outcome = engine.install_checkpoint();
                    assert!(matches!(outcome, CheckpointOutcome::Installed(_)));
                }
                0..2 => engine.checkpoint_now()?,
                2..4 if engine.checkpoint_cut_would_advance() => {
                    engine.start_checkpoint();
                    engine.set_checkpoint_slice_rows(1 + dice.roll(10))?;
                }
                4..6 => {
                    let last = engine.reservation.tbs().nonces_reserved - 1;
                    engine.nonces_drawn = engine.nonces_drawn.max(last);
                }
                6..9 => {
                    reader = match reader {
                        Some(_) => None,
                        None => Some(engine.store.snapshot()?),
                    };
                }
                9 => {
                    let before = contents(&engine)?;
                    reader = None;
                    engine.abandon_checkpoint();
                    engine.close_bounded(true);
                    drop(engine);
                    engine = start(path, &log)?;
                    assert!(contents(&engine)? == before, "a stop has lost something");
                    stops += 1;
                }
                _ => store(&mut engine, dice)?,
            }
            states.push(State::of(&engine)?);
            log.push(DiskEvent::Answer);
        }
        let mut events = remains.unflushed;
        events.extend(log.take());
        drop(reader);
        engine.abandon_checkpoint();
        assert!(engine.store.has_right_pages()?, "wrong pages");
        Ok(Self {
            files: remains.files,
            events,
            states,
            stops,
        })
    }

    /// Chooses moments for power failures, in their order. A moment is the number of the events
    /// that have happened. The most can be lost just before a flush.
    fn moments(&self, among: RangeInclusive<usize>, count: usize, dice: &mut Dice) -> Vec<usize> {
        let before = |is_wanted: fn(&DiskEvent) -> bool| -> Vec<usize> {
            let is_wanted = |moment: &usize| self.events.get(*moment).is_some_and(is_wanted);
            among.clone().filter(is_wanted).collect()
        };
        let flushes = before(|event| matches!(event, DiskEvent::Flush));
        let guards = before(|event| {
            matches!(
                event,
                DiskEvent::ReplaceGuard(_) | DiskEvent::FlushDirectory
            )
        });
        let lengths = self.new_lengths(among.clone());
        let all = among.clone().collect::<Vec<_>>();
        let mut choices = vec![&flushes, &flushes, &flushes, &guards, &lengths, &all, &all];
        choices.retain(|moments| !moments.is_empty());
        let mut moments = (0..count)
            .map(|_| {
                let choice = choices[dice.roll(choices.len())];
                choice[dice.roll(choice.len())]
            })
            .collect::<Vec<_>>();
        moments.sort_unstable();
        moments
    }

    /// The moments just before the first flush after each new length of the file.
    fn new_lengths(&self, among: RangeInclusive<usize>) -> Vec<usize> {
        let mut is_new = false;
        let is_first_flush = |moment: &usize| match self.events.get(*moment) {
            Some(DiskEvent::SetLength(_)) => {
                is_new = true;
                false
            }
            Some(DiskEvent::Flush) => std::mem::take(&mut is_new),
            _ => false,
        };
        among.filter(is_first_flush).collect()
    }

    /// Lets the power fail just before each new length of the file is flushed. The disk has done
    /// everything else.
    fn lose_new_lengths(&self, path: &Path) -> Result<(), StorageError> {
        let moments = self.new_lengths(0..=self.events.len());
        assert!(!moments.is_empty());
        for mut failure in self.failures(moments, &mut Dice(0)) {
            let is_length = |change: &DiskEvent| matches!(change, DiskEvent::SetLength(_));
            failure.disk.changes.retain(|change| !is_length(change));
            failure.disk.seen().write(path)?;
            let engine = start(path, &DiskLog::new(path))?;
            let found = contents(&engine)?;
            assert!(failure.states.iter().any(|state| state.contents == found));
        }
        Ok(())
    }

    fn failures(&self, moments: Vec<usize>, dice: &mut Dice) -> Failures<'_> {
        Failures {
            life: self,
            moments: moments.into_iter(),
            dice: Dice(dice.number()),
            disk: Disk {
                flushed: self.files.clone(),
                changes: Vec::new(),
                is_guard_flushed: false,
                guard: None,
            },
            happened: 0,
            answers: 0,
            nonces_since_answer: 0,
        }
    }

    /// Lets the power fail at this many moments out of `among`, and says after which of these
    /// failures the storage was not as it has to be.
    fn losses(&self, among: RangeInclusive<usize>, count: usize, dice: &mut Dice) -> Vec<String> {
        let failures = Mutex::new(self.failures(self.moments(among, count, dice), dice));
        let next_failure = || failures.lock().unwrap().next();
        let work = || {
            let mut fixture = EngineFixture::create().unwrap();
            drop(fixture.engine.take());
            let mut losses = Vec::new();
            while let Some(mut failure) = next_failure() {
                let moment = failure.moment;
                let again = 1 + failure.dice.roll(3);
                match catch_unwind(AssertUnwindSafe(|| failure.survive(&fixture.path, again))) {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => losses.push(format!("moment {moment}: {error:?}")),
                    Err(_panic) => losses.push(format!("moment {moment}: a panic")),
                }
            }
            losses
        };
        std::thread::scope(|scope| {
            let workers = [(); WORKERS].map(|()| scope.spawn(work));
            let losses = workers.map(|worker| worker.join().unwrap());
            losses.into_iter().flatten().collect()
        })
    }

    /// The places of the answers among the events.
    fn answers(&self) -> Vec<usize> {
        let answers = self.events.iter().enumerate();
        let answers = answers.filter(|(_, event)| matches!(event, DiskEvent::Answer));
        answers.map(|(place, _)| place).collect()
    }
}

/// The files of a database, and what was done to them since the last flush.
#[derive(Clone)]
struct Disk<'a> {
    flushed: Files,
    /// Changes of the database.
    changes: Vec<&'a DiskEvent>,
    /// Whether the content of the next guard cannot get lost any more.
    is_guard_flushed: bool,
    /// The guard that has taken the place of the one in `flushed`.
    guard: Option<&'a Vec<u8>>,
}

impl<'a> Disk<'a> {
    fn see(&mut self, event: &'a DiskEvent) {
        match event {
            DiskEvent::Write(..) | DiskEvent::SetLength(_) => self.changes.push(event),
            DiskEvent::Flush => {
                for change in self.changes.drain(..) {
                    change.apply(&mut self.flushed.database, || true);
                }
            }
            DiskEvent::FlushGuard => self.is_guard_flushed = true,
            DiskEvent::ReplaceGuard(guard) => {
                assert!(std::mem::take(&mut self.is_guard_flushed), "an empty guard");
                self.guard = Some(guard);
            }
            DiskEvent::FlushDirectory => {
                if let Some(guard) = self.guard.take() {
                    self.flushed.guard.clone_from(guard);
                }
            }
            DiskEvent::ForgetCache | DiskEvent::DrawNonce | DiskEvent::Answer => {}
        }
    }

    /// The files as a power failure leaves them now.
    fn fail(&self, dice: &mut Dice) -> Files {
        let mut files = self.flushed.clone();
        // Often the disk has made none of the changes or all of them, but for one exception.
        let tenths = [0, 1, 5, 9, 10, 10][dice.roll(6)];
        let exception = dice.roll(self.changes.len().max(1) * 2);
        for (number, change) in self.changes.iter().enumerate() {
            let is_made = (dice.roll(10) < tenths) != (number == exception);
            let is_torn = !is_made && dice.roll(2) == 0;
            change.apply(&mut files.database, || {
                is_made || (is_torn && dice.roll(2) == 0)
            });
        }
        if let Some(guard) = self.guard
            && dice.roll(2) == 0
        {
            files.guard.clone_from(guard);
        }
        files
    }

    /// The changes that are not flushed.
    fn unflushed(&self) -> Vec<DiskEvent> {
        let changes = self.changes.iter().map(|change| (*change).clone());
        let guard = self.guard.into_iter().flat_map(|guard| {
            let replacement = DiskEvent::ReplaceGuard(guard.clone());
            [DiskEvent::FlushGuard, replacement]
        });
        changes.chain(guard).collect()
    }

    /// The files as a reader sees them.
    fn seen(&self) -> Files {
        let mut files = self.flushed.clone();
        for change in &self.changes {
            change.apply(&mut files.database, || true);
        }
        if let Some(guard) = self.guard {
            files.guard.clone_from(guard);
        }
        files
    }

    /// What is left if the process ends now.
    fn remains(&self, end: End, dice: &mut Dice) -> Remains {
        match end {
            End::PowerFailure => {
                let files = self.fail(dice);
                Remains {
                    seen: files.clone(),
                    files,
                    unflushed: Vec::new(),
                }
            }
            End::Kill => Remains {
                files: self.flushed.clone(),
                unflushed: self.unflushed(),
                seen: self.seen(),
            },
            // The file system gives up what was written, but not a new length or a new name.
            End::FailedFlush => {
                let is_write = |change: &DiskEvent| matches!(change, DiskEvent::Write(..));
                let mut writes = self.clone();
                writes.changes.retain(|change| is_write(change));
                writes.guard = None;
                let mut unflushed = self.unflushed();
                unflushed.retain(|change| !is_write(change));
                Remains {
                    files: writes.fail(dice),
                    unflushed,
                    seen: self.seen(),
                }
            }
        }
    }
}

/// Power failures at several moments of a life.
struct Failures<'a> {
    life: &'a Life,
    moments: std::vec::IntoIter<usize>,
    dice: Dice,
    /// The disk after so many events.
    disk: Disk<'a>,
    happened: usize,
    answers: usize,
    nonces_since_answer: u64,
}

impl<'a> Iterator for Failures<'a> {
    type Item = Failure<'a>;

    fn next(&mut self) -> Option<Failure<'a>> {
        let moment = self.moments.next()?;
        for event in &self.life.events[self.happened..moment] {
            self.disk.see(event);
            match event {
                DiskEvent::DrawNonce => self.nonces_since_answer += 1,
                DiskEvent::Answer => {
                    self.answers += 1;
                    self.nonces_since_answer = 0;
                }
                _ => {}
            }
        }
        self.happened = moment;
        let states = &self.life.states[self.answers..];
        Some(Failure {
            moment,
            disk: self.disk.clone(),
            states: &states[..states.len().min(2)],
            nonces_drawn: states[0].nonces_drawn + self.nonces_since_answer,
            dice: Dice(self.dice.number()),
        })
    }
}

/// One moment of a life at which the power fails.
struct Failure<'a> {
    moment: usize,
    disk: Disk<'a>,
    /// The state of the last answer, and the one of the step that was under way.
    states: &'a [State],
    nonces_drawn: u64,
    dice: Dice,
}

impl Failure<'_> {
    /// What was there at the last answer, with the nonces that were drawn since.
    fn state_before(&self) -> State {
        State {
            contents: self.states[0].contents.clone(),
            nonces_drawn: self.nonces_drawn,
        }
    }

    /// Starts the storage with what the failure has left, and lets it work. Then comes the next
    /// failure, `again` times. The last one is always a power failure.
    fn survive(mut self, path: &Path, again: usize) -> Result<(), StorageError> {
        let end = match self.dice.roll(4) {
            0 if again > 0 => End::Kill,
            1 if again > 0 => End::FailedFlush,
            _ => End::PowerFailure,
        };
        let remains = self.disk.remains(end, &mut self.dice);
        let start = remains.unflushed.len();
        let steps = [1, 2, 3, 20][self.dice.roll(4)];
        let life = Life::live(path, remains, self.state_before(), steps, &mut self.dice)?;
        let found = &life.states[1];
        let is_known = |state: &State| state.contents == found.contents;
        assert!(self.states.iter().any(is_known), "another state");
        assert!(found.nonces_drawn >= self.nonces_drawn, "forgotten nonces");
        if again > 0 {
            let moments = life.moments(start..=life.events.len(), 1, &mut self.dice);
            for failure in life.failures(moments, &mut self.dice) {
                failure.survive(path, again - 1)?;
            }
        }
        Ok(())
    }
}

#[test]
fn after_a_power_failure_everything_answered_is_there_and_the_storage_goes_on()
-> Result<(), StorageError> {
    let mut dice = Dice(7);
    let life = Life::long(200, &mut dice)?;
    let [first, .., last] = life.states.as_slice() else {
        return Err(StorageError::StaleState);
    };
    assert!(last.contents.checkpoint > 0);
    assert!(last.nonces_drawn > first.nonces_drawn + 2 * NONCE_BLOCK);
    let lengths = life.events.iter().filter_map(|event| match event {
        DiskEvent::SetLength(length) => Some(*length),
        _ => None,
    });
    assert!(!lengths.is_sorted_by(|length, next| length >= next));
    // A stop replaces the guard once at most, and so does every 64th step.
    let is_guard = |event: &&DiskEvent| matches!(event, DiskEvent::ReplaceGuard(_));
    let guards = life.events.iter().filter(is_guard).count();
    assert!(life.stops > 0 && guards > life.stops);
    let losses = life.losses(0..=life.events.len(), 300, &mut dice);
    assert_eq!(losses, Vec::<String>::new());
    Ok(())
}

#[test]
fn a_new_length_of_the_file_can_get_lost() -> Result<(), StorageError> {
    let mut dice = Dice(6);
    let life = Life::long(200, &mut dice)?;
    let lengths = life.new_lengths(0..=life.events.len());
    assert!(lengths.len() > 5);
    let mut fixture = EngineFixture::create()?;
    drop(fixture.engine.take());
    life.lose_new_lengths(&fixture.path)?;
    // A killed process leaves its new length to the next start.
    for kill in life.failures(lengths, &mut dice) {
        let remains = kill.disk.remains(End::Kill, &mut dice);
        let next = Life::live(&fixture.path, remains, kill.state_before(), 0, &mut dice)?;
        next.lose_new_lengths(&fixture.path)?;
    }
    Ok(())
}

/// The first guard says that there is a database, so it comes behind everything else.
#[test]
fn a_new_database_is_complete_as_soon_as_it_has_a_guard() -> Result<(), StorageError> {
    let mut fixture = EngineFixture::without_database()?;
    let log = DiskLog::new(&fixture.path);
    fixture.initialize(StorageFaultInjector::recording(log.clone()))?;
    let events = log.take();
    fixture.reopen()?;
    let state = || -> Result<State, StorageError> {
        Ok(State {
            contents: contents(fixture.engine()?)?,
            nonces_drawn: 0,
        })
    };
    let life = Life {
        files: Files {
            database: Vec::new(),
            guard: Vec::new(),
        },
        states: vec![state()?, state()?],
        stops: 0,
        events,
    };
    let is_guarded = |event: &DiskEvent| matches!(event, DiskEvent::FlushDirectory);
    let guarded = life.events.iter().position(is_guarded).unwrap() + 1;
    assert!(guarded < life.events.len());
    let losses = life.losses(guarded..=life.events.len(), 100, &mut Dice(5));
    assert_eq!(losses, Vec::<String>::new());
    Ok(())
}

/// `LIVES` says how many, and `FROM` which seed the first of them has.
#[test]
#[ignore = "takes as long as you like"]
fn the_same_for_longer() -> Result<(), StorageError> {
    let number = |name, otherwise: u64| {
        let value = std::env::var(name).ok();
        value.map_or(otherwise, |value| value.parse().unwrap())
    };
    let from = number("FROM", 1_000);
    for seed in from..from + number("LIVES", 20) {
        let mut dice = Dice(seed);
        let life = Life::long(300, &mut dice)?;
        let losses = life.losses(0..=life.events.len(), 1_000, &mut dice);
        assert_eq!(losses, Vec::<String>::new(), "seed {seed}");
        println!("seed {seed}: 1000 failures, each with one to three more after it");
    }
    Ok(())
}

#[test]
fn a_batch_without_a_flush_would_be_lost() -> Result<(), StorageError> {
    let mut dice = Dice(2);
    let mut life = Life::long(20, &mut dice)?;
    let answers = life.answers();
    let batch = answers[10]..answers[11];
    let mut place = 0..;
    life.events.retain(|event| {
        let is_in_batch = place.next().is_some_and(|place| batch.contains(&place));
        !(is_in_batch && matches!(event, DiskEvent::Flush))
    });
    let answered = life.answers()[11] + 1;
    assert!(!life.losses(answered..=answered, 50, &mut dice).is_empty());
    Ok(())
}

#[test]
fn a_guard_that_is_replaced_before_its_batch_would_stop_the_start() -> Result<(), StorageError> {
    let mut dice = Dice(3);
    let mut life = Life::long(200, &mut dice)?;
    let answers = life.answers();
    let is_guard = |event: &DiskEvent| matches!(event, DiskEvent::ReplaceGuard(_));
    let batch = answers.windows(2).find_map(|answers| {
        let events = &life.events[answers[0] + 1..answers[1]];
        let draws_nonces = matches!(events.first(), Some(DiskEvent::DrawNonce));
        let guard = events.iter().position(is_guard)?;
        draws_nonces.then_some((answers[0] + 1, guard))
    });
    let (start, guard) = batch.unwrap();
    // Its flush, its place and the flush of the directory.
    life.events[start..start + guard + 2].rotate_right(3);
    let batch = start + 3..=start + guard + 1;
    assert!(!life.losses(batch, 50, &mut dice).is_empty());
    Ok(())
}

#[test]
fn a_page_that_is_used_again_too_early_would_damage_the_last_state() -> Result<(), StorageError> {
    let mut dice = Dice(4);
    let mut life = Life::long(100, &mut dice)?;
    // The page that had the same content for the longest time was certainly in use.
    let mut last_writes = BTreeMap::new();
    let mut contents = Vec::new();
    for (place, event) in life.events.iter().enumerate() {
        if let DiskEvent::Write(page @ 1.., _) = event
            && let Some(before) = last_writes.insert(page, place)
        {
            contents.push((place - before, before, place));
        }
    }
    let (_, written, replaced) = contents.into_iter().max().unwrap();
    let answers = life.answers();
    let answered = answers
        .into_iter()
        .find(|answer| *answer > written)
        .unwrap();
    life.events[answered + 1..=replaced].rotate_right(1);
    let is_flush = |event: &DiskEvent| matches!(event, DiskEvent::Flush);
    let batch = life.events[answered..].iter().position(is_flush).unwrap();
    let batch = answered + 2..=answered + batch;
    assert!(!life.losses(batch, 50, &mut dice).is_empty());
    Ok(())
}
