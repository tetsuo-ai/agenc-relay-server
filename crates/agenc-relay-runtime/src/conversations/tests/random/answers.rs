//! Requests on their way, and what the devices do with the answers.
#![forbid(unsafe_code)]

use super::*;

impl World {
    /// Makes these requests at the same time.
    pub(super) async fn run(&mut self, errands: Vec<Errand>) -> TestResult {
        // After a pause the relay does what storage has refused. The model has to follow first.
        self.relays.finish().await?;
        let is_alone = errands.len() == 1;
        let mut waiting = BTreeMap::new();
        for errand in errands {
            let number = self.relays.post(&errand.device, &errand.request)?;
            waiting.insert(number, errand);
        }
        let has_crashed = if is_alone {
            self.relays.desk.settle().await?;
            false
        } else {
            self.drive().await?
        };
        for (number, answer) in self.relays.desk.take_answers() {
            let errand = waiting.remove(&number).ok_or("an answer to nobody")?;
            self.counts.requests += 1;
            if std::env::var_os("TRACE").is_some() {
                let mut handsets = self.handsets.iter();
                let who = handsets.position(|one| one.phone.device() == errand.device);
                println!("{who:?}: {}", show(&errand.request, &answer, &[]));
            }
            self.compare(&errand, &answer, is_alone)?;
            self.finish(&errand, &answer)?;
        }
        if has_crashed {
            self.counts.crashes += 1;
            self.relays.crash().await?;
        } else {
            self.relays.finish().await?;
        }
        for errand in waiting.into_values() {
            // Whose session is over gets no answer.
            assert!(!self.relays.is_logged_in(&errand.device));
            self.give_up(&errand);
        }
        let model = &self.relays.model;
        self.handsets
            .retain(|one| model.certifies(&one.phone.device()));
        self.relays.desk.check(true)?;
        Ok(())
    }

    /// The relay has not carried out a request.
    fn give_up(&mut self, errand: &Errand) {
        if let Some(phone) = self.phone(&errand.device) {
            match errand.purpose {
                Purpose::Create(id) | Purpose::Join(id) => phone.forget(id),
                Purpose::Commit(id) if phone.is_in(id) => phone.discard(id),
                _ => {}
            }
        }
    }

    /// Lets the requests go on in a random order. Sometimes a change is not stored, and sometimes
    /// the relay crashes; the result says whether it did.
    async fn drive(&mut self) -> TestResult<bool> {
        let mut steps = match self.dice.roll(10) {
            0 => self.dice.roll(20),
            _ => usize::MAX,
        };
        loop {
            let desk = &mut self.relays.desk;
            if steps == 0 {
                return Ok(true);
            }
            steps -= 1;
            if desk.is_storing()? {
                if self.dice.roll(15) == 0 {
                    desk.reject(StorageError::QueueFull)?;
                    self.relays.is_untidy = true;
                } else {
                    desk.commit().await?;
                }
                continue;
            }
            match (desk.has_work()?, desk.is_waiting()) {
                (false, false) => return Ok(false),
                (true, true) if self.dice.roll(2) == 0 => desk.finish_work().await?,
                (true, _) => desk.work()?,
                (false, true) => desk.finish_work().await?,
            }
        }
    }

    /// Asks the model too. Requests that were made at the same time are carried out in the order
    /// of their answers.
    fn compare(&mut self, errand: &Errand, answer: &[u8], is_alone: bool) -> TestResult {
        let Errand {
            device, request, ..
        } = errand;
        if is_alone {
            let expected = self.relays.model.answer(device, request);
            assert!(answer == expected, "{}", show(request, answer, &expected));
            return Ok(());
        }
        if matches!(Failure::decode(answer), Ok(Failure::Busy { .. })) {
            self.counts.busy += 1;
            return Ok(());
        }
        let decoded = Request::decode(request)?;
        if matches!(decoded, Request::ClaimPackages(_)) {
            // What is handed out was chosen a little earlier.
            if let Ok(claimed) = ClaimPackages::decode_answer(answer)? {
                self.take_out(&claimed);
            }
            return Ok(());
        }
        let expected = self.relays.model.answer(device, request);
        let fits = answer == expected
            || match decoded {
                // The rosters were read a little earlier.
                Request::GetRosters(_) => true,
                Request::Fetch(fetch) => self.fits_fetch(fetch.conversation, answer, &expected)?,
                Request::Sync(_) => self.fits_sync(answer, &expected)?,
                _ => false,
            };
        assert!(fits, "{}", show(request, answer, &expected));
        Ok(())
    }

    /// Whether the relay has deleted all entries before this number. The model does that later.
    fn has_trimmed(&mut self, id: ConversationId, first: u64) -> TestResult<bool> {
        let known = self.relays.desk.context()?.conversations();
        let log = known.get(id).and_then(|one| one.log());
        Ok(log.is_none_or(|log| log.first() >= first))
    }

    /// The entries were read a little earlier, or have been deleted since then.
    fn fits_fetch(
        &mut self,
        id: ConversationId,
        answer: &[u8],
        expected: &[u8],
    ) -> TestResult<bool> {
        Ok(
            match (
                Fetch::decode_answer(answer)?,
                Fetch::decode_answer(expected)?,
            ) {
                (Err(Failure::Trimmed { first }), Ok(_) | Err(Failure::Trimmed { .. })) => {
                    self.has_trimmed(id, first)?
                }
                (Ok(answer), Ok(expected)) => {
                    answer.head == expected.head
                        && expected.entries.starts_with(&answer.entries)
                        && answer.entries.is_empty() <= expected.entries.is_empty()
                }
                _ => false,
            },
        )
    }

    /// Entries may have been deleted a moment ago.
    fn fits_sync(&mut self, answer: &[u8], expected: &[u8]) -> TestResult<bool> {
        let answer = Sync::decode_answer(answer)?;
        let mut expected = Sync::decode_answer(expected)?;
        if let (Ok(answer), Ok(expected)) = (&answer, &mut expected) {
            let pairs = answer.conversations.iter().zip(&mut expected.conversations);
            for (answer, expected) in pairs {
                if self.has_trimmed(answer.conversation, answer.first)? {
                    expected.first = expected.first.max(answer.first);
                }
            }
        }
        Ok(answer == expected)
    }

    /// Takes the one-time packages that were handed out from the model.
    fn take_out(&mut self, claimed: &ClaimedPackages) {
        for claimed in &claimed.packages {
            let mut accounts = self.relays.model.accounts.values_mut();
            let packages = accounts.find_map(|account| account.packages.get_mut(&claimed.device));
            let Some(packages) = packages else {
                continue;
            };
            let is_other = |(package, _): &(Vec<u8>, u64)| *package != claimed.package.0;
            packages.one_time.retain(is_other);
        }
    }

    /// Lets a device go on with the answer that it got.
    fn finish(&mut self, errand: &Errand, answer: &[u8]) -> TestResult {
        self.remember(errand, answer)?;
        let now = self.relays.now();
        let Some(mut phone) = self.phone(&errand.device) else {
            return Ok(());
        };
        match errand.purpose {
            Purpose::Any => {}
            Purpose::Create(id) => match Create::decode_answer(answer)? {
                Ok(created) if created.conversation == id => {}
                _ => phone.forget(id),
            },
            Purpose::Commit(id) => {
                if Commit::decode_answer(answer)?.is_err() && phone.is_in(id) {
                    phone.discard(id);
                }
            }
            Purpose::Join(id) => match Commit::decode_answer(answer)? {
                Ok(accepted) => {
                    phone.start_after(id, accepted.sequence);
                    self.counts.joined += 1;
                }
                Err(_) => phone.forget(id),
            },
            Purpose::Read(id) => match Fetch::decode_answer(answer)? {
                Ok(fetched) => {
                    for entry in fetched.entries {
                        phone = self.phone(&errand.device).ok_or("the phone")?;
                        if entry.sequence <= phone.position(id) || !phone.is_in(id) {
                            continue;
                        }
                        let heard = phone.read(id, &entry);
                        self.judge(errand.device, id, &entry, heard);
                    }
                }
                Err(Failure::Trimmed { .. }) => {
                    phone.forget(id);
                    self.counts.trimmed += 1;
                }
                Err(Failure::NotFound) => phone.forget(id),
                Err(_) => {}
            },
            Purpose::Claim(id, account) => {
                let roster = self.relays.model.accounts.get(&account);
                let roster = roster.and_then(|account| account.roster.clone());
                let claimed = ClaimPackages::decode_answer(answer)?;
                if let (Some(roster), Ok(claimed)) = (roster, claimed) {
                    let phone = self.phone(&errand.device).ok_or("the phone")?;
                    let packages = claimed.packages.iter();
                    let packages = packages.map(|one| phone.check(one, &roster, now));
                    let packages: Result<Vec<_>, _> = packages.collect();
                    if let Ok(packages) = packages {
                        let todo = Todo::Add(id, account, packages);
                        self.todo.push_back((errand.device, todo));
                    }
                }
            }
            Purpose::Sync => self.synchronize(errand.device, answer)?,
        }
        Ok(())
    }

    /// Notes what an accepted request has done.
    fn remember(&mut self, errand: &Errand, answer: &[u8]) -> TestResult {
        if Failure::decode(answer).is_ok() {
            self.counts.refusals += 1;
        }
        match Request::decode(&errand.request)? {
            Request::Create(_) => {
                if let Ok(created) = Create::decode_answer(answer)?
                    && !self.rooms.contains(&created.conversation)
                {
                    self.rooms.push(created.conversation);
                }
            }
            Request::Commit(commit) => {
                if let Ok(accepted) = Commit::decode_answer(answer)? {
                    let key = (commit.conversation, accepted.sequence);
                    self.committers.insert(key, errand.device);
                    self.counts.commits += 1;
                }
            }
            Request::Send(send) if Send::decode_answer(answer)?.is_ok() => {
                let hash = message_hash(&send.message);
                if self.senders.insert(hash, errand.device).is_some() {
                    self.repeated.insert(hash);
                }
                self.counts.messages += 1;
            }
            _ => {}
        }
        Ok(())
    }

    /// Whether what a device reads makes sense.
    fn judge(
        &mut self,
        reader: Device,
        id: ConversationId,
        entry: &agenc_relay_conversations::service::LogEntry,
        heard: Result<Heard, agenc_relay_conversations::client::Error>,
    ) {
        self.counts.read += 1;
        let hash = match &entry.event {
            Event::Message(message) => message_hash(message),
            _ => [0; 32],
        };
        match heard {
            Ok(Heard::Text(_, text, comparison)) => {
                assert!(text.starts_with("message "));
                assert_eq!(comparison, Comparison::Same);
            }
            // Only the first copy of a message can be read.
            Ok(Heard::Unreadable) => assert!(self.repeated.contains(&hash)),
            // The relay does not take a message of such a device, but others can send it.
            Ok(Heard::NotPermitted(author)) => {
                let sender = self.senders.get(&hash);
                assert!(sender.is_some_and(|sender| *sender != author));
            }
            Ok(_) => {}
            // Its own commit was accepted at the second attempt, when it had given it up.
            Err(error) => {
                let committer = self.committers.get(&(id, entry.sequence));
                assert_eq!(committer, Some(&reader), "{error}");
                if let Some(phone) = self.phone(&reader) {
                    phone.forget(id);
                }
            }
        }
    }

    /// Goes by the state that the relay has told a device.
    fn synchronize(&mut self, device: Device, answer: &[u8]) -> TestResult {
        let Ok(state) = Sync::decode_answer(answer)? else {
            return Ok(());
        };
        for id in self.rooms.clone() {
            let mut all = state.conversations.iter();
            let state = all.find(|one| one.conversation == id);
            let welcome = self.relays.model.conversations.get(&id);
            let welcome = welcome.and_then(|one| one.members.get(&device)?.welcome.clone());
            let phone = self.phone(&device).ok_or("the phone")?;
            let Some(state) = state.filter(|state| !state.frozen) else {
                phone.forget(id);
                continue;
            };
            let is_current = phone.is_in(id)
                && state.standing == Standing::Member
                && state.first <= phone.position(id) + 1
                && state.head >= phone.position(id);
            if is_current {
                continue;
            }
            phone.forget(id);
            assert!(!state.welcome || welcome.is_some());
            let has_entered = state.welcome
                && welcome.is_some_and(|(_, welcome)| phone.enter(id, &welcome).is_ok());
            if has_entered {
                self.counts.entered += 1;
            } else if self.dice.roll(3) > 0 {
                self.todo.push_back((device, Todo::Join(id)));
            }
        }
        Ok(())
    }

    /// Does what follows from the answers.
    pub(super) async fn go_on(&mut self) -> TestResult {
        while let Some((device, todo)) = self.todo.pop_front() {
            let mut handsets = self.handsets.iter();
            let who = handsets.position(|one| one.phone.device() == device);
            let Some(who) = who.filter(|_| self.relays.is_logged_in(&device)) else {
                continue;
            };
            let errand = match todo {
                Todo::Join(id) => self.join(who, id),
                Todo::Add(id, account, packages) if self.handsets[who].phone.is_in(id) => {
                    // An account may claim key packages only so often.
                    self.relays.wait(150)?;
                    let edit = self.addition(who, id, account, packages);
                    edit.and_then(|edit| self.change(who, id, edit))
                }
                Todo::Add(..) => None,
            };
            if let Some(errand) = errand {
                self.run(vec![errand]).await?;
            }
        }
        Ok(())
    }
}
