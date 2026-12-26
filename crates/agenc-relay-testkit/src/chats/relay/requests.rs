//! What the relay answers to each request (sections 5 to 7 and 11.4).

use super::*;

use agenc_relay_conversations::check::{commit_epoch, message_epoch};
use agenc_relay_conversations::limits::{MAX_LISTED, MAX_ONE_TIME_PACKAGES};
use agenc_relay_conversations::policy::Visibility;
use agenc_relay_conversations::rules::Change;
use agenc_relay_conversations::service::{
    Acknowledge, ChannelInfo, ChannelList, ClaimPackages, Claimed, ClaimedPackages, Commit,
    ConversationState, Create, Created, DescribeAccounts, Description, Descriptions, Download,
    DownloadPart, Fetch, Fetched, FindAccount, FoundAccount, GetRosters, Item, Link, LinkGet,
    Operation, Package, PutPackages, PutRoster, Request, RosterEntries, RosterEntry, Send,
    Standing, SyncResult, fit,
};

impl Relay {
    /// Answers a request of a session without a device.
    pub fn answer_guest(&mut self, request: &[u8]) -> Vec<u8> {
        match Request::decode(request) {
            Ok(Request::LinkOpen(open)) => write(&open, &self.open_link(&open)),
            Ok(Request::LinkGet(get)) => write(&get, &self.link(&get)),
            Ok(_) => refuse(&Failure::Forbidden),
            Err(error) => refuse(&error.into()),
        }
    }

    /// Answers a request of a device that is logged in.
    pub fn answer(&mut self, caller: &Device, request: &[u8]) -> Vec<u8> {
        let request = match Request::decode(request) {
            Ok(request) => request,
            Err(error) => return refuse(&error.into()),
        };
        match request {
            Request::GetRosters(get) => write(&get, &Ok(self.rosters(caller, &get))),
            Request::PutRoster(put) => write(&put, &self.put_roster(&put)),
            Request::DescribeAccounts(ask) => write(&ask, &Ok(self.describe(caller, &ask))),
            Request::FindAccount(find) => write(&find, &self.find_account(caller, &find)),
            Request::FindChannel(find) => write(&find, &self.find_channel(caller, &find.name)),
            Request::ListChannels(list) => write(&list, &Ok(self.list_channels(&list.after))),
            Request::LinkOpen(open) => write(&open, &self.open_link(&open)),
            Request::LinkGet(get) => write(&get, &self.link(&get)),
            Request::PutPackages(put) => write(&put, &self.put_packages(caller, &put)),
            Request::ClaimPackages(claim) => write(&claim, &self.claim(caller, &claim)),
            Request::Sync(sync) => write(&sync, &Ok(self.sync(caller))),
            Request::Create(create) => write(&create, &self.create(caller, &create)),
            Request::Commit(commit) => write(&commit, &self.commit(caller, &commit)),
            Request::Leave(leave) => write(&leave, &self.leave(caller, leave.conversation)),
            Request::Send(send) => write(&send, &self.send(caller, &send)),
            Request::Fetch(fetch) => write(&fetch, &self.fetch(caller, &fetch)),
            Request::Download(download) => write(&download, &self.download(caller, &download)),
            Request::Acknowledge(positions) => {
                self.acknowledge(caller, &positions);
                write(&positions, &Ok(()))
            }
            Request::Close(close) => write(&close, &self.close(caller, close.conversation)),
        }
    }

    // Accounts and devices.

    fn rosters(&self, caller: &Device, request: &GetRosters) -> RosterEntries {
        let accounts = request.accounts.iter().take(self.rosters_per_answer);
        let entries =
            accounts.map(
                |known| match self.visible_roster(known.account, &caller.principal) {
                    None => RosterEntry::None,
                    Some(roster) if roster.number() == known.known => RosterEntry::Unchanged,
                    Some(roster) => RosterEntry::Roster(roster.as_bytes().to_vec()),
                },
            );
        RosterEntries {
            entries: fit(entries.collect()),
        }
    }

    fn put_roster(&mut self, request: &PutRoster) -> Answer<()> {
        let approved = request.approved.as_ref();
        if approved.is_some_and(|approved| !self.links.contains_key(&approved.link)) {
            return Err(Failure::NotFound);
        }
        let roster = Roster::open(&request.roster, self.network)?;
        self.install(roster.clone(), request.replaces)?;
        if let Some(approved) = approved
            && let Some((_, link)) = self.links.get_mut(&approved.link)
        {
            *link = Some(ApprovedLink::new(&roster, approved.clone()));
        }
        Ok(())
    }

    fn describe(&self, caller: &Device, request: &DescribeAccounts) -> Descriptions {
        let describe = |id: &AccountId| {
            let account = self.accounts.get(id);
            let account = account.filter(|_| self.may_see(*id, &caller.principal));
            let nickname = account.and_then(|known| known.nicknames.first());
            Description {
                label: account.map_or(String::new(), |known| known.label.clone()),
                nickname: nickname.cloned().unwrap_or_default(),
            }
        };
        Descriptions {
            descriptions: request.accounts.iter().map(describe).collect(),
        }
    }

    fn find_account(&self, caller: &Device, request: &FindAccount) -> Answer<FoundAccount> {
        let mut accounts = self.accounts.iter();
        let found = accounts.find(|(_, known)| known.nicknames.contains(&request.nickname));
        let found = found.map(|(account, _)| *account);
        found
            .filter(|account| self.accepts(*account, caller.principal.account))
            .map(|account| FoundAccount { account })
            .ok_or(Failure::NotFound)
    }

    fn open_link(&mut self, request: &LinkOpen) -> Answer<()> {
        let link = (request.clone(), None);
        let (known, _) = self.links.entry(request.link).or_insert(link);
        if known == request {
            Ok(())
        } else {
            Err(Failure::Conflict)
        }
    }

    fn link(&self, request: &LinkGet) -> Answer<Link> {
        let (open, approved) = self.links.get(&request.link).ok_or(Failure::NotFound)?;
        Ok(Link {
            request: open.request.clone(),
            request_mac: open.request_mac,
            approved: approved.clone(),
        })
    }

    // Key packages.

    fn put_packages(&mut self, caller: &Device, request: &PutPackages) -> Answer<()> {
        let check = |package: &[u8]| {
            let checked = self.checker.key_package(package, caller, self.now);
            checked.map_err(|refusal| refusal.answer(0, 0))
        };
        let last_resort = match request.last_resort.as_slice() {
            [] => None,
            package => Some((package.to_vec(), check(package)?)),
        };
        let one_time = request.one_time.iter();
        let one_time = one_time.map(|package| Ok((package.0.clone(), check(&package.0)?)));
        let one_time: Vec<_> = one_time.collect::<Answer<_>>()?;
        let is_certified = self.certifies(caller);
        let now = self.now;
        let account = self.accounts.get_mut(&caller.principal.account);
        let account = account.filter(|_| is_certified).ok_or(Failure::Forbidden)?;
        let mut packages = account
            .packages
            .get(&caller.id())
            .map_or_else(Packages::default, |packages| packages.at(now));
        for package in one_time {
            if !packages.one_time.contains(&package) {
                packages.one_time.push(package);
            }
        }
        if packages.one_time.len() > MAX_ONE_TIME_PACKAGES {
            return Err(Failure::Limit);
        }
        packages.last_resort = last_resort.or(packages.last_resort);
        account.packages.insert(caller.id(), packages);
        Ok(())
    }

    fn claim(&mut self, caller: &Device, request: &ClaimPackages) -> Answer<ClaimedPackages> {
        let conversation = self.conversations.get(&request.conversation);
        let conversation = conversation
            .filter(|conversation| self.reads(conversation, caller))
            .ok_or(Failure::NotFound)?;
        if conversation.is_frozen {
            return Err(Failure::Frozen);
        }
        let is_welcome = self.accepts(request.account, caller.principal.account)
            || conversation.accounts().contains(&request.account)
            || conversation.before.contains(&request.account);
        if !is_welcome {
            return Err(Failure::Forbidden);
        }
        let present = conversation.members.keys();
        let present = present.filter(|device| device.principal.account == request.account);
        let present: BTreeSet<_> = present.map(Device::id).collect();
        let now = self.now;
        let account = self.accounts.get_mut(&request.account);
        let account = account.ok_or(Failure::NotFound)?;
        let mut claimed = Vec::new();
        for (device, packages) in &mut account.packages {
            *packages = packages.at(now);
            if present.contains(device) {
                continue;
            }
            let package = if packages.one_time.is_empty() {
                packages.last_resort.clone()
            } else {
                Some(packages.one_time.remove(0))
            };
            claimed.extend(package.map(|(package, _)| Claimed {
                device: *device,
                package: Package(package),
            }));
        }
        Ok(ClaimedPackages { packages: claimed })
    }

    // What a device gets to see of conversations.

    fn sync(&self, caller: &Device) -> SyncResult {
        let account = caller.principal.account;
        let state = |(id, conversation): (&ConversationId, &Conversation)| {
            let member = conversation.members.get(caller);
            let member = member.filter(|_| self.reads(conversation, caller));
            let takes_part = conversation.accounts().contains(&account);
            let is_linked = match &conversation.lost {
                Some(lost) => takes_part && lost.contains(&account),
                None => conversation.members.keys().any(|device| {
                    device.principal.account == account && self.reads(conversation, device)
                }),
            };
            let standing = if member.is_some() {
                Standing::Member
            } else if is_linked {
                Standing::Linked
            } else if takes_part && conversation.policy.named(account).is_some() {
                Standing::Invited
            } else {
                return None;
            };
            if conversation.is_replaced && member.is_none() {
                return None;
            }
            let is_over = conversation.is_frozen && conversation.log.is_empty();
            let member = member.filter(|_| !is_over);
            Some(ConversationState {
                conversation: *id,
                epoch: if is_over { 0 } else { conversation.epoch },
                head: if is_over { 0 } else { conversation.head() },
                first: member.map_or(0, |member| member.first().max(conversation.trimmed + 1)),
                frozen: conversation.is_frozen,
                welcome: member.is_some_and(|member| member.waiting().is_some()),
                standing,
            })
        };
        let known = self.accounts.get(&account);
        let packages = known.and_then(|known| known.packages.get(&caller.id()));
        let packages = packages.map(|packages| packages.at(self.now));
        let packages = packages.unwrap_or_default();
        SyncResult {
            roster_number: known.map_or(0, |known| known.number),
            one_time: u16::try_from(packages.one_time.len()).expect("few packages"),
            last_resort: packages.last_resort.map_or(0, |(_, until)| until),
            conversations: self.conversations.iter().filter_map(state).collect(),
        }
    }

    fn find_channel(&self, caller: &Device, name: &str) -> Answer<ChannelInfo> {
        let mut channels = self.conversations.iter();
        let found = channels.find(|(_, one)| !one.is_replaced && name_of(one) == Some(name));
        let found = found.filter(|(_, conversation)| {
            is_listed(conversation) || conversation.policy.admits(&caller.principal)
        });
        let (id, conversation) = found.ok_or(Failure::NotFound)?;
        Ok(describe_channel(*id, conversation))
    }

    fn list_channels(&self, after: &str) -> ChannelList {
        let listed = self.conversations.iter();
        let listed = listed.filter(|(_, one)| !one.is_replaced && is_listed(one));
        let listed = listed.map(|(id, conversation)| describe_channel(*id, conversation));
        let mut channels: Vec<_> = listed.filter(|channel| *channel.name > *after).collect();
        channels.sort_unstable_by(|one, other| one.name.cmp(&other.name));
        let more = channels.len() > MAX_LISTED;
        channels.truncate(MAX_LISTED);
        ChannelList { channels, more }
    }

    fn fetch(&self, caller: &Device, request: &Fetch) -> Answer<Fetched> {
        let conversation = self.conversations.get(&request.conversation);
        let conversation = conversation.filter(|conversation| self.reads(conversation, caller));
        let conversation = conversation.ok_or(Failure::NotFound)?;
        let member = conversation.members.get(caller).ok_or(Failure::NotFound)?;
        let first = member.first().max(conversation.trimmed + 1);
        if request.after.saturating_add(1) < first {
            return Err(Failure::Trimmed { first });
        }
        let entries = conversation.log.iter();
        let entries = entries.filter(|entry| entry.sequence > request.after);
        let entries = entries.take(self.entries_per_answer).cloned().collect();
        Ok(Fetched {
            entries: fit(entries),
            head: conversation.head(),
        })
    }

    fn download(&self, caller: &Device, request: &Download) -> Answer<DownloadPart> {
        let conversation = self.known_to(request.conversation, &caller.principal)?;
        let (epoch, object) = match request.item {
            Item::Group => {
                let group = conversation.group.as_ref().ok_or(Failure::Frozen)?;
                (conversation.epoch, group.encode())
            }
            Item::Welcome => {
                let member = conversation.members.get(caller);
                let member = member.filter(|_| self.reads(conversation, caller));
                let welcome = member.and_then(Membership::waiting);
                let (epoch, welcome) = welcome.ok_or(Failure::NotFound)?;
                (*epoch, welcome.encode())
            }
        };
        let object = object.expect("the relay has checked the object");
        Ok(DownloadPart::cut(epoch, &object, request.offset))
    }

    fn acknowledge(&mut self, caller: &Device, request: &Acknowledge) {
        for position in &request.positions {
            let conversation = self.conversations.get(&position.conversation);
            if !conversation.is_some_and(|conversation| self.reads(conversation, caller)) {
                continue;
            }
            let conversation = self.conversations.get_mut(&position.conversation);
            let Some(conversation) = conversation else {
                continue;
            };
            let reached = position.sequence.min(conversation.head());
            if let Some(member) = conversation.members.get_mut(caller) {
                member.acknowledged = member.acknowledged.max(reached);
            }
        }
    }

    // What changes a conversation.

    /// The conversation that has the pair or the name of this policy.
    fn holder(&self, policy: &ConversationPolicy) -> Option<ConversationId> {
        let pair = |policy: &ConversationPolicy| match &policy.kind {
            Kind::Direct(direct) => Some((direct.low.account, direct.high.account)),
            Kind::Channel(_) => None,
        };
        let mut conversations = self.conversations.iter();
        let holder = conversations.find(|(_, one)| {
            !one.is_replaced
                && match &policy.kind {
                    Kind::Direct(_) => pair(&one.policy) == pair(policy),
                    Kind::Channel(channel) => name_of(one) == Some(&channel.name),
                }
        });
        holder.map(|(id, _)| *id)
    }

    fn create(&mut self, caller: &Device, request: &Create) -> Answer<Created> {
        let new = self.checker.create(request, caller);
        let new = new.map_err(|refusal| refusal.answer(0, 0))?;
        if !self.certifies(caller) {
            return Err(Failure::Forbidden);
        }
        let created = Created {
            conversation: new.conversation,
        };
        if let Some(known) = self.conversations.get(&new.conversation) {
            let is_same = known.members.contains_key(caller);
            return is_same.then_some(created).ok_or(Failure::Conflict);
        }
        let own = caller.principal.account;
        let is_direct = matches!(new.policy.kind, Kind::Direct(_));
        let principals = new.policy.principals();
        if is_direct && !principals.iter().all(|one| self.is_current(one)) {
            return Err(Failure::invalid("the root key of an account has changed"));
        }
        let holder = self.holder(&new.policy);
        let mut before = BTreeSet::new();
        let mut left = BTreeSet::new();
        if let Some(id) = holder
            && let Some(old) = self.conversations.get(&id)
        {
            if !old.is_frozen && old.policy.can_go_on(|one| self.is_current(one)) {
                let known = Created { conversation: id };
                return is_direct.then_some(known).ok_or(Failure::Conflict);
            }
            if !old.policy.may_be_replaced_by(own) {
                return Err(Failure::Conflict);
            }
            before.extend(old.accounts());
            before.extend(&old.before);
            left.extend(old.left.iter().filter(|account| **account != own));
        }
        let is_welcome =
            |account: &AccountId| self.accepts(*account, own) || before.contains(account);
        if !new.newcomers.iter().all(is_welcome) {
            return Err(Failure::Forbidden);
        }
        if let Some(id) = holder {
            let readers = self.readers(id).into_iter();
            self.tell(readers.filter(|device| device != caller));
            if let Some(old) = self.conversations.get_mut(&id) {
                old.is_frozen = true;
                old.is_replaced = true;
                old.group = None;
            }
            // It is gone if there is nothing left to be read.
            self.trim(id, 0);
        }
        let creator = Membership {
            joined: 0,
            welcome: None,
            acknowledged: 0,
        };
        let conversation = Conversation {
            policy: new.policy,
            epoch: 0,
            group: Some(GroupObject {
                sequence: 0,
                group_info: request.group_info.clone(),
                ratchet_tree: request.ratchet_tree.clone(),
            }),
            log: Vec::new(),
            trimmed: 0,
            members: BTreeMap::from([(*caller, creator)]),
            lost: None,
            left: left.clone(),
            left_at: 0,
            before,
            is_frozen: false,
            is_replaced: false,
        };
        let accounts = conversation.accounts();
        self.conversations.insert(new.conversation, conversation);
        for account in left {
            self.append_left(new.conversation, account);
        }
        self.memories
            .push((new.conversation, 0, *caller, Moment::Joined));
        self.tell_accounts(&accounts, caller);
        Ok(created)
    }

    /// What the shared checks leave to the relay. The committer has read the entries up to `after`.
    fn judge(&self, conversation: &Conversation, change: &Change, after: u64) -> Answer<()> {
        let has_left = |device: &Device| conversation.left.contains(&device.principal.account);
        let committer = &change.committer;
        let may_commit = if change.joined {
            self.certifies(committer)
        } else {
            self.reads(conversation, committer)
        };
        if !may_commit {
            return Err(Failure::Forbidden);
        }
        let knows_who_left = change.joined || after >= conversation.left_at;
        if !knows_who_left || !change.added.iter().all(|device| self.certifies(device)) {
            return Err(conversation.stale());
        }
        let has_to_go = |device: &Device| !self.certifies(device) || has_left(device);
        if !change.expelled.iter().all(has_to_go) {
            return Err(Failure::invalid(
                "the commit removes a device that may stay",
            ));
        }
        let accepts = |account: &AccountId| self.accepts(*account, committer.principal.account);
        let present = conversation.present();
        let is_in =
            |account: &AccountId| present.contains(account) && !conversation.left.contains(account);
        let is_welcome = |account: &AccountId| {
            accepts(account) || is_in(account) || conversation.before.contains(account)
        };
        let mut returned = change.added.iter().filter(|device| has_left(device));
        if change.newcomers.iter().all(is_welcome)
            && returned.all(|device| accepts(&device.principal.account))
        {
            Ok(())
        } else {
            Err(Failure::Forbidden)
        }
    }

    fn commit(&mut self, caller: &Device, request: &Commit) -> Answer<Accepted> {
        let id = request.conversation;
        let conversation = self.known_to(id, &caller.principal)?;
        let group = conversation.group.as_ref().ok_or(Failure::Frozen)?;
        let refuse = |refusal: agenc_relay_conversations::check::Refusal| {
            refusal.answer(conversation.epoch, conversation.head())
        };
        if commit_epoch(request).map_err(refuse)? != conversation.epoch {
            return Err(conversation.stale());
        }
        if !self.certifies(caller) {
            return Err(Failure::Forbidden);
        }
        let next = self.checker.commit(group, request, caller, self.now);
        let next = next.map_err(refuse)?;
        self.judge(conversation, &next.change, request.after)?;

        let change = next.change;
        let number = conversation.head() + 1;
        let welcome = Arc::new(WelcomeObject {
            sequence: number,
            welcome: request.welcome.clone(),
            ratchet_tree: next.ratchet_tree.clone(),
        });
        // Whom the commit removes gets it too.
        let mut readers = self.readers(id);
        let present = readers.iter().map(|device| device.principal.account);
        let present: BTreeSet<AccountId> = present.collect();
        readers.retain(|device| device != caller);
        let conversation = self.conversations.get_mut(&id).ok_or(Failure::NotFound)?;
        let old = std::mem::replace(&mut conversation.policy, change.policy.clone());
        conversation.epoch = next.epoch;
        conversation.group = Some(GroupObject {
            sequence: number,
            group_info: request.group_info.clone(),
            ratchet_tree: next.ratchet_tree,
        });
        for device in &change.removed {
            conversation.members.remove(device);
        }
        let added = change.added.iter().map(|device| (device, true));
        let joined = change.joined.then_some((&change.committer, false));
        for (device, is_added) in added.chain(joined) {
            conversation.left.remove(&device.principal.account);
            let membership = Membership {
                joined: number,
                welcome: is_added.then(|| (next.epoch, Arc::clone(&welcome))),
                acknowledged: 0,
            };
            conversation.members.insert(*device, membership);
        }
        for account in &change.newcomers {
            conversation.left.remove(account);
        }
        // It does not matter any more who has left if nothing is there of them.
        let in_group = conversation.present();
        let is_there = |account: &AccountId| {
            in_group.contains(account) || change.policy.named(*account).is_some()
        };
        conversation.left.retain(is_there);
        let accepted = self.append(id, Event::Commit(request.commit.clone()), &readers);

        let remember = |device: &Device, moment| (id, number, *device, moment);
        let gone = change.removed.iter().map(|one| remember(one, Moment::Gone));
        let added = change.added.iter().map(|one| remember(one, Moment::Added));
        let joined = change.joined.then(|| remember(caller, Moment::Joined));
        self.memories.extend(gone.chain(added).chain(joined));

        // All devices hear of it if their account comes into the conversation, or if the policy does
        // not name it any more.
        let joined = change.joined.then_some(caller);
        let comers = change.added.iter().chain(joined);
        let comers = comers.map(|device| device.principal.account);
        let comers = comers.chain(change.newcomers.iter().copied());
        let comers = comers.filter(|account| !present.contains(account));
        let old = old.principals();
        let gone = old.iter().map(|principal| principal.account);
        let gone = gone.filter(|account| change.policy.named(*account).is_none());
        let touched = comers.chain(gone);
        let touched = touched.flat_map(|account| self.devices_of(account));
        let touched = touched.chain(change.added.iter().chain(&change.removed).copied());
        let touched: BTreeSet<_> = touched.filter(|device| device != caller).collect();
        self.tell(touched);
        Ok(accepted)
    }

    fn send(&mut self, caller: &Device, request: &Send) -> Answer<Accepted> {
        let id = request.conversation;
        let conversation = self.known_to(id, &caller.principal)?;
        if conversation.is_frozen {
            return Err(Failure::Frozen);
        }
        let epoch = message_epoch(request)
            .map_err(|refusal| refusal.answer(conversation.epoch, conversation.head()))?;
        if !self.reads(conversation, caller) || !conversation.policy.may_post(&caller.principal) {
            return Err(Failure::Forbidden);
        }
        if epoch != conversation.epoch {
            return Err(conversation.stale());
        }
        let mut readers = self.readers(id);
        readers.retain(|device| device != caller);
        let accepted = self.append(id, Event::Message(request.message.clone()), &readers);
        self.memories
            .push((id, accepted.sequence, *caller, Moment::Spoke));
        Ok(accepted)
    }

    fn leave(&mut self, caller: &Device, id: ConversationId) -> Answer<()> {
        let account = caller.principal.account;
        let conversation = self.conversations.get(&id);
        let conversation = conversation
            .filter(|conversation| conversation.accounts().contains(&account))
            .ok_or(Failure::NotFound)?;
        if matches!(conversation.policy.kind, Kind::Direct(_)) {
            return Err(Failure::invalid("a direct conversation is closed"));
        }
        let policy = &conversation.policy;
        let has_another_admin = match &conversation.lost {
            None => self.readers(id).iter().any(|device| {
                device.principal.account != account && policy.is_admin(&device.principal)
            }),
            Some(lost) => policy.principals().iter().any(|principal| {
                principal.account != account
                    && policy.is_admin(principal)
                    && lost.contains(&principal.account)
                    && !conversation.left.contains(&principal.account)
                    && self.is_current(principal)
            }),
        };
        if policy.is_admin(&caller.principal) && !has_another_admin {
            return Err(Failure::Forbidden);
        }
        let conversation = self.conversations.get_mut(&id).ok_or(Failure::NotFound)?;
        conversation.left.insert(account);
        conversation.before.remove(&account);
        let devices = conversation.members.keys();
        let devices = devices.filter(|device| device.principal.account == account);
        let devices: Vec<_> = devices.copied().collect();
        let left = if conversation.is_frozen {
            conversation.head()
        } else {
            self.append_left(id, account)
        };
        let gone = devices.into_iter();
        let gone = gone.map(|device| (id, left, device, Moment::Gone));
        self.memories.extend(gone);
        self.tell_accounts(&BTreeSet::from([account]), caller);
        Ok(())
    }

    /// Tells those who are in the group that this account has left.
    fn append_left(&mut self, id: ConversationId, account: AccountId) -> u64 {
        let readers = self.readers(id);
        let entry = self.append(id, Event::Left(account), &readers).sequence;
        if let Some(conversation) = self.conversations.get_mut(&id) {
            conversation.left_at = entry;
        }
        entry
    }

    fn close(&mut self, caller: &Device, id: ConversationId) -> Answer<()> {
        let account = caller.principal.account;
        let conversation = self.conversations.get(&id);
        let conversation = conversation
            .filter(|conversation| conversation.accounts().contains(&account))
            .ok_or(Failure::NotFound)?;
        if !conversation.policy.may_be_replaced_by(account) {
            return Err(Failure::Forbidden);
        }
        let accounts = conversation.accounts();
        self.conversations.remove(&id);
        self.tell_accounts(&accounts, caller);
        Ok(())
    }
}

impl Packages {
    /// Those that can still be used. `now` is the time in Unix milliseconds.
    fn at(&self, now: u64) -> Self {
        let is_good = |(_, until): &&(Vec<u8>, u64)| *until > now / 1_000;
        Self {
            one_time: self.one_time.iter().filter(is_good).cloned().collect(),
            last_resort: self.last_resort.as_ref().filter(is_good).cloned(),
        }
    }
}

fn name_of(conversation: &Conversation) -> Option<&str> {
    match &conversation.policy.kind {
        Kind::Channel(channel) => Some(&channel.name),
        Kind::Direct(_) => None,
    }
}

fn is_listed(conversation: &Conversation) -> bool {
    matches!(&conversation.policy.kind, Kind::Channel(channel)
        if channel.visibility == Visibility::Listed)
}

fn describe_channel(id: ConversationId, conversation: &Conversation) -> ChannelInfo {
    let Kind::Channel(channel) = &conversation.policy.kind else {
        panic!("only channels have a name");
    };
    ChannelInfo {
        conversation: id,
        name: channel.name.clone(),
        topic: channel.topic.clone(),
        join: channel.join,
        accounts: u32::try_from(conversation.present().len()).expect("few accounts"),
    }
}

/// Encodes the answer to a request of this kind.
fn write<O: Operation>(_: &O, answer: &Answer<O::Output>) -> Vec<u8> {
    O::encode_answer(answer).expect("an answer that can be encoded")
}

fn refuse(failure: &Failure) -> Vec<u8> {
    failure.encode().expect("a failure can be encoded")
}
