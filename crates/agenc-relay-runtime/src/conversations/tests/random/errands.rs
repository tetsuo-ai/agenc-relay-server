//! What the devices ask for.
#![forbid(unsafe_code)]

use super::*;

impl World {
    /// Something that a device does.
    pub(super) fn errand(&mut self, who: usize) -> Option<Errand> {
        let now = self.relays.now();
        match self.dice.roll(32) {
            0..=5 => {
                let id = self.room(Some(who))?;
                let text = format!("message {}", self.dice.roll(1_000));
                let message = self.handsets[who].phone.say(id, &text, now);
                Some(self.request(who, message, Purpose::Any))
            }
            6..=11 => {
                let id = self.room(Some(who))?;
                let read = Fetch {
                    conversation: id,
                    after: self.handsets[who].phone.position(id),
                };
                Some(self.request(who, read, Purpose::Read(id)))
            }
            12 | 13 => Some(self.request(who, Sync {}, Purpose::Sync)),
            14..=16 => {
                let id = self.room(Some(who))?;
                let edit = self.edit(who, id)?;
                self.change(who, id, edit)
            }
            17 => {
                let id = self.room(None)?;
                self.join(who, id)
            }
            18 | 19 => Some(self.acknowledge(who)),
            20 | 21 => {
                let (one_time, last) = (self.dice.roll(3), self.dice.roll(3) == 0);
                let phone = &mut self.handsets[who].phone;
                let packages = phone.packages(one_time, last, now);
                Some(self.request(who, packages, Purpose::Any))
            }
            22 | 23 => Some(self.create(who)),
            24 => {
                let id = self.room(None)?;
                Some(if self.dice.roll(3) == 0 {
                    self.request(who, Close { conversation: id }, Purpose::Any)
                } else {
                    self.request(who, Leave { conversation: id }, Purpose::Any)
                })
            }
            25 | 26 => {
                let id = self.room(Some(who))?;
                let account = self.account();
                let claim = ClaimPackages {
                    conversation: id,
                    account,
                };
                Some(self.request(who, claim, Purpose::Claim(id, account)))
            }
            27 | 28 if !self.earlier.is_empty() => {
                let index = self.dice.roll(self.earlier.len());
                Some(Errand {
                    device: self.handsets[who].phone.device(),
                    request: self.earlier[index].clone(),
                    purpose: Purpose::Any,
                })
            }
            29 => Some(self.roster(who)),
            _ => self.question(who),
        }
    }

    pub(super) fn request(
        &mut self,
        who: usize,
        request: impl Into<Request>,
        purpose: Purpose,
    ) -> Errand {
        let request: Request = request.into();
        let request = request.encode().unwrap();
        self.earlier.push_back(request.clone());
        if self.earlier.len() > 40 {
            self.earlier.pop_front();
        }
        Errand {
            device: self.handsets[who].phone.device(),
            request,
            purpose,
        }
    }

    /// Has a device make a commit, if its rules allow that.
    pub(super) fn change(&mut self, who: usize, id: ConversationId, edit: Edit) -> Option<Errand> {
        let now = self.relays.now();
        let commit = self.handsets[who].phone.commit(id, edit, now).ok()?;
        Some(self.request(who, commit, Purpose::Commit(id)))
    }

    pub(super) fn join(&mut self, who: usize, id: ConversationId) -> Option<Errand> {
        let group = self.relays.model.conversations.get(&id)?.group.clone()?;
        let phone = &mut self.handsets[who].phone;
        phone.forget(id);
        let commit = phone.join(id, &group).ok()?;
        Some(self.request(who, commit, Purpose::Join(id)))
    }

    fn acknowledge(&mut self, who: usize) -> Errand {
        let mut positions = Vec::new();
        for id in self.rooms.clone() {
            if self.dice.roll(3) == 0 {
                continue;
            }
            let position = self.handsets[who].phone.position(id);
            let sequence = match self.dice.roll(12) {
                0 => position + 1_000,
                1 => u64::try_from(self.dice.roll(20)).unwrap(),
                _ => position,
            };
            positions.push(Position {
                conversation: id,
                sequence,
            });
        }
        positions.truncate(100);
        self.request(who, Acknowledge { positions }, Purpose::Any)
    }

    fn create(&mut self, who: usize) -> Errand {
        let own = self.handsets[who].phone.device().principal;
        let policy = if self.dice.roll(2) == 0 {
            let others = self.people.iter().map(Person::principal);
            let others: Vec<_> = others
                .filter(|other| other.account != own.account)
                .collect();
            let other = others[self.dice.roll(others.len())];
            ConversationPolicy::direct(FIXTURE_NETWORK, own, other)
        } else {
            let mut participants = vec![Participant {
                principal: own,
                role: Role::Admin,
            }];
            for person in &self.people {
                let principal = person.principal();
                if principal != own && self.dice.roll(2) == 0 {
                    let role = [Role::Admin, Role::Member][self.dice.roll(2)];
                    participants.push(Participant { principal, role });
                }
            }
            let channel = Channel {
                name: NAMES[self.dice.roll(NAMES.len())].to_owned(),
                topic: String::new(),
                join: [JoinRule::Open, JoinRule::Invited][self.dice.roll(2)],
                posting: PostingRule::Members,
                visibility: [Visibility::Listed, Visibility::Unlisted][self.dice.roll(2)],
                participants,
                banned: Vec::new(),
            };
            ConversationPolicy::channel(FIXTURE_NETWORK, channel)
        };
        let now = self.relays.now();
        let (id, create) = self.handsets[who].phone.create(&policy, now);
        self.request(who, create, Purpose::Create(id))
    }

    /// Adds a device to an account, or removes one.
    fn roster(&mut self, who: usize) -> Errand {
        let owner = self.handsets[who].owner;
        let now = self.relays.now();
        let own = self.handsets.iter().filter(|one| one.owner == owner);
        let others = own.count() - 1;
        let gone = if others > 0 && self.dice.roll(2) == 0 {
            let mut own = self.handsets.iter().enumerate();
            let index = self.dice.roll(others + 1);
            let gone = own
                .by_ref()
                .filter(|(_, one)| one.owner == owner)
                .nth(index);
            gone.map(|(index, _)| index)
        } else {
            let phone = Phone::new(&self.people[owner], now);
            self.handsets.push(Handset { phone, owner });
            None
        };
        let phones = self.handsets.iter().enumerate();
        let phones = phones.filter(|(index, one)| one.owner == owner && Some(*index) != gone);
        let phones = phones.map(|(_, one)| &one.phone);
        let person = &mut self.people[owner];
        let account = person.principal().account;
        let put = PutRoster {
            roster: person.sign_roster(phones, now).as_bytes().to_vec(),
            replaces: self.relays.model.accounts[&account].number,
            approved: None,
        };
        self.request(who, put, Purpose::Any)
    }

    /// A question whose answer nobody uses.
    fn question(&mut self, who: usize) -> Option<Errand> {
        let account = self.account();
        let accounts = vec![account, account_id(255)];
        let number = self.relays.model.accounts[&account].number;
        let request: Request = match self.dice.roll(8) {
            0 => {
                let known = |(account, known)| Known { account, known };
                let numbers = [0, number, 5];
                let known = accounts.into_iter().map(|account| {
                    let number = numbers[self.dice.roll(3)];
                    known((account, number))
                });
                GetRosters {
                    accounts: known.collect(),
                }
                .into()
            }
            1 => DescribeAccounts { accounts }.into(),
            2 => FindAccount {
                nickname: format!("device-{}", self.dice.roll(40)),
            }
            .into(),
            3 => FindChannel {
                name: NAMES[self.dice.roll(NAMES.len())].to_owned(),
            }
            .into(),
            4 => ListChannels {
                after: ["", "#lab"][self.dice.roll(2)].to_owned(),
            }
            .into(),
            5 | 6 => Download {
                conversation: self.room(None)?,
                item: [Item::Group, Item::Welcome][self.dice.roll(2)],
                offset: [0, 0, 7, 300_000][self.dice.roll(4)],
            }
            .into(),
            _ => Fetch {
                conversation: self.room(None)?,
                after: u64::try_from(self.dice.roll(12)).unwrap(),
            }
            .into(),
        };
        Some(self.request(who, request, Purpose::Any))
    }

    /// A change of a group.
    fn edit(&mut self, who: usize, id: ConversationId) -> Option<Edit> {
        let phone = &self.handsets[who].phone;
        let model = &self.relays.model;
        let left = model.conversations.get(&id).map(|one| one.left.clone());
        let left = left.unwrap_or_default();
        let has_to_go =
            |device: &Device| !model.certifies(device) || left.contains(&device.principal.account);
        let mut devices = phone.devices(id);
        devices.retain(has_to_go);
        let policy = phone.policy(id)?;
        let is_admin = policy.is_admin(&phone.device().principal);
        let mut edit = Edit {
            policy: None,
            add: Vec::new(),
            remove: devices,
        };
        let Kind::Channel(mut channel) = policy.kind else {
            return Some(edit);
        };
        if !is_admin || self.dice.roll(3) == 0 {
            return Some(edit);
        }
        channel
            .participants
            .retain(|one| !left.contains(&one.principal.account));
        let somebody = self.dice.roll(self.people.len());
        let somebody = self.people[somebody].principal();
        let is_other = |one: &Participant| one.principal.account != somebody.account;
        match self.dice.roll(9) {
            0 => channel.topic = format!("topic {}", self.dice.roll(100)),
            1 => channel.visibility = Visibility::Listed,
            2 => channel.visibility = Visibility::Unlisted,
            3 => channel.join = JoinRule::Open,
            4 => channel.join = JoinRule::Invited,
            5 => {
                channel.posting = [PostingRule::Members, PostingRule::Admins][self.dice.roll(2)];
            }
            6 => channel.participants.retain(is_other),
            7 => {
                channel.participants.retain(is_other);
                channel.banned = match channel.banned.contains(&somebody.account) {
                    true => Vec::new(),
                    false => vec![somebody.account],
                };
            }
            _ => {
                let role = match self.dice.roll(3) {
                    0 => Role::Admin,
                    _ => Role::Member,
                };
                name_as(&mut channel, somebody, role);
            }
        }
        edit.policy = Some(ConversationPolicy::channel(FIXTURE_NETWORK, channel));
        Some(edit)
    }

    /// The change that adds the devices of an account that are not in the group yet.
    pub(super) fn addition(
        &mut self,
        who: usize,
        id: ConversationId,
        account: AccountId,
        mut add: Vec<CheckedPackage>,
    ) -> Option<Edit> {
        let phone = &self.handsets[who].phone;
        let policy = phone.policy(id)?;
        let present = phone.devices(id);
        add.retain(|package| !present.contains(package.device()));
        let principal = add.first()?.device().principal;
        let is_admin = policy.is_admin(&phone.device().principal);
        let policy = match policy.kind {
            Kind::Channel(mut channel) if is_admin && policy.named(account) != Some(principal) => {
                channel.banned.retain(|banned| *banned != account);
                name_as(&mut channel, principal, Role::Member);
                Some(ConversationPolicy::channel(FIXTURE_NETWORK, channel))
            }
            _ => None,
        };
        Some(Edit {
            policy,
            add,
            remove: Vec::new(),
        })
    }
}
