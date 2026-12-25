#![forbid(unsafe_code)]
#![allow(
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::unwrap_used
)]

//! Joining and committing in every combination that five devices allow, while accounts have left
//! and their leaves go, with empty and with filled parent nodes.

mod common;

use std::collections::BTreeSet;

use agenc_relay_conversations::client::Edit;
use agenc_relay_conversations::identity::Device;
use agenc_relay_conversations::policy::JoinRule;
use agenc_relay_conversations::service::GroupObject;
use common::*;

const DEVICES: usize = 5;

struct Scene {
    rosters: Rosters,
    relay: Relay,
    phones: Vec<Phone>,
    /// The state to which every combination returns.
    rows: Vec<kit::Rows>,
    epoch: u64,
    group: GroupObject,
    head: u64,
}

impl Scene {
    fn new(filled: bool) -> Self {
        let rosters = Rosters::default();
        let people: Vec<_> = (1..=DEVICES as u16).map(person).collect();
        let mut phones: Vec<_> = people.iter().map(|p| Phone::new(*p, &rosters)).collect();
        let (first, others) = phones.split_at_mut(1);
        let rules = policy(channel(&people, JoinRule::Open));
        let mut relay = first[0].create(&rules, &rosters);
        first[0].add(&mut relay, &mut others.iter_mut().collect::<Vec<_>>());
        if filled {
            for phone in &mut phones {
                phone.refresh(&mut relay);
            }
        }
        for phone in &mut phones {
            phone.sync(&relay);
        }
        Self {
            rows: phones.iter().map(|phone| phone.kit.snapshot()).collect(),
            epoch: relay.epoch,
            group: relay.group.clone(),
            head: relay.head(),
            rosters,
            relay,
            phones,
        }
    }

    fn reset(&mut self) {
        self.relay.epoch = self.epoch;
        self.relay.group = self.group.clone();
        self.relay.log.truncate(self.head as usize);
        self.relay.left.clear();
        self.relay.members.clear();
        for (phone, rows) in self.phones.iter_mut().zip(&self.rows) {
            phone.kit.restore(rows.clone());
            phone.load();
            phone.position = self.head;
            let membership = Membership {
                first: 1,
                welcome: None,
            };
            self.relay.members.insert(phone.device, membership);
        }
    }

    fn devices(&self, numbers: &[usize]) -> Vec<Device> {
        numbers.iter().map(|n| self.phones[*n].device).collect()
    }

    /// These accounts have left. The first one is the only admin, so this skips the question
    /// whether they may.
    fn leave(&mut self, leaving: &[usize]) {
        for device in self.devices(leaving) {
            self.relay.left.insert(device.principal.account);
        }
    }

    /// All others read to the end, have the tree that the relay has, and talk.
    fn agree(&mut self, gone: &[usize], extra: Option<&mut Phone>) {
        let mut inside: Vec<&mut Phone> = self
            .phones
            .iter_mut()
            .enumerate()
            .filter(|(number, _)| !gone.contains(number))
            .map(|(_, phone)| phone)
            .collect();
        inside.extend(extra);
        assert_talk(&mut self.relay, &mut inside);
    }
}

fn subsets() -> impl Iterator<Item = Vec<usize>> {
    (0..1_u32 << DEVICES).map(|bits| (0..DEVICES).filter(|n| bits & (1 << n) != 0).collect())
}

/// Every set of devices that go, each with empty and with filled parent nodes.
fn cases() -> impl Iterator<Item = (bool, Vec<usize>)> {
    [false, true]
        .into_iter()
        .flat_map(|filled| subsets().map(move |gone| (filled, gone)))
}

/// A new device or one of the five, whose state is gone, joins by external commit after any of the
/// others were removed.
#[test]
fn every_join_after_every_removal() {
    let cases = cases().filter(|(_, gone)| gone.len() < DEVICES);
    let joins = in_parallel(cases, |(filled, gone)| {
        let mut scene = Scene::new(filled);
        let mut joins = 0;
        let staying: Vec<_> = (0..DEVICES).filter(|n| !gone.contains(n)).collect();
        for joiner in staying.iter().copied().chain([DEVICES]) {
            scene.reset();
            scene.leave(&gone);
            let devices = scene.devices(&gone);
            // The remover is the first or the last of those who stay.
            let remover = if joiner % 2 == 0 {
                staying[0]
            } else {
                staying[staying.len() - 1]
            };
            if !gone.is_empty() {
                scene.phones[remover].remove(&mut scene.relay, &devices);
            }
            let context = format!("joiner {joiner}");
            if joiner == DEVICES {
                let mut new = Phone::new(person(1), &scene.rosters);
                let change = new.join(&mut scene.relay).expect(&context);
                assert!(change.removed.is_empty(), "{context}");
                scene.agree(&gone, Some(&mut new));
                scene.rosters.unlink(&new.device);
            } else {
                let phone = &mut scene.phones[joiner];
                let change = phone.join(&mut scene.relay).expect(&context);
                assert_eq!(change.removed, [phone.device], "{context}");
                scene.agree(&gone, None);
            }
            joins += 1;
        }
        joins
    });
    assert_eq!(joins.iter().sum::<usize>(), 222);
}

/// Any member removes any others with one commit, which also adds two devices or none.
#[test]
fn every_commit_that_removes_and_adds() {
    let commits = in_parallel(cases(), |(filled, gone)| {
        let mut scene = Scene::new(filled);
        let mut commits = 0;
        for committer in (0..DEVICES).filter(|n| !gone.contains(n)) {
            for adds in [0, 2] {
                scene.reset();
                scene.leave(&gone);
                let context = format!("by {committer}, adds {adds}");
                let mut new: Vec<_> = (0..adds)
                    .map(|n| Phone::new(person(n + 2), &scene.rosters))
                    .collect();
                let remove = scene.devices(&gone);
                let author = &mut scene.phones[committer];
                let add = new
                    .iter()
                    .map(|phone| author.check(&scene.relay, phone))
                    .collect();
                let change = author.commit(
                    &mut scene.relay,
                    Edit {
                        add,
                        remove: remove.clone(),
                        ..Edit::default()
                    },
                );
                let sorted = |devices: &[Device]| devices.iter().copied().collect();
                let removed: BTreeSet<Device> = sorted(&change.removed);
                assert_eq!(removed, sorted(&remove), "{context}");
                assert_eq!(change.added.len(), usize::from(adds), "{context}");
                for number in &gone {
                    let last = scene.phones[*number].sync(&scene.relay).pop();
                    assert!(matches!(last, Some(Read::Removed(_))), "{context}");
                }
                let author = scene.phones[committer].device;
                for phone in &mut new {
                    assert_eq!(phone.enter(&scene.relay), author, "{context}");
                }
                let (first, second) = new.split_at_mut(usize::from(adds > 0));
                scene.agree(&gone, first.first_mut());
                for phone in second {
                    phone.sync(&scene.relay);
                    assert_eq!(phone.tree(), scene.relay.group.ratchet_tree, "{context}");
                }
                for phone in new {
                    scene.rosters.unlink(&phone.device);
                }
                commits += 1;
            }
        }
        commits
    });
    assert_eq!(commits.iter().sum::<usize>(), 320);
}
