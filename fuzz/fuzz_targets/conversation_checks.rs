#![forbid(unsafe_code)]
#![no_main]

//! What the relay checks when a device sends key packages, a new conversation, a commit or a
//! message. The input is the device (account, root key, leaf key), the length of the stored group,
//! the stored group, and the request.

use agenc_relay_conversations::Encoded as _;
use agenc_relay_conversations::check::{Checker, Refusal, commit_epoch, message_epoch};
use agenc_relay_conversations::identity::{Device, Principal};
use agenc_relay_conversations::service::{Commit, Create, GroupObject, PutPackages, Request};
use agenc_relay_types::{AccountRandomId, NetworkId};
use libfuzzer_sys::fuzz_target;

const NETWORK: NetworkId = NetworkId::from_bytes([7; 32]);
const NOW: u64 = 1_900_000_000_000;

fuzz_target!(|data: &[u8]| {
    let _ = check(data);
});

fn check(input: &[u8]) -> Option<()> {
    let (account, input) = input.split_first_chunk()?;
    let (root, input) = input.split_first_chunk()?;
    let (leaf_hash, input) = input.split_first_chunk()?;
    let (length, input) = input.split_first_chunk()?;
    let (group, request) = input.split_at_checked(usize::from(u16::from_be_bytes(*length)))?;
    let relay = Relay {
        checker: Checker::new(NETWORK).ok()?,
        sender: Device {
            principal: Principal {
                account: AccountRandomId::from_bytes(*account).to_account_id(),
                root: *root,
            },
            leaf_hash: *leaf_hash,
        },
    };
    match Request::decode(request).ok()? {
        Request::PutPackages(request) => relay.check_packages(&request),
        Request::Create(request) => relay.check_create(&request),
        Request::Commit(request) => relay.check_commit(&GroupObject::decode(group).ok()?, &request),
        Request::Send(request) => {
            let _ = message_epoch(&request);
        }
        _ => {}
    }
    Some(())
}

struct Relay {
    checker: Checker,
    sender: Device,
}

impl Relay {
    fn check_packages(&self, request: &PutPackages) {
        for package in &request.one_time {
            if let Ok(expires_at) = self.checker.key_package(&package.0, &self.sender, NOW) {
                assert!(expires_at > NOW / 1_000);
            }
        }
    }

    fn check_create(&self, request: &Create) {
        if let Ok(created) = self.checker.create(request, &self.sender) {
            assert!(created.policy.admits(&self.sender.principal));
            assert!(!created.newcomers.contains(&self.sender.principal.account));
        }
    }

    /// The relay can go on from every group that it stores.
    fn check_commit(&self, stored: &GroupObject, request: &Commit) {
        let commit = |stored| self.checker.commit(stored, request, &self.sender, NOW);
        let Ok(next) = commit(stored) else {
            return;
        };
        assert_eq!(commit_epoch(request).map(|epoch| epoch + 1), Ok(next.epoch));
        assert_eq!(next.change.committer, self.sender);
        let stored = GroupObject {
            sequence: stored.sequence + 1,
            group_info: request.group_info.clone(),
            ratchet_tree: next.ratchet_tree,
        };
        assert_eq!(commit(&stored).err(), Some(Refusal::Stale));
    }
}
