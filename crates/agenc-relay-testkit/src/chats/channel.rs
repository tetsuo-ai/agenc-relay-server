//! What the policies of channels say.

use agenc_relay_conversations::identity::Principal;
use agenc_relay_conversations::policy::{
    Channel, JoinRule, Participant, PostingRule, Role, Visibility,
};

/// A listed channel that everybody can enter, with these admins.
#[must_use]
pub fn open_channel(name: &str, admins: &[Principal]) -> Channel {
    let mut channel = Channel {
        name: name.to_owned(),
        topic: String::new(),
        join: JoinRule::Open,
        posting: PostingRule::Members,
        visibility: Visibility::Listed,
        participants: Vec::new(),
        banned: Vec::new(),
    };
    for admin in admins {
        name_as(&mut channel, *admin, Role::Admin);
    }
    channel
}

/// Names somebody in the policy of a channel, with this role.
pub fn name_as(channel: &mut Channel, principal: Principal, role: Role) {
    let list = &mut channel.participants;
    list.retain(|one| one.principal.account != principal.account);
    list.push(Participant { principal, role });
}
