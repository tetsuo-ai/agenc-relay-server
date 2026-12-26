//! What an edge hears of a message: one copy for all of its people that get it.

use std::borrow::Cow;
use std::collections::BTreeSet;

use agenc_relay_types::{MessageId, Revision, ServerId, UserId};

use super::Derivation;
use crate::federation::record::{DeliveredMessageRecord, DeliveryTarget, ProjectedEvent};
use crate::{MessageKind, ResolvedMessageTarget};

struct ResolvedDelivery {
    target: DeliveryTarget,
    target_revision: Revision,
    edges: BTreeSet<ServerId>,
}

impl Derivation<'_> {
    pub(super) fn project_message(&mut self, index: u16, message_id: MessageId, sender: UserId) {
        self.touched_users.insert(sender);
        let Some(batch) = self.plan.message_batch() else {
            return;
        };
        let Some(route) = batch
            .routes()
            .iter()
            .find(|route| route.message_id() == message_id)
        else {
            return;
        };
        let Some(sender_view) = self.source_view(sender) else {
            return;
        };
        let body = match batch.kind() {
            MessageKind::Tagmsg => String::new(),
            MessageKind::Privmsg | MessageKind::Notice => batch.body().unwrap_or("").to_owned(),
        };
        let Some(delivery) = self.resolve_delivery(route, sender) else {
            return;
        };
        for edge in delivery.edges {
            self.emit(
                index,
                edge,
                ProjectedEvent::MessageDelivered(DeliveredMessageRecord {
                    message_id,
                    kind: batch.kind(),
                    target: delivery.target.clone(),
                    sender: sender_view.clone(),
                    target_revision: delivery.target_revision,
                    received_unix_milliseconds: route.accepted_at().get(),
                    tags: self.context.client_tags.clone(),
                    body: body.clone(),
                }),
            );
        }
    }

    /// The target of a message as the edges know it, and the edges that get it.
    fn resolve_delivery(
        &self,
        route: &crate::MessageRoute,
        sender: UserId,
    ) -> Option<ResolvedDelivery> {
        match route.target() {
            ResolvedMessageTarget::Channel(channel_id) => {
                let channel = self.view.post_channel(channel_id)?;
                let edges = route
                    .recipients()
                    .iter()
                    .filter_map(|user| self.home_of(user))
                    .collect();
                Some(ResolvedDelivery {
                    target: DeliveryTarget::Channel(channel_id),
                    target_revision: channel.revision,
                    edges,
                })
            }
            ResolvedMessageTarget::User(user_id) => {
                let mut edges = BTreeSet::new();
                edges.extend(self.home_of(sender));
                edges.extend(self.home_of(user_id));
                // A direct message binds to the recipient's session revision
                // at the committed state, so the edge can check it applied to
                // the session it knows.
                let session = self
                    .view
                    .post_session(user_id)
                    .or_else(|| self.view.pre_session(user_id).map(Cow::Owned))?;
                Some(ResolvedDelivery {
                    target: DeliveryTarget::User(user_id, session.nickname.clone()),
                    target_revision: session.revision,
                    edges,
                })
            }
        }
    }
}
