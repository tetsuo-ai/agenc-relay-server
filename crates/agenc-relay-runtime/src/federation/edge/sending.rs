//! How the edge writes to its link.

use agenc_relay_federation_wire::{FederationFragment, FederationFrame};

use super::EdgeFederation;
use crate::federation::link::SendFailure;

impl EdgeFederation {
    /// Whether there is a link with room for one more object.
    pub(super) fn has_room(&self) -> bool {
        self.live
            .as_ref()
            .is_some_and(|live| live.handle.has_room())
    }

    /// Queues a frame for the link. Returns whether the link is still up afterwards.
    pub(super) fn send_frame(&mut self, frame: &FederationFrame) -> bool {
        let Some(live) = self.live.as_ref() else {
            return false;
        };
        let sent = live.handle.send(&self.config.server_name, frame);
        self.settle_sending(sent)
    }

    /// Queues an object in parts. Returns whether the link is still up afterwards.
    pub(super) fn send_object(
        &mut self,
        object: &[u8],
        frame: impl Fn(FederationFragment) -> FederationFrame,
    ) -> bool {
        let Some(live) = self.live.as_ref() else {
            return false;
        };
        let name = &self.config.server_name;
        let sent = live.handle.send_in_parts(name, object, frame);
        self.settle_sending(sent)
    }

    fn settle_sending(&mut self, sent: Result<(), SendFailure>) -> bool {
        match sent {
            Ok(()) => return true,
            Err(SendFailure::Violation(violation)) => self.fail_link(violation),
            Err(SendFailure::Closed) => {
                if let Some(link) = self.link() {
                    self.link_closed(link);
                }
            }
        }
        false
    }
}
