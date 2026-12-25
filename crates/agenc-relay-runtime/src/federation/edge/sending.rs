//! How the edge writes to its link.

use agenc_relay_federation_wire::{
    FederationFragment, FederationFrame, FederationLineText, federation_object_id, split_fragments,
};

use super::{EdgeFederation, Violation};
use crate::federation::link::SendRefusal;

/// Why an outbound write did not reach the link task.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SendFailure {
    /// The frame or the queue violated a bound.
    Violation(Violation),
    /// The link task already ended; its `Closed` event follows.
    Closed,
}

impl From<SendRefusal> for SendFailure {
    fn from(refusal: SendRefusal) -> Self {
        match refusal {
            SendRefusal::QueueFull => Self::Violation(Violation::SlowConsumer),
            SendRefusal::Closed => Self::Closed,
        }
    }
}

impl EdgeFederation {
    /// Whether there is a link with room for one more object.
    pub(super) fn has_room(&self) -> bool {
        self.live
            .as_ref()
            .is_some_and(|live| live.handle.has_room())
    }

    /// Queues one frame for the link; returns whether the link is still
    /// live afterwards, so a caller can stop a sequence the write ended.
    pub(super) fn send_frame(&mut self, frame: &FederationFrame) -> bool {
        let Some(live) = self.live.as_ref() else {
            return false;
        };
        let sent = frame
            .render(&self.config.server_name)
            .map_err(|_| SendFailure::Violation(Violation::Codec))
            .and_then(|line| live.handle.try_send(line).map_err(SendFailure::from));
        if let Err(failure) = sent {
            self.send_failed(failure);
        }
        self.live.is_some()
    }

    /// Handles a refused outbound write: a violation fails the link, while a
    /// queue whose task already ended retires the link without a violation.
    fn send_failed(&mut self, failure: SendFailure) {
        match failure {
            SendFailure::Violation(violation) => self.fail_link(violation),
            SendFailure::Closed => {
                if let Some(link) = self.link() {
                    self.link_closed(link);
                }
            }
        }
    }

    /// Sends one object as fragments over the live link.
    pub(super) fn send_object(
        &mut self,
        encoded: &[u8],
        frame: impl Fn(FederationFragment) -> FederationFrame,
    ) -> bool {
        let Some(live) = self.live.as_ref() else {
            return false;
        };
        let object_id = federation_object_id(encoded);
        let sent = split_fragments(object_id, encoded)
            .map_err(|_| SendFailure::Violation(Violation::Codec))
            .and_then(|fragments| {
                let mut lines: Vec<FederationLineText> = Vec::new();
                lines
                    .try_reserve_exact(fragments.len())
                    .map_err(|_| SendFailure::Violation(Violation::Ceiling))?;
                for fragment in fragments {
                    lines.push(
                        frame(fragment)
                            .render(&self.config.server_name)
                            .map_err(|_| SendFailure::Violation(Violation::Codec))?,
                    );
                }
                for line in lines {
                    live.handle.try_send(line)?;
                }
                Ok(())
            });
        match sent {
            Ok(()) => true,
            Err(failure) => {
                self.send_failed(failure);
                false
            }
        }
    }
}
