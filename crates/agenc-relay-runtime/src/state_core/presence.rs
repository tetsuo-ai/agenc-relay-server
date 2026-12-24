//! What clients learn, without asking, about the nicknames they monitor.

use agenc_relay_client_wire::{
    MAX_COMMAND_BYTES, MAX_NICKNAME_BYTES, MAX_SERVER_NAME_BYTES, WireMessage, numeric_reply,
};
use agenc_relay_domain::{MAX_MONITORED_NICKNAMES, MutationPlan, NicknameValue, PresenceChange};
use agenc_relay_types::UserId;

use super::StateCoreContext;
use super::fanout::{FanoutRequest, FanoutTarget};
use crate::RuntimeError;

const ONLINE: u16 = 730;
const OFFLINE: u16 = 731;

// One line holds every nickname of a full list.
const _: () = assert!(
    ": 730 * :".len()
        + MAX_SERVER_NAME_BYTES
        + MAX_MONITORED_NICKNAMES * (MAX_NICKNAME_BYTES + ",".len())
        <= MAX_COMMAND_BYTES
);

/// The lines of one change. They address the watcher as `*`, so that all
/// watchers share them.
pub(crate) fn presence_lines(
    prefix: &str,
    change: &PresenceChange,
) -> Result<Vec<WireMessage>, RuntimeError> {
    [(OFFLINE, &change.offline), (ONLINE, &change.online)]
        .into_iter()
        .filter(|(_, nicknames)| !nicknames.is_empty())
        .map(|(code, nicknames)| {
            let names: Vec<&str> = nicknames.iter().map(NicknameValue::presentation).collect();
            numeric_reply(prefix, code, "*", &[], Some(&names.join(",")))
                .map_err(|_| RuntimeError::InvalidValue)
        })
        .collect()
}

impl StateCoreContext {
    /// Adds what the plan tells the watchers connected to this node behind
    /// the plan's other frames.
    pub(super) fn with_presence_lines(
        &self,
        plan: &MutationPlan,
        request: FanoutRequest,
    ) -> Result<FanoutRequest, RuntimeError> {
        let mut additions = Vec::new();
        for change in plan.presence_changes() {
            let targets: Vec<FanoutTarget> = change
                .watchers
                .iter()
                .filter_map(|watcher| self.presence_target(*watcher))
                .collect();
            if !targets.is_empty() {
                additions.push((targets, presence_lines(&self.server_prefix, change)?));
            }
        }
        if additions.is_empty() {
            return Ok(request);
        }
        request.extended(additions)
    }

    fn presence_target(&self, watcher: UserId) -> Option<FanoutTarget> {
        let capabilities = self.sessions.capabilities_for_user(watcher)?;
        if !capabilities.enabled("monitor") {
            return None;
        }
        let (generation, sink) = self.sessions.sink_for_user(watcher)?;
        Some(FanoutTarget { generation, sink })
    }
}
