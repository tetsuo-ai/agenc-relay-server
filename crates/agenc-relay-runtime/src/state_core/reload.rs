//! How the state owner takes over another configuration: in one step, between two others.

use agenc_relay_config::SchemaKey;

use super::{StateCore, whowas};
use crate::conversations::KeepLimits;
use crate::runtime_config::{ReloadInbox, ReloadRefusal, ReloadRequest, RuntimeConfigSnapshot};
use crate::sync::Arc;

impl StateCore {
    /// Lets the daemon send another configuration.
    pub(crate) fn install_reload_inbox(&mut self, inbox: ReloadInbox) {
        self.reload = Some(inbox);
    }

    /// Takes over a configuration that the daemon has read and checked. A batch that is with
    /// storage meanwhile is no obstacle: whoever has made it hears if the new limits refuse it.
    pub(super) fn step_reload(&mut self, request: ReloadRequest) {
        let ReloadRequest { next, reply } = request;
        let result = match self.limit_below_use(&next) {
            Some(limit) => Err(ReloadRefusal::BelowUse(limit)),
            None => {
                self.take_over(next);
                Ok(())
            }
        };
        let _told = reply.send(result);
    }

    /// Finds a limit that would become lower, and lower than what is stored. One that stays as it
    /// is may be too low already, because a start accepts that.
    fn limit_below_use(&self, next: &RuntimeConfigSnapshot) -> Option<SchemaKey> {
        let is_below = |now: u64, then: u64, used: u64| then < now && then < used;
        let (now, then) = (self.context.ceilings, next.storage_ceilings());
        let head = self.context.head;
        let database = head
            .logical_database_bytes
            .saturating_add(head.bulk_database_bytes);
        if is_below(now.database_max_bytes, then.database_max_bytes, database) {
            Some(SchemaKey::new("storage", "database_max_bytes"))
        } else if is_below(
            now.backup_max_bytes,
            then.backup_max_bytes,
            head.backup_stream_bytes,
        ) {
            Some(SchemaKey::new("storage", "backup_max_bytes"))
        } else {
            None
        }
    }

    fn take_over(&mut self, next: Arc<RuntimeConfigSnapshot>) {
        let context = &mut self.context;
        let config = next.config();
        let now = context.now();
        context.whowas.set_limit(whowas::records_of(config), now);
        context.resource_limits = next.runtime_resource_limits();
        context
            .domain
            .set_operational_limits(next.operational_limits());
        context.buckets.reload(next.rates());
        context.conversations.set_limits(KeepLimits::from(config));
        context.ceilings = next.storage_ceilings();
        context.motd = next.motd_arc();
        context.public_info = next.public_info_arc();
        let (channel_keys, passwords) = next.crypto_job_ceilings();
        context.crypto.reload_job_limits(channel_keys, passwords);
        self.storage_control.set_limits(next.storage_limits());
        self.router.config_reloaded(context, &next);
        if let Some(observer) = &context.observer {
            observer.set_log_retention(config.privacy.log_retention_hours);
        }
        if let Some(inbox) = &self.reload {
            inbox
                .admission
                .reload(next.rates(), next.direct_connections_per_address());
            inbox.handle.publish(next);
        }
    }
}
