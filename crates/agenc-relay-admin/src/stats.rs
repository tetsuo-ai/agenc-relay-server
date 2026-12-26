//! The figures that `STATS` shows.

use crate::{AdminError, AdminReply};

/// Seconds that every figure with a name in `_60s` covers.
pub const STATS_SIXTY_SECOND_BUCKETS: usize = 60;

/// One group of figures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StatsSelector {
    /// Connections, sessions, channels and memory.
    Runtime,
    /// The database.
    Storage,
    /// The links to other relays.
    Federation,
    /// How full the queues are.
    Queues,
    /// The encrypted conversations.
    Conversations,
    /// What happened in the last minute.
    Rates,
}

impl StatsSelector {
    /// Every group.
    pub const ALL: [Self; 6] = [
        Self::Runtime,
        Self::Storage,
        Self::Federation,
        Self::Queues,
        Self::Conversations,
        Self::Rates,
    ];

    pub(crate) fn parse(text: &str) -> Result<Self, AdminError> {
        Self::ALL
            .into_iter()
            .find(|selector| selector.as_str() == text)
            .ok_or(AdminError::Argument)
    }

    /// The name in the command.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Runtime => "RUNTIME",
            Self::Storage => "STORAGE",
            Self::Federation => "FEDERATION",
            Self::Queues => "QUEUES",
            Self::Conversations => "CONVERSATIONS",
            Self::Rates => "RATES",
        }
    }

    /// The names of the figures in the order in which they are shown.
    #[must_use]
    pub const fn fields(self) -> &'static [&'static str] {
        match self {
            Self::Runtime => &[
                "uptime_seconds",
                "live_client_connections",
                "tls_handshakes_in_progress",
                "registered_sessions",
                "authenticated_sessions",
                "channels",
                "memory_charged_bytes",
                "memory_pool_bytes",
            ],
            Self::Storage => &[
                "logical_database_bytes",
                "bulk_database_bytes",
                "database_file_bytes",
                "database_max_bytes",
                "backup_stream_bytes",
                "backup_max_bytes",
                "state_generation",
                "manifest_sequence",
                "storage_commit_sequence",
                "nonces_reserved",
                "checkpoint_manifest_sequence",
                "filesystem_available_bytes",
                "filesystem_reserve_bytes",
                "pending_storage_constructions",
            ],
            Self::Federation => &[
                "configured_peers",
                "active_peers",
                "quarantined_peers",
                "base_outbox_objects",
                "base_outbox_bytes",
                "base_replay_events",
            ],
            Self::Queues => &[
                "waiting_input",
                "client_queued_bytes",
                "client_queue_capacity_bytes",
                "federation_queued_bytes",
                "federation_queue_capacity_bytes",
                "crypto_jobs_in_flight",
                "crypto_job_capacity",
                "storage_jobs_in_flight",
                "storage_job_capacity",
                "query_snapshots",
                "query_snapshot_rows",
            ],
            Self::Conversations => &[
                "direct_conversations",
                "encrypted_channels",
                "frozen_conversations",
                "replaced_conversations",
                "devices_with_key_packages",
                "conversation_bytes",
                "conversation_max_bytes",
                "conversation_memory_bytes",
                "conversation_memory_max_bytes",
                "links_in_progress",
                "waiting_requests",
            ],
            Self::Rates => &[
                "client_commands_60s",
                "client_commands_rejected_60s",
                "client_commands_busy_60s",
                "client_commands_failed_60s",
                "connections_admitted_60s",
                "connections_rejected_60s",
                "accepts_failed_60s",
                "authentication_started_60s",
                "authentication_rejected_60s",
                "operator_commands_rejected_60s",
                "batches_stored_60s",
            ],
        }
    }
}

/// Writes the answer to `STATS`: one line for each figure and the final line.
///
/// The values belong to [`StatsSelector::fields`] in their order. Another number of values is
/// refused.
pub fn render_statistics(
    selector: StatsSelector,
    values: &[u64],
) -> Result<Vec<String>, AdminError> {
    let fields = selector.fields();
    if values.len() != fields.len() {
        return Err(AdminError::Argument);
    }
    let figures = fields
        .iter()
        .zip(values)
        .map(|(name, value)| AdminReply::Value {
            name: (*name).to_owned(),
            value: *value,
        });
    Ok(figures
        .chain([AdminReply::Done(selector.as_str().to_owned())])
        .map(|reply| reply.render("STATS"))
        .collect())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn every_group_has_a_name_and_different_figures() {
        let mut all = HashSet::new();
        for (selector, name, figures) in [
            (StatsSelector::Runtime, "RUNTIME", 8),
            (StatsSelector::Storage, "STORAGE", 14),
            (StatsSelector::Federation, "FEDERATION", 6),
            (StatsSelector::Queues, "QUEUES", 11),
            (StatsSelector::Conversations, "CONVERSATIONS", 11),
            (StatsSelector::Rates, "RATES", 11),
        ] {
            assert_eq!(selector.as_str(), name);
            assert_eq!(StatsSelector::parse(name), Ok(selector));
            assert_eq!(selector.fields().len(), figures, "{name}");
            for field in selector.fields() {
                assert!(all.insert(*field), "{field} is there twice");
                assert!(
                    field
                        .bytes()
                        .all(|byte| byte == b'_' || byte.is_ascii_alphanumeric())
                );
                assert_eq!(field.ends_with("_60s"), selector == StatsSelector::Rates);
            }
        }
        assert_eq!(StatsSelector::parse("runtime"), Err(AdminError::Argument));
        assert_eq!(StatsSelector::parse(""), Err(AdminError::Argument));
    }

    #[test]
    fn a_group_is_shown_whole_or_not_at_all() -> Result<(), AdminError> {
        assert_eq!(
            render_statistics(StatsSelector::Federation, &[1, 2, 3, 4, 5, u64::MAX])?,
            [
                "NOTE STATS VALUE configured_peers 1\r\n",
                "NOTE STATS VALUE active_peers 2\r\n",
                "NOTE STATS VALUE quarantined_peers 3\r\n",
                "NOTE STATS VALUE base_outbox_objects 4\r\n",
                "NOTE STATS VALUE base_outbox_bytes 5\r\n",
                "NOTE STATS VALUE base_replay_events 18446744073709551615\r\n",
                "NOTE STATS OK :FEDERATION\r\n",
            ]
        );
        for values in [&[1; 5][..], &[1; 7]] {
            assert_eq!(
                render_statistics(StatsSelector::Federation, values),
                Err(AdminError::Argument)
            );
        }
        Ok(())
    }
}
