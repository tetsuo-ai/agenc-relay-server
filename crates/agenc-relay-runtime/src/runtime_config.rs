//! The configuration that is in effect, with everything that was read and made for it.

mod reload;

use std::collections::BTreeMap;

use agenc_relay_admin::OperatorRegistry;
use agenc_relay_config::{
    Config, ConfigDiff, LimitKey, LimitValues, ListenerName, RateTable, RegistrationPolicy,
};
use agenc_relay_domain::{
    DirectMessagePolicy, GuestDirectMessagePolicy, OperationalLimits, PresencePolicy,
};
use agenc_relay_storage::StorageRuntimeLimits;
use rustls::ServerConfig;
use tokio::sync::watch;

pub(crate) use reload::{
    ReloadControl, ReloadInbox, ReloadOrder, ReloadPort, ReloadRefusal, ReloadRequest, Reloaded,
    reload_channel, reload_orders,
};

use crate::connection::{ClientQueueSnapshot, ConnectionLimits};
use crate::state_core::durable::AccountingCeilings;
use crate::supervisor::ShutdownPlan;
use crate::sync::Arc;

/// Conservative payload chunk that fits below the public and admin command
/// ceilings even with the longest validated server name and nickname.
const PUBLIC_TEXT_CHUNK_BYTES: usize = 8_192;

/// The lines of a public text as a client can get them: long ones in pieces, and a space for an
/// empty one, because no numeric has an empty text.
pub(crate) struct PublicTextChunks<'a> {
    lines: std::str::Lines<'a>,
    remainder: Option<&'a str>,
}

impl<'a> Iterator for PublicTextChunks<'a> {
    type Item = &'a str;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(remainder) = self.remainder {
                if remainder.len() <= PUBLIC_TEXT_CHUNK_BYTES {
                    self.remainder = None;
                    return Some(if remainder.is_empty() { " " } else { remainder });
                }
                let mut end = PUBLIC_TEXT_CHUNK_BYTES;
                while !remainder.is_char_boundary(end) {
                    end = end.saturating_sub(1);
                }
                let (chunk, rest) = remainder.split_at(end);
                self.remainder = Some(rest);
                return Some(chunk);
            }
            self.remainder = Some(self.lines.next()?);
        }
    }
}

pub(crate) fn public_text_chunks(text: &str) -> PublicTextChunks<'_> {
    PublicTextChunks {
        lines: text.lines(),
        remainder: None,
    }
}

/// What is read and made for a configuration before it comes into effect.
pub(crate) struct RuntimeConfigParts {
    pub(crate) tls_endpoints: BTreeMap<ListenerName, Arc<ServerConfig>>,
    /// A digest of each certificate from an authority together with its key.
    pub(crate) certificates: BTreeMap<ListenerName, [u8; 32]>,
    /// A digest of everything that only a restart reads again.
    pub(crate) restart_digest: [u8; 32],
    pub(crate) motd: Option<Arc<str>>,
    pub(crate) public_info: Option<Arc<str>>,
    pub(crate) display_name: Arc<str>,
    pub(crate) operators: OperatorRegistry,
    pub(crate) account_policy: AccountRuntimePolicy,
    pub(crate) operational_limits: OperationalLimits,
    pub(crate) connection_limits: ConnectionLimits,
    pub(crate) storage_limits: StorageRuntimeLimits,
    pub(crate) shutdown: ShutdownPlan,
}

/// Who may use the relay, and with which settings an account begins.
#[derive(Clone, Copy)]
pub(crate) struct AccountRuntimePolicy {
    pub(crate) allow_guests: bool,
    pub(crate) registration: RegistrationPolicy,
    pub(crate) default_presence: PresencePolicy,
    pub(crate) default_guest_direct_messages: GuestDirectMessagePolicy,
    pub(crate) default_direct_messages: DirectMessagePolicy,
}

/// How long the answers to clients may be.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RuntimeResourceLimits {
    response_batch_bytes: usize,
    query_snapshot_rows: u64,
    query_snapshots_per_session: u64,
    query_snapshot_rows_global: u64,
    query_snapshot_bytes_global: u64,
}

impl RuntimeResourceLimits {
    #[cfg(test)]
    pub(crate) const HARD_MAX: Self = Self {
        response_batch_bytes: 262_144,
        query_snapshot_rows: 100_000,
        query_snapshots_per_session: 16,
        query_snapshot_rows_global: 1_000_000,
        query_snapshot_bytes_global: 536_870_912,
    };

    fn of(values: &LimitValues) -> Self {
        Self {
            response_batch_bytes: count(values.get(LimitKey::ResponseBatchBytes)),
            query_snapshot_rows: values.get(LimitKey::QuerySnapshotRows),
            query_snapshots_per_session: values.get(LimitKey::QuerySnapshotsPerSession),
            query_snapshot_rows_global: values.get(LimitKey::QuerySnapshotRowsGlobal),
            query_snapshot_bytes_global: values.get(LimitKey::QuerySnapshotBytesGlobal),
        }
    }

    pub(crate) const fn response_batch_bytes(self) -> usize {
        self.response_batch_bytes
    }

    /// The ceilings of a relay whose configuration names none.
    #[cfg(test)]
    pub(crate) fn defaults() -> Self {
        Self::of(&LimitValues::defaults())
    }

    pub(crate) fn admits_query(
        self,
        session: ClientQueueSnapshot,
        global: ClientQueueSnapshot,
        rows: u64,
        bytes: u64,
    ) -> bool {
        rows <= self.query_snapshot_rows
            && session
                .query_snapshots()
                .checked_add(1)
                .is_some_and(|count| count <= self.query_snapshots_per_session)
            && global
                .query_rows()
                .checked_add(rows)
                .is_some_and(|total| total <= self.query_snapshot_rows_global)
            && global
                .query_bytes()
                .checked_add(bytes)
                .is_some_and(|total| total <= self.query_snapshot_bytes_global)
    }
}

/// A limit as a number of things in memory, where none can be larger than an address.
fn count(limit: u64) -> usize {
    usize::try_from(limit).unwrap_or(usize::MAX)
}

/// A configuration, with everything that was read and made for it.
pub struct RuntimeConfigSnapshot {
    config: Config,
    tls_endpoints: BTreeMap<ListenerName, Arc<ServerConfig>>,
    certificates: BTreeMap<ListenerName, [u8; 32]>,
    restart_digest: [u8; 32],
    motd: Option<Arc<str>>,
    public_info: Option<Arc<str>>,
    display_name: Arc<str>,
    operators: OperatorRegistry,
    account_policy: AccountRuntimePolicy,
    operational_limits: OperationalLimits,
    connection_limits: ConnectionLimits,
    storage_limits: StorageRuntimeLimits,
    shutdown: ShutdownPlan,
}

impl RuntimeConfigSnapshot {
    pub(crate) fn from_parts(config: Config, parts: RuntimeConfigParts) -> Self {
        Self {
            config,
            tls_endpoints: parts.tls_endpoints,
            certificates: parts.certificates,
            restart_digest: parts.restart_digest,
            motd: parts.motd,
            public_info: parts.public_info,
            display_name: parts.display_name,
            operators: parts.operators,
            account_policy: parts.account_policy,
            operational_limits: parts.operational_limits,
            connection_limits: parts.connection_limits,
            storage_limits: parts.storage_limits,
            shutdown: parts.shutdown,
        }
    }

    /// Compares this configuration with what was read later, and returns what takes its place:
    /// nothing if both are the same. One change that needs a restart refuses all of them.
    pub(crate) fn successor(
        &self,
        config: Config,
        parts: RuntimeConfigParts,
    ) -> Result<Option<Arc<Self>>, ReloadRefusal> {
        let diff = ConfigDiff::compute(&self.config, &config);
        if !diff.restart_only.is_empty() {
            return Err(ReloadRefusal::RestartRequired(diff.restart_only));
        }
        let next = Self::from_parts(config, parts);
        if next.restart_digest != self.restart_digest {
            return Err(ReloadRefusal::RestartMaterialChanged);
        }
        // The files that the document names can change without it.
        let is_the_same = diff.is_empty()
            && next.certificates == self.certificates
            && next.motd == self.motd
            && next.public_info == self.public_info;
        Ok((!is_the_same).then(|| Arc::new(next)))
    }

    /// Returns the document.
    #[must_use]
    pub const fn config(&self) -> &Config {
        &self.config
    }

    /// Returns what a listener needs for a new TLS handshake.
    #[must_use]
    pub fn tls_endpoint(&self, listener: &ListenerName) -> Option<Arc<ServerConfig>> {
        self.tls_endpoints.get(listener).cloned()
    }

    /// Returns the message of the day.
    #[must_use]
    pub fn motd(&self) -> Option<&str> {
        self.motd.as_deref()
    }

    pub(crate) fn motd_arc(&self) -> Option<Arc<str>> {
        self.motd.clone()
    }

    /// Returns the text for `ADMIN` and `INFO`.
    #[must_use]
    pub fn public_info(&self) -> Option<&str> {
        self.public_info.as_deref()
    }

    pub(crate) fn public_info_arc(&self) -> Option<Arc<str>> {
        self.public_info.clone()
    }

    pub(crate) fn display_name(&self) -> Arc<str> {
        Arc::clone(&self.display_name)
    }

    /// Returns the operators, also those who may not log in.
    #[must_use]
    pub const fn operators(&self) -> &OperatorRegistry {
        &self.operators
    }

    pub(crate) const fn account_policy(&self) -> AccountRuntimePolicy {
        self.account_policy
    }

    /// Returns the limits of a new connection. The others keep those that they began with.
    #[must_use]
    pub const fn connection_limits(&self) -> ConnectionLimits {
        self.connection_limits
    }

    pub(crate) fn listener_ceiling(&self, name: &ListenerName) -> Option<usize> {
        self.config
            .listeners
            .iter()
            .find(|listener| &listener.name == name && listener.enabled)
            .map(|listener| count(listener.max_connections))
    }

    fn limit(&self, key: LimitKey) -> u64 {
        self.config.limits.values.get(key)
    }

    pub(crate) fn client_connection_ceiling(&self) -> usize {
        count(self.limit(LimitKey::ClientConnections))
    }

    pub(crate) fn tls_handshake_ceiling(&self) -> usize {
        count(self.limit(LimitKey::TlsHandshakes))
    }

    pub(crate) fn direct_connections_per_address(&self) -> u64 {
        self.limit(LimitKey::DirectConnectionsPerAddress)
    }

    /// How many jobs for channel keys and for passwords may run at a time.
    pub(crate) fn crypto_job_ceilings(&self) -> (usize, usize) {
        (
            count(self.limit(LimitKey::ChannelKeyJobs)),
            count(self.limit(LimitKey::OpaqueJobs)),
        )
    }

    pub(crate) fn runtime_resource_limits(&self) -> RuntimeResourceLimits {
        RuntimeResourceLimits::of(&self.config.limits.values)
    }

    /// Returns how long each phase of a stop may take.
    #[must_use]
    pub const fn shutdown_plan(&self) -> ShutdownPlan {
        self.shutdown
    }

    pub(crate) const fn rates(&self) -> RateTable {
        self.config.limits.rates
    }

    pub(crate) const fn operational_limits(&self) -> OperationalLimits {
        self.operational_limits
    }

    pub(crate) const fn storage_ceilings(&self) -> AccountingCeilings {
        AccountingCeilings {
            database_max_bytes: self.storage_limits.database_max_bytes(),
            backup_max_bytes: self.storage_limits.backup_max_bytes(),
        }
    }

    pub(crate) const fn storage_limits(&self) -> StorageRuntimeLimits {
        self.storage_limits
    }
}

/// Where everybody finds the configuration that is in effect, and hears of another one.
#[derive(Clone)]
pub struct RuntimeConfigHandle {
    current: watch::Sender<Arc<RuntimeConfigSnapshot>>,
}

impl RuntimeConfigHandle {
    /// Begins with the configuration of the start.
    #[must_use]
    pub fn new(initial: Arc<RuntimeConfigSnapshot>) -> Self {
        Self {
            current: watch::Sender::new(initial),
        }
    }

    /// Returns the configuration that is in effect.
    #[must_use]
    pub fn load(&self) -> Arc<RuntimeConfigSnapshot> {
        Arc::clone(&self.current.borrow())
    }

    pub(crate) fn subscribe(&self) -> watch::Receiver<Arc<RuntimeConfigSnapshot>> {
        self.current.subscribe()
    }

    /// Only the state owner does this, when it has taken the configuration over.
    pub(crate) fn publish(&self, next: Arc<RuntimeConfigSnapshot>) {
        self.current.send_replace(next);
    }
}

#[cfg(test)]
mod tests {
    use agenc_relay_admin::{OperatorRecord, OperatorRegistry};
    use agenc_relay_config::{Config, LimitKey, PathResolver, SchemaKey, ValidationDepth};
    use agenc_relay_domain::{OperationalLimitValues, OperationalLimits};
    use agenc_relay_types::{AdminPermission, AdminPermissionSet, OperatorId};

    use super::*;
    use crate::connection::queue::WriterQueue;
    use crate::connection::{
        ClientQueueDemand, ClientSink as _, ConnectionGeneration, ConnectionPolicy, QueueLimits,
        SinkReserveError,
    };

    const PUBLIC: &str = include_str!("../../agenc-relay-config/tests/golden/public.toml");

    fn config() -> Result<Config, Box<dyn std::error::Error>> {
        Ok(Config::parse_text(
            PUBLIC,
            &PathResolver::none(),
            ValidationDepth::Document,
        )?)
    }

    fn operators() -> Result<OperatorRegistry, Box<dyn std::error::Error>> {
        let mut permissions = AdminPermissionSet::EMPTY;
        permissions.insert(AdminPermission::Observe);
        Ok(OperatorRegistry::from_records(vec![OperatorRecord {
            operator_id: OperatorId::from_bytes([4; 16]),
            signing_key_fingerprint: [5; 32],
            tls_spki_sha256: None,
            local_uids: vec![1_000],
            local_gids: Vec::new(),
            permissions,
            enabled: true,
        }])?)
    }

    fn parts() -> Result<RuntimeConfigParts, Box<dyn std::error::Error>> {
        Ok(RuntimeConfigParts {
            tls_endpoints: BTreeMap::new(),
            certificates: BTreeMap::new(),
            restart_digest: [0; 32],
            motd: None,
            public_info: None,
            display_name: Arc::from("AgenC"),
            operators: operators()?,
            account_policy: AccountRuntimePolicy {
                allow_guests: true,
                registration: RegistrationPolicy::Open,
                default_presence: PresencePolicy::Private,
                default_guest_direct_messages: GuestDirectMessagePolicy::Deny,
                default_direct_messages: DirectMessagePolicy::Contacts,
            },
            operational_limits: OperationalLimits::new(OperationalLimitValues {
                sessions_per_account: 8,
                channels_per_session: 64,
                members_per_channel: 4_096,
                channels: 100_000,
                invites_per_channel: 256,
                invites_per_principal: 32,
                invites_global: 100_000,
                contacts_per_account: 1_000,
            })?,
            connection_limits: ConnectionLimits::DEFAULT,
            storage_limits: StorageRuntimeLimits::new(1 << 30, 1 << 31, 10_000)?,
            shutdown: ShutdownPlan::DEFAULT,
        })
    }

    fn snapshot() -> Result<Arc<RuntimeConfigSnapshot>, Box<dyn std::error::Error>> {
        Ok(Arc::new(RuntimeConfigSnapshot::from_parts(
            config()?,
            parts()?,
        )))
    }

    /// What comes after this snapshot with another configuration.
    fn after(
        active: &RuntimeConfigSnapshot,
        config: Config,
        parts: RuntimeConfigParts,
    ) -> Result<Option<Arc<RuntimeConfigSnapshot>>, String> {
        let next = active.successor(config, parts);
        next.map_err(|refusal| refusal.details().join(", "))
    }

    #[tokio::test]
    async fn whoever_has_the_handle_finds_and_hears_of_a_new_configuration()
    -> Result<(), Box<dyn std::error::Error>> {
        let handle = RuntimeConfigHandle::new(snapshot()?);
        let elsewhere = handle.clone();
        let mut news = elsewhere.subscribe();
        assert!(!news.has_changed()?);
        let next = snapshot()?;
        handle.publish(Arc::clone(&next));
        assert!(Arc::ptr_eq(&elsewhere.load(), &next));
        news.changed().await?;
        assert!(Arc::ptr_eq(&news.borrow_and_update(), &next));
        Ok(())
    }

    #[test]
    fn a_limit_may_go_up_and_down() -> Result<(), Box<dyn std::error::Error>> {
        let active = snapshot()?;
        for connections in [40_000, 60_000] {
            let mut config = config()?;
            let limits = config.limits.values;
            config.limits.values = limits.with(LimitKey::ClientConnections, connections);
            let next = after(&active, config, parts()?)?;
            let next = next.ok_or("nothing has changed")?;
            assert_eq!(
                next.client_connection_ceiling(),
                usize::try_from(connections)?
            );
        }
        Ok(())
    }

    /// What waits stays, even if it is more than the new limit.
    #[test]
    fn a_reload_changes_how_much_can_wait_for_a_client() -> Result<(), Box<dyn std::error::Error>> {
        let handle = RuntimeConfigHandle::new(snapshot()?);
        let policy = ConnectionPolicy {
            started: None,
            channel_binding: None,
            limits: ConnectionLimits::DEFAULT,
            runtime_config: Some(handle.clone()),
        };
        let queue = WriterQueue::of(ConnectionGeneration::new(1), &policy);
        let reserve = |lines: usize| queue.try_reserve(ClientQueueDemand::new(vec![100; lines]));
        let publish = |lines, bytes| -> Result<(), Box<dyn std::error::Error>> {
            let mut changed = parts()?;
            changed.connection_limits.queue = QueueLimits { lines, bytes };
            handle.publish(Arc::new(RuntimeConfigSnapshot::from_parts(
                config()?,
                changed,
            )));
            Ok(())
        };
        let waiting = reserve(20).map_err(|_| "there is room for twenty lines")?;
        for (lines, bytes) in [(10, 1_000_000), (1_000, 1_000)] {
            publish(lines, bytes)?;
            assert_eq!(queue.queue_snapshot().queued_bytes(), 2_000);
            assert_eq!(reserve(1).err(), Some(SinkReserveError::Full));
        }
        publish(1_000, 1_000_000)?;
        assert_eq!(reserve(980).err(), None);
        assert_eq!(reserve(981).err(), Some(SinkReserveError::Full));
        drop(waiting);
        assert_eq!(queue.queue_snapshot().queued_bytes(), 0);
        Ok(())
    }

    #[test]
    fn the_limits_are_those_of_the_document() -> Result<(), Box<dyn std::error::Error>> {
        let snapshot = snapshot()?;
        assert_eq!(snapshot.direct_connections_per_address(), 16);
        assert_eq!(snapshot.crypto_job_ceilings(), (4, 8));
        assert_eq!(
            snapshot.runtime_resource_limits(),
            RuntimeResourceLimits {
                response_batch_bytes: 65_536,
                query_snapshot_rows: 10_000,
                query_snapshots_per_session: 4,
                query_snapshot_rows_global: 100_000,
                query_snapshot_bytes_global: 67_108_864,
            }
        );
        Ok(())
    }

    #[test]
    fn a_long_answer_needs_room_under_every_limit() -> Result<(), Box<dyn std::error::Error>> {
        let limits = snapshot()?.runtime_resource_limits();
        let held = |snapshots, rows, bytes| {
            ClientQueueSnapshot::default().with_queries(snapshots, rows, bytes)
        };
        let session = held(3, 0, 0);
        let global = held(3, 90_000, 67_104_768);
        assert!(limits.admits_query(session, global, 10_000, 4_096));
        assert!(!limits.admits_query(session, global, 10_001, 4_096));
        assert!(!limits.admits_query(held(4, 0, 0), global, 1, 4_096));
        assert!(!limits.admits_query(session, held(3, 90_001, 0), 10_000, 4_096));
        assert!(!limits.admits_query(session, global, 10_000, 4_097));
        Ok(())
    }

    #[test]
    fn a_configuration_that_says_the_same_changes_nothing() -> Result<(), Box<dyn std::error::Error>>
    {
        assert!(after(&*snapshot()?, config()?, parts()?)?.is_none());
        Ok(())
    }

    #[test]
    fn a_changed_file_is_a_reload_or_needs_a_restart() -> Result<(), Box<dyn std::error::Error>> {
        let active = snapshot()?;
        let mut told = parts()?;
        told.motd = Some(Arc::from("new text"));
        let next = after(&active, config()?, told)?.ok_or("no new text")?;
        assert_eq!(next.motd(), Some("new text"));

        let mut informed = parts()?;
        informed.public_info = Some(Arc::from("new text"));
        let next = after(&active, config()?, informed)?.ok_or("no new text")?;
        assert_eq!(next.public_info(), Some("new text"));

        let mut renewed = parts()?;
        let listener = ListenerName::parse("public")?;
        renewed.certificates.insert(listener, [8; 32]);
        assert!(after(&active, config()?, renewed)?.is_some());

        let mut secret = parts()?;
        secret.motd = Some(Arc::from("new text"));
        secret.restart_digest = [9; 32];
        assert_eq!(
            active.successor(config()?, secret).err(),
            Some(ReloadRefusal::RestartMaterialChanged)
        );
        Ok(())
    }

    #[test]
    fn a_setting_that_needs_a_restart_refuses_the_others_too()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut changed = config()?;
        changed.server.memory_budget_bytes *= 2;
        changed.privacy.log_retention_hours -= 1;
        assert_eq!(
            snapshot()?.successor(changed, parts()?).err(),
            Some(ReloadRefusal::RestartRequired(vec![SchemaKey::new(
                "server",
                "memory_budget_bytes"
            )]))
        );
        Ok(())
    }

    #[test]
    fn an_empty_line_of_a_public_text_becomes_a_space() {
        let chunks = |text| public_text_chunks(text).collect::<Vec<_>>();
        assert_eq!(chunks("one\n\r\ntwo\n\n"), ["one", " ", "two", " "]);
        assert!(chunks("").is_empty());
    }

    #[test]
    fn public_text_chunks_preserve_utf8_with_a_bounded_line_size() {
        let text = format!("short\n{}\nlast", "é".repeat(32_768));
        let chunks: Vec<&str> = public_text_chunks(&text).collect();
        assert_eq!(chunks.first(), Some(&"short"));
        assert_eq!(chunks.last(), Some(&"last"));
        assert!(chunks.iter().all(|chunk| chunk.len() <= 8_192));
        assert!(
            chunks
                .iter()
                .all(|chunk| chunk.is_char_boundary(chunk.len()))
        );
        let reconstructed = chunks
            .iter()
            .skip(1)
            .take(chunks.len().saturating_sub(2))
            .copied()
            .collect::<String>();
        assert_eq!(reconstructed, "é".repeat(32_768));
    }

    #[test]
    fn a_long_character_at_the_end_of_a_chunk_stays_whole() {
        let text = format!(
            "{}é{}",
            "a".repeat(PUBLIC_TEXT_CHUNK_BYTES - 1),
            "b".repeat(4)
        );
        let chunks: Vec<&str> = public_text_chunks(&text).collect();
        assert_eq!(chunks.len(), 2);
        assert_eq!(
            chunks.first().map(|chunk| chunk.len()),
            Some(PUBLIC_TEXT_CHUNK_BYTES - 1)
        );
        assert!(chunks.get(1).is_some_and(|chunk| chunk.starts_with('é')));
    }
}
