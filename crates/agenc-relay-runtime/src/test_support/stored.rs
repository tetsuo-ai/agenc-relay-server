//! Accounts, sessions and channels that storage knows, so that a restart finds them again.
#![forbid(unsafe_code)]

use agenc_relay_auth::OpaqueRecord;
use agenc_relay_crypto::LoginIndexDigest;
use agenc_relay_domain::{
    AccountState, CanonicalCommand, DisplayNameValue, DomainError, MutationPlan, NicknameValue,
    PlanDecision, SessionSeed,
};
use agenc_relay_storage::{
    LIVE_RECORD_KIND, LoginIndexStoredKey, LoginIndexValue, LoginIndexValueKind,
    PersistentRecordValue, RecordReference,
};
use agenc_relay_types::OpaqueCredentialId;

use super::*;
use crate::state_core::durable::RecordWrite;

/// An encoded group element: the base point of Ristretto.
const GROUP_ELEMENT: [u8; 32] = [
    0xe2, 0xf2, 0xae, 0x0a, 0x6a, 0xbc, 0x4e, 0x71, 0xa8, 0x84, 0xa9, 0x61, 0xc5, 0x00, 0x51, 0x5f,
    0x58, 0xe3, 0x0b, 0x6a, 0xa5, 0x82, 0xdd, 0x8d, 0xb6, 0xa6, 0x59, 0x45, 0xe0, 0x8d, 0x2d, 0x76,
];

/// A password that nobody knows.
fn password() -> Vec<u8> {
    let mut record = vec![9; OpaqueRecord::BYTES];
    record.splice(..GROUP_ELEMENT.len(), GROUP_ELEMENT);
    record
}

impl StateCoreFixture {
    /// Stores an account with a login and a password.
    pub(crate) async fn store_account(&mut self, seed: u8) -> TestResult<(AccountId, Generation)> {
        let account = agenc_relay_testkit::account_id(seed);
        let generation = agenc_relay_testkit::generation(1)?;
        let domain = self.context_mut()?.domain();
        let state = AccountState::new(account, [seed; 32], generation, domain.revision());
        let plan = domain.plan_account_created(state)?;

        let login = LoginIndexStoredKey::new(1, LoginIndexDigest::from_storage_key([seed; 32]))?;
        let owner = LoginIndexValueKind::Live {
            account_id: account,
            opaque_credential_id: OpaqueCredentialId::from_bytes([seed; 32]),
        };
        let owner = LoginIndexValue::new(&login, owner)?.encode()?;
        let key = KeyDeriver::account_key(account)?;
        let password = PersistentRecordValue::new(
            TableId::OpaqueRecord,
            LIVE_RECORD_KIND,
            plan.resulting_revision().get(),
            generation.get(),
            None,
            vec![RecordReference::new(TableId::Account, key.clone())?],
            password(),
        )?;
        let rows = vec![
            RecordWrite::put(TableId::LoginIndex, login.encode()?, owner)?,
            RecordWrite::put(TableId::OpaqueRecord, key, password.encode()?)?,
        ];
        self.store(plan, rows).await?;
        Ok((account, generation))
    }

    /// Stores the session of a user who is connected to this relay.
    pub(crate) async fn store_session(
        &mut self,
        seed: u8,
        nickname: &str,
        account: Option<(AccountId, Generation)>,
    ) -> TestResult<DomainTestIdentity> {
        let home_server_id = self.identity.server_id;
        let domain = self.context_mut()?.domain();
        let user = DomainTestIdentity {
            session_id: SessionId::from_bytes([seed; 16]),
            user_id: UserId::from_bytes([seed.wrapping_add(64); 16]),
            account_id: account.map(|(account, _)| account),
        };
        let guest = agenc_relay_testkit::generation(0)?;
        let plan = domain.plan_session_opened(SessionSeed {
            session_id: user.session_id,
            user_id: user.user_id,
            home_server_id,
            account_id: user.account_id,
            device: None,
            account_session_generation: account.map_or(guest, |(_, generation)| generation),
            nickname: NicknameValue::parse(nickname)?,
            display_name: DisplayNameValue::prepare(nickname)?,
            public_cloak: agenc_relay_testkit::deterministic_cloak(seed)?,
            created_at_utc: UtcSecond::from_unix_seconds(1_000),
            revision: domain.revision(),
        })?;
        self.store(plan, Vec::new()).await?;
        Ok(user)
    }

    /// Stores what a command of a user changes.
    pub(crate) async fn store_change(
        &mut self,
        user: DomainTestIdentity,
        command: &dyn Fn() -> Result<CanonicalCommand, DomainError>,
    ) -> TestResult {
        let PlanDecision::Mutation(plan) = plan_live(self.context_mut()?, user, command)? else {
            return Err("the command changes nothing".into());
        };
        self.store(plan, Vec::new()).await
    }

    async fn store(&mut self, plan: MutationPlan, rows: Vec<RecordWrite>) -> TestResult {
        let context = self.context_mut()?;
        let nobody = FanoutRequest::empty();
        let staged = context.stage_durable_with_records(plan, nobody, None, rows);
        staged.map_err(|refused| format!("{refused:?}"))?;
        self.commit_staged_batch().await
    }
}
